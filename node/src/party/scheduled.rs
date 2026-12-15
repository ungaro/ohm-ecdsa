//! Scheduled-remediation drivers over the real full-mesh TCP substrate.
//!
//! Every message is a signed P2P envelope inside mandatory committee-pinned
//! mTLS; broadcast-form envelopes and echoes are rejected rather than invoking
//! the legacy acceptor. Dolev–Strong chains and signed private inputs are
//! authenticated before buffering. Socket reads are timestamped immediately on
//! a wall-anchored monotonic clock, sends use bounded per-peer worker queues,
//! and future/online mailboxes have per-sender quotas. A slow or malicious peer
//! therefore cannot block the protocol thread or consume another peer's queue.
//! Each `ScheduledMesh` holds only that party's transport key.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use k256::SecretKey;
use ohm_ecdsa::transport::{Decode, Encode, Envelope, SignedEnvelope};
use ohm_ecdsa::{PartyId, Phase};
use ohm_ecdsa_remediation::broadcast::Chain;
use ohm_ecdsa_remediation::distributed::{DistributedDkgNode, NodeBroadcast};
use ohm_ecdsa_remediation::distributed_presign::DistributedPresignNode;
use ohm_ecdsa_remediation::intent::{
    Certificate, CertifiedNode, CertifiedShare, SignIntent, SignedAck, SignedIntent,
};
use ohm_ecdsa_remediation::schedule::{PrivateMessage, SessionConfig, PRESIGN_SLOT_COUNT};
use ohm_ecdsa_remediation::{RemediationError, Result};

use crate::net::mesh::Node as MeshNode;
use crate::net::tls::CommitteeTls;
use crate::net::wire::{FrameBound, ScheduledReceived, WireMessage};
use crate::store::scheduled::{DurableCertifiedNode, DurablePresignNode};

const MAX_INNER_PAYLOAD: u64 = 1 << 20;
const MAX_FUTURE_PER_PEER: usize = 16;
const MAX_ONLINE_PER_PEER: usize = 8;

/// Payloads for the scheduled offline and certified-online drivers.
#[derive(Clone, Debug)]
pub enum ScheduledPayload {
    Chain(Chain),
    Private(PrivateMessage),
    Intent(SignedIntent),
    Ack(SignedAck),
    Share(CertifiedShare),
}

impl Encode for ScheduledPayload {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Chain(chain) => {
                out.push(1);
                chain.encode(out);
            }
            Self::Private(message) => {
                out.push(2);
                message.encode(out);
            }
            Self::Intent(intent) => {
                out.push(3);
                intent.encode(out);
            }
            Self::Ack(ack) => {
                out.push(4);
                ack.encode(out);
            }
            Self::Share(share) => {
                out.push(5);
                share.encode(out);
            }
        }
    }
}

impl Decode for ScheduledPayload {
    fn decode(bytes: &[u8]) -> Option<(Self, usize)> {
        let tag = *bytes.first()?;
        let mut used = 1usize;
        let payload = match tag {
            1 => {
                let (chain, consumed) = Chain::decode(bytes.get(used..)?)?;
                used += consumed;
                Self::Chain(chain)
            }
            2 => {
                let (message, consumed) = PrivateMessage::decode(bytes.get(used..)?)?;
                used += consumed;
                Self::Private(message)
            }
            3 => {
                let (intent, consumed) = SignedIntent::decode(bytes.get(used..)?)?;
                used += consumed;
                Self::Intent(intent)
            }
            4 => {
                let (ack, consumed) = SignedAck::decode(bytes.get(used..)?)?;
                used += consumed;
                Self::Ack(ack)
            }
            5 => {
                let (share, consumed) = CertifiedShare::decode(bytes.get(used..)?)?;
                used += consumed;
                Self::Share(share)
            }
            _ => return None,
        };
        Some((payload, used))
    }
}

impl FrameBound for ScheduledPayload {
    fn payload_variant_max(&self, n: usize) -> u64 {
        match self {
            Self::Chain(_) | Self::Private(_) | Self::Intent(_) => {
                MAX_INNER_PAYLOAD + 4096 + 80 * n as u64
            }
            Self::Ack(_) | Self::Share(_) => 512,
        }
    }

    fn family_max(n: usize) -> u64 {
        MAX_INNER_PAYLOAD + 4096 + 80 * n as u64
    }
}

/// Online signing methods required by [`ScheduledMesh::sign`]. The durable
/// implementation journals acknowledgement and release before returning them.
pub trait ScheduledSigner {
    fn committee(&self) -> &[PartyId];
    fn registry(&self) -> &BTreeMap<PartyId, VerifyingKey>;
    fn receive_intent(&mut self, intent: &SignedIntent, now: u64) -> Result<Option<SignedAck>>;
    fn receive_ack(&mut self, intent: &SignIntent, ack: SignedAck) -> bool;
    fn certificate_for(&self, intent: &SignIntent) -> Option<Certificate>;
    fn release(
        &mut self,
        intent: &SignIntent,
        certificate: &Certificate,
        now: u64,
    ) -> Result<CertifiedShare>;
    fn verify_and_combine(
        &self,
        intent: &SignIntent,
        certificate: &Certificate,
        shares: &[CertifiedShare],
    ) -> Result<Signature>;
}

impl ScheduledSigner for CertifiedNode {
    fn committee(&self) -> &[PartyId] {
        CertifiedNode::committee(self)
    }

    fn registry(&self) -> &BTreeMap<PartyId, VerifyingKey> {
        CertifiedNode::registry(self)
    }

    fn receive_intent(&mut self, intent: &SignedIntent, now: u64) -> Result<Option<SignedAck>> {
        Ok(CertifiedNode::receive_intent(self, intent, now))
    }

    fn receive_ack(&mut self, intent: &SignIntent, ack: SignedAck) -> bool {
        CertifiedNode::receive_ack(self, intent, ack)
    }

    fn certificate_for(&self, intent: &SignIntent) -> Option<Certificate> {
        CertifiedNode::certificate_for(self, intent)
    }

    fn release(
        &mut self,
        intent: &SignIntent,
        certificate: &Certificate,
        now: u64,
    ) -> Result<CertifiedShare> {
        CertifiedNode::release(self, intent, certificate, now, |_| true)
    }

    fn verify_and_combine(
        &self,
        intent: &SignIntent,
        certificate: &Certificate,
        shares: &[CertifiedShare],
    ) -> Result<Signature> {
        CertifiedNode::verify_and_combine(self, intent, certificate, shares)
    }
}

impl ScheduledSigner for DurableCertifiedNode {
    fn committee(&self) -> &[PartyId] {
        self.certified().committee()
    }

    fn registry(&self) -> &BTreeMap<PartyId, VerifyingKey> {
        self.certified().registry()
    }

    fn receive_intent(&mut self, intent: &SignedIntent, now: u64) -> Result<Option<SignedAck>> {
        DurableCertifiedNode::receive_intent(self, intent, now)
    }

    fn receive_ack(&mut self, intent: &SignIntent, ack: SignedAck) -> bool {
        self.certified_mut().receive_ack(intent, ack)
    }

    fn certificate_for(&self, intent: &SignIntent) -> Option<Certificate> {
        self.certified().certificate_for(intent)
    }

    fn release(
        &mut self,
        intent: &SignIntent,
        certificate: &Certificate,
        now: u64,
    ) -> Result<CertifiedShare> {
        DurableCertifiedNode::release(self, intent, certificate, now, |_| true)
    }

    fn verify_and_combine(
        &self,
        intent: &SignIntent,
        certificate: &Certificate,
        shares: &[CertifiedShare],
    ) -> Result<Signature> {
        self.certified()
            .verify_and_combine(intent, certificate, shares)
    }
}

#[derive(Clone, Debug)]
struct TimedEnvelope {
    received_at: u64,
    envelope: Envelope<ScheduledPayload>,
}

#[derive(Default)]
struct OnlinePending {
    by_peer: BTreeMap<PartyId, Vec<TimedEnvelope>>,
}

impl OnlinePending {
    fn push(&mut self, envelope: TimedEnvelope) {
        let pending = self.by_peer.entry(envelope.envelope.from).or_default();
        if pending.len() < MAX_ONLINE_PER_PEER {
            pending.push(envelope);
        }
    }

    fn take(
        &mut self,
        sid: &[u8],
        predicate: impl Fn(&Envelope<ScheduledPayload>) -> bool,
    ) -> Option<Envelope<ScheduledPayload>> {
        for pending in self.by_peer.values_mut() {
            if let Some(position) = pending.iter().position(|candidate| {
                candidate.envelope.sid == sid && predicate(&candidate.envelope)
            }) {
                return Some(pending.remove(position).envelope);
            }
        }
        None
    }
}

/// One party's mesh endpoint. The inbox contains only envelope-authenticated
/// messages; payload/slot consistency is checked again by the driver.
pub struct ScheduledMesh {
    id: PartyId,
    key: SigningKey,
    committee_size: usize,
    registry: BTreeMap<PartyId, VerifyingKey>,
    mesh: MeshNode<ScheduledPayload>,
    inbox: Receiver<ScheduledReceived<ScheduledPayload>>,
    future_envelopes: Mutex<BTreeMap<PartyId, Vec<TimedEnvelope>>>,
}

impl ScheduledMesh {
    /// Bind a scheduled endpoint. Committee-pinned mTLS is mandatory because
    /// private VSS shares are confidential, not merely signed.
    pub fn bind_tls(
        id: PartyId,
        bind: SocketAddr,
        key: &SecretKey,
        registry: BTreeMap<PartyId, VerifyingKey>,
        tls: Arc<CommitteeTls>,
    ) -> io::Result<Self> {
        // The legacy inbox is unused in scheduled mode; the mesh routes only
        // timestamped P2P envelopes to `receiver`.
        let (legacy_sender, _legacy_receiver) = std::sync::mpsc::sync_channel(1);
        let committee_size = registry.len();
        let (sender, receiver): (
            SyncSender<ScheduledReceived<ScheduledPayload>>,
            Receiver<ScheduledReceived<ScheduledPayload>>,
        ) = std::sync::mpsc::sync_channel((128 * committee_size).max(1));
        let node_registry = registry.clone();
        let mesh =
            MeshNode::bind_scheduled_tls(id, bind, key, registry, legacy_sender, sender, tls)?;
        Ok(Self {
            id,
            key: SigningKey::from(key),
            committee_size,
            registry: node_registry,
            mesh,
            inbox: receiver,
            future_envelopes: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn id(&self) -> PartyId {
        self.id
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.mesh.local_addr()
    }

    /// Scheduled wall-clock milliseconds, advanced only by the monotonic clock.
    pub fn now(&self) -> u64 {
        self.mesh.scheduled_now()
    }

    pub fn connect(&self, addrs: &[(PartyId, SocketAddr)]) -> io::Result<()> {
        self.mesh.connect(addrs)
    }

    pub fn shutdown(&self) {
        self.mesh.shutdown();
    }

    fn peers(&self) -> impl Iterator<Item = PartyId> {
        let id = self.id;
        (1..=self.committee_size).filter(move |&party| party != id)
    }

    fn send(
        &self,
        to: PartyId,
        sid: &[u8],
        phase: Phase,
        round: u32,
        payload: ScheduledPayload,
    ) -> Result<()> {
        let round = u8::try_from(round)
            .map_err(|_| RemediationError::Protocol("mesh round exceeds u8".into()))?;
        let envelope = Envelope::p2p(sid, phase, round, self.id, to, payload);
        let signed = SignedEnvelope::sign(envelope, &self.key);
        self.mesh.send_to(to, &WireMessage::Original(signed));
        Ok(())
    }

    fn receive(&self, timeout: Duration) -> Result<Option<TimedEnvelope>> {
        match self.inbox.recv_timeout(timeout) {
            Ok(received) => {
                self.mesh.note_scheduled_received(received.envelope.from);
                Ok(Some(TimedEnvelope {
                    received_at: received.received_at,
                    envelope: received.envelope,
                }))
            }
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(RemediationError::Protocol(
                "scheduled mesh inbox disconnected".into(),
            )),
        }
    }

    fn buffer_future(&self, envelope: TimedEnvelope) {
        let mut pending = self.future_envelopes.lock().expect("future mailbox mutex");
        let by_sender = pending.entry(envelope.envelope.from).or_default();
        if by_sender.len() < MAX_FUTURE_PER_PEER {
            by_sender.push(envelope);
        }
    }

    fn take_future(&self) -> Vec<TimedEnvelope> {
        std::mem::take(&mut *self.future_envelopes.lock().expect("future mailbox mutex"))
            .into_values()
            .flatten()
            .collect()
    }

    /// Execute the four scheduled DKG rounds over TCP.
    pub fn run_dkg(&self, node: &mut DistributedDkgNode, config: &SessionConfig) -> Result<()> {
        validate_mesh_timing(config)?;
        let result = (|| {
            let commit = node.prepare_commit()?;
            let chain = node.initial_chain(commit)?;
            let batch = exchange_round(self, node, config, chain, Vec::new())?;
            node.accept_commit(&batch)?;

            let (reveal, private) = node.prepare_reveal()?;
            let chain = node.initial_chain(reveal)?;
            let batch = exchange_round(self, node, config, chain, private)?;
            let complaints = node.accept_reveal(&batch)?;

            let chain = node.initial_chain(complaints)?;
            let batch = exchange_round(self, node, config, chain, Vec::new())?;
            let defenses = node.accept_complaints(&batch)?;

            let chain = node.initial_chain(defenses)?;
            let batch = exchange_round(self, node, config, chain, Vec::new())?;
            node.accept_defenses(&batch)?;
            Ok(())
        })();
        self.mesh.retire_session(&config.sid());
        result
    }

    /// Execute all 34 presign rounds over TCP and install the local record.
    pub fn run_presign(
        &self,
        node: &mut DistributedPresignNode,
        config: &SessionConfig,
    ) -> Result<()> {
        validate_mesh_timing(config)?;
        let result = (|| {
            while node.round() <= PRESIGN_SLOT_COUNT {
                let private = node.prepare_round()?;
                let chain = node.initial_chain()?;
                let batch = exchange_round(self, node, config, chain, private)?;
                node.accept_round(&batch)?;
            }
            Ok(())
        })();
        self.mesh.retire_session(&config.sid());
        result
    }

    /// Execute presign with durable id reservation and public completion history.
    pub fn run_presign_durable(
        &self,
        node: &mut DurablePresignNode,
        config: &SessionConfig,
    ) -> Result<()> {
        validate_mesh_timing(config)?;
        let result = (|| {
            while node.round() <= PRESIGN_SLOT_COUNT {
                let private = node.prepare_round()?;
                let chain = node.initial_chain()?;
                let batch = exchange_round(self, node, config, chain, private)?;
                node.accept_round(&batch)?;
            }
            Ok(())
        })();
        self.mesh.retire_session(&config.sid());
        result
    }

    /// Run coordinator-signed intent distribution, asynchronous certificate
    /// formation, permit release, and verified share combination over TCP.
    /// The coordinator passes `Some(signed_intent)`; every other party passes
    /// `None` and receives the same intent from its inbox.
    pub fn sign<S: ScheduledSigner>(
        &self,
        certified: &mut S,
        intent: &SignIntent,
        signed_intent: Option<SignedIntent>,
        timeout: Duration,
    ) -> Result<Signature> {
        let result = (|| {
            let mut pending = OnlinePending::default();
            let signed = match signed_intent {
                Some(signed) => {
                    for peer in self.peers() {
                        self.send(
                            peer,
                            &intent.intent_sid(),
                            Phase::Sign,
                            0,
                            ScheduledPayload::Intent(signed.clone()),
                        )?;
                    }
                    signed
                }
                None => receive_intent(self, certified, intent, timeout, &mut pending)?,
            };
            let ack = certified
                .receive_intent(&signed, self.now())?
                .ok_or(RemediationError::InvalidIntent)?;
            for peer in self.peers() {
                self.send(
                    peer,
                    &intent.intent_sid(),
                    Phase::Sign,
                    1,
                    ScheduledPayload::Ack(ack.clone()),
                )?;
            }
            let certificate = collect_certificate(self, certified, intent, timeout, &mut pending)?;
            let own_share = if intent.eligible_signers.contains(&self.id) {
                let share = certified.release(intent, &certificate, self.now())?;
                for peer in self.peers() {
                    self.send(
                        peer,
                        &intent.intent_sid(),
                        Phase::Sign,
                        2,
                        ScheduledPayload::Share(share.clone()),
                    )?;
                }
                Some(share)
            } else {
                None
            };
            collect_signature(
                self,
                certified,
                intent,
                &certificate,
                own_share,
                timeout,
                &mut pending,
            )
        })();
        self.mesh.retire_session(&intent.intent_sid());
        result
    }
}

impl Drop for ScheduledMesh {
    fn drop(&mut self) {
        self.mesh.shutdown();
    }
}

trait MeshRoundNode {
    fn receive_chain(&mut self, now: u64, chain: Chain) -> Result<Vec<Chain>>;
    fn receive_private(&mut self, now: u64, message: PrivateMessage) -> bool;
    fn decide_broadcast(&mut self) -> Result<NodeBroadcast>;
}

impl MeshRoundNode for DistributedDkgNode {
    fn receive_chain(&mut self, now: u64, chain: Chain) -> Result<Vec<Chain>> {
        DistributedDkgNode::receive_chain(self, now, chain)
    }

    fn receive_private(&mut self, now: u64, message: PrivateMessage) -> bool {
        DistributedDkgNode::receive_private(self, now, message)
    }

    fn decide_broadcast(&mut self) -> Result<NodeBroadcast> {
        DistributedDkgNode::decide_broadcast(self)
    }
}

impl MeshRoundNode for DistributedPresignNode {
    fn receive_chain(&mut self, now: u64, chain: Chain) -> Result<Vec<Chain>> {
        DistributedPresignNode::receive_chain(self, now, chain)
    }

    fn receive_private(&mut self, now: u64, message: PrivateMessage) -> bool {
        DistributedPresignNode::receive_private(self, now, message)
    }

    fn decide_broadcast(&mut self) -> Result<NodeBroadcast> {
        DistributedPresignNode::decide_broadcast(self)
    }
}

impl MeshRoundNode for DurablePresignNode {
    fn receive_chain(&mut self, now: u64, chain: Chain) -> Result<Vec<Chain>> {
        DurablePresignNode::receive_chain(self, now, chain)
    }

    fn receive_private(&mut self, now: u64, message: PrivateMessage) -> bool {
        DurablePresignNode::receive_private(self, now, message)
    }

    fn decide_broadcast(&mut self) -> Result<NodeBroadcast> {
        DurablePresignNode::decide_broadcast(self)
    }
}

fn validate_mesh_timing(config: &SessionConfig) -> Result<()> {
    let required = config
        .sigma
        .checked_add(config.d)
        .and_then(|bound| bound.checked_add(config.delta_prep))
        .ok_or(RemediationError::Admission("mesh timing bound overflow"))?;
    if config.w < required {
        return Err(RemediationError::Admission(
            "mesh W must include σ+d and local processing slack",
        ));
    }
    Ok(())
}

fn exchange_round<N: MeshRoundNode>(
    mesh: &ScheduledMesh,
    node: &mut N,
    config: &SessionConfig,
    initial: Chain,
    private: Vec<PrivateMessage>,
) -> Result<NodeBroadcast> {
    let round = initial.slot.protocol_round;
    let origin = config
        .origin(round)
        .ok_or_else(|| RemediationError::Protocol("invalid mesh round origin".into()))?;
    sleep_until(mesh, origin);
    let now = mesh.now();
    for peer in mesh.peers() {
        mesh.send(
            peer,
            &initial.slot.sid,
            initial.slot.phase,
            round,
            ScheduledPayload::Chain(initial.clone()),
        )?;
    }
    for message in private {
        if message.to == mesh.id {
            node.receive_private(now, message);
        } else {
            let to = message.to;
            let sid = message.sid;
            let phase = message.phase;
            let round = message.round;
            mesh.send(to, &sid, phase, round, ScheduledPayload::Private(message))?;
        }
    }

    for envelope in mesh.take_future() {
        process_envelope(mesh, node, config, round, envelope)?;
    }
    let deadline = config
        .broadcast_deadline(round)
        .ok_or_else(|| RemediationError::Protocol("invalid mesh round deadline".into()))?;
    loop {
        let now = mesh.now();
        if now >= deadline {
            break;
        }
        let remaining = Duration::from_millis(deadline - now);
        let Some(envelope) = mesh.receive(remaining.min(Duration::from_millis(25)))? else {
            continue;
        };
        process_envelope(mesh, node, config, round, envelope)?;
    }
    node.decide_broadcast()
}

fn valid_outer(
    mesh: &ScheduledMesh,
    config: &SessionConfig,
    envelope: &Envelope<ScheduledPayload>,
) -> bool {
    if envelope.sid != config.sid() {
        return false;
    }
    match &envelope.payload {
        ScheduledPayload::Chain(chain) => {
            envelope.sid == chain.slot.sid
                && envelope.phase == chain.slot.phase
                && envelope.round as u32 == chain.slot.protocol_round
                && chain.signers.last() == Some(&envelope.from)
                && chain
                    .verify(
                        &mesh.registry.keys().copied().collect::<Vec<_>>(),
                        &mesh.registry,
                        config.threshold as usize,
                    )
                    .is_ok()
        }
        ScheduledPayload::Private(message) => {
            envelope.sid == message.sid
                && envelope.phase == message.phase
                && envelope.round as u32 == message.round
                && envelope.from == message.from
                && envelope.to == Some(message.to)
                && message.to == mesh.id
                && mesh
                    .registry
                    .get(&message.from)
                    .is_some_and(|key| message.verify(key))
        }
        _ => false,
    }
}

fn process_envelope<N: MeshRoundNode>(
    mesh: &ScheduledMesh,
    node: &mut N,
    config: &SessionConfig,
    current_round: u32,
    received: TimedEnvelope,
) -> Result<()> {
    let TimedEnvelope {
        received_at,
        envelope,
    } = received;
    if !valid_outer(mesh, config, &envelope) {
        return Ok(());
    }
    let payload_round = match &envelope.payload {
        ScheduledPayload::Chain(chain) => chain.slot.protocol_round,
        ScheduledPayload::Private(message) => message.round,
        _ => return Ok(()),
    };
    if payload_round > current_round {
        // Identical arithmetic origins permit only the immediately following
        // round to arrive early. Bound each authenticated sender separately.
        if payload_round == current_round + 1 {
            mesh.buffer_future(TimedEnvelope {
                received_at,
                envelope,
            });
        }
        return Ok(());
    }
    if payload_round < current_round {
        return Ok(());
    }
    match envelope.payload {
        ScheduledPayload::Chain(chain) => {
            // A rejected, invalid, or late chain is transport noise. It must
            // not abort this honest receiver or prevent the remaining slots
            // from reaching their scheduled decisions.
            if let Ok(relays) = node.receive_chain(received_at, chain) {
                for relay in relays {
                    for peer in mesh.peers() {
                        mesh.send(
                            peer,
                            &relay.slot.sid,
                            relay.slot.phase,
                            relay.slot.protocol_round,
                            ScheduledPayload::Chain(relay.clone()),
                        )?;
                    }
                }
            }
        }
        ScheduledPayload::Private(message) => {
            node.receive_private(received_at, message);
        }
        _ => {}
    }
    Ok(())
}

fn poll_online(
    mesh: &ScheduledMesh,
    pending: &mut OnlinePending,
    sid: &[u8],
    predicate: impl Fn(&Envelope<ScheduledPayload>) -> bool,
) -> Result<Option<Envelope<ScheduledPayload>>> {
    if let Some(envelope) = pending.take(sid, predicate) {
        return Ok(Some(envelope));
    }
    let Some(received) = mesh.receive(Duration::from_millis(25))? else {
        return Ok(None);
    };
    if received.envelope.sid == sid
        && received.envelope.phase == Phase::Sign
        && received.envelope.round <= 2
    {
        pending.push(received);
    }
    Ok(None)
}

fn receive_intent<S: ScheduledSigner>(
    mesh: &ScheduledMesh,
    certified: &S,
    expected: &SignIntent,
    timeout: Duration,
    pending: &mut OnlinePending,
) -> Result<SignedIntent> {
    let coordinator = SignIntent::coordinator(certified.committee(), expected.id)
        .ok_or(RemediationError::InvalidIntent)?;
    wait_for(mesh, timeout, |mesh| {
        let envelope = poll_online(mesh, pending, &expected.intent_sid(), |envelope| {
            envelope.phase == Phase::Sign
                && envelope.round == 0
                && envelope.from == coordinator
                && matches!(
                    &envelope.payload,
                    ScheduledPayload::Intent(signed) if signed.intent == *expected
                )
        })?;
        let Some(envelope) = envelope else {
            return Ok(None);
        };
        match envelope.payload {
            ScheduledPayload::Intent(signed) => Ok(Some(signed)),
            _ => Ok(None),
        }
    })
}

fn collect_certificate<S: ScheduledSigner>(
    mesh: &ScheduledMesh,
    certified: &mut S,
    intent: &SignIntent,
    timeout: Duration,
    pending: &mut OnlinePending,
) -> Result<Certificate> {
    if let Some(certificate) = certified.certificate_for(intent) {
        return Ok(certificate);
    }
    wait_for(mesh, timeout, |mesh| {
        let envelope = poll_online(mesh, pending, &intent.intent_sid(), |envelope| {
            envelope.phase == Phase::Sign
                && envelope.round == 1
                && matches!(
                    &envelope.payload,
                    ScheduledPayload::Ack(ack) if envelope.from == ack.ack.signer
                )
        })?;
        let Some(envelope) = envelope else {
            return Ok(None);
        };
        match envelope.payload {
            ScheduledPayload::Ack(ack) => {
                certified.receive_ack(intent, ack);
                Ok(certified.certificate_for(intent))
            }
            _ => Ok(None),
        }
    })
}

fn collect_signature<S: ScheduledSigner>(
    mesh: &ScheduledMesh,
    certified: &S,
    intent: &SignIntent,
    certificate: &Certificate,
    own_share: Option<CertifiedShare>,
    timeout: Duration,
    pending: &mut OnlinePending,
) -> Result<Signature> {
    let mut shares = BTreeMap::new();
    if let Some(share) = own_share {
        shares.insert(share.share.from, share);
    }
    let mut seen = BTreeSet::new();
    wait_for(mesh, timeout, |mesh| {
        let envelope = poll_online(mesh, pending, &intent.intent_sid(), |envelope| {
            envelope.phase == Phase::Sign
                && envelope.round == 2
                && matches!(
                    &envelope.payload,
                    ScheduledPayload::Share(share)
                        if envelope.from == share.share.from
                            && share.id == intent.id
                            && share.intent_digest == intent.digest()
                            && intent.eligible_signers.contains(&share.share.from)
                            && share.verify(intent, certified.registry())
                )
        })?;
        let Some(envelope) = envelope else {
            return Ok(None);
        };
        match envelope.payload {
            ScheduledPayload::Share(share) => {
                if seen.insert(share.share.from) {
                    shares.insert(share.share.from, share);
                }
                let values: Vec<_> = shares.values().cloned().collect();
                match certified.verify_and_combine(intent, certificate, &values) {
                    Ok(signature) => Ok(Some(signature)),
                    Err(_) => Ok(None),
                }
            }
            _ => Ok(None),
        }
    })
}

fn wait_for<T>(
    mesh: &ScheduledMesh,
    timeout: Duration,
    mut receive: impl FnMut(&ScheduledMesh) -> Result<Option<T>>,
) -> Result<T> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(value) = receive(mesh)? {
            return Ok(value);
        }
        if std::time::Instant::now() >= deadline {
            return Err(RemediationError::Protocol(
                "scheduled online signing round timed out".into(),
            ));
        }
    }
}

/// Wall-clock milliseconds for constructing configurations and admission only.
/// Executing protocol windows and acknowledgement TTLs use [`ScheduledMesh::now`],
/// which is anchored to a monotonic clock and is immune to later wall-clock steps.
pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn sleep_until(mesh: &ScheduledMesh, deadline: u64) {
    let now = mesh.now();
    if deadline > now {
        thread::sleep(Duration::from_millis(deadline - now));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ohm_ecdsa::Params;
    use ohm_ecdsa_remediation::broadcast::SlotId;
    use ohm_ecdsa_remediation::intent::compute_committee_root;

    #[derive(Default)]
    struct DummyNode {
        chains: Vec<Chain>,
        reject_chains: bool,
    }

    impl MeshRoundNode for DummyNode {
        fn receive_chain(&mut self, _now: u64, chain: Chain) -> Result<Vec<Chain>> {
            if self.reject_chains {
                return Err(RemediationError::InvalidChain);
            }
            self.chains.push(chain);
            Ok(Vec::new())
        }

        fn receive_private(&mut self, _now: u64, _message: PrivateMessage) -> bool {
            false
        }

        fn decide_broadcast(&mut self) -> Result<NodeBroadcast> {
            unimplemented!("not used by the buffering test")
        }
    }

    fn test_tls(me: PartyId) -> Arc<CommitteeTls> {
        let mut own = None;
        let mut pinned = BTreeMap::new();
        for id in 1..=2 {
            let names = vec![crate::tls::TLS_SERVER_NAME.to_string()];
            let rcgen::CertifiedKey { cert, signing_key } =
                rcgen::generate_simple_self_signed(names).unwrap();
            let cert = cert.der().as_ref().to_vec();
            if id == me {
                own = Some((cert.clone(), signing_key.serialize_der()));
            }
            pinned.insert(id, cert);
        }
        let (cert, key) = own.unwrap();
        Arc::new(CommitteeTls::from_der(me, cert, key, pinned).unwrap())
    }

    #[test]
    fn online_pending_retains_early_messages_for_their_later_stage() {
        let mut pending = OnlinePending::default();
        for round in [1, 2] {
            let chain = Chain::initial(
                SlotId {
                    sid: [4; 32],
                    phase: Phase::Sign,
                    protocol_round: 1,
                    slot_id: 0,
                    designated_sender: 2,
                },
                vec![round],
                &SigningKey::from(&SecretKey::from_bytes((&[2u8; 32]).into()).unwrap()),
            )
            .unwrap();
            pending.push(TimedEnvelope {
                received_at: 10,
                envelope: Envelope::p2p(
                    &[4; 32],
                    Phase::Sign,
                    round as u8,
                    2,
                    1,
                    ScheduledPayload::Chain(chain),
                ),
            });
        }
        let later = pending
            .take(&[4; 32], |envelope| envelope.round == 2)
            .expect("round-two message retained");
        assert_eq!(later.round, 2);
        let earlier = pending
            .take(&[4; 32], |envelope| envelope.round == 1)
            .expect("round-one message retained behind it");
        assert_eq!(earlier.round, 1);
    }

    #[test]
    fn future_round_chain_is_buffered_and_stale_chain_is_dropped() {
        let params = Params::new(2, 1).unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(77);
        use rand::SeedableRng;
        let first = SecretKey::random(&mut rng);
        let second = SecretKey::random(&mut rng);
        let registry = BTreeMap::from([
            (1, *SigningKey::from(&first).verifying_key()),
            (2, *SigningKey::from(&second).verifying_key()),
        ]);
        let root = compute_committee_root(&params.parties(), &registry).unwrap();
        let config = SessionConfig::dkg(&params, root, 1_000, 1, 1, 1);
        let mesh = ScheduledMesh::bind_tls(
            2,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            &second,
            registry,
            test_tls(2),
        )
        .unwrap();
        let chain = Chain::initial(
            SlotId {
                sid: config.sid(),
                phase: Phase::KeyGen,
                protocol_round: 2,
                slot_id: 0,
                designated_sender: 1,
            },
            b"future".to_vec(),
            &SigningKey::from(&first),
        )
        .unwrap();
        let envelope = Envelope::p2p(
            &config.sid(),
            Phase::KeyGen,
            2,
            1,
            2,
            ScheduledPayload::Chain(chain),
        );
        let timed = |envelope| TimedEnvelope {
            received_at: config.start_time,
            envelope,
        };
        let mut node = DummyNode::default();
        process_envelope(&mesh, &mut node, &config, 1, timed(envelope.clone())).unwrap();
        assert!(node.chains.is_empty());
        let buffered = mesh.take_future();
        assert_eq!(buffered.len(), 1);
        process_envelope(
            &mesh,
            &mut node,
            &config,
            2,
            buffered.into_iter().next().unwrap(),
        )
        .unwrap();
        assert_eq!(node.chains.len(), 1);
        process_envelope(&mesh, &mut node, &config, 3, timed(envelope.clone())).unwrap();
        assert_eq!(node.chains.len(), 1);
        assert!(mesh.take_future().is_empty());

        // Even a validly signed chain rejected by the slot is transport noise,
        // never a reason for the honest protocol driver to return an error.
        node.reject_chains = true;
        process_envelope(&mesh, &mut node, &config, 2, timed(envelope)).unwrap();

        // Rounds beyond the immediate successor are never buffered, and one
        // authenticated sender cannot exceed its future-queue quota.
        let far = Chain::initial(
            SlotId {
                sid: config.sid(),
                phase: Phase::KeyGen,
                protocol_round: 3,
                slot_id: 0,
                designated_sender: 1,
            },
            b"too far ahead".to_vec(),
            &SigningKey::from(&first),
        )
        .unwrap();
        let far = Envelope::p2p(
            &config.sid(),
            Phase::KeyGen,
            3,
            1,
            2,
            ScheduledPayload::Chain(far),
        );
        process_envelope(&mesh, &mut node, &config, 1, timed(far)).unwrap();
        assert!(mesh.take_future().is_empty());
        for index in 0..20 {
            let chain = Chain::initial(
                SlotId {
                    sid: config.sid(),
                    phase: Phase::KeyGen,
                    protocol_round: 2,
                    slot_id: 0,
                    designated_sender: 1,
                },
                vec![index],
                &SigningKey::from(&first),
            )
            .unwrap();
            let envelope = Envelope::p2p(
                &config.sid(),
                Phase::KeyGen,
                2,
                1,
                2,
                ScheduledPayload::Chain(chain),
            );
            process_envelope(&mesh, &mut node, &config, 1, timed(envelope)).unwrap();
        }
        assert_eq!(mesh.take_future().len(), MAX_FUTURE_PER_PEER);
        mesh.shutdown();
    }
}
