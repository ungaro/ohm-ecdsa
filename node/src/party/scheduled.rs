//! Scheduled-remediation drivers over the real full-mesh TCP substrate.
//!
//! Every message is a signed P2P envelope, so the legacy echo acceptor is never
//! invoked. Dolev–Strong chains and signed private inputs carry their own
//! authentication and are checked against the outer envelope before entering the
//! per-node state machines. A bounded mailbox buffers future-round envelopes and
//! drops stale ones, so honest peers may advance at different speeds. Online
//! intents, acknowledgements, and signing shares use the same mesh. Each
//! `ScheduledMesh` is moved into one party's thread and holds only that party's
//! transport key.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::sync::Mutex;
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
use crate::net::wire::{FrameBound, Received, WireMessage};

const MAX_INNER_PAYLOAD: u64 = 1 << 20;
const MAX_FUTURE_ENVELOPES: usize = 64;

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

/// One party's mesh endpoint. The inbox contains only envelope-authenticated
/// messages; payload/slot consistency is checked again by the driver.
pub struct ScheduledMesh {
    id: PartyId,
    key: SigningKey,
    committee_size: usize,
    mesh: MeshNode<ScheduledPayload>,
    inbox: Receiver<Received<ScheduledPayload>>,
    future_envelopes: Mutex<Vec<Envelope<ScheduledPayload>>>,
}

impl ScheduledMesh {
    pub fn bind(
        id: PartyId,
        bind: SocketAddr,
        key: &SecretKey,
        registry: BTreeMap<PartyId, VerifyingKey>,
    ) -> io::Result<Self> {
        let (sender, receiver): (
            SyncSender<Received<ScheduledPayload>>,
            Receiver<Received<ScheduledPayload>>,
        ) = std::sync::mpsc::sync_channel(1024);
        let committee_size = registry.len();
        let mesh = MeshNode::bind(id, bind, key, registry, sender)?;
        Ok(Self {
            id,
            key: SigningKey::from(key),
            committee_size,
            mesh,
            inbox: receiver,
            future_envelopes: Mutex::new(Vec::new()),
        })
    }

    pub fn id(&self) -> PartyId {
        self.id
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.mesh.local_addr()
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

    fn receive(&self, timeout: Duration) -> Result<Option<Envelope<ScheduledPayload>>> {
        match self.inbox.recv_timeout(timeout) {
            Ok(Received::Original(signed)) => Ok(Some(signed.envelope)),
            Ok(Received::Echo { .. }) => Ok(None),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(RemediationError::Protocol(
                "scheduled mesh inbox disconnected".into(),
            )),
        }
    }

    fn buffer_future(&self, envelope: Envelope<ScheduledPayload>) {
        let mut pending = self.future_envelopes.lock().expect("future mailbox mutex");
        if pending.len() < MAX_FUTURE_ENVELOPES {
            pending.push(envelope);
        }
    }

    fn take_future(&self) -> Vec<Envelope<ScheduledPayload>> {
        std::mem::take(&mut *self.future_envelopes.lock().expect("future mailbox mutex"))
    }

    /// Execute the four scheduled DKG rounds over TCP.
    pub fn run_dkg(&self, node: &mut DistributedDkgNode, config: &SessionConfig) -> Result<()> {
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
    pub fn sign(
        &self,
        certified: &mut CertifiedNode,
        intent: &SignIntent,
        signed_intent: Option<SignedIntent>,
        timeout: Duration,
    ) -> Result<Signature> {
        let result = (|| {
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
                None => receive_intent(self, certified, intent, timeout)?,
            };
            let ack = certified
                .receive_intent(&signed, now_millis())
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
            let certificate = collect_certificate(self, certified, intent, timeout)?;
            let own_share = if intent.eligible_signers.contains(&self.id) {
                let share = certified.release(intent, &certificate, now_millis(), |_| true)?;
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
            collect_signature(self, certified, intent, &certificate, own_share, timeout)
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
    sleep_until(origin);
    let now = now_millis();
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
        let now = now_millis();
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

fn process_envelope<N: MeshRoundNode>(
    mesh: &ScheduledMesh,
    node: &mut N,
    config: &SessionConfig,
    current_round: u32,
    envelope: Envelope<ScheduledPayload>,
) -> Result<()> {
    if envelope.sid != config.sid() {
        return Ok(());
    }
    let payload_round = match &envelope.payload {
        ScheduledPayload::Chain(chain) => chain.slot.protocol_round,
        ScheduledPayload::Private(message) => message.round,
        _ => return Ok(()),
    };
    if payload_round > current_round {
        mesh.buffer_future(envelope);
        return Ok(());
    }
    if payload_round < current_round {
        return Ok(());
    }
    match envelope.payload {
        ScheduledPayload::Chain(chain) => {
            let valid = envelope.sid == chain.slot.sid
                && envelope.sid == config.sid()
                && envelope.phase == chain.slot.phase
                && envelope.round as u32 == chain.slot.protocol_round
                && chain.signers.last() == Some(&envelope.from);
            if !valid {
                return Ok(());
            }
            for relay in node.receive_chain(now_millis(), chain)? {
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
        ScheduledPayload::Private(message) => {
            let valid = envelope.sid == message.sid
                && envelope.sid == config.sid()
                && envelope.phase == message.phase
                && envelope.round as u32 == message.round
                && envelope.from == message.from
                && envelope.to == Some(message.to)
                && message.to == mesh.id;
            if valid {
                node.receive_private(now_millis(), message);
            }
        }
        _ => {}
    }
    Ok(())
}

fn receive_intent(
    mesh: &ScheduledMesh,
    certified: &CertifiedNode,
    expected: &SignIntent,
    timeout: Duration,
) -> Result<SignedIntent> {
    let coordinator = SignIntent::coordinator(certified.committee(), expected.id)
        .ok_or(RemediationError::InvalidIntent)?;
    wait_for(mesh, timeout, |mesh| {
        let envelope = mesh.receive(Duration::from_millis(25))?;
        let Some(envelope) = envelope else {
            return Ok(None);
        };
        match envelope.payload {
            ScheduledPayload::Intent(signed)
                if envelope.sid == expected.intent_sid()
                    && envelope.phase == Phase::Sign
                    && envelope.round == 0
                    && envelope.from == coordinator
                    && signed.intent == *expected =>
            {
                Ok(Some(signed))
            }
            _ => Ok(None),
        }
    })
}

fn collect_certificate(
    mesh: &ScheduledMesh,
    certified: &mut CertifiedNode,
    intent: &SignIntent,
    timeout: Duration,
) -> Result<Certificate> {
    if let Some(certificate) = certified.certificate_for(intent) {
        return Ok(certificate);
    }
    wait_for(mesh, timeout, |mesh| {
        let envelope = mesh.receive(Duration::from_millis(25))?;
        let Some(envelope) = envelope else {
            return Ok(None);
        };
        match envelope.payload {
            ScheduledPayload::Ack(ack)
                if envelope.sid == intent.intent_sid()
                    && envelope.phase == Phase::Sign
                    && envelope.round == 1
                    && envelope.from == ack.ack.signer =>
            {
                certified.receive_ack(intent, ack);
                Ok(certified.certificate_for(intent))
            }
            _ => Ok(None),
        }
    })
}

fn collect_signature(
    mesh: &ScheduledMesh,
    certified: &CertifiedNode,
    intent: &SignIntent,
    certificate: &Certificate,
    own_share: Option<CertifiedShare>,
    timeout: Duration,
) -> Result<Signature> {
    let mut shares = BTreeMap::new();
    if let Some(share) = own_share {
        shares.insert(share.share.from, share);
    }
    let mut seen = BTreeSet::new();
    wait_for(mesh, timeout, |mesh| {
        let envelope = mesh.receive(Duration::from_millis(25))?;
        let Some(envelope) = envelope else {
            return Ok(None);
        };
        match envelope.payload {
            ScheduledPayload::Share(share)
                if envelope.sid == intent.intent_sid()
                    && envelope.phase == Phase::Sign
                    && envelope.round == 2
                    && envelope.from == share.share.from
                    && share.id == intent.id
                    && share.intent_digest == intent.digest()
                    && intent.eligible_signers.contains(&share.share.from)
                    && share.verify(intent, certified.registry()) =>
            {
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

/// Milliseconds since the Unix epoch. Scheduled tests and deployments must use
/// this same unit for configuration times and `CertifiedNode` acknowledgement TTL.
pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn sleep_until(deadline: u64) {
    let now = now_millis();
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
    }

    impl MeshRoundNode for DummyNode {
        fn receive_chain(&mut self, _now: u64, chain: Chain) -> Result<Vec<Chain>> {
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
        let mesh = ScheduledMesh::bind(2, SocketAddr::from(([127, 0, 0, 1], 0)), &second, registry)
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
        let mut node = DummyNode::default();
        process_envelope(&mesh, &mut node, &config, 1, envelope.clone()).unwrap();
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
        process_envelope(&mesh, &mut node, &config, 3, envelope).unwrap();
        assert_eq!(node.chains.len(), 1);
        assert!(mesh.take_future().is_empty());
        mesh.shutdown();
    }
}
