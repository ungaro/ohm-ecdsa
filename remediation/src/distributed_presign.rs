//! Strict per-node, message-driven scheduled presignatures.
//!
//! The 34-round schedule is executed by independent parties: two Beaver triple
//! factories, joint VSS for `u/a`, verified openings, nonce-point checks, and P4
//! key binding. Each node owns only its key share, RNG, transport key, private
//! inbox, and current VSS/triple state. Successful completion consumes the opaque
//! `PresignCompletion` locally through `CertifiedNode`; raw records never enter
//! the delivery layer. This is not a mesh or a Pedersen-profile driver.

use std::collections::BTreeMap;

use k256::ecdsa::signature::Signer;
use k256::ecdsa::{SigningKey, VerifyingKey};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{AffinePoint, ProjectivePoint, Scalar};
use ohm_ecdsa::dkg::{DkgBcast1, DkgBcast2, DkgInstance, DkgP2P};
use ohm_ecdsa::presign::{KeyShare, Presignature};
use ohm_ecdsa::shamir::{lagrange_coeffs, ShamirPoly};
use ohm_ecdsa::transport::DkgMessage;
use ohm_ecdsa::triples::{TriplePublic, TripleShare};
use ohm_ecdsa::vss::FeldmanCommitment;
use ohm_ecdsa::{
    dleq, hash_commitment, open, scalar_from_digest, tags, Error, IdentifiableAbort, Params,
    PartyId, Phase,
};
use rand::rngs::StdRng;
use zeroize::Zeroize;

use crate::broadcast::{BroadcastOutcome, Chain, DolevStrongSlot, SlotId};
use crate::distributed::NodeBroadcast;
use crate::evidence::ScheduledDealtShareBlameToken;
use crate::intent::{key_id, CertifiedNode, Digest, PersistentEvent, PersistentSnapshot};
use crate::offline::{decode_payload, Complaint, OfflinePayload, PresignCompletion, TripleDeal};
use crate::schedule::{
    PrivateMessage, PrivateSlot, SessionConfig, SessionKind, PRESIGN_SLOT_COUNT,
};
use crate::{RemediationError, Result};

/// Per-node fault injection for negative tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DistributedPresignFault {
    DropPrivate {
        round: u32,
        to: PartyId,
    },
    BadPrivateShare {
        round: u32,
        to: PartyId,
    },
    FramingPrivateShare {
        round: u32,
        to: PartyId,
    },
    FalseComplaint {
        round: u32,
        dealer: PartyId,
        withhold_evidence: bool,
    },
    BadTripleDegree {
        round: u32,
    },
    EmptyTripleDeal {
        round: u32,
    },
    /// Break the commit→reveal binding in the named VSS reveal round.
    BadReveal {
        round: u32,
    },
    /// Break the triple product proof without changing its statement.
    BadProductProof {
        round: u32,
    },
    /// Send a correctly signed nonce point inconsistent with `A[k]`.
    BadNoncePoint,
    /// Send a signed non-canonical payload in rounds 20, 21, or 34.
    MalformedOpening {
        round: u32,
    },
    /// Corrupt only the complaint copy's signature, not the received original.
    BadComplaintEvidenceSignature {
        round: u32,
        dealer: PartyId,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VssTarget {
    Alpha1,
    Beta1,
    U,
    A,
    Alpha2,
    Beta2,
}

struct VssState {
    target: VssTarget,
    sid: Vec<u8>,
    phase: Phase,
    instance: DkgInstance,
    commits: BTreeMap<PartyId, DkgBcast1>,
    reveals: BTreeMap<PartyId, DkgBcast2>,
    reveal_chains: BTreeMap<PartyId, Chain>,
    own_dealt: BTreeMap<PartyId, Scalar>,
    received_shares: BTreeMap<PartyId, Scalar>,
    complaint_sets: BTreeMap<PartyId, Vec<Complaint>>,
    pending: Option<Vec<u8>>,
}

impl Drop for VssState {
    fn drop(&mut self) {
        for share in self.own_dealt.values_mut() {
            share.zeroize();
        }
        for share in self.received_shares.values_mut() {
            share.zeroize();
        }
        self.pending.zeroize();
    }
}

struct TripleState {
    ca: FeldmanCommitment,
    cb: FeldmanCommitment,
    deals: BTreeMap<PartyId, FeldmanCommitment>,
    reveal_chains: BTreeMap<PartyId, Chain>,
    own_dealt: BTreeMap<PartyId, Scalar>,
    received_shares: BTreeMap<PartyId, Scalar>,
    complaint_sets: BTreeMap<PartyId, Vec<Complaint>>,
    pending: Option<Vec<u8>>,
}

impl Drop for TripleState {
    fn drop(&mut self) {
        for share in self.own_dealt.values_mut() {
            share.zeroize();
        }
        for share in self.received_shares.values_mut() {
            share.zeroize();
        }
        self.pending.zeroize();
    }
}

/// One independent party executing the fixed 34-round presign schedule.
pub struct DistributedPresignNode {
    id: PartyId,
    params: Params,
    config: SessionConfig,
    x: AffinePoint,
    key: KeyShare,
    certified: Option<CertifiedNode>,
    transport_key: SigningKey,
    registry: BTreeMap<PartyId, VerifyingKey>,
    rng: StdRng,
    faults: Vec<DistributedPresignFault>,
    round: u32,
    prepared: bool,
    phase: Phase,
    initial_sent: bool,
    pending_initial: Option<Vec<u8>>,
    broadcast_slots: BTreeMap<PartyId, DolevStrongSlot>,
    private_slots: BTreeMap<PartyId, PrivateSlot>,
    received_private: BTreeMap<PartyId, PrivateMessage>,
    active_vss: Option<VssState>,
    active_triple: Option<TripleState>,
    alpha1: Option<KeyShare>,
    beta1: Option<KeyShare>,
    triple1: Option<(TripleShare, TriplePublic)>,
    u: Option<KeyShare>,
    a: Option<KeyShare>,
    alpha2: Option<KeyShare>,
    beta2: Option<KeyShare>,
    triple2: Option<(TripleShare, TriplePublic)>,
    delta: Option<Scalar>,
    epsilon: Option<Scalar>,
    v_inverse: Option<Scalar>,
    big_r: Option<AffinePoint>,
    r: Option<Scalar>,
    digest: Option<Digest>,
}

impl DistributedPresignNode {
    /// Admit one exact presign session for this node and its own key share.
    pub fn new(
        config: SessionConfig,
        key: KeyShare,
        certified: CertifiedNode,
        rng: StdRng,
        faults: Vec<DistributedPresignFault>,
        now: u64,
    ) -> Result<Self> {
        Self::new_with_persistence(config, key, certified, rng, faults, now, |_, _| Ok(()))
    }

    /// Persist admission before any offline secret is prepared.
    pub fn new_with_persistence(
        config: SessionConfig,
        key: KeyShare,
        mut certified: CertifiedNode,
        rng: StdRng,
        faults: Vec<DistributedPresignFault>,
        now: u64,
        mut persist: impl FnMut(PersistentEvent, &PersistentSnapshot) -> Result<()>,
    ) -> Result<Self> {
        if config.session_kind != SessionKind::Presign
            || config.slot_count != PRESIGN_SLOT_COUNT
            || config.id_range.map_or(true, |range| range.count != 1)
        {
            return Err(RemediationError::Admission(
                "distributed presign requires the fixed one-record schedule",
            ));
        }
        let id = certified.id();
        let params = certified.params();
        if key.index != id || key.com.points.len() != params.t {
            return Err(RemediationError::InvalidParams(
                "key share does not match the presign node",
            ));
        }
        let x = key.com.points[0].to_affine();
        if x == AffinePoint::IDENTITY {
            return Err(RemediationError::InvalidParams(
                "presign key must not be the identity",
            ));
        }
        if config.x != Some(key_id(&x)) {
            return Err(RemediationError::Admission(
                "presign configuration names another key",
            ));
        }
        certified.admit_session_with_persistence(config.clone(), now, &mut persist)?;
        let transport_key = certified.transport_signing_key();
        let registry = certified.registry().clone();
        Ok(Self {
            id,
            params,
            config,
            x,
            key,
            certified: Some(certified),
            transport_key,
            registry,
            rng,
            faults,
            round: 1,
            prepared: false,
            phase: Phase::Triples,
            initial_sent: false,
            pending_initial: None,
            broadcast_slots: BTreeMap::new(),
            private_slots: BTreeMap::new(),
            received_private: BTreeMap::new(),
            active_vss: None,
            active_triple: None,
            alpha1: None,
            beta1: None,
            triple1: None,
            u: None,
            a: None,
            alpha2: None,
            beta2: None,
            triple2: None,
            delta: None,
            epsilon: None,
            v_inverse: None,
            big_r: None,
            r: None,
            digest: None,
        })
    }

    pub fn id(&self) -> PartyId {
        self.id
    }

    pub fn round(&self) -> u32 {
        self.round
    }

    pub fn digest(&self) -> Option<Digest> {
        self.digest
    }

    pub fn certified(&self) -> &CertifiedNode {
        self.certified.as_ref().expect("certified node present")
    }

    pub fn certified_mut(&mut self) -> &mut CertifiedNode {
        self.certified.as_mut().expect("certified node present")
    }

    /// End the offline object's lifetime and move out only the certified signer.
    /// All intermediate triple, nonce, and key-share material is dropped here.
    pub fn into_certified(mut self) -> Result<CertifiedNode> {
        if self.digest.is_none() {
            return Err(RemediationError::Protocol(
                "cannot extract a signer before presign completion".into(),
            ));
        }
        self.erase_offline_secrets();
        Ok(self.certified.take().expect("certified node present"))
    }

    fn abort(phase: Phase, blamed: PartyId, detail: &str) -> RemediationError {
        RemediationError::ProtocolAbort(IdentifiableAbort {
            phase,
            blamed: vec![blamed],
            detail: detail.into(),
        })
    }

    fn core(error: Error) -> RemediationError {
        match error {
            Error::Abort { abort } => RemediationError::ProtocolAbort(abort),
            other => RemediationError::Protocol(other.to_string()),
        }
    }

    fn base_sid(&self) -> Vec<u8> {
        let id = self.config.id_range.expect("admitted exact range").start;
        let mut sid = b"OHM-ECDSA/remediation/presign/v1".to_vec();
        sid.extend_from_slice(&self.config.sid());
        sid.extend_from_slice(&id.to_be_bytes());
        sid
    }

    fn vss_sid(&self, target: VssTarget) -> Vec<u8> {
        let suffix: &[u8] = match target {
            VssTarget::Alpha1 => b"/t1/alpha",
            VssTarget::Beta1 => b"/t1/beta",
            VssTarget::U => b"/u",
            VssTarget::A => b"/a",
            VssTarget::Alpha2 => b"/t2/alpha",
            VssTarget::Beta2 => b"/t2/beta",
        };
        [self.base_sid().as_slice(), suffix].concat()
    }

    fn triple_sid(&self, first: bool) -> Vec<u8> {
        [
            self.base_sid().as_slice(),
            if first { b"/t1" } else { b"/t2" },
        ]
        .concat()
    }

    fn start_round(&mut self, phase: Phase) -> Result<()> {
        if self.prepared || self.round > PRESIGN_SLOT_COUNT {
            return Err(RemediationError::Protocol(
                "presign round prepared outside its scheduled state".into(),
            ));
        }
        let origin = self
            .config
            .origin(self.round)
            .ok_or_else(|| RemediationError::Protocol("invalid presign origin".into()))?;
        let committee = self.params.parties();
        let mut slots = BTreeMap::new();
        for &sender in &committee {
            slots.insert(
                sender,
                DolevStrongSlot::new(
                    SlotId {
                        sid: self.config.sid(),
                        phase,
                        protocol_round: self.round,
                        slot_id: 0,
                        designated_sender: sender,
                    },
                    self.id,
                    committee.clone(),
                    self.params.t,
                    origin,
                    self.config.w,
                )?,
            );
        }
        self.phase = phase;
        self.broadcast_slots = slots;
        self.initial_sent = false;
        self.pending_initial = None;
        self.prepared = true;
        Ok(())
    }

    fn start_private(&mut self, phase: Phase) -> Result<()> {
        let mut slots = BTreeMap::new();
        for &from in &self.params.parties() {
            slots.insert(
                from,
                PrivateSlot::new(&self.config, phase, self.round, from, self.id)?,
            );
        }
        self.private_slots = slots;
        self.received_private.clear();
        Ok(())
    }

    /// Prepare this round's initial value and any signed private inputs. The
    /// initial value stays inside the node until `initial_chain` is requested.
    pub fn prepare_round(&mut self) -> Result<Vec<PrivateMessage>> {
        let round = self.round;
        match round {
            1 | 5 | 12 | 16 | 23 | 27 => {
                let target = match round {
                    1 => VssTarget::Alpha1,
                    5 => VssTarget::Beta1,
                    12 => VssTarget::U,
                    16 => VssTarget::A,
                    23 => VssTarget::Alpha2,
                    _ => VssTarget::Beta2,
                };
                self.prepare_vss_commit(target)?;
                Ok(Vec::new())
            }
            2 | 6 | 13 | 17 | 24 | 28 => self.prepare_vss_reveal(),
            3 | 7 | 14 | 18 | 25 | 29 => {
                let phase = self.active_vss_phase()?;
                self.start_round(phase)?;
                self.pending_initial = Some(
                    self.active_vss
                        .as_ref()
                        .and_then(|state| state.pending.clone())
                        .ok_or_else(|| {
                            RemediationError::Protocol("missing VSS complaints".into())
                        })?,
                );
                Ok(Vec::new())
            }
            4 | 8 | 15 | 19 | 26 | 30 => {
                let phase = self.active_vss_phase()?;
                self.start_round(phase)?;
                self.pending_initial = Some(
                    self.active_vss
                        .as_ref()
                        .and_then(|state| state.pending.clone())
                        .ok_or_else(|| RemediationError::Protocol("missing VSS defenses".into()))?,
                );
                Ok(Vec::new())
            }
            9 | 31 => self.prepare_triple_deal(),
            10 | 32 => {
                self.start_round(Phase::Triples)?;
                self.pending_initial = Some(
                    self.active_triple
                        .as_ref()
                        .and_then(|state| state.pending.clone())
                        .ok_or_else(|| {
                            RemediationError::Protocol("missing triple complaints".into())
                        })?,
                );
                Ok(Vec::new())
            }
            11 | 33 => {
                self.start_round(Phase::Triples)?;
                self.pending_initial = Some(
                    self.active_triple
                        .as_ref()
                        .and_then(|state| state.pending.clone())
                        .ok_or_else(|| {
                            RemediationError::Protocol("missing triple defenses".into())
                        })?,
                );
                Ok(Vec::new())
            }
            20 => {
                self.start_round(Phase::Presign)?;
                let u = self.u_share()?;
                let a = self.a_share()?;
                let triple = self.triple1_share()?;
                self.pending_initial = Some(
                    OfflinePayload::BeaverOpen {
                        first: u - triple.a,
                        second: a - triple.b,
                    }
                    .encode(),
                );
                self.apply_opening_fault(round);
                Ok(Vec::new())
            }
            21 => {
                self.start_round(Phase::Presign)?;
                let triple = self.triple1_share()?;
                let share = beaver_share(
                    triple,
                    &self.required(self.delta, "delta")?,
                    &self.required(self.epsilon, "epsilon")?,
                );
                self.pending_initial = Some(OfflinePayload::OpenShare(share).encode());
                self.apply_opening_fault(round);
                Ok(Vec::new())
            }
            22 => {
                self.start_round(Phase::Presign)?;
                let inverse = self.required(self.v_inverse, "v inverse")?;
                let mut point = ProjectivePoint::GENERATOR * (inverse * self.a_share()?);
                if self
                    .faults
                    .iter()
                    .any(|fault| matches!(fault, DistributedPresignFault::BadNoncePoint))
                {
                    point += ProjectivePoint::GENERATOR;
                }
                self.pending_initial = Some(OfflinePayload::NoncePoint(point).encode());
                Ok(Vec::new())
            }
            34 => {
                self.start_round(Phase::Presign)?;
                let triple = self.triple2_share()?;
                self.pending_initial = Some(
                    OfflinePayload::BeaverOpen {
                        first: self.u_share()? - triple.a,
                        second: self.key.share - triple.b,
                    }
                    .encode(),
                );
                self.apply_opening_fault(round);
                Ok(Vec::new())
            }
            _ => Err(RemediationError::Protocol(
                "presign consumed its exact schedule".into(),
            )),
        }
    }

    fn apply_opening_fault(&mut self, round: u32) {
        if self.faults.iter().any(|fault| {
            matches!(fault, DistributedPresignFault::MalformedOpening { round: r } if *r == round)
        }) {
            self.pending_initial = Some(vec![0xff]);
        }
    }

    /// Sign the one pending initial value for this round.
    pub fn initial_chain(&mut self) -> Result<Chain> {
        if !self.prepared || self.initial_sent {
            return Err(RemediationError::Protocol(
                "an honest presign node signs one initial value per round".into(),
            ));
        }
        let payload = self
            .pending_initial
            .clone()
            .ok_or_else(|| RemediationError::Protocol("missing prepared initial value".into()))?;
        let origin = self
            .config
            .origin(self.round)
            .ok_or_else(|| RemediationError::Protocol("invalid presign origin".into()))?;
        let chain = Chain::initial(
            SlotId {
                sid: self.config.sid(),
                phase: self.phase,
                protocol_round: self.round,
                slot_id: 0,
                designated_sender: self.id,
            },
            payload,
            &self.transport_key,
        )?;
        self.broadcast_slots
            .get_mut(&self.id)
            .ok_or_else(|| RemediationError::Protocol("missing own presign slot".into()))?
            .send(origin, chain.clone(), &self.registry)?;
        self.initial_sent = true;
        self.pending_initial = None;
        Ok(chain)
    }

    /// Invalid or late input is dropped without changing the local protocol
    /// outcome; only an honest slot's own decision can fail the round.
    pub fn receive_chain(&mut self, now: u64, chain: Chain) -> Result<Vec<Chain>> {
        let sender = chain.slot.designated_sender;
        let registry = self.registry.clone();
        let key = self.transport_key.clone();
        let Some(slot) = self.broadcast_slots.get_mut(&sender) else {
            return Ok(Vec::new());
        };
        Ok(slot
            .receive(now, chain, &registry, &key)
            .unwrap_or_default())
    }

    pub fn receive_private(&mut self, now: u64, message: PrivateMessage) -> bool {
        if message.to != self.id || message.phase != self.phase {
            return false;
        }
        let Some(key) = self.registry.get(&message.from) else {
            return false;
        };
        let Some(slot) = self.private_slots.get_mut(&message.from) else {
            return false;
        };
        if slot.receive(now, &message, key) {
            self.received_private.insert(message.from, message);
            true
        } else {
            false
        }
    }

    pub fn decide_broadcast(&mut self) -> Result<NodeBroadcast> {
        let deadline = self
            .config
            .broadcast_deadline(self.round)
            .ok_or_else(|| RemediationError::Protocol("invalid presign deadline".into()))?;
        let mut values = BTreeMap::new();
        let mut accepted_chains = BTreeMap::new();
        for (sender, slot) in &mut self.broadcast_slots {
            let Some((outcome, _too_late)) = slot.decide(deadline, &self.transport_key)? else {
                return Err(RemediationError::Protocol(
                    "scheduled presign broadcast failed to terminate".into(),
                ));
            };
            match outcome {
                BroadcastOutcome::Value(bytes) => {
                    let chain = slot
                        .accepted_chain()
                        .filter(|chain| chain.payload == bytes)
                        .cloned()
                        .ok_or_else(|| {
                            RemediationError::Protocol("missing accepted presign chain".into())
                        })?;
                    values.insert(*sender, bytes);
                    accepted_chains.insert(*sender, chain);
                }
                BroadcastOutcome::Bottom => {
                    if slot.retained_count() == 2 {
                        return Err(RemediationError::ProtocolAbort(IdentifiableAbort {
                            phase: self.phase,
                            blamed: vec![*sender],
                            detail: "two conflicting sender-signed broadcast candidates".into(),
                        }));
                    }
                    return Err(RemediationError::Protocol(format!(
                        "broadcast slot for silent sender {sender} returned bottom in round {}",
                        self.round
                    )));
                }
            }
        }
        Ok(NodeBroadcast::new(
            values,
            accepted_chains,
            self.id,
            self.round,
        ))
    }

    /// Accept this node's own decision and advance exactly one round.
    pub fn accept_round(&mut self, batch: &NodeBroadcast) -> Result<()> {
        self.accept_round_with_persistence(batch, |_, _| Ok(()))
    }

    /// Persist the public completion binding before reporting round 34 success.
    pub fn accept_round_with_persistence(
        &mut self,
        batch: &NodeBroadcast,
        mut persist: impl FnMut(PersistentEvent, &PersistentSnapshot) -> Result<()>,
    ) -> Result<()> {
        if !self.prepared
            || !batch.is_for(self.id, self.round)
            || batch.values().len() != self.params.n
        {
            return Err(RemediationError::Protocol(
                "invalid presign round completion".into(),
            ));
        }
        match self.round {
            1 | 5 | 12 | 16 | 23 | 27 => self.accept_vss_commit(batch),
            2 | 6 | 13 | 17 | 24 | 28 => self.accept_vss_reveal(batch),
            3 | 7 | 14 | 18 | 25 | 29 => self.accept_vss_complaints(batch),
            4 | 8 | 15 | 19 | 26 | 30 => self.accept_vss_defenses(batch),
            9 | 31 => self.accept_triple_deal(batch),
            10 | 32 => self.accept_triple_complaints(batch),
            11 | 33 => self.accept_triple_defenses(batch),
            20 => self.accept_delta(batch),
            21 => self.accept_v(batch),
            22 => self.accept_nonce(batch),
            34 => self.accept_z_with_persistence(batch, &mut persist),
            _ => Err(RemediationError::Protocol("invalid presign round".into())),
        }?;
        self.prepared = false;
        self.round += 1;
        Ok(())
    }

    fn required(&self, value: Option<Scalar>, name: &str) -> Result<Scalar> {
        value.ok_or_else(|| RemediationError::Protocol(format!("missing {name}")))
    }

    fn active_vss_phase(&self) -> Result<Phase> {
        self.active_vss
            .as_ref()
            .map(|state| state.phase)
            .ok_or_else(|| RemediationError::Protocol("missing active VSS".into()))
    }

    fn prepare_vss_commit(&mut self, target: VssTarget) -> Result<()> {
        let phase = match target {
            VssTarget::Alpha1 | VssTarget::Beta1 | VssTarget::Alpha2 | VssTarget::Beta2 => {
                Phase::Triples
            }
            VssTarget::U | VssTarget::A => Phase::Presign,
        };
        self.start_round(phase)?;
        let sid = self.vss_sid(target);
        let (instance, commit) = DkgInstance::start_committee(
            &ohm_ecdsa::Committee::full(&self.params),
            &sid,
            tags::DKG_COMMIT,
            self.id,
            &mut self.rng,
        );
        self.pending_initial = Some(OfflinePayload::Dkg(DkgMessage::Commit(commit)).encode());
        self.active_vss = Some(VssState {
            target,
            sid,
            phase,
            instance,
            commits: BTreeMap::new(),
            reveals: BTreeMap::new(),
            reveal_chains: BTreeMap::new(),
            own_dealt: BTreeMap::new(),
            received_shares: BTreeMap::new(),
            complaint_sets: BTreeMap::new(),
            pending: None,
        });
        Ok(())
    }

    fn prepare_vss_reveal(&mut self) -> Result<Vec<PrivateMessage>> {
        let phase = self.active_vss_phase()?;
        self.start_round(phase)?;
        self.start_private(phase)?;
        let round = self.round;
        let active = self
            .active_vss
            .as_mut()
            .ok_or_else(|| RemediationError::Protocol("missing active VSS reveal state".into()))?;
        let (mut reveal, shares) = active.instance.reveal();
        if self.faults.iter().any(
            |fault| matches!(fault, DistributedPresignFault::BadReveal { round: r } if *r == round),
        ) {
            reveal.com.points[0] += ProjectivePoint::GENERATOR;
        }
        let mut private = Vec::with_capacity(self.params.n);
        for mut share in shares {
            let original = share.share;
            let bad_wire = self.faults.iter().any(|fault| {
                matches!(
                    fault,
                    DistributedPresignFault::BadPrivateShare { round: r, to }
                    | DistributedPresignFault::FramingPrivateShare { round: r, to }
                        if *r == round && *to == share.to
                )
            });
            let bad_defense = self.faults.iter().any(|fault| {
                matches!(
                    fault,
                    DistributedPresignFault::BadPrivateShare { round: r, to }
                        if *r == round && *to == share.to
                )
            });
            if bad_wire {
                share.share += Scalar::ONE;
            }
            active
                .own_dealt
                .insert(share.to, if bad_defense { share.share } else { original });
            if self.faults.iter().any(|fault| {
                matches!(
                    fault,
                    DistributedPresignFault::DropPrivate { round: r, to }
                        if *r == round && *to == share.to
                )
            }) {
                continue;
            }
            let payload = OfflinePayload::Dkg(DkgMessage::Share(share.clone())).encode();
            private.push(PrivateMessage::sign(
                self.config.sid(),
                phase,
                round,
                self.id,
                share.to,
                payload,
                &self.transport_key,
            ));
        }
        self.pending_initial = Some(OfflinePayload::Dkg(DkgMessage::Reveal(reveal)).encode());
        Ok(private)
    }

    fn accept_vss_commit(&mut self, batch: &NodeBroadcast) -> Result<()> {
        let active = self
            .active_vss
            .as_mut()
            .ok_or_else(|| RemediationError::Protocol("missing active VSS commit state".into()))?;
        for &party in &self.params.parties() {
            match batch
                .values()
                .get(&party)
                .and_then(|bytes| decode_payload(bytes))
            {
                Some(OfflinePayload::Dkg(DkgMessage::Commit(commit))) if commit.from == party => {
                    active.commits.insert(party, commit);
                }
                _ => {
                    return Err(Self::abort(
                        active.phase,
                        party,
                        "malformed commit broadcast",
                    ))
                }
            }
        }
        Ok(())
    }

    fn accept_vss_reveal(&mut self, batch: &NodeBroadcast) -> Result<()> {
        let phase = self.active_vss_phase()?;
        let round = self.round;
        let evidence_faults = self.faults.clone();
        let evidence_key = self.transport_key.clone();
        let active = self
            .active_vss
            .as_mut()
            .ok_or_else(|| RemediationError::Protocol("missing active VSS reveal state".into()))?;
        for &dealer in &self.params.parties() {
            match batch
                .values()
                .get(&dealer)
                .and_then(|bytes| decode_payload(bytes))
            {
                Some(OfflinePayload::Dkg(DkgMessage::Reveal(reveal))) if reveal.from == dealer => {
                    if reveal.com.points.len() != self.params.t
                        || hash_commitment(&active.sid, tags::DKG_COMMIT, dealer, &reveal.com)
                            != active.commits[&dealer].hash
                    {
                        return Err(Self::abort(
                            phase,
                            dealer,
                            "invalid reveal or commit binding",
                        ));
                    }
                    active.reveals.insert(dealer, reveal);
                }
                _ => return Err(Self::abort(phase, dealer, "malformed reveal broadcast")),
            }
        }
        active.reveal_chains = batch.accepted_chains().clone();
        let mut complaints = Vec::new();
        for &dealer in &self.params.parties() {
            let evidence = self.received_private.get(&dealer).cloned();
            let valid = match evidence
                .as_ref()
                .and_then(|message| decode_payload(&message.payload))
            {
                Some(OfflinePayload::Dkg(DkgMessage::Share(DkgP2P { from, to, share })))
                    if from == dealer && to == self.id =>
                {
                    active.received_shares.insert(dealer, share);
                    active.reveals[&dealer].com.verify_share(self.id, &share)
                }
                _ => false,
            };
            if !valid {
                complaints.push(Complaint {
                    dealer,
                    evidence: evidence.clone(),
                });
            }
            if !complaints
                .iter()
                .any(|complaint| complaint.dealer == dealer)
            {
                if let Some(DistributedPresignFault::FalseComplaint {
                    withhold_evidence, ..
                }) = self.faults.iter().find(|fault| {
                    matches!(
                        fault,
                        DistributedPresignFault::FalseComplaint { round: r, dealer: d, .. }
                            if *r == round + 1 && *d == dealer
                    )
                }) {
                    complaints.push(Complaint {
                        dealer,
                        evidence: if *withhold_evidence { None } else { evidence },
                    });
                }
            }
        }
        Self::apply_evidence_fault(&evidence_faults, &evidence_key, &mut complaints, round + 1);
        complaints.sort_by_key(|complaint| complaint.dealer);
        active.pending = Some(OfflinePayload::Complaints(complaints).encode());
        Ok(())
    }

    fn apply_evidence_fault(
        faults: &[DistributedPresignFault],
        transport_key: &SigningKey,
        complaints: &mut [Complaint],
        complaint_round: u32,
    ) {
        for complaint in complaints {
            if faults.iter().any(|fault| {
                matches!(
                    fault,
                    DistributedPresignFault::BadComplaintEvidenceSignature { round, dealer }
                        if *round == complaint_round && *dealer == complaint.dealer
                )
            }) {
                if let Some(message) = &mut complaint.evidence {
                    message.signature = transport_key.sign(b"invalid complaint evidence");
                }
            }
        }
    }

    fn complaint_sets(
        &self,
        batch: &NodeBroadcast,
        phase: Phase,
    ) -> Result<BTreeMap<PartyId, Vec<Complaint>>> {
        let mut output = BTreeMap::new();
        for (&accuser, bytes) in batch.values() {
            match decode_payload(bytes) {
                Some(OfflinePayload::Complaints(list))
                    if list
                        .windows(2)
                        .all(|window| window[0].dealer < window[1].dealer)
                        && list
                            .iter()
                            .all(|complaint| self.params.parties().contains(&complaint.dealer)) =>
                {
                    output.insert(accuser, list);
                }
                _ => return Err(Self::abort(phase, accuser, "malformed complaint round")),
            }
        }
        Ok(output)
    }

    fn defense_sets(
        &self,
        batch: &NodeBroadcast,
        phase: Phase,
    ) -> Result<BTreeMap<PartyId, Vec<(PartyId, Scalar)>>> {
        let mut output = BTreeMap::new();
        for (&dealer, bytes) in batch.values() {
            match decode_payload(bytes) {
                Some(OfflinePayload::Defenses(defenses))
                    if defenses.windows(2).all(|window| window[0].0 < window[1].0)
                        && defenses
                            .iter()
                            .all(|(accuser, _)| self.params.parties().contains(accuser)) =>
                {
                    output.insert(dealer, defenses);
                }
                _ => return Err(Self::abort(phase, dealer, "non-canonical defense set")),
            }
        }
        Ok(output)
    }

    #[allow(clippy::too_many_arguments)] // exact slot, statement, and evidence context
    fn check_evidence(
        &self,
        phase: Phase,
        private_round: u32,
        accuser: PartyId,
        complaint: &Complaint,
        commitment: &FeldmanCommitment,
        reveal_chains: &BTreeMap<PartyId, Chain>,
        triple: bool,
    ) -> Result<()> {
        let dealer = complaint.dealer;
        let Some(message) = &complaint.evidence else {
            return Ok(());
        };
        if message.sid != self.config.sid()
            || message.phase != phase
            || message.round != private_round
            || message.from != dealer
            || message.to != accuser
            || !message.verify(&self.registry[&dealer])
        {
            return Ok(());
        }
        let valid = if triple {
            match decode_payload(&message.payload) {
                Some(OfflinePayload::Reshare(share)) => commitment.verify_share(accuser, &share),
                _ => false,
            }
        } else {
            match decode_payload(&message.payload) {
                Some(OfflinePayload::Dkg(DkgMessage::Share(DkgP2P { from, to, share })))
                    if from == dealer && to == accuser =>
                {
                    commitment.verify_share(accuser, &share)
                }
                _ => false,
            }
        };
        if valid {
            return Ok(());
        }
        let reveal = reveal_chains.get(&dealer).cloned().ok_or_else(|| {
            RemediationError::Protocol("missing accepted dealt-share reveal".into())
        })?;
        let evidence = ScheduledDealtShareBlameToken::new(phase, reveal, message.clone());
        Err(RemediationError::ProtocolAbortWithEvidence {
            abort: IdentifiableAbort {
                phase,
                blamed: vec![dealer],
                detail: "authenticated private share is invalid".into(),
            },
            evidence: Box::new(evidence),
        })
    }

    fn accept_vss_complaints(&mut self, batch: &NodeBroadcast) -> Result<()> {
        let phase = self.active_vss_phase()?;
        let private_round = self.round - 1;
        let active = self.active_vss.as_ref().ok_or_else(|| {
            RemediationError::Protocol("missing active VSS complaint state".into())
        })?;
        let sets = self.complaint_sets(batch, phase)?;
        for (&accuser, list) in &sets {
            for complaint in list {
                self.check_evidence(
                    phase,
                    private_round,
                    accuser,
                    complaint,
                    &active.reveals[&complaint.dealer].com,
                    &active.reveal_chains,
                    false,
                )?;
            }
        }
        let mut defenses = Vec::new();
        for (&accuser, list) in &sets {
            if list.iter().any(|complaint| complaint.dealer == self.id) {
                defenses.push((
                    accuser,
                    active.own_dealt.get(&accuser).copied().ok_or_else(|| {
                        Self::abort(phase, self.id, "dealer lacks its dealt-share evidence")
                    })?,
                ));
            }
        }
        let active = self.active_vss.as_mut().expect("active VSS checked above");
        active.complaint_sets = sets;
        active.pending = Some(OfflinePayload::Defenses(defenses).encode());
        Ok(())
    }

    fn accept_vss_defenses(&mut self, batch: &NodeBroadcast) -> Result<()> {
        let phase = self.active_vss_phase()?;
        let defenses = self.defense_sets(batch, phase)?;
        let active = self
            .active_vss
            .as_mut()
            .ok_or_else(|| RemediationError::Protocol("missing active VSS defense state".into()))?;
        for (&accuser, list) in &active.complaint_sets {
            for complaint in list {
                let dealer = complaint.dealer;
                let share = defenses
                    .get(&dealer)
                    .and_then(|items| items.iter().find(|(party, _)| *party == accuser))
                    .map(|(_, share)| *share);
                match share {
                    Some(share) if active.reveals[&dealer].com.verify_share(accuser, &share) => {
                        if accuser == self.id {
                            active.received_shares.insert(dealer, share);
                        }
                    }
                    _ => return Err(Self::abort(phase, dealer, "missing or invalid defense")),
                }
            }
        }
        let mut share = Scalar::ZERO;
        let mut commitments = Vec::with_capacity(self.params.n);
        for &dealer in &self.params.parties() {
            share += active
                .received_shares
                .get(&dealer)
                .copied()
                .ok_or_else(|| RemediationError::Protocol("missing final VSS share".into()))?;
            commitments.push(active.reveals[&dealer].com.clone());
        }
        let output = KeyShare {
            index: self.id,
            share,
            com: FeldmanCommitment::sum(commitments),
        };
        let target = active.target;
        self.active_vss = None;
        match target {
            VssTarget::Alpha1 => self.alpha1 = Some(output),
            VssTarget::Beta1 => self.beta1 = Some(output),
            VssTarget::U => self.u = Some(output),
            VssTarget::A => self.a = Some(output),
            VssTarget::Alpha2 => self.alpha2 = Some(output),
            VssTarget::Beta2 => self.beta2 = Some(output),
        }
        Ok(())
    }

    fn triple_parts(&self, first: bool) -> Result<(&KeyShare, &KeyShare)> {
        match first {
            true => match (&self.alpha1, &self.beta1) {
                (Some(alpha), Some(beta)) => Ok((alpha, beta)),
                _ => Err(RemediationError::Protocol(
                    "missing first triple inputs".into(),
                )),
            },
            false => match (&self.alpha2, &self.beta2) {
                (Some(alpha), Some(beta)) => Ok((alpha, beta)),
                _ => Err(RemediationError::Protocol(
                    "missing second triple inputs".into(),
                )),
            },
        }
    }

    fn prepare_triple_deal(&mut self) -> Result<Vec<PrivateMessage>> {
        let first = self.round == 9;
        let (alpha, beta) = self.triple_parts(first)?;
        let alpha_share = alpha.share;
        let beta_eval = beta.com.eval_at(self.id);
        let ca = alpha.com.clone();
        let cb = beta.com.clone();
        let sid = self.triple_sid(first);
        let product = alpha_share * beta.share;
        let polynomial_len = if self.faults.iter().any(|fault| {
            matches!(fault, DistributedPresignFault::BadTripleDegree { round } if *round == self.round)
        }) {
            2 * self.params.t - 1
        } else {
            self.params.t
        };
        let polynomial = ShamirPoly::random(product, polynomial_len, &mut self.rng);
        let mut commitment = FeldmanCommitment::from_poly(&polynomial);
        if self.faults.iter().any(|fault| {
            matches!(fault, DistributedPresignFault::EmptyTripleDeal { round } if *round == self.round)
        }) {
            commitment.points.clear();
        }
        let (x1, x2, mut proof) = dleq::prove(
            &sid,
            tags::TRIPLE_PRODUCT,
            &alpha_share,
            &ProjectivePoint::GENERATOR,
            &beta_eval,
            &mut self.rng,
        );
        if self.faults.iter().any(|fault| {
            matches!(fault, DistributedPresignFault::BadProductProof { round } if *round == self.round)
        }) {
            proof.z += Scalar::ONE;
        }
        self.start_round(Phase::Triples)?;
        self.start_private(Phase::Triples)?;
        self.pending_initial = Some(
            OfflinePayload::TripleDeal(Box::new(TripleDeal {
                com: commitment,
                x1,
                x2,
                proof,
            }))
            .encode(),
        );
        let mut own_dealt = BTreeMap::new();
        let mut private = Vec::with_capacity(self.params.n);
        for &receiver in &self.params.parties() {
            let original = polynomial.eval(receiver);
            let mut share = original;
            let bad_wire = self.faults.iter().any(|fault| {
                matches!(
                    fault,
                    DistributedPresignFault::BadPrivateShare { round, to }
                    | DistributedPresignFault::FramingPrivateShare { round, to }
                        if *round == self.round && *to == receiver
                )
            });
            let bad_defense = self.faults.iter().any(|fault| {
                matches!(
                    fault,
                    DistributedPresignFault::BadPrivateShare { round, to }
                        if *round == self.round && *to == receiver
                )
            });
            if bad_wire {
                share += Scalar::ONE;
            }
            own_dealt.insert(receiver, if bad_defense { share } else { original });
            if self.faults.iter().any(|fault| {
                matches!(
                    fault,
                    DistributedPresignFault::DropPrivate { round, to }
                        if *round == self.round && *to == receiver
                )
            }) {
                continue;
            }
            private.push(PrivateMessage::sign(
                self.config.sid(),
                Phase::Triples,
                self.round,
                self.id,
                receiver,
                OfflinePayload::Reshare(share).encode(),
                &self.transport_key,
            ));
        }
        self.active_triple = Some(TripleState {
            ca,
            cb,
            deals: BTreeMap::new(),
            reveal_chains: BTreeMap::new(),
            own_dealt,
            received_shares: BTreeMap::new(),
            complaint_sets: BTreeMap::new(),
            pending: None,
        });
        Ok(private)
    }

    fn accept_triple_deal(&mut self, batch: &NodeBroadcast) -> Result<()> {
        let first = self.round == 9;
        let sid = self.triple_sid(first);
        let evidence_faults = self.faults.clone();
        let evidence_key = self.transport_key.clone();
        let active = self
            .active_triple
            .as_mut()
            .ok_or_else(|| RemediationError::Protocol("missing active triple deal state".into()))?;
        for &party in &self.params.parties() {
            let Some(OfflinePayload::TripleDeal(deal)) = batch
                .values()
                .get(&party)
                .and_then(|bytes| decode_payload(bytes))
            else {
                return Err(Self::abort(Phase::Triples, party, "malformed triple deal"));
            };
            let TripleDeal { com, x1, x2, proof } = deal.as_ref();
            if com.points.len() != self.params.t {
                return Err(Self::abort(
                    Phase::Triples,
                    party,
                    "triple re-sharing commitment must contain exactly T points",
                ));
            }
            if *x1 != active.ca.eval_at(party)
                || *x2 != com.points[0]
                || !dleq::verify(
                    &sid,
                    tags::TRIPLE_PRODUCT,
                    &ProjectivePoint::GENERATOR,
                    x1,
                    &active.cb.eval_at(party),
                    x2,
                    proof,
                )
            {
                return Err(Self::abort(
                    Phase::Triples,
                    party,
                    "invalid DLEQ product proof",
                ));
            }
            active.deals.insert(party, com.clone());
        }
        active.reveal_chains = batch.accepted_chains().clone();
        let mut complaints = Vec::new();
        for &dealer in &self.params.parties() {
            let evidence = self.received_private.get(&dealer).cloned();
            let valid = match evidence
                .as_ref()
                .and_then(|message| decode_payload(&message.payload))
            {
                Some(OfflinePayload::Reshare(share)) => {
                    active.received_shares.insert(dealer, share);
                    active.deals[&dealer].verify_share(self.id, &share)
                }
                _ => false,
            };
            if !valid {
                complaints.push(Complaint {
                    dealer,
                    evidence: evidence.clone(),
                });
            }
            if !complaints
                .iter()
                .any(|complaint| complaint.dealer == dealer)
            {
                if let Some(DistributedPresignFault::FalseComplaint {
                    withhold_evidence, ..
                }) = self.faults.iter().find(|fault| {
                    matches!(
                        fault,
                        DistributedPresignFault::FalseComplaint { round, dealer: d, .. }
                            if *round == self.round + 1 && *d == dealer
                    )
                }) {
                    complaints.push(Complaint {
                        dealer,
                        evidence: if *withhold_evidence { None } else { evidence },
                    });
                }
            }
        }
        Self::apply_evidence_fault(
            &evidence_faults,
            &evidence_key,
            &mut complaints,
            self.round + 1,
        );
        complaints.sort_by_key(|complaint| complaint.dealer);
        active.pending = Some(OfflinePayload::Complaints(complaints).encode());
        Ok(())
    }

    fn accept_triple_complaints(&mut self, batch: &NodeBroadcast) -> Result<()> {
        let private_round = self.round - 1;
        let active = self.active_triple.as_ref().ok_or_else(|| {
            RemediationError::Protocol("missing active triple complaint state".into())
        })?;
        let sets = self.complaint_sets(batch, Phase::Triples)?;
        for (&accuser, list) in &sets {
            for complaint in list {
                self.check_evidence(
                    Phase::Triples,
                    private_round,
                    accuser,
                    complaint,
                    &active.deals[&complaint.dealer],
                    &active.reveal_chains,
                    true,
                )?;
            }
        }
        let mut defenses = Vec::new();
        for (&accuser, list) in &sets {
            if list.iter().any(|complaint| complaint.dealer == self.id) {
                defenses.push((
                    accuser,
                    active.own_dealt.get(&accuser).copied().ok_or_else(|| {
                        Self::abort(
                            Phase::Triples,
                            self.id,
                            "dealer lacks its re-share evidence",
                        )
                    })?,
                ));
            }
        }
        let active = self
            .active_triple
            .as_mut()
            .expect("active triple checked above");
        active.complaint_sets = sets;
        active.pending = Some(OfflinePayload::Defenses(defenses).encode());
        Ok(())
    }

    fn accept_triple_defenses(&mut self, batch: &NodeBroadcast) -> Result<()> {
        let first = self.round == 11;
        let defenses = self.defense_sets(batch, Phase::Triples)?;
        let active = self.active_triple.as_mut().ok_or_else(|| {
            RemediationError::Protocol("missing active triple defense state".into())
        })?;
        for (&accuser, list) in &active.complaint_sets {
            for complaint in list {
                let dealer = complaint.dealer;
                let share = defenses
                    .get(&dealer)
                    .and_then(|items| items.iter().find(|(party, _)| *party == accuser))
                    .map(|(_, share)| *share);
                match share {
                    Some(share) if active.deals[&dealer].verify_share(accuser, &share) => {
                        if accuser == self.id {
                            active.received_shares.insert(dealer, share);
                        }
                    }
                    _ => {
                        return Err(Self::abort(
                            Phase::Triples,
                            dealer,
                            "missing or invalid defense",
                        ))
                    }
                }
            }
        }
        let parties = self.params.parties();
        let lambdas = lagrange_coeffs(&parties);
        let mut cc: Option<FeldmanCommitment> = None;
        for (position, &dealer) in parties.iter().enumerate() {
            let scaled = active.deals[&dealer].scale(&lambdas[position]);
            cc = Some(match cc {
                None => scaled,
                Some(current) => current.add(&scaled),
            });
        }
        let c = parties
            .iter()
            .enumerate()
            .map(|(position, dealer)| {
                let share = active.received_shares.get(dealer).copied().ok_or_else(|| {
                    RemediationError::Protocol("missing final triple re-share".into())
                })?;
                Ok(lambdas[position] * share)
            })
            .try_fold(Scalar::ZERO, |sum, value| value.map(|value| sum + value))?;
        let public = TriplePublic {
            ca: active.ca.clone(),
            cb: active.cb.clone(),
            cc: cc.expect("nonempty committee"),
        };
        let (alpha, beta) = self.triple_parts(first)?;
        let output = (
            TripleShare {
                index: self.id,
                a: alpha.share,
                b: beta.share,
                c,
            },
            public,
        );
        self.active_triple = None;
        if first {
            self.triple1 = Some(output);
        } else {
            self.triple2 = Some(output);
        }
        Ok(())
    }

    fn triple1_share(&self) -> Result<&TripleShare> {
        self.triple1
            .as_ref()
            .map(|(share, _)| share)
            .ok_or_else(|| RemediationError::Protocol("missing first triple".into()))
    }

    fn triple2_share(&self) -> Result<&TripleShare> {
        self.triple2
            .as_ref()
            .map(|(share, _)| share)
            .ok_or_else(|| RemediationError::Protocol("missing second triple".into()))
    }

    fn u_share(&self) -> Result<Scalar> {
        self.u
            .as_ref()
            .map(|key| key.share)
            .ok_or_else(|| RemediationError::Protocol("missing u sharing".into()))
    }

    fn a_share(&self) -> Result<Scalar> {
        self.a
            .as_ref()
            .map(|key| key.share)
            .ok_or_else(|| RemediationError::Protocol("missing a sharing".into()))
    }

    fn accept_delta(&mut self, batch: &NodeBroadcast) -> Result<()> {
        let (delta_shares, epsilon_shares) = beaver_maps(batch, Phase::Presign)?;
        let u = self.u.as_ref().expect("u is prepared before delta");
        let a = self.a.as_ref().expect("a is prepared before delta");
        let (_, public) = self.triple1.as_ref().expect("triple one is prepared");
        let negative = -Scalar::ONE;
        let delta_com = u.com.add(&public.ca.scale(&negative));
        let epsilon_com = a.com.add(&public.cb.scale(&negative));
        self.delta = Some(
            open::open(self.params.t, &delta_com, &delta_shares, Phase::Presign)
                .map_err(Self::core)?,
        );
        self.epsilon = Some(
            open::open(self.params.t, &epsilon_com, &epsilon_shares, Phase::Presign)
                .map_err(Self::core)?,
        );
        Ok(())
    }

    fn accept_v(&mut self, batch: &NodeBroadcast) -> Result<()> {
        let shares = scalar_maps(batch, Phase::Presign)?;
        let (_, public) = self.triple1.as_ref().expect("triple one is prepared");
        let com = beaver_commitment(
            public,
            &self.required(self.delta, "delta")?,
            &self.required(self.epsilon, "epsilon")?,
        );
        let v = open::open(self.params.t, &com, &shares, Phase::Presign).map_err(Self::core)?;
        self.v_inverse = Some(
            Option::<Scalar>::from(v.invert())
                .ok_or_else(|| RemediationError::Protocol("v = 0".into()))?,
        );
        Ok(())
    }

    fn accept_nonce(&mut self, batch: &NodeBroadcast) -> Result<()> {
        let inverse = self.required(self.v_inverse, "v inverse")?;
        let a = self.a.as_ref().expect("a is prepared before nonce");
        let k_com = a.com.scale(&inverse);
        let mut points = Vec::with_capacity(self.params.n);
        for &party in &self.params.parties() {
            match batch
                .values()
                .get(&party)
                .and_then(|bytes| decode_payload(bytes))
            {
                Some(OfflinePayload::NoncePoint(point)) if point == k_com.eval_at(party) => {
                    points.push(point)
                }
                _ => {
                    return Err(Self::abort(
                        Phase::Presign,
                        party,
                        "invalid nonce point R_j",
                    ))
                }
            }
        }
        let parties = self.params.parties();
        let lambdas = lagrange_coeffs(&parties);
        let big_r = lambdas
            .iter()
            .zip(points.iter())
            .fold(ProjectivePoint::IDENTITY, |sum, (lambda, point)| {
                sum + *point * lambda
            })
            .to_affine();
        let encoded = big_r.to_encoded_point(false);
        let r = scalar_from_digest(
            encoded
                .x()
                .ok_or_else(|| RemediationError::Protocol("identity nonce point".into()))?,
        );
        if r == Scalar::ZERO {
            return Err(RemediationError::Protocol("r = 0".into()));
        }
        self.big_r = Some(big_r);
        self.r = Some(r);
        Ok(())
    }

    fn accept_z_with_persistence(
        &mut self,
        batch: &NodeBroadcast,
        persist: &mut impl FnMut(PersistentEvent, &PersistentSnapshot) -> Result<()>,
    ) -> Result<()> {
        let (d2_shares, e2_shares) = beaver_maps(batch, Phase::Presign)?;
        let u = self.u.as_ref().expect("u is prepared before z");
        let (_, public) = self.triple2.as_ref().expect("triple two is prepared");
        let negative = -Scalar::ONE;
        let d2_com = u.com.add(&public.ca.scale(&negative));
        let e2_com = self.key.com.add(&public.cb.scale(&negative));
        let d2 =
            open::open(self.params.t, &d2_com, &d2_shares, Phase::Presign).map_err(Self::core)?;
        let e2 =
            open::open(self.params.t, &e2_com, &e2_shares, Phase::Presign).map_err(Self::core)?;
        let z_com = beaver_commitment(public, &d2, &e2);
        let id = self.config.id_range.expect("admitted exact range").start;
        let record = Presignature {
            id,
            index: self.id,
            r: self.required(self.r, "r")?,
            big_r: self
                .big_r
                .ok_or_else(|| RemediationError::Protocol("missing R".into()))?,
            u_share: self.u_share()?,
            z_share: beaver_share(self.triple2_share()?, &d2, &e2),
            u_com: u.com.clone(),
            z_com,
        };
        let completion = PresignCompletion::new(self.config.clone(), self.x, record);
        self.digest = Some(
            self.certified_mut()
                .complete_presign_with_persistence(completion, persist)?,
        );
        // The certified node now owns the only signing-capable record. No
        // intermediate nonce, Beaver, VSS, or long-term key scalar may remain
        // in this longer-lived offline object while online signing proceeds.
        self.erase_offline_secrets();
        Ok(())
    }

    fn erase_offline_secrets(&mut self) {
        self.pending_initial.zeroize();
        self.key.share.zeroize();
        self.alpha1 = None;
        self.beta1 = None;
        self.triple1 = None;
        self.u = None;
        self.a = None;
        self.alpha2 = None;
        self.beta2 = None;
        self.triple2 = None;
        self.delta.zeroize();
        self.epsilon.zeroize();
        self.v_inverse.zeroize();
        self.r.zeroize();
    }
}

impl Drop for DistributedPresignNode {
    fn drop(&mut self) {
        self.erase_offline_secrets();
    }
}

fn beaver_share(triple: &TripleShare, delta: &Scalar, epsilon: &Scalar) -> Scalar {
    triple.c + *delta * triple.b + *epsilon * triple.a + *delta * *epsilon
}

fn beaver_commitment(public: &TriplePublic, delta: &Scalar, epsilon: &Scalar) -> FeldmanCommitment {
    public
        .cc
        .add(&public.cb.scale(delta))
        .add(&public.ca.scale(epsilon))
        .add_const(&(*delta * *epsilon))
}

fn malformed_opening(phase: Phase, party: PartyId, detail: &str) -> RemediationError {
    RemediationError::ProtocolAbort(IdentifiableAbort {
        phase,
        blamed: vec![party],
        detail: detail.into(),
    })
}

fn beaver_maps(
    batch: &NodeBroadcast,
    phase: Phase,
) -> Result<(BTreeMap<PartyId, Scalar>, BTreeMap<PartyId, Scalar>)> {
    let mut first = BTreeMap::new();
    let mut second = BTreeMap::new();
    for (&party, bytes) in batch.values() {
        match decode_payload(bytes) {
            Some(OfflinePayload::BeaverOpen {
                first: a,
                second: b,
            }) => {
                first.insert(party, a);
                second.insert(party, b);
            }
            _ => return Err(malformed_opening(phase, party, "malformed Beaver opening")),
        }
    }
    Ok((first, second))
}

fn scalar_maps(batch: &NodeBroadcast, phase: Phase) -> Result<BTreeMap<PartyId, Scalar>> {
    let mut shares = BTreeMap::new();
    for (&party, bytes) in batch.values() {
        match decode_payload(bytes) {
            Some(OfflinePayload::OpenShare(share)) => {
                shares.insert(party, share);
            }
            _ => return Err(malformed_opening(phase, party, "malformed scalar opening")),
        }
    }
    Ok(shares)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distributed::tests::{drive as drive_dkg, make_nodes as make_dkg_nodes};
    use crate::intent::{SignIntent, SignedIntent};
    use k256::elliptic_curve::scalar::IsHigh;
    use rand::SeedableRng;

    enum Delivery {
        Chain { to: PartyId, chain: Chain },
        Private(PrivateMessage),
    }

    struct PresignFixture {
        nodes: Vec<DistributedPresignNode>,
        dkg_nodes: Vec<crate::distributed::DistributedDkgNode>,
        config: SessionConfig,
        registry: BTreeMap<PartyId, VerifyingKey>,
        x: AffinePoint,
    }

    fn make_fixture(
        n: usize,
        t: usize,
        faults: Vec<Vec<DistributedPresignFault>>,
    ) -> PresignFixture {
        let (mut dkg_nodes, _, registry) = make_dkg_nodes(n, t, vec![Vec::new(); n]);
        let keys = drive_dkg(&mut dkg_nodes).unwrap();
        let params = Params::new(n, t).unwrap();
        let x = keys[0].com.points[0].to_affine();
        let config = SessionConfig::presign(
            &params,
            key_id(&x),
            0,
            crate::schedule::IdRange::exact(1),
            crate::intent::compute_committee_root(&params.parties(), &registry).unwrap(),
            PRESIGN_SLOT_COUNT,
            10_000,
            2,
            3,
            4,
        );
        let nodes = keys
            .iter()
            .enumerate()
            .map(|(index, key)| {
                let certified = CertifiedNode::new(
                    index + 1,
                    params,
                    params.parties(),
                    0,
                    dkg_nodes[index].transport_signing_key(),
                    registry.clone(),
                    100,
                )
                .unwrap();
                DistributedPresignNode::new(
                    config.clone(),
                    key.clone(),
                    certified,
                    StdRng::seed_from_u64(20_000 + index as u64),
                    faults[index].clone(),
                    0,
                )
                .unwrap()
            })
            .collect();
        PresignFixture {
            nodes,
            dkg_nodes,
            config,
            registry,
            x,
        }
    }

    fn run_round(nodes: &mut [DistributedPresignNode]) -> Result<Vec<NodeBroadcast>> {
        let mut private = Vec::new();
        for node in nodes.iter_mut() {
            private.extend(node.prepare_round()?);
        }
        let round = nodes[0].round;
        let origin = nodes[0].config.origin(round).unwrap();
        let delay = nodes[0].config.d;
        let mut pending: BTreeMap<u64, Vec<Delivery>> = BTreeMap::new();
        for sender in 1..=nodes.len() {
            let chain = nodes[sender - 1].initial_chain()?;
            for to in 1..=nodes.len() {
                if to != sender {
                    pending
                        .entry(origin + delay)
                        .or_default()
                        .push(Delivery::Chain {
                            to,
                            chain: chain.clone(),
                        });
                }
            }
        }
        for message in private {
            pending
                .entry(origin + delay)
                .or_default()
                .push(Delivery::Private(message));
        }
        while let Some((now, deliveries)) = pending.pop_first() {
            let mut relays = Vec::new();
            for delivery in deliveries {
                match delivery {
                    Delivery::Chain { to, chain } => {
                        for relay in nodes[to - 1].receive_chain(now, chain)? {
                            for target in 1..=nodes.len() {
                                if target != to {
                                    relays.push((now + delay, target, relay.clone()));
                                }
                            }
                        }
                    }
                    Delivery::Private(message) => {
                        let to = message.to;
                        nodes[to - 1].receive_private(now, message);
                    }
                }
            }
            for (arrival, to, chain) in relays {
                pending
                    .entry(arrival)
                    .or_default()
                    .push(Delivery::Chain { to, chain });
            }
        }
        nodes
            .iter_mut()
            .map(|node| node.decide_broadcast())
            .collect()
    }

    fn drive_presign(nodes: &mut [DistributedPresignNode]) -> Result<()> {
        while nodes[0].round <= PRESIGN_SLOT_COUNT {
            let batches = run_round(nodes)?;
            for (node, batch) in nodes.iter_mut().zip(batches.iter()) {
                node.accept_round(batch)?;
            }
        }
        Ok(())
    }

    fn assert_offline_secrets_erased(node: &DistributedPresignNode) {
        assert_eq!(node.key.share, Scalar::ZERO);
        assert!(node.alpha1.is_none() && node.beta1.is_none());
        assert!(node.triple1.is_none() && node.triple2.is_none());
        assert!(node.u.is_none() && node.a.is_none());
        assert!(node.alpha2.is_none() && node.beta2.is_none());
        assert_eq!(node.v_inverse, None);
    }

    #[test]
    fn independent_nodes_complete_presign_and_certified_sign() {
        let mut fixture = make_fixture(3, 2, vec![Vec::new(); 3]);
        drive_presign(&mut fixture.nodes).unwrap();
        let digest = fixture.nodes[0].digest().unwrap();
        assert!(fixture
            .nodes
            .iter()
            .all(|node| node.digest() == Some(digest)));

        for node in &fixture.nodes {
            assert_offline_secrets_erased(node);
        }
        let public = fixture.nodes[0]
            .certified()
            .public_record(key_id(&fixture.x), 1)
            .unwrap();
        let mut certified: Vec<_> = fixture
            .nodes
            .drain(..)
            .map(|node| node.into_certified().unwrap())
            .collect();
        let intent = SignIntent::new(
            &fixture.x,
            0,
            fixture.config.committee_root,
            1,
            fixture.config.sid(),
            b"independent node full arc".to_vec(),
            vec![1, 2, 3],
            &public,
        )
        .unwrap();
        let coordinator = SignIntent::coordinator(&[1, 2, 3], 1).unwrap();
        let signed = SignedIntent::sign(
            intent.clone(),
            &fixture.dkg_nodes[coordinator - 1].transport_signing_key(),
        );
        let acks: Vec<_> = certified
            .iter_mut()
            .map(|node| node.receive_intent(&signed, 0).unwrap())
            .collect();
        for node in &mut certified {
            for ack in &acks {
                node.receive_ack(&intent, ack.clone());
            }
        }
        let certificate = certified[0].certificate_for(&intent).unwrap();
        let shares: Vec<_> = certified[..2]
            .iter_mut()
            .map(|node| node.release(&intent, &certificate, 0, |_| true).unwrap())
            .collect();
        for node in &certified {
            let signature = node
                .verify_and_combine(&intent, &certificate, &shares)
                .unwrap();
            assert!(!bool::from(signature.s().is_high()));
        }
    }

    #[test]
    fn five_independent_nodes_complete_the_full_presign_schedule() {
        let mut fixture = make_fixture(5, 3, vec![Vec::new(); 5]);
        drive_presign(&mut fixture.nodes).unwrap();
        let digest = fixture.nodes[0].digest().unwrap();
        assert!(fixture
            .nodes
            .iter()
            .all(|node| node.digest() == Some(digest)));
    }

    #[test]
    fn presign_decisions_are_bound_to_their_node_and_round() {
        let mut fixture = make_fixture(3, 2, vec![Vec::new(); 3]);
        let batches = run_round(&mut fixture.nodes).unwrap();
        let sender_key = fixture.dkg_nodes[2].transport_signing_key();
        let mut bad = Chain::initial(
            SlotId {
                sid: fixture.config.sid(),
                phase: Phase::Triples,
                protocol_round: 1,
                slot_id: 0,
                designated_sender: 3,
            },
            b"invalid link".to_vec(),
            &sender_key,
        )
        .unwrap();
        bad.signatures[0] = sender_key.sign(b"not the chain link");
        let now = fixture.config.origin(1).unwrap();
        assert!(fixture.nodes[0].receive_chain(now, bad).unwrap().is_empty());
        assert!(fixture.nodes[1].accept_round(&batches[0]).is_err());
        fixture.nodes[0].accept_round(&batches[0]).unwrap();
        assert!(fixture.nodes[0].accept_round(&batches[0]).is_err());
    }

    #[test]
    fn missing_triple_input_and_false_complaint_still_complete() {
        let faults = vec![
            vec![DistributedPresignFault::DropPrivate { round: 9, to: 2 }],
            Vec::new(),
            vec![DistributedPresignFault::FalseComplaint {
                round: 10,
                dealer: 1,
                withhold_evidence: true,
            }],
        ];
        let mut fixture = make_fixture(3, 2, faults);
        drive_presign(&mut fixture.nodes).unwrap();
        assert!(fixture.nodes.iter().all(|node| node.digest().is_some()));
    }

    #[test]
    fn high_degree_and_empty_triple_deals_are_blamed_without_live_records() {
        for fault in [
            DistributedPresignFault::BadTripleDegree { round: 9 },
            DistributedPresignFault::EmptyTripleDeal { round: 9 },
        ] {
            let mut fixture = make_fixture(3, 2, vec![vec![fault], Vec::new(), Vec::new()]);
            let error = drive_presign(&mut fixture.nodes).unwrap_err();
            match error {
                RemediationError::ProtocolAbort(abort) => {
                    assert_eq!(abort.phase, Phase::Triples);
                    assert_eq!(abort.blamed, vec![1]);
                }
                other => panic!("expected triple-deal abort, got {other:?}"),
            }
            assert!(fixture.nodes.iter().all(|node| {
                !node.certified().has_live(key_id(&fixture.x), 1) && node.digest().is_none()
            }));
        }
    }

    #[test]
    fn malformed_openings_and_nonce_points_blame_their_signers() {
        for (fault, detail) in [
            (
                DistributedPresignFault::MalformedOpening { round: 20 },
                "malformed Beaver opening",
            ),
            (
                DistributedPresignFault::MalformedOpening { round: 21 },
                "malformed scalar opening",
            ),
            (
                DistributedPresignFault::BadNoncePoint,
                "invalid nonce point R_j",
            ),
            (
                DistributedPresignFault::MalformedOpening { round: 34 },
                "malformed Beaver opening",
            ),
        ] {
            let mut fixture = make_fixture(3, 2, vec![vec![fault], Vec::new(), Vec::new()]);
            let error = drive_presign(&mut fixture.nodes).unwrap_err();
            match error {
                RemediationError::ProtocolAbort(abort) => {
                    assert_eq!(abort.phase, Phase::Presign);
                    assert_eq!(abort.blamed, vec![1]);
                    assert_eq!(abort.detail, detail);
                }
                other => panic!("expected attributed opening failure, got {other:?}"),
            }
            assert!(fixture.nodes.iter().all(|node| node.digest().is_none()));
        }
    }

    #[test]
    fn reveal_binding_and_product_proofs_are_non_vacuous() {
        for (fault, phase, detail) in [
            (
                DistributedPresignFault::BadReveal { round: 2 },
                Phase::Triples,
                "invalid reveal or commit binding",
            ),
            (
                DistributedPresignFault::BadProductProof { round: 9 },
                Phase::Triples,
                "invalid DLEQ product proof",
            ),
            (
                DistributedPresignFault::BadProductProof { round: 31 },
                Phase::Triples,
                "invalid DLEQ product proof",
            ),
        ] {
            let mut fixture = make_fixture(3, 2, vec![vec![fault], Vec::new(), Vec::new()]);
            let error = drive_presign(&mut fixture.nodes).unwrap_err();
            match error {
                RemediationError::ProtocolAbort(abort) => {
                    assert_eq!(abort.phase, phase);
                    assert_eq!(abort.blamed, vec![1]);
                    assert_eq!(abort.detail, detail);
                }
                other => panic!("expected attributed verification failure, got {other:?}"),
            }
        }
    }

    #[test]
    fn invalid_complaint_evidence_signature_cannot_blame_the_dealer() {
        // Party 1's original really is bad, but party 2's complaint copy has an
        // invalid signature. Only the valid public defense is usable; removing
        // the evidence-signature check would incorrectly blame party 1 here.
        let faults = vec![
            vec![DistributedPresignFault::FramingPrivateShare { round: 2, to: 2 }],
            vec![DistributedPresignFault::BadComplaintEvidenceSignature {
                round: 3,
                dealer: 1,
            }],
            Vec::new(),
        ];
        let mut fixture = make_fixture(3, 2, faults);
        drive_presign(&mut fixture.nodes).unwrap();
        assert!(fixture.nodes.iter().all(|node| node.digest().is_some()));
    }

    #[test]
    fn identity_presign_key_is_rejected_before_admission() {
        let (mut dkg_nodes, _, registry) = make_dkg_nodes(3, 2, vec![Vec::new(); 3]);
        let mut keys = drive_dkg(&mut dkg_nodes).unwrap();
        let params = Params::new(3, 2).unwrap();
        // Admission uses the original valid X; the local key is then replaced
        // by an identity-bearing one to exercise the node's own terminal check.
        let x = keys[0].com.points[0].to_affine();
        keys[0].com.points[0] = ProjectivePoint::IDENTITY;
        let config = SessionConfig::presign(
            &params,
            key_id(&x),
            0,
            crate::schedule::IdRange::exact(1),
            crate::intent::compute_committee_root(&params.parties(), &registry).unwrap(),
            PRESIGN_SLOT_COUNT,
            10_000,
            2,
            3,
            4,
        );
        let certified = CertifiedNode::new(
            1,
            params,
            params.parties(),
            0,
            dkg_nodes[0].transport_signing_key(),
            registry,
            100,
        )
        .unwrap();
        assert!(matches!(
            DistributedPresignNode::new(
                config,
                keys[0].clone(),
                certified,
                StdRng::seed_from_u64(99),
                Vec::new(),
                0,
            ),
            Err(RemediationError::InvalidParams(
                "presign key must not be the identity"
            ))
        ));
    }

    #[test]
    fn triple_correct_defense_cannot_reframe_bad_signed_original() {
        let faults = vec![
            vec![DistributedPresignFault::FramingPrivateShare { round: 9, to: 2 }],
            Vec::new(),
            Vec::new(),
        ];
        let mut fixture = make_fixture(3, 2, faults);
        let error = drive_presign(&mut fixture.nodes).unwrap_err();
        match error {
            RemediationError::ProtocolAbortWithEvidence { abort, evidence } => {
                assert_eq!(abort.phase, Phase::Triples);
                assert_eq!(abort.blamed, vec![1]);
                assert!(evidence.verify(&fixture.config, &[1, 2, 3], &fixture.registry));
            }
            other => panic!("expected attributable triple evidence, got {other:?}"),
        }
        assert!(fixture.nodes.iter().all(|node| {
            !node.certified().has_live(key_id(&fixture.x), 1) && node.digest().is_none()
        }));
    }
}
