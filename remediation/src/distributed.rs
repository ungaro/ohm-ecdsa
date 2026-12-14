//! Strict per-node, message-driven scheduled DKG.
//!
//! Unlike `offline.rs`, no driver receives every party's RNG, transport key,
//! private inbox, or dealt shares. Each [`DistributedDkgNode`] owns one party's
//! state and emits only signed `Chain`/`PrivateMessage` values for a delivery
//! layer. The scheduled Dolev–Strong and private-slot primitives remain
//! normative; the legacy echo acceptor is not used.
//!
//! This is the first distributed-state-machine slice, not a mesh deployment or
//! a complete presign/sign replacement. The in-memory tests model delivery but
//! do not claim crash recovery, measured preparation bounds, or persistence.

use std::collections::BTreeMap;

use k256::ecdsa::signature::Signer;
use k256::ecdsa::{SigningKey, VerifyingKey};
use k256::{ProjectivePoint, Scalar};
use ohm_ecdsa::dkg::{DkgBcast1, DkgBcast2, DkgInstance, DkgP2P};
use ohm_ecdsa::presign::KeyShare;
use ohm_ecdsa::transport::DkgMessage;
use ohm_ecdsa::vss::FeldmanCommitment;
use ohm_ecdsa::{hash_commitment, tags, IdentifiableAbort, Params, PartyId, Phase};
use rand::rngs::StdRng;
use zeroize::Zeroize;

use crate::broadcast::{BroadcastOutcome, Chain, DolevStrongSlot, SlotId};
use crate::evidence::ScheduledDealtShareBlameToken;
use crate::intent::compute_committee_root;
use crate::offline::{decode_payload, Complaint, OfflinePayload};
use crate::schedule::{PrivateMessage, PrivateSlot, SessionConfig};
use crate::{RemediationError, Result};

/// Test/fault-injection choices owned by one node. No variant names another
/// party's secret state or gives the delivery layer a verification privilege.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DistributedDkgFault {
    DropPrivate {
        to: PartyId,
    },
    BadPrivateShare {
        to: PartyId,
    },
    /// Send a bad signed original but publish the correct defense (H-2 attack).
    FramingPrivateShare {
        to: PartyId,
    },
    FalseComplaint {
        dealer: PartyId,
        withhold_evidence: bool,
    },
    /// Break the commit→reveal binding while retaining the original shares.
    BadReveal,
    /// Corrupt only the complaint copy's signature, not the received original.
    BadComplaintEvidenceSignature {
        dealer: PartyId,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    New,
    CommitBroadcast,
    CommitAccepted,
    RevealBroadcast,
    ComplaintBroadcast,
    DefenseBroadcast,
    Complete,
}

/// One receiver's agreed broadcast set and the exact chains it accepted.
#[derive(Clone, Debug)]
pub struct NodeBroadcast {
    values: BTreeMap<PartyId, Vec<u8>>,
    accepted_chains: BTreeMap<PartyId, Chain>,
    decided_node: PartyId,
    decided_round: u32,
}

impl NodeBroadcast {
    pub(crate) fn new(
        values: BTreeMap<PartyId, Vec<u8>>,
        accepted_chains: BTreeMap<PartyId, Chain>,
        decided_node: PartyId,
        decided_round: u32,
    ) -> Self {
        Self {
            values,
            accepted_chains,
            decided_node,
            decided_round,
        }
    }

    pub fn values(&self) -> &BTreeMap<PartyId, Vec<u8>> {
        &self.values
    }

    pub fn accepted_chains(&self) -> &BTreeMap<PartyId, Chain> {
        &self.accepted_chains
    }

    pub(crate) fn is_for(&self, node: PartyId, round: u32) -> bool {
        self.decided_node == node && self.decided_round == round
    }
}

/// One party's independent scheduled-DKG state machine.
pub struct DistributedDkgNode {
    id: PartyId,
    params: Params,
    config: SessionConfig,
    transport_key: SigningKey,
    registry: BTreeMap<PartyId, VerifyingKey>,
    rng: StdRng,
    faults: Vec<DistributedDkgFault>,
    stage: Stage,
    instance: Option<DkgInstance>,
    commits: BTreeMap<PartyId, DkgBcast1>,
    reveals: BTreeMap<PartyId, DkgBcast2>,
    reveal_chains: BTreeMap<PartyId, Chain>,
    own_dealt: BTreeMap<PartyId, Scalar>,
    received_shares: BTreeMap<PartyId, Scalar>,
    received_private: BTreeMap<PartyId, PrivateMessage>,
    complaint_sets: BTreeMap<PartyId, Vec<Complaint>>,
    broadcast_round: Option<u32>,
    initial_sent: bool,
    broadcast_slots: BTreeMap<PartyId, DolevStrongSlot>,
    private_round: Option<u32>,
    private_slots: BTreeMap<PartyId, PrivateSlot>,
    output: Option<KeyShare>,
}

impl DistributedDkgNode {
    /// Construct one party from its own key and RNG. `now` is used only for the
    /// authenticated configuration's admission lead-time check.
    #[allow(clippy::too_many_arguments)] // one party's complete admission context
    pub fn new(
        params: Params,
        config: SessionConfig,
        id: PartyId,
        transport_key: SigningKey,
        registry: BTreeMap<PartyId, VerifyingKey>,
        rng: StdRng,
        faults: Vec<DistributedDkgFault>,
        now: u64,
    ) -> Result<Self> {
        config.validate(&params, now)?;
        let committee = params.parties();
        if !committee.contains(&id)
            || registry.len() != committee.len()
            || registry.keys().copied().collect::<Vec<_>>() != committee
            || config.committee_root != compute_committee_root(&committee, &registry)?
            || registry.get(&id) != Some(&VerifyingKey::from(&transport_key))
        {
            return Err(RemediationError::Admission(
                "node identity does not match the authenticated committee",
            ));
        }
        if config.session_kind != crate::schedule::SessionKind::Dkg {
            return Err(RemediationError::Admission(
                "distributed DKG requires a DKG session",
            ));
        }
        Ok(Self {
            id,
            params,
            config,
            transport_key,
            registry,
            rng,
            faults,
            stage: Stage::New,
            instance: None,
            commits: BTreeMap::new(),
            reveals: BTreeMap::new(),
            reveal_chains: BTreeMap::new(),
            own_dealt: BTreeMap::new(),
            received_shares: BTreeMap::new(),
            received_private: BTreeMap::new(),
            complaint_sets: BTreeMap::new(),
            broadcast_round: None,
            initial_sent: false,
            broadcast_slots: BTreeMap::new(),
            private_round: None,
            private_slots: BTreeMap::new(),
            output: None,
        })
    }

    pub fn id(&self) -> PartyId {
        self.id
    }

    #[cfg(test)]
    pub(crate) fn transport_signing_key(&self) -> SigningKey {
        self.transport_key.clone()
    }

    pub fn output(&self) -> Option<&KeyShare> {
        self.output.as_ref()
    }

    pub fn is_complete(&self) -> bool {
        self.stage == Stage::Complete
    }

    fn abort(&self, blamed: PartyId, detail: &str) -> RemediationError {
        RemediationError::ProtocolAbort(IdentifiableAbort {
            phase: Phase::KeyGen,
            blamed: vec![blamed],
            detail: detail.into(),
        })
    }

    fn start_broadcast(&mut self, round: u32) -> Result<()> {
        let origin = self
            .config
            .origin(round)
            .ok_or_else(|| RemediationError::Protocol("invalid broadcast origin".into()))?;
        let committee = self.params.parties();
        let mut slots = BTreeMap::new();
        for &sender in &committee {
            let slot_id = SlotId {
                sid: self.config.sid(),
                phase: Phase::KeyGen,
                protocol_round: round,
                slot_id: 0,
                designated_sender: sender,
            };
            slots.insert(
                sender,
                DolevStrongSlot::new(
                    slot_id,
                    self.id,
                    committee.clone(),
                    self.params.t,
                    origin,
                    self.config.w,
                )?,
            );
        }
        self.broadcast_round = Some(round);
        self.initial_sent = false;
        self.broadcast_slots = slots;
        Ok(())
    }

    fn start_private(&mut self, round: u32) -> Result<()> {
        let mut slots = BTreeMap::new();
        for &from in &self.params.parties() {
            slots.insert(
                from,
                PrivateSlot::new(&self.config, Phase::KeyGen, round, from, self.id)?,
            );
        }
        self.private_round = Some(round);
        self.private_slots = slots;
        self.received_private.clear();
        Ok(())
    }

    /// Create this node's commit and open round 1.
    pub fn prepare_commit(&mut self) -> Result<Vec<u8>> {
        if self.stage != Stage::New {
            return Err(RemediationError::Protocol(
                "commit prepared outside the initial DKG state".into(),
            ));
        }
        let committee = ohm_ecdsa::Committee::full(&self.params);
        let (instance, commit) = DkgInstance::start_committee(
            &committee,
            &self.config.sid(),
            tags::DKG_COMMIT,
            self.id,
            &mut self.rng,
        );
        self.instance = Some(instance);
        self.start_broadcast(1)?;
        self.stage = Stage::CommitBroadcast;
        Ok(OfflinePayload::Dkg(DkgMessage::Commit(commit)).encode())
    }

    /// Install and relay this designated sender's initial chain. The delivery
    /// layer must send it to every other party; it is not looped back to `self`.
    pub fn initial_chain(&mut self, payload: Vec<u8>) -> Result<Chain> {
        if self.initial_sent {
            return Err(RemediationError::Protocol(
                "an honest node signs at most one initial value per slot".into(),
            ));
        }
        let round = self.broadcast_round.ok_or_else(|| {
            RemediationError::Protocol("no active distributed broadcast round".into())
        })?;
        let origin = self
            .config
            .origin(round)
            .ok_or_else(|| RemediationError::Protocol("invalid broadcast origin".into()))?;
        let chain = Chain::initial(
            SlotId {
                sid: self.config.sid(),
                phase: Phase::KeyGen,
                protocol_round: round,
                slot_id: 0,
                designated_sender: self.id,
            },
            payload,
            &self.transport_key,
        )?;
        self.broadcast_slots
            .get_mut(&self.id)
            .ok_or_else(|| RemediationError::Protocol("missing own broadcast slot".into()))?
            .send(origin, chain.clone(), &self.registry)?;
        self.initial_sent = true;
        Ok(chain)
    }

    /// Process one incoming chain and return this node's immediate relays.
    /// Unknown, malformed, premature, and late chains are transport noise with
    /// no state-machine effect; they never abort an honest receiver.
    pub fn receive_chain(&mut self, now: u64, chain: Chain) -> Result<Vec<Chain>> {
        let sender = chain.slot.designated_sender;
        let transport_key = self.transport_key.clone();
        let registry = self.registry.clone();
        let Some(slot) = self.broadcast_slots.get_mut(&sender) else {
            return Ok(Vec::new());
        };
        Ok(slot
            .receive(now, chain, &registry, &transport_key)
            .unwrap_or_default())
    }

    /// Accept an authentic private input for the current reveal round. Invalid,
    /// misrouted, or late input has no effect and cannot blame its claimed sender.
    pub fn receive_private(&mut self, now: u64, message: PrivateMessage) -> bool {
        if self.private_round != Some(message.round) || message.to != self.id {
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

    /// Decide every sender slot locally at this round's deadline.
    pub fn decide_broadcast(&mut self) -> Result<NodeBroadcast> {
        let round = self.broadcast_round.ok_or_else(|| {
            RemediationError::Protocol("no active distributed broadcast round".into())
        })?;
        let deadline = self
            .config
            .broadcast_deadline(round)
            .ok_or_else(|| RemediationError::Protocol("invalid broadcast deadline".into()))?;
        let mut values = BTreeMap::new();
        let mut accepted_chains = BTreeMap::new();
        for (sender, slot) in &mut self.broadcast_slots {
            let Some((outcome, _too_late_relays)) = slot.decide(deadline, &self.transport_key)?
            else {
                return Err(RemediationError::Protocol(
                    "scheduled broadcast failed to terminate".into(),
                ));
            };
            match outcome {
                BroadcastOutcome::Value(bytes) => {
                    let chain = slot
                        .accepted_chain()
                        .filter(|chain| chain.payload == bytes)
                        .cloned()
                        .ok_or_else(|| {
                            RemediationError::Protocol("missing accepted value chain".into())
                        })?;
                    values.insert(*sender, bytes);
                    accepted_chains.insert(*sender, chain);
                }
                BroadcastOutcome::Bottom => {
                    if slot.retained_count() == 2 {
                        return Err(RemediationError::ProtocolAbort(IdentifiableAbort {
                            phase: Phase::KeyGen,
                            blamed: vec![*sender],
                            detail: "two conflicting sender-signed broadcast candidates".into(),
                        }));
                    }
                    return Err(RemediationError::Protocol(format!(
                        "broadcast slot for silent sender {sender} returned bottom"
                    )));
                }
            }
        }
        Ok(NodeBroadcast {
            values,
            accepted_chains,
            decided_node: self.id,
            decided_round: round,
        })
    }

    fn validate_batch(&self, batch: &NodeBroadcast, round: u32) -> Result<()> {
        if batch.decided_node != self.id
            || batch.decided_round != round
            || self.broadcast_round != Some(round)
            || batch.values.len() != self.params.n
        {
            return Err(RemediationError::Protocol(
                "broadcast decision belongs to another node or round".into(),
            ));
        }
        Ok(())
    }

    /// Verify the agreed commit set and advance to reveal preparation.
    pub fn accept_commit(&mut self, batch: &NodeBroadcast) -> Result<()> {
        if self.stage != Stage::CommitBroadcast {
            return Err(RemediationError::Protocol(
                "invalid commit-round completion".into(),
            ));
        }
        self.validate_batch(batch, 1)?;
        for &party in &self.params.parties() {
            match batch
                .values
                .get(&party)
                .and_then(|bytes| decode_payload(bytes))
            {
                Some(OfflinePayload::Dkg(DkgMessage::Commit(commit))) if commit.from == party => {
                    self.commits.insert(party, commit);
                }
                _ => return Err(self.abort(party, "malformed commit broadcast")),
            }
        }
        self.stage = Stage::CommitAccepted;
        Ok(())
    }

    /// Reveal this node's dealing and sign every private share, including the
    /// self-delivery, for round 2. This method is one-shot per admitted session.
    pub fn prepare_reveal(&mut self) -> Result<(Vec<u8>, Vec<PrivateMessage>)> {
        if self.stage != Stage::CommitAccepted {
            return Err(RemediationError::Protocol(
                "reveal prepared outside the commit-accepted state".into(),
            ));
        }
        let (mut reveal, shares) = self
            .instance
            .as_ref()
            .ok_or_else(|| RemediationError::Protocol("missing local DKG instance".into()))?
            .reveal();
        if self
            .faults
            .iter()
            .any(|fault| matches!(fault, DistributedDkgFault::BadReveal))
        {
            reveal.com.points[0] += ProjectivePoint::GENERATOR;
        }
        let mut private = Vec::with_capacity(self.params.n);
        for mut share in shares {
            let original = share.share;
            let bad_wire = self.faults.iter().any(|fault| {
                matches!(
                    fault,
                    DistributedDkgFault::BadPrivateShare { to }
                    | DistributedDkgFault::FramingPrivateShare { to } if *to == share.to
                )
            });
            let bad_defense = self.faults.iter().any(|fault| {
                matches!(fault, DistributedDkgFault::BadPrivateShare { to } if *to == share.to)
            });
            if bad_wire {
                share.share += Scalar::ONE;
            }
            self.own_dealt
                .insert(share.to, if bad_defense { share.share } else { original });
            if self.faults.iter().any(
                |fault| matches!(fault, DistributedDkgFault::DropPrivate { to } if *to == share.to),
            ) {
                continue;
            }
            let payload = OfflinePayload::Dkg(DkgMessage::Share(share.clone())).encode();
            private.push(PrivateMessage::sign(
                self.config.sid(),
                Phase::KeyGen,
                2,
                self.id,
                share.to,
                payload,
                &self.transport_key,
            ));
        }
        self.start_broadcast(2)?;
        self.start_private(2)?;
        self.stage = Stage::RevealBroadcast;
        Ok((
            OfflinePayload::Dkg(DkgMessage::Reveal(reveal)).encode(),
            private,
        ))
    }

    /// Validate reveals and this node's private inbox, then broadcast canonical
    /// complaints. Missing/invalid input never causes silence before this round.
    pub fn accept_reveal(&mut self, batch: &NodeBroadcast) -> Result<Vec<u8>> {
        if self.stage != Stage::RevealBroadcast {
            return Err(RemediationError::Protocol(
                "invalid reveal-round completion".into(),
            ));
        }
        self.validate_batch(batch, 2)?;
        for &dealer in &self.params.parties() {
            match batch
                .values
                .get(&dealer)
                .and_then(|bytes| decode_payload(bytes))
            {
                Some(OfflinePayload::Dkg(DkgMessage::Reveal(reveal))) if reveal.from == dealer => {
                    if reveal.com.points.len() != self.params.t
                        || hash_commitment(
                            &self.config.sid(),
                            tags::DKG_COMMIT,
                            dealer,
                            &reveal.com,
                        ) != self.commits[&dealer].hash
                    {
                        return Err(self.abort(dealer, "invalid reveal or commit binding"));
                    }
                    self.reveals.insert(dealer, reveal);
                }
                _ => return Err(self.abort(dealer, "malformed reveal broadcast")),
            }
        }
        self.reveal_chains = batch.accepted_chains.clone();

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
                    self.received_shares.insert(dealer, share);
                    self.reveals[&dealer].com.verify_share(self.id, &share)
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
                if let Some(DistributedDkgFault::FalseComplaint {
                    withhold_evidence, ..
                }) = self.faults.iter().find(|fault| {
                    matches!(fault, DistributedDkgFault::FalseComplaint { dealer: accused, .. } if *accused == dealer)
                }) {
                    complaints.push(Complaint {
                        dealer,
                        evidence: if *withhold_evidence { None } else { evidence },
                    });
                }
            }
        }
        for complaint in &mut complaints {
            if self.faults.iter().any(|fault| {
                matches!(
                    fault,
                    DistributedDkgFault::BadComplaintEvidenceSignature { dealer }
                        if *dealer == complaint.dealer
                )
            }) {
                if let Some(message) = &mut complaint.evidence {
                    message.signature = self.transport_key.sign(b"invalid complaint evidence");
                }
            }
        }
        complaints.sort_by_key(|complaint| complaint.dealer);
        self.start_broadcast(3)?;
        self.stage = Stage::ComplaintBroadcast;
        Ok(OfflinePayload::Complaints(complaints).encode())
    }

    /// Adjudicate every complaint using broadcast data only, then publish this
    /// dealer's required defenses. No receiver-only inbox classification is used.
    pub fn accept_complaints(&mut self, batch: &NodeBroadcast) -> Result<Vec<u8>> {
        if self.stage != Stage::ComplaintBroadcast {
            return Err(RemediationError::Protocol(
                "invalid complaint-round completion".into(),
            ));
        }
        self.validate_batch(batch, 3)?;
        for (&accuser, bytes) in &batch.values {
            match decode_payload(bytes) {
                Some(OfflinePayload::Complaints(list))
                    if list
                        .windows(2)
                        .all(|window| window[0].dealer < window[1].dealer)
                        && list
                            .iter()
                            .all(|complaint| self.params.parties().contains(&complaint.dealer)) =>
                {
                    self.complaint_sets.insert(accuser, list);
                }
                _ => return Err(self.abort(accuser, "malformed complaint round")),
            }
        }

        for (&accuser, list) in &self.complaint_sets {
            for complaint in list {
                let dealer = complaint.dealer;
                let Some(message) = &complaint.evidence else {
                    continue;
                };
                if message.sid != self.config.sid()
                    || message.phase != Phase::KeyGen
                    || message.round != 2
                    || message.from != dealer
                    || message.to != accuser
                    || !message.verify(&self.registry[&dealer])
                {
                    continue;
                }
                let valid_share = match decode_payload(&message.payload) {
                    Some(OfflinePayload::Dkg(DkgMessage::Share(DkgP2P { from, to, share })))
                        if from == dealer && to == accuser =>
                    {
                        self.reveals[&dealer].com.verify_share(accuser, &share)
                    }
                    _ => false,
                };
                if !valid_share {
                    let reveal = self.reveal_chains.get(&dealer).cloned().ok_or_else(|| {
                        RemediationError::Protocol(
                            "missing accepted reveal for dealt-share evidence".into(),
                        )
                    })?;
                    let evidence =
                        ScheduledDealtShareBlameToken::new(Phase::KeyGen, reveal, message.clone());
                    return Err(RemediationError::ProtocolAbortWithEvidence {
                        abort: IdentifiableAbort {
                            phase: Phase::KeyGen,
                            blamed: vec![dealer],
                            detail: "authenticated private share is invalid".into(),
                        },
                        evidence: Box::new(evidence),
                    });
                }
            }
        }

        let mut defenses = Vec::new();
        for (&accuser, list) in &self.complaint_sets {
            if list.iter().any(|complaint| complaint.dealer == self.id) {
                let share =
                    self.own_dealt.get(&accuser).copied().ok_or_else(|| {
                        self.abort(self.id, "dealer lacks its dealt-share evidence")
                    })?;
                defenses.push((accuser, share));
            }
        }
        self.start_broadcast(4)?;
        self.stage = Stage::DefenseBroadcast;
        Ok(OfflinePayload::Defenses(defenses).encode())
    }

    /// Adopt every valid public defense needed by this node and derive its own
    /// key share. No accuser-blame branch exists.
    pub fn accept_defenses(&mut self, batch: &NodeBroadcast) -> Result<()> {
        if self.stage != Stage::DefenseBroadcast {
            return Err(RemediationError::Protocol(
                "invalid defense-round completion".into(),
            ));
        }
        self.validate_batch(batch, 4)?;
        let mut defense_sets = BTreeMap::new();
        for (&dealer, bytes) in &batch.values {
            match decode_payload(bytes) {
                Some(OfflinePayload::Defenses(defenses))
                    if defenses.windows(2).all(|window| window[0].0 < window[1].0)
                        && defenses
                            .iter()
                            .all(|(accuser, _)| self.params.parties().contains(accuser)) =>
                {
                    defense_sets.insert(dealer, defenses);
                }
                _ => return Err(self.abort(dealer, "non-canonical defense set")),
            }
        }
        for (&accuser, list) in &self.complaint_sets {
            for complaint in list {
                let dealer = complaint.dealer;
                let defense = defense_sets
                    .get(&dealer)
                    .and_then(|defenses| defenses.iter().find(|(party, _)| *party == accuser))
                    .map(|(_, share)| *share);
                match defense {
                    Some(share) if self.reveals[&dealer].com.verify_share(accuser, &share) => {
                        if accuser == self.id {
                            self.received_shares.insert(dealer, share);
                        }
                    }
                    _ => return Err(self.abort(dealer, "missing or invalid defense")),
                }
            }
        }

        let mut share = Scalar::ZERO;
        let mut commitments = Vec::with_capacity(self.params.n);
        for &dealer in &self.params.parties() {
            share +=
                self.received_shares.get(&dealer).copied().ok_or_else(|| {
                    RemediationError::Protocol("missing final dealt share".into())
                })?;
            commitments.push(self.reveals[&dealer].com.clone());
        }
        let com = FeldmanCommitment::sum(commitments);
        if com.points.first() == Some(&ProjectivePoint::IDENTITY) {
            return Err(RemediationError::Protocol(
                "joint key is the identity; ceremony failed permanently".into(),
            ));
        }
        self.output = Some(KeyShare {
            index: self.id,
            share,
            com,
        });
        self.stage = Stage::Complete;
        Ok(())
    }
}

impl Drop for DistributedDkgNode {
    fn drop(&mut self) {
        for share in self.own_dealt.values_mut() {
            share.zeroize();
        }
        for share in self.received_shares.values_mut() {
            share.zeroize();
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rand::SeedableRng;

    enum Delivery {
        Chain { to: PartyId, chain: Chain },
        Private(PrivateMessage),
    }

    pub(crate) fn make_nodes(
        n: usize,
        t: usize,
        faults: Vec<Vec<DistributedDkgFault>>,
    ) -> (
        Vec<DistributedDkgNode>,
        SessionConfig,
        BTreeMap<PartyId, VerifyingKey>,
    ) {
        assert_eq!(faults.len(), n);
        let params = Params::new(n, t).unwrap();
        let mut key_rng = StdRng::seed_from_u64(0x4449535452494255);
        let keys: Vec<_> = (0..n).map(|_| SigningKey::random(&mut key_rng)).collect();
        let registry: BTreeMap<_, _> = keys
            .iter()
            .enumerate()
            .map(|(index, key)| (index + 1, VerifyingKey::from(key)))
            .collect();
        let committee = params.parties();
        let root = compute_committee_root(&committee, &registry).unwrap();
        let config = SessionConfig::dkg(&params, root, 1_000, 2, 3, 4);
        let nodes = keys
            .into_iter()
            .enumerate()
            .map(|(index, key)| {
                DistributedDkgNode::new(
                    params,
                    config.clone(),
                    index + 1,
                    key,
                    registry.clone(),
                    StdRng::seed_from_u64(10_000 + index as u64),
                    faults[index].clone(),
                    0,
                )
                .unwrap()
            })
            .collect();
        (nodes, config, registry)
    }

    fn run_round(
        nodes: &mut [DistributedDkgNode],
        initial: Vec<Vec<u8>>,
        private: Vec<PrivateMessage>,
    ) -> Result<Vec<NodeBroadcast>> {
        assert_eq!(nodes.len(), initial.len());
        let round = nodes[0].broadcast_round.expect("active round");
        let origin = nodes[0].config.origin(round).unwrap();
        let delay = nodes[0].config.d;
        let mut pending: BTreeMap<u64, Vec<Delivery>> = BTreeMap::new();
        for sender in 1..=nodes.len() {
            let chain = nodes[sender - 1].initial_chain(initial[sender - 1].clone())?;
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

    pub(crate) fn drive(nodes: &mut [DistributedDkgNode]) -> Result<Vec<KeyShare>> {
        let initial = nodes
            .iter_mut()
            .map(|node| node.prepare_commit())
            .collect::<Result<Vec<_>>>()?;
        let batches = run_round(nodes, initial, Vec::new())?;
        for (node, batch) in nodes.iter_mut().zip(batches.iter()) {
            node.accept_commit(batch)?;
        }

        let prepared = nodes
            .iter_mut()
            .map(|node| node.prepare_reveal())
            .collect::<Result<Vec<_>>>()?;
        let initial = prepared.iter().map(|(reveal, _)| reveal.clone()).collect();
        let private = prepared
            .into_iter()
            .flat_map(|(_, messages)| messages)
            .collect();
        let batches = run_round(nodes, initial, private)?;
        let complaints = nodes
            .iter_mut()
            .zip(batches.iter())
            .map(|(node, batch)| node.accept_reveal(batch))
            .collect::<Result<Vec<_>>>()?;
        let batches = run_round(nodes, complaints, Vec::new())?;
        let defenses = nodes
            .iter_mut()
            .zip(batches.iter())
            .map(|(node, batch)| node.accept_complaints(batch))
            .collect::<Result<Vec<_>>>()?;
        let batches = run_round(nodes, defenses, Vec::new())?;
        for (node, batch) in nodes.iter_mut().zip(batches.iter()) {
            node.accept_defenses(batch)?;
        }
        Ok(nodes
            .iter()
            .map(|node| node.output().cloned().expect("completed node output"))
            .collect())
    }

    fn assert_valid_outputs(outputs: &[KeyShare]) {
        let public = &outputs[0].com;
        assert_ne!(public.points[0], ProjectivePoint::IDENTITY);
        for output in outputs {
            assert_eq!(output.com.points, public.points);
            assert!(public.verify_share(output.index, &output.share));
        }
    }

    #[test]
    fn independent_nodes_reconstruct_the_same_key() {
        for (n, t) in [(3, 2), (5, 3)] {
            let (mut nodes, _, _) = make_nodes(n, t, vec![Vec::new(); n]);
            let outputs = drive(&mut nodes).unwrap();
            assert_valid_outputs(&outputs);
            assert!(nodes.iter().all(|node| node.is_complete()));
        }
    }

    #[test]
    fn missing_input_is_publicly_defended_without_accuser_blame() {
        let faults = vec![
            vec![DistributedDkgFault::DropPrivate { to: 2 }],
            Vec::new(),
            vec![DistributedDkgFault::FalseComplaint {
                dealer: 1,
                withhold_evidence: true,
            }],
        ];
        let (mut nodes, _, _) = make_nodes(3, 2, faults);
        let outputs = drive(&mut nodes).unwrap();
        assert_valid_outputs(&outputs);
    }

    #[test]
    fn valid_private_evidence_makes_a_false_complaint_harmless() {
        let faults = vec![
            Vec::new(),
            Vec::new(),
            vec![DistributedDkgFault::FalseComplaint {
                dealer: 1,
                withhold_evidence: false,
            }],
        ];
        let (mut nodes, _, _) = make_nodes(3, 2, faults);
        let outputs = drive(&mut nodes).unwrap();
        assert_valid_outputs(&outputs);
    }

    #[test]
    fn bad_reveal_binding_and_invalid_evidence_signature_are_non_vacuous() {
        let (mut nodes, _, _) = make_nodes(
            3,
            2,
            vec![vec![DistributedDkgFault::BadReveal], Vec::new(), Vec::new()],
        );
        match drive(&mut nodes).unwrap_err() {
            RemediationError::ProtocolAbort(abort) => {
                assert_eq!(abort.phase, Phase::KeyGen);
                assert_eq!(abort.blamed, vec![1]);
                assert_eq!(abort.detail, "invalid reveal or commit binding");
            }
            other => panic!("expected reveal-binding abort, got {other:?}"),
        }

        let faults = vec![
            vec![DistributedDkgFault::FramingPrivateShare { to: 2 }],
            vec![DistributedDkgFault::BadComplaintEvidenceSignature { dealer: 1 }],
            Vec::new(),
        ];
        let (mut nodes, _, _) = make_nodes(3, 2, faults);
        let outputs = drive(&mut nodes).unwrap();
        assert_valid_outputs(&outputs);
    }

    #[test]
    fn identity_joint_key_is_refused_at_the_terminal_check() {
        let (mut nodes, _, _) = make_nodes(3, 2, vec![Vec::new(); 3]);
        let initial = nodes
            .iter_mut()
            .map(|node| node.prepare_commit())
            .collect::<Result<Vec<_>>>()
            .unwrap();
        let batches = run_round(&mut nodes, initial, Vec::new()).unwrap();
        for (node, batch) in nodes.iter_mut().zip(batches.iter()) {
            node.accept_commit(batch).unwrap();
        }
        let prepared = nodes
            .iter_mut()
            .map(|node| node.prepare_reveal())
            .collect::<Result<Vec<_>>>()
            .unwrap();
        let initial = prepared.iter().map(|(reveal, _)| reveal.clone()).collect();
        let private = prepared
            .into_iter()
            .flat_map(|(_, messages)| messages)
            .collect();
        let batches = run_round(&mut nodes, initial, private).unwrap();
        let complaints = nodes
            .iter_mut()
            .zip(batches.iter())
            .map(|(node, batch)| node.accept_reveal(batch))
            .collect::<Result<Vec<_>>>()
            .unwrap();
        let batches = run_round(&mut nodes, complaints, Vec::new()).unwrap();
        let defenses = nodes
            .iter_mut()
            .zip(batches.iter())
            .map(|(node, batch)| node.accept_complaints(batch))
            .collect::<Result<Vec<_>>>()
            .unwrap();
        let batches = run_round(&mut nodes, defenses, Vec::new()).unwrap();
        for node in &mut nodes {
            for dealer in 1..=3 {
                node.reveals.get_mut(&dealer).unwrap().com.points[0] = ProjectivePoint::IDENTITY;
                node.received_shares.insert(dealer, Scalar::ZERO);
            }
        }
        for (node, batch) in nodes.iter_mut().zip(batches.iter()) {
            assert!(matches!(
                node.accept_defenses(batch),
                Err(RemediationError::Protocol(detail))
                    if detail == "joint key is the identity; ceremony failed permanently"
            ));
        }
    }

    #[test]
    fn correct_defense_cannot_reframe_a_bad_signed_original() {
        let faults = vec![
            vec![DistributedDkgFault::FramingPrivateShare { to: 2 }],
            Vec::new(),
            Vec::new(),
        ];
        let (mut nodes, config, registry) = make_nodes(3, 2, faults);
        let error = drive(&mut nodes).unwrap_err();
        match error {
            RemediationError::ProtocolAbortWithEvidence { abort, evidence } => {
                assert_eq!(abort.phase, Phase::KeyGen);
                assert_eq!(abort.blamed, vec![1]);
                assert!(evidence.verify(&config, &[1, 2, 3], &registry));
            }
            other => panic!("expected attributable evidence, got {other:?}"),
        }
    }

    #[test]
    fn one_shot_stages_and_wrong_node_identity_fail_closed() {
        let (mut nodes, _, registry) = make_nodes(3, 2, vec![Vec::new(); 3]);
        let params = Params::new(3, 2).unwrap();
        let config = nodes[0].config.clone();
        let other_key = SigningKey::random(&mut StdRng::seed_from_u64(99));
        assert!(DistributedDkgNode::new(
            params,
            config,
            1,
            other_key,
            registry,
            StdRng::seed_from_u64(100),
            Vec::new(),
            0,
        )
        .is_err());
        let commit = nodes[0].prepare_commit().unwrap();
        assert!(nodes[0].prepare_commit().is_err());
        assert!(nodes[0].prepare_reveal().is_err());
        nodes[0].initial_chain(commit.clone()).unwrap();
        assert!(nodes[0].initial_chain(commit).is_err());

        let now = nodes[0].config.origin(1).unwrap();
        let sender_key = nodes[2].transport_signing_key();
        let mut bad = Chain::initial(
            SlotId {
                sid: nodes[0].config.sid(),
                phase: Phase::KeyGen,
                protocol_round: 1,
                slot_id: 0,
                designated_sender: 3,
            },
            b"invalid link".to_vec(),
            &sender_key,
        )
        .unwrap();
        bad.signatures[0] = sender_key.sign(b"not the chain link");
        assert!(nodes[0].receive_chain(now, bad).unwrap().is_empty());
        assert_eq!(nodes[0].broadcast_slots[&3].retained_count(), 0);
    }

    #[test]
    fn decisions_are_bound_to_their_node_and_round() {
        let (mut nodes, _, _) = make_nodes(3, 2, vec![Vec::new(); 3]);
        let initial = nodes
            .iter_mut()
            .map(|node| node.prepare_commit())
            .collect::<Result<Vec<_>>>()
            .unwrap();
        let batches = run_round(&mut nodes, initial, Vec::new()).unwrap();
        assert!(nodes[1].accept_commit(&batches[0]).is_err());
        nodes[0].accept_commit(&batches[0]).unwrap();
        assert!(nodes[0].accept_commit(&batches[0]).is_err());
    }
}
