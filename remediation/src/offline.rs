//! Executing reference DKG/presign driver over the scheduled slot primitives.
//!
//! This is a deterministic, in-process reference orchestrator, not a mesh or a
//! production runtime. Every broadcast is decided by `DolevStrongSlot`, every
//! dealt/re-shared scalar crosses an authenticated `PrivateSlot`, and complaint
//! and defense rounds always execute. The core's Feldman, DLEQ, and verified-
//! opening checks remain normative. H-2 complaint framing is not repaired here.

use std::collections::BTreeMap;

use k256::ecdsa::{SigningKey, VerifyingKey};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{AffinePoint, ProjectivePoint, Scalar};
use rand::rngs::StdRng;

use ohm_ecdsa::dkg::{DkgInstance, DkgP2P};
use ohm_ecdsa::presign::{KeyShare, Presignature};
use ohm_ecdsa::shamir::{lagrange_coeffs, ShamirPoly};
use ohm_ecdsa::transport::{Decode, DkgMessage, Encode};
use ohm_ecdsa::triples::{TriplePublic, TripleShare};
use ohm_ecdsa::vss::FeldmanCommitment;
use ohm_ecdsa::{
    dleq, hash_commitment, open, scalar_from_digest, tags, Error, IdentifiableAbort, Params,
    PartyId, Phase,
};

use crate::broadcast::{BroadcastOutcome, Chain, DolevStrongSlot, SlotId};
use crate::intent::{compute_committee_root, key_id, CertifiedNode, Digest};
use crate::schedule::{
    PrivateMessage, PrivateOutcome, PrivateSlot, SessionConfig, SessionKind, DKG_SLOT_COUNT,
    MAX_ID_RANGE, PRESIGN_SLOT_COUNT,
};
use crate::{RemediationError, Result};

/// Test-only fault injection for the executing reference driver.
#[derive(Clone, Debug)]
pub enum OfflineFault {
    /// The designated sender sends no initial chain in this broadcast round.
    SilentBroadcast { round: u32, sender: PartyId },
    /// The sender signs a second raw candidate in this broadcast round.
    EquivocateBroadcast {
        round: u32,
        sender: PartyId,
        alternate: Vec<u8>,
    },
    /// The sender omits this private input; the receiver must still complain.
    DropPrivate {
        round: u32,
        from: PartyId,
        to: PartyId,
    },
    /// A dealt/re-shared scalar is wrong both on the wire and in the defense.
    BadPrivateShare {
        round: u32,
        from: PartyId,
        to: PartyId,
    },
}

/// Opaque, non-cloneable evidence that this driver completed one exact record.
/// There is deliberately no public constructor, encoder, or decoder.
pub struct PresignCompletion {
    pub(crate) config: SessionConfig,
    pub(crate) x: AffinePoint,
    pub(crate) record: Presignature,
}

impl PresignCompletion {
    pub(crate) fn new(config: SessionConfig, x: AffinePoint, record: Presignature) -> Self {
        Self { config, x, record }
    }
}

/// Run keygen through scheduled commit, reveal/P2P, complaint, and defense slots.
pub fn run_keygen(
    params: &Params,
    config: SessionConfig,
    rngs: &mut [StdRng],
    transport_keys: Vec<SigningKey>,
    registry: BTreeMap<PartyId, VerifyingKey>,
    now: u64,
) -> Result<Vec<KeyShare>> {
    run_keygen_with_faults(params, config, rngs, transport_keys, registry, now, &[])
}

/// Fault-injecting variant of [`run_keygen`] for negative tests.
pub fn run_keygen_with_faults(
    params: &Params,
    config: SessionConfig,
    rngs: &mut [StdRng],
    transport_keys: Vec<SigningKey>,
    registry: BTreeMap<PartyId, VerifyingKey>,
    now: u64,
    faults: &[OfflineFault],
) -> Result<Vec<KeyShare>> {
    if config.session_kind != SessionKind::Dkg || config.slot_count != DKG_SLOT_COUNT {
        return Err(RemediationError::Admission(
            "keygen requires the fixed DKG schedule",
        ));
    }
    let mut driver = ScheduledDriver::new(params, config, transport_keys, registry, now, faults)?;
    let sid = driver.config.sid();
    let outputs = driver.joint_vss(&sid, tags::DKG_COMMIT, Phase::KeyGen, rngs)?;
    driver.finish()?;
    let public = &outputs[0].com.points;
    if outputs.iter().any(|output| output.com.points != *public) {
        return Err(RemediationError::Protocol(
            "keygen produced inconsistent public commitments".into(),
        ));
    }
    Ok(outputs)
}

/// Execute a real presign and install its records through opaque completion
/// capabilities. No raw caller-supplied record can enter `LivePresign`.
pub fn run_presign(
    nodes: &mut [CertifiedNode],
    config: SessionConfig,
    keys: &[KeyShare],
    rngs: &mut [StdRng],
    now: u64,
) -> Result<Vec<Digest>> {
    run_presign_with_faults(nodes, config, keys, rngs, now, &[])
}

/// Fault-injecting variant of [`run_presign`] for negative tests.
pub fn run_presign_with_faults(
    nodes: &mut [CertifiedNode],
    config: SessionConfig,
    keys: &[KeyShare],
    rngs: &mut [StdRng],
    now: u64,
    faults: &[OfflineFault],
) -> Result<Vec<Digest>> {
    if config.session_kind != SessionKind::Presign
        || config.slot_count != PRESIGN_SLOT_COUNT
        || config.id_range.map_or(true, |range| range.count != 1)
    {
        return Err(RemediationError::Admission(
            "this driver requires the fixed one-record presign schedule",
        ));
    }
    let Some(first) = nodes.first() else {
        return Err(RemediationError::InvalidParams("empty node set"));
    };
    let params = first.params();
    if nodes.len() != params.n || keys.len() != params.n || rngs.len() < params.n {
        return Err(RemediationError::InvalidParams(
            "nodes/keys/rngs must cover the committee",
        ));
    }
    let x = keys[0].com.points[0].to_affine();
    if config.x != Some(key_id(&x))
        || keys
            .iter()
            .enumerate()
            .any(|(k, key)| key.index != k + 1 || key.com.points != keys[0].com.points)
    {
        return Err(RemediationError::InvalidParams(
            "presign keys do not match the configured key",
        ));
    }

    let registry = first.registry().clone();
    let transport_keys: Vec<_> = nodes
        .iter()
        .map(|node| node.transport_signing_key())
        .collect();
    for node in nodes.iter_mut() {
        node.admit_session(config.clone(), now)?;
    }
    let mut driver = ScheduledDriver::new(
        &params,
        config.clone(),
        transport_keys,
        registry,
        now,
        faults,
    )?;
    let records = driver.presign(keys, config.id_range.expect("checked above").start, rngs)?;
    driver.finish()?;

    let mut digests = Vec::with_capacity(nodes.len());
    for (node, record) in nodes.iter_mut().zip(records) {
        let completion = PresignCompletion::new(config.clone(), x, record);
        digests.push(node.complete_presign(completion)?);
    }
    Ok(digests)
}

struct ScheduledDriver {
    params: Params,
    committee: Vec<PartyId>,
    config: SessionConfig,
    transport_keys: Vec<SigningKey>,
    registry: BTreeMap<PartyId, VerifyingKey>,
    faults: Vec<OfflineFault>,
    next_round: u32,
}

impl ScheduledDriver {
    fn new(
        params: &Params,
        config: SessionConfig,
        transport_keys: Vec<SigningKey>,
        registry: BTreeMap<PartyId, VerifyingKey>,
        now: u64,
        faults: &[OfflineFault],
    ) -> Result<Self> {
        config.validate(params, now)?;
        let committee = params.parties();
        if transport_keys.len() != committee.len()
            || registry.len() != committee.len()
            || config.committee_root != compute_committee_root(&committee, &registry)?
        {
            return Err(RemediationError::InvalidParams(
                "offline transport registry mismatch",
            ));
        }
        Ok(Self {
            params: *params,
            committee,
            config,
            transport_keys,
            registry,
            faults: faults.to_vec(),
            next_round: 1,
        })
    }

    fn take_round(&mut self) -> Result<u32> {
        let round = self.next_round;
        if round == 0 || round > self.config.slot_count {
            return Err(RemediationError::Protocol(
                "offline schedule exhausted".into(),
            ));
        }
        self.next_round = self
            .next_round
            .checked_add(1)
            .ok_or_else(|| RemediationError::Protocol("offline round counter overflow".into()))?;
        Ok(round)
    }

    fn finish(&self) -> Result<()> {
        if self.next_round == self.config.slot_count + 1 {
            Ok(())
        } else {
            Err(RemediationError::Protocol(
                "offline session did not consume its exact schedule".into(),
            ))
        }
    }

    fn abort(&self, phase: Phase, blamed: PartyId, detail: &str) -> RemediationError {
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

    /// Execute all sender slots through the actual DS state machines, including
    /// relay delays, final deadlines, and per-receiver output collection.
    fn broadcast(
        &self,
        round: u32,
        initial: Vec<(PartyId, OfflinePayload)>,
    ) -> Result<BTreeMap<PartyId, OfflinePayload>> {
        let origin = self
            .config
            .origin(round)
            .ok_or_else(|| RemediationError::Protocol("invalid broadcast origin".into()))?;
        let deadline = self
            .config
            .broadcast_deadline(round)
            .ok_or_else(|| RemediationError::Protocol("invalid broadcast deadline".into()))?;
        let mut candidates: BTreeMap<PartyId, Vec<Vec<u8>>> = BTreeMap::new();
        for (sender, payload) in initial {
            if !self.committee.contains(&sender) || candidates.contains_key(&sender) {
                return Err(RemediationError::Protocol(
                    "incomplete or duplicate broadcast schedule".into(),
                ));
            }
            candidates.insert(sender, vec![payload.encode()]);
        }
        if candidates.len() != self.params.n {
            return Err(RemediationError::Protocol(
                "incomplete or duplicate broadcast schedule".into(),
            ));
        }
        for fault in &self.faults {
            if let OfflineFault::EquivocateBroadcast {
                round: fault_round,
                sender,
                alternate,
            } = fault
            {
                if *fault_round == round {
                    candidates
                        .entry(*sender)
                        .or_default()
                        .push(alternate.clone());
                }
            }
        }

        let mut output: Option<BTreeMap<PartyId, OfflinePayload>> = None;
        for &sender in &self.committee {
            let slot_id = SlotId {
                sid: self.config.sid(),
                protocol_round: round,
                slot_id: 0,
                designated_sender: sender,
            };
            let mut slots: Vec<_> = self
                .committee
                .iter()
                .map(|&receiver| {
                    DolevStrongSlot::new(
                        slot_id.clone(),
                        receiver,
                        self.committee.clone(),
                        self.params.t,
                        origin,
                        self.config.w,
                    )
                })
                .collect::<Result<_>>()?;
            let mut pending: BTreeMap<u64, Vec<(usize, Chain)>> = BTreeMap::new();
            let silent = self.faults.iter().any(|fault| {
                matches!(
                    fault,
                    OfflineFault::SilentBroadcast {
                        round: fault_round,
                        sender: fault_sender
                    } if *fault_round == round && *fault_sender == sender
                )
            });
            if !silent {
                for payload in candidates.get(&sender).into_iter().flatten() {
                    let chain = Chain::initial(
                        slot_id.clone(),
                        payload.clone(),
                        &self.transport_keys[sender - 1],
                    )?;
                    let arrival = origin.checked_add(self.config.d).ok_or_else(|| {
                        RemediationError::Protocol("broadcast arrival overflow".into())
                    })?;
                    for (receiver, slot) in slots.iter_mut().enumerate() {
                        if receiver + 1 == sender {
                            slot.send(origin, chain.clone(), &self.registry)?;
                        } else {
                            pending
                                .entry(arrival)
                                .or_default()
                                .push((receiver, chain.clone()));
                        }
                    }
                }
            }
            while let Some((now, deliveries)) = pending.pop_first() {
                let mut next = Vec::new();
                for (receiver, chain) in deliveries {
                    let relays = slots[receiver].receive(
                        now,
                        chain,
                        &self.registry,
                        &self.transport_keys[receiver],
                    )?;
                    for relay in relays {
                        let arrival = now.checked_add(self.config.d).ok_or_else(|| {
                            RemediationError::Protocol("relay arrival overflow".into())
                        })?;
                        for target in 0..self.params.n {
                            next.push((arrival, target, relay.clone()));
                        }
                    }
                }
                for (arrival, target, relay) in next {
                    pending.entry(arrival).or_default().push((target, relay));
                }
            }

            let mut agreed: Option<Vec<u8>> = None;
            for (receiver, slot) in slots.iter_mut().enumerate() {
                let Some((outcome, _too_late_relays)) =
                    slot.decide(deadline, &self.transport_keys[receiver])?
                else {
                    return Err(RemediationError::Protocol(
                        "scheduled broadcast failed to terminate".into(),
                    ));
                };
                match outcome {
                    BroadcastOutcome::Value(bytes) => {
                        if agreed.as_ref().is_some_and(|previous| *previous != bytes) {
                            return Err(RemediationError::Protocol(
                                "honest broadcast outputs disagree".into(),
                            ));
                        }
                        agreed = Some(bytes);
                    }
                    BroadcastOutcome::Bottom => {
                        return Err(RemediationError::Protocol(format!(
                            "broadcast slot for sender {sender} returned bottom"
                        )))
                    }
                }
            }
            let bytes = agreed.expect("nonempty honest-majority committee");
            let value = decode_payload(&bytes).ok_or_else(|| {
                RemediationError::Protocol("agreed broadcast payload is non-canonical".into())
            })?;
            output
                .get_or_insert_with(BTreeMap::new)
                .insert(sender, value);
        }
        let output = output.expect("nonempty honest-majority committee");
        if output.len() != self.params.n {
            return Err(RemediationError::Protocol(
                "incomplete agreed broadcast set".into(),
            ));
        }
        Ok(output)
    }

    /// Execute every expected ordered pair through authenticated private slots.
    fn private_round(
        &self,
        round: u32,
        messages: Vec<(PartyId, PartyId, OfflinePayload)>,
    ) -> Result<Vec<BTreeMap<PartyId, OfflinePayload>>> {
        let origin = self
            .config
            .origin(round)
            .ok_or_else(|| RemediationError::Protocol("invalid private origin".into()))?;
        let deadline = self
            .config
            .private_deadline(round)
            .ok_or_else(|| RemediationError::Protocol("invalid private deadline".into()))?;
        let arrival = origin
            .checked_add(self.config.d)
            .ok_or_else(|| RemediationError::Protocol("private arrival overflow".into()))?;
        let encoded: BTreeMap<(PartyId, PartyId), Vec<u8>> = messages
            .into_iter()
            .map(|(from, to, payload)| ((from, to), payload.encode()))
            .collect();
        let mut outputs = Vec::with_capacity(self.params.n);
        for &to in &self.committee {
            let mut received = BTreeMap::new();
            for &from in &self.committee {
                let mut slot = PrivateSlot::new(&self.config, round, from, to)?;
                let dropped = self.faults.iter().any(|fault| {
                    matches!(
                        fault,
                        OfflineFault::DropPrivate {
                            round: fault_round,
                            from: fault_from,
                            to: fault_to
                        } if *fault_round == round && *fault_from == from && *fault_to == to
                    )
                });
                if !dropped {
                    let payload = encoded.get(&(from, to)).ok_or_else(|| {
                        RemediationError::Protocol("missing driver private payload".into())
                    })?;
                    let message = PrivateMessage::sign(
                        self.config.sid(),
                        round,
                        from,
                        to,
                        payload.clone(),
                        &self.transport_keys[from - 1],
                    );
                    slot.receive(arrival, &message, &self.registry[&from]);
                }
                match slot.outcome(deadline) {
                    PrivateOutcome::Accepted(bytes) => {
                        let payload = decode_payload(&bytes).ok_or_else(|| {
                            RemediationError::Protocol(
                                "accepted private payload is non-canonical".into(),
                            )
                        })?;
                        received.insert(from, payload);
                    }
                    PrivateOutcome::Missing => {}
                    PrivateOutcome::Pending => {
                        return Err(RemediationError::Protocol(
                            "private slot failed to terminate".into(),
                        ))
                    }
                }
            }
            outputs.push(received);
        }
        Ok(outputs)
    }

    fn joint_vss(
        &mut self,
        sid: &[u8],
        tag: &'static [u8],
        phase: Phase,
        rngs: &mut [StdRng],
    ) -> Result<Vec<KeyShare>> {
        let committee = ohm_ecdsa::Committee::full(&self.params);
        let commit_round = self.take_round()?;
        let reveal_round = self.take_round()?;
        let complaint_round = self.take_round()?;
        let defense_round = self.take_round()?;
        let mut instances = Vec::with_capacity(self.params.n);
        let mut commits = Vec::with_capacity(self.params.n);
        for (k, &party) in self.committee.iter().enumerate() {
            let (instance, commit) =
                DkgInstance::start_committee(&committee, sid, tag, party, &mut rngs[k]);
            commits.push((party, OfflinePayload::Dkg(DkgMessage::Commit(commit))));
            instances.push(instance);
        }
        let r1_wire = self.broadcast(commit_round, commits)?;
        let mut reveals = Vec::with_capacity(self.params.n);
        let mut private = Vec::with_capacity(self.params.n * self.params.n);
        let mut dealt = BTreeMap::new();
        for instance in &instances {
            let (reveal, shares) = instance.reveal();
            reveals.push((instance.me, OfflinePayload::Dkg(DkgMessage::Reveal(reveal))));
            for mut share in shares {
                if self.faults.iter().any(|fault| {
                    matches!(
                        fault,
                        OfflineFault::BadPrivateShare {
                            round,
                            from,
                            to
                        } if *round == reveal_round && *from == share.from && *to == share.to
                    )
                }) {
                    share.share += Scalar::ONE;
                }
                dealt.insert((share.from, share.to), share.share);
                private.push((
                    share.from,
                    share.to,
                    OfflinePayload::Dkg(DkgMessage::Share(share)),
                ));
            }
        }
        let r2_wire = self.broadcast(reveal_round, reveals)?;
        let private_wire = self.private_round(reveal_round, private)?;

        let mut r1 = BTreeMap::new();
        let mut r2 = BTreeMap::new();
        for &party in &self.committee {
            match r1_wire.get(&party) {
                Some(OfflinePayload::Dkg(DkgMessage::Commit(commit))) if commit.from == party => {
                    r1.insert(party, commit.clone());
                }
                _ => return Err(self.abort(phase, party, "malformed commit broadcast")),
            }
            match r2_wire.get(&party) {
                Some(OfflinePayload::Dkg(DkgMessage::Reveal(reveal))) if reveal.from == party => {
                    if reveal.com.points.len() != self.params.t
                        || hash_commitment(sid, tag, party, &reveal.com) != r1[&party].hash
                    {
                        return Err(self.abort(phase, party, "invalid reveal or commit binding"));
                    }
                    r2.insert(party, reveal.clone());
                }
                _ => return Err(self.abort(phase, party, "malformed reveal broadcast")),
            }
        }

        let mut shares_for = Vec::with_capacity(self.params.n);
        let mut complaints = Vec::with_capacity(self.params.n);
        for (position, &me) in self.committee.iter().enumerate() {
            let mut mine = BTreeMap::new();
            let mut accused = Vec::new();
            for &dealer in &self.committee {
                let valid = match private_wire[position].get(&dealer) {
                    Some(OfflinePayload::Dkg(DkgMessage::Share(DkgP2P { from, to, share })))
                        if *from == dealer && *to == me =>
                    {
                        mine.insert(dealer, *share);
                        r2[&dealer].com.verify_share(me, share)
                    }
                    Some(_) => return Err(self.abort(phase, dealer, "malformed dealt share")),
                    None => false,
                };
                if !valid {
                    accused.push(dealer);
                }
            }
            shares_for.push(mine);
            complaints.push(accused);
        }
        self.complaint_round_at(
            phase,
            complaint_round,
            defense_round,
            &complaints,
            |dealer, accuser| dealt.get(&(dealer, accuser)).copied(),
            |dealer, accuser, share| r2[&dealer].com.verify_share(accuser, share),
        )?;

        let mut outputs = Vec::with_capacity(self.params.n);
        for (position, &me) in self.committee.iter().enumerate() {
            let mut share = Scalar::ZERO;
            let mut commitments = Vec::with_capacity(self.params.n);
            for &dealer in &self.committee {
                share += shares_for[position][&dealer];
                commitments.push(r2[&dealer].com.clone());
            }
            outputs.push(KeyShare {
                index: me,
                share,
                com: FeldmanCommitment::sum(commitments),
            });
        }
        Ok(outputs)
    }

    fn complaint_round_at<D, V>(
        &self,
        phase: Phase,
        complaint_round: u32,
        defense_round: u32,
        complaints: &[Vec<PartyId>],
        defense_for: D,
        defense_verifies: V,
    ) -> Result<()>
    where
        D: Fn(PartyId, PartyId) -> Option<Scalar>,
        V: Fn(PartyId, PartyId, &Scalar) -> bool,
    {
        let complaint_messages = self
            .committee
            .iter()
            .zip(complaints)
            .map(|(&party, list)| {
                if list.windows(2).any(|w| w[0] >= w[1])
                    || list.iter().any(|dealer| !self.committee.contains(dealer))
                {
                    Err(self.abort(phase, party, "non-canonical complaint set"))
                } else {
                    Ok((party, OfflinePayload::Complaints(list.clone())))
                }
            })
            .collect::<Result<Vec<_>>>()?;
        let complaint_wire = self.broadcast(complaint_round, complaint_messages)?;
        let mut complaint_sets = BTreeMap::new();
        for (&accuser, payload) in &complaint_wire {
            match payload {
                OfflinePayload::Complaints(list)
                    if list.windows(2).all(|w| w[0] < w[1])
                        && list.iter().all(|dealer| self.committee.contains(dealer)) =>
                {
                    complaint_sets.insert(accuser, list.clone());
                }
                _ => return Err(self.abort(phase, accuser, "malformed complaint round")),
            }
        }

        let mut defense_messages = Vec::with_capacity(self.params.n);
        for &dealer in &self.committee {
            let mut defenses = Vec::new();
            for (&accuser, list) in &complaint_sets {
                if list.contains(&dealer) {
                    let share = defense_for(dealer, accuser).ok_or_else(|| {
                        self.abort(phase, dealer, "dealer lacks its dealt-share evidence")
                    })?;
                    defenses.push((accuser, share));
                }
            }
            defense_messages.push((dealer, OfflinePayload::Defenses(defenses)));
        }
        let defense_wire = self.broadcast(defense_round, defense_messages)?;
        let first = complaint_sets
            .iter()
            .find_map(|(&accuser, list)| list.first().copied().map(|dealer| (accuser, dealer)));
        let Some((accuser, dealer)) = first else {
            return Ok(());
        };
        let Some(OfflinePayload::Defenses(defenses)) = defense_wire.get(&dealer) else {
            return Err(self.abort(phase, dealer, "malformed defense round"));
        };
        match defenses.iter().find(|(party, _)| *party == accuser) {
            Some((_, share)) if defense_verifies(dealer, accuser, share) => Err(self.abort(
                phase,
                accuser,
                "false accusation: the dealer's signed defense verifies",
            )),
            _ => Err(self.abort(phase, dealer, "missing or invalid defense")),
        }
    }

    fn triple(
        &mut self,
        sid: &[u8],
        rngs: &mut [StdRng],
    ) -> Result<Vec<(TripleShare, TriplePublic)>> {
        let alpha = self.joint_vss(
            &[sid, b"/alpha"].concat(),
            tags::DKG_COMMIT,
            Phase::Triples,
            rngs,
        )?;
        let beta = self.joint_vss(
            &[sid, b"/beta"].concat(),
            tags::DKG_COMMIT,
            Phase::Triples,
            rngs,
        )?;
        let deal_round = self.take_round()?;
        let complaint_round = self.take_round()?;
        let defense_round = self.take_round()?;
        let mut deal_messages = Vec::with_capacity(self.params.n);
        let mut private = Vec::with_capacity(self.params.n * self.params.n);
        let mut dealt = BTreeMap::new();
        for k in 0..self.params.n {
            let party = self.committee[k];
            let product = alpha[k].share * beta[k].share;
            let polynomial = ShamirPoly::random(product, self.params.t, &mut rngs[k]);
            let commitment = FeldmanCommitment::from_poly(&polynomial);
            let (x1, x2, proof) = dleq::prove(
                sid,
                tags::TRIPLE_PRODUCT,
                &alpha[k].share,
                &ProjectivePoint::GENERATOR,
                &beta[party - 1].com.eval_at(party),
                &mut rngs[k],
            );
            deal_messages.push((
                party,
                OfflinePayload::TripleDeal(Box::new(TripleDeal {
                    com: commitment,
                    x1,
                    x2,
                    proof,
                })),
            ));
            for &receiver in &self.committee {
                let mut share = polynomial.eval(receiver);
                if self.faults.iter().any(|fault| {
                    matches!(
                        fault,
                        OfflineFault::BadPrivateShare { round, from, to }
                            if *round == deal_round && *from == party && *to == receiver
                    )
                }) {
                    share += Scalar::ONE;
                }
                dealt.insert((party, receiver), share);
                private.push((party, receiver, OfflinePayload::Reshare(share)));
            }
        }
        let deal_wire = self.broadcast(deal_round, deal_messages)?;
        let private_wire = self.private_round(deal_round, private)?;
        let mut deals = BTreeMap::new();
        for &party in &self.committee {
            let Some(OfflinePayload::TripleDeal(deal)) = deal_wire.get(&party) else {
                return Err(self.abort(Phase::Triples, party, "malformed triple deal"));
            };
            let TripleDeal { com, x1, x2, proof } = deal.as_ref();
            if *x1 != alpha[party - 1].com.eval_at(party)
                || *x2 != com.points[0]
                || !dleq::verify(
                    sid,
                    tags::TRIPLE_PRODUCT,
                    &ProjectivePoint::GENERATOR,
                    x1,
                    &beta[party - 1].com.eval_at(party),
                    x2,
                    proof,
                )
            {
                return Err(self.abort(Phase::Triples, party, "invalid DLEQ product proof"));
            }
            deals.insert(party, com.clone());
        }

        let mut mine_all = Vec::with_capacity(self.params.n);
        let mut complaints = Vec::with_capacity(self.params.n);
        for (position, &me) in self.committee.iter().enumerate() {
            let mut mine = BTreeMap::new();
            let mut accused = Vec::new();
            for &dealer in &self.committee {
                let valid = match private_wire[position].get(&dealer) {
                    Some(OfflinePayload::Reshare(share)) => {
                        mine.insert(dealer, *share);
                        deals[&dealer].verify_share(me, share)
                    }
                    Some(_) => {
                        return Err(self.abort(Phase::Triples, dealer, "malformed re-share"))
                    }
                    None => false,
                };
                if !valid {
                    accused.push(dealer);
                }
            }
            mine_all.push(mine);
            complaints.push(accused);
        }
        self.complaint_round_at(
            Phase::Triples,
            complaint_round,
            defense_round,
            &complaints,
            |dealer, accuser| dealt.get(&(dealer, accuser)).copied(),
            |dealer, accuser, share| deals[&dealer].verify_share(accuser, share),
        )?;

        let lambdas = lagrange_coeffs(&self.committee);
        let mut cc: Option<FeldmanCommitment> = None;
        for (k, &dealer) in self.committee.iter().enumerate() {
            let scaled = deals[&dealer].scale(&lambdas[k]);
            cc = Some(match cc {
                None => scaled,
                Some(current) => current.add(&scaled),
            });
        }
        let public = TriplePublic {
            ca: alpha[0].com.clone(),
            cb: beta[0].com.clone(),
            cc: cc.expect("nonempty committee"),
        };
        let outputs = self
            .committee
            .iter()
            .enumerate()
            .map(|(position, &me)| {
                let c = self
                    .committee
                    .iter()
                    .enumerate()
                    .map(|(dealer_position, dealer)| {
                        lambdas[dealer_position] * mine_all[position][dealer]
                    })
                    .fold(Scalar::ZERO, |sum, value| sum + value);
                (
                    TripleShare {
                        index: me,
                        a: alpha[position].share,
                        b: beta[position].share,
                        c,
                    },
                    public.clone(),
                )
            })
            .collect();
        Ok(outputs)
    }

    fn presign(
        &mut self,
        keys: &[KeyShare],
        id: u64,
        rngs: &mut [StdRng],
    ) -> Result<Vec<Presignature>> {
        let sid = format!("ohm-ecdsa/presign/{id}").into_bytes();
        let t1 = self.triple(&[sid.as_slice(), b"/t1"].concat(), rngs)?;
        let u = self.joint_vss(
            &[sid.as_slice(), b"/u"].concat(),
            tags::DKG_COMMIT,
            Phase::Presign,
            rngs,
        )?;
        let a = self.joint_vss(
            &[sid.as_slice(), b"/a"].concat(),
            tags::DKG_COMMIT,
            Phase::Presign,
            rngs,
        )?;
        let negative = -Scalar::ONE;

        let delta_round = self.take_round()?;
        let delta_wire = self.broadcast(
            delta_round,
            (0..self.params.n)
                .map(|k| {
                    (
                        self.committee[k],
                        OfflinePayload::BeaverOpen {
                            first: u[k].share - t1[k].0.a,
                            second: a[k].share - t1[k].0.b,
                        },
                    )
                })
                .collect(),
        )?;
        let (delta_shares, epsilon_shares) = beaver_maps(&delta_wire, &self.committee)?;
        let delta_com = u[0].com.add(&t1[0].1.ca.scale(&negative));
        let epsilon_com = a[0].com.add(&t1[0].1.cb.scale(&negative));
        let delta = open::open(self.params.t, &delta_com, &delta_shares, Phase::Presign)
            .map_err(Self::core)?;
        let epsilon = open::open(self.params.t, &epsilon_com, &epsilon_shares, Phase::Presign)
            .map_err(Self::core)?;
        let v_com = beaver_commitment(&t1[0].1, &delta, &epsilon);

        let v_round = self.take_round()?;
        let v_wire = self.broadcast(
            v_round,
            (0..self.params.n)
                .map(|k| {
                    (
                        self.committee[k],
                        OfflinePayload::OpenShare(beaver_share(&t1[k].0, &delta, &epsilon)),
                    )
                })
                .collect(),
        )?;
        let v_shares = scalar_maps(&v_wire, &self.committee)?;
        let v = open::open(self.params.t, &v_com, &v_shares, Phase::Presign).map_err(Self::core)?;
        let v_inverse = Option::<Scalar>::from(v.invert())
            .ok_or_else(|| RemediationError::Protocol("v = 0".into()))?;

        let nonce_round = self.take_round()?;
        let k_com = a[0].com.scale(&v_inverse);
        let nonce_wire = self.broadcast(
            nonce_round,
            (0..self.params.n)
                .map(|k| {
                    (
                        self.committee[k],
                        OfflinePayload::NoncePoint(
                            ProjectivePoint::GENERATOR * (v_inverse * a[k].share),
                        ),
                    )
                })
                .collect(),
        )?;
        let mut nonce_points = Vec::with_capacity(self.params.n);
        for &party in &self.committee {
            match nonce_wire.get(&party) {
                Some(OfflinePayload::NoncePoint(point)) if *point == k_com.eval_at(party) => {
                    nonce_points.push(*point)
                }
                _ => return Err(self.abort(Phase::Presign, party, "invalid nonce point R_j")),
            }
        }
        let lambdas = lagrange_coeffs(&self.committee);
        let big_r = lambdas
            .iter()
            .zip(&nonce_points)
            .fold(ProjectivePoint::IDENTITY, |sum, (lambda, point)| {
                sum + *point * lambda
            })
            .to_affine();
        let encoded_r = big_r.to_encoded_point(false);
        let r = scalar_from_digest(
            encoded_r
                .x()
                .ok_or_else(|| RemediationError::Protocol("identity nonce point".into()))?,
        );
        if r == Scalar::ZERO {
            return Err(RemediationError::Protocol("r = 0".into()));
        }

        let t2 = self.triple(&[sid.as_slice(), b"/t2"].concat(), rngs)?;
        let z_round = self.take_round()?;
        let z_wire = self.broadcast(
            z_round,
            (0..self.params.n)
                .map(|k| {
                    (
                        self.committee[k],
                        OfflinePayload::BeaverOpen {
                            first: u[k].share - t2[k].0.a,
                            second: keys[k].share - t2[k].0.b,
                        },
                    )
                })
                .collect(),
        )?;
        let (d2_shares, e2_shares) = beaver_maps(&z_wire, &self.committee)?;
        let d2_com = u[0].com.add(&t2[0].1.ca.scale(&negative));
        let e2_com = keys[0].com.add(&t2[0].1.cb.scale(&negative));
        let d2 =
            open::open(self.params.t, &d2_com, &d2_shares, Phase::Presign).map_err(Self::core)?;
        let e2 =
            open::open(self.params.t, &e2_com, &e2_shares, Phase::Presign).map_err(Self::core)?;
        let z_com = beaver_commitment(&t2[0].1, &d2, &e2);

        Ok((0..self.params.n)
            .map(|k| Presignature {
                id,
                index: self.committee[k],
                r,
                big_r,
                u_share: u[k].share,
                z_share: beaver_share(&t2[k].0, &d2, &e2),
                u_com: u[k].com.clone(),
                z_com: z_com.clone(),
            })
            .collect())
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

fn beaver_maps(
    wire: &BTreeMap<PartyId, OfflinePayload>,
    committee: &[PartyId],
) -> Result<(BTreeMap<PartyId, Scalar>, BTreeMap<PartyId, Scalar>)> {
    let mut first = BTreeMap::new();
    let mut second = BTreeMap::new();
    for &party in committee {
        match wire.get(&party) {
            Some(OfflinePayload::BeaverOpen {
                first: a,
                second: b,
            }) => {
                first.insert(party, *a);
                second.insert(party, *b);
            }
            _ => {
                return Err(RemediationError::Protocol(format!(
                    "malformed Beaver opening from {party}"
                )))
            }
        }
    }
    Ok((first, second))
}

fn scalar_maps(
    wire: &BTreeMap<PartyId, OfflinePayload>,
    committee: &[PartyId],
) -> Result<BTreeMap<PartyId, Scalar>> {
    let mut shares = BTreeMap::new();
    for &party in committee {
        match wire.get(&party) {
            Some(OfflinePayload::OpenShare(share)) => {
                shares.insert(party, *share);
            }
            _ => {
                return Err(RemediationError::Protocol(format!(
                    "malformed opening from {party}"
                )))
            }
        }
    }
    Ok(shares)
}

/// Minimal canonical payload set used by the executing offline driver.
#[derive(Clone, Debug)]
enum OfflinePayload {
    Dkg(DkgMessage),
    Complaints(Vec<PartyId>),
    Defenses(Vec<(PartyId, Scalar)>),
    TripleDeal(Box<TripleDeal>),
    Reshare(Scalar),
    BeaverOpen { first: Scalar, second: Scalar },
    OpenShare(Scalar),
    NoncePoint(ProjectivePoint),
}

#[derive(Clone, Debug)]
struct TripleDeal {
    com: FeldmanCommitment,
    x1: ProjectivePoint,
    x2: ProjectivePoint,
    proof: dleq::DleqProof,
}

impl OfflinePayload {
    fn encode(&self) -> Vec<u8> {
        let mut out = b"OHM-ECDSA/remediation-offline/v1".to_vec();
        match self {
            Self::Dkg(message) => {
                out.push(1);
                message.encode(&mut out);
            }
            Self::Complaints(list) => {
                out.push(2);
                out.extend_from_slice(&(list.len() as u64).to_be_bytes());
                for dealer in list {
                    out.extend_from_slice(&(*dealer as u64).to_be_bytes());
                }
            }
            Self::Defenses(defenses) => {
                out.push(3);
                out.extend_from_slice(&(defenses.len() as u64).to_be_bytes());
                for (accuser, share) in defenses {
                    out.extend_from_slice(&(*accuser as u64).to_be_bytes());
                    share.encode(&mut out);
                }
            }
            Self::TripleDeal(deal) => {
                out.push(5);
                deal.com.encode(&mut out);
                deal.x1.encode(&mut out);
                deal.x2.encode(&mut out);
                deal.proof.t1.encode(&mut out);
                deal.proof.t2.encode(&mut out);
                deal.proof.z.encode(&mut out);
            }
            Self::Reshare(share) => {
                out.push(6);
                share.encode(&mut out);
            }
            Self::BeaverOpen { first, second } => {
                out.push(7);
                first.encode(&mut out);
                second.encode(&mut out);
            }
            Self::OpenShare(share) => {
                out.push(8);
                share.encode(&mut out);
            }
            Self::NoncePoint(point) => {
                out.push(9);
                point.encode(&mut out);
            }
        }
        out
    }
}

fn decode_payload(bytes: &[u8]) -> Option<OfflinePayload> {
    let mut cursor = Cursor::new(bytes);
    cursor
        .take(b"OHM-ECDSA/remediation-offline/v1".len())
        .filter(|domain| *domain == b"OHM-ECDSA/remediation-offline/v1")?;
    let payload = match cursor.u8()? {
        1 => OfflinePayload::Dkg(cursor.value::<DkgMessage>()?),
        2 => {
            let count = cursor.count()?;
            let mut list = Vec::new();
            for _ in 0..count {
                list.push(usize::try_from(cursor.u64()?).ok()?);
            }
            OfflinePayload::Complaints(list)
        }
        3 => {
            let count = cursor.count()?;
            let mut defenses = Vec::new();
            for _ in 0..count {
                let accuser = usize::try_from(cursor.u64()?).ok()?;
                defenses.push((accuser, cursor.value::<Scalar>()?));
            }
            OfflinePayload::Defenses(defenses)
        }
        5 => OfflinePayload::TripleDeal(Box::new(TripleDeal {
            com: cursor.value::<FeldmanCommitment>()?,
            x1: cursor.value::<ProjectivePoint>()?,
            x2: cursor.value::<ProjectivePoint>()?,
            proof: dleq::DleqProof {
                t1: cursor.value::<ProjectivePoint>()?,
                t2: cursor.value::<ProjectivePoint>()?,
                z: cursor.value::<Scalar>()?,
            },
        })),
        6 => OfflinePayload::Reshare(cursor.value::<Scalar>()?),
        7 => OfflinePayload::BeaverOpen {
            first: cursor.value::<Scalar>()?,
            second: cursor.value::<Scalar>()?,
        },
        8 => OfflinePayload::OpenShare(cursor.value::<Scalar>()?),
        9 => OfflinePayload::NoncePoint(cursor.value::<ProjectivePoint>()?),
        _ => return None,
    };
    cursor.empty().then_some(payload)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.position.checked_add(count)?;
        let value = self.bytes.get(self.position..end)?;
        self.position = end;
        Some(value)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(*self.take(1)?.first()?)
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }

    fn count(&mut self) -> Option<u64> {
        let count = self.u64()?;
        if count > MAX_ID_RANGE || count > (self.bytes.len() - self.position) as u64 / 8 {
            None
        } else {
            Some(count)
        }
    }

    fn value<T: Decode>(&mut self) -> Option<T> {
        let (value, used) = T::decode(self.bytes.get(self.position..)?)?;
        self.position = self.position.checked_add(used)?;
        Some(value)
    }

    fn empty(&self) -> bool {
        self.position == self.bytes.len()
    }
}
