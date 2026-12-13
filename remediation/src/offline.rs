//! Executing reference DKG/presign driver over the scheduled slot primitives.
//!
//! This is a deterministic, in-process reference orchestrator, not a mesh or a
//! production runtime. Every broadcast is decided by `DolevStrongSlot`, every
//! dealt/re-shared scalar crosses an authenticated `PrivateSlot`, and complaint
//! and defense rounds always execute. Complaints carry the signed private message
//! as publicly verifiable evidence; adjudication never reads a receiver's private
//! inbox. The core's Feldman, DLEQ, and verified-opening checks remain normative.

use std::collections::BTreeMap;

use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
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
use crate::evidence::ScheduledDealtShareBlameToken;
use crate::intent::{compute_committee_root, key_id, CertifiedNode, Digest};
use crate::schedule::{
    phase_from_byte, phase_to_byte, PrivateMessage, PrivateOutcome, PrivateSlot, SessionConfig,
    SessionKind, DKG_SLOT_COUNT, MAX_ID_RANGE, PRESIGN_SLOT_COUNT,
};
use crate::{RemediationError, Result};

/// Evidence choices for a false complaint in the test-only driver.
#[derive(Clone, Copy, Debug)]
pub enum ComplaintEvidenceFault {
    /// Include the valid signed share that was actually received.
    Original,
    /// Falsely claim that no private input arrived.
    Withheld,
    /// Re-sign the payload for a different private-input round.
    WrongSlot,
    /// Sign the exact evidence fields with a different party's key.
    WrongSigner,
}

/// Test-only fault injection for the executing reference driver.
#[derive(Clone, Debug)]
pub enum OfflineFault {
    /// The designated sender sends no initial chain in this broadcast round.
    SilentBroadcast { round: u32, sender: PartyId },
    /// Retain accepted chains but discard every relay in one sender's slot.
    /// This is a non-vacuity control for schedules that require relaying.
    SuppressRelays { round: u32, sender: PartyId },
    /// The sender signs a second raw candidate in this broadcast round.
    EquivocateBroadcast {
        round: u32,
        sender: PartyId,
        alternate: Vec<u8>,
    },
    /// Replace the sender's value with a signed but non-canonical payload.
    MalformedBroadcast {
        round: u32,
        sender: PartyId,
        payload: Vec<u8>,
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
    /// Send a bad signed share but retain the correct defense (the H-2 attack).
    FramingPrivateShare {
        round: u32,
        from: PartyId,
        to: PartyId,
    },
    /// Re-share the product on a degree-(2T−2) polynomial, not degree T−1.
    BadTripleDegree { round: u32, dealer: PartyId },
    /// Broadcast a zero-length re-sharing commitment; must not panic.
    EmptyTripleDeal { round: u32, dealer: PartyId },
    /// Override one broadcast hop's accept-to-accept delay. `relayer = None`
    /// denotes the designated sender's initial chain; `Some(j)` denotes a chain
    /// extended and sent by party `j`. Values above `d` deliberately violate the
    /// configured timing model and are useful only as negative controls.
    DelayBroadcast {
        round: u32,
        sender: PartyId,
        relayer: Option<PartyId>,
        receiver: PartyId,
        delay: u64,
    },
    /// Candidate-selective form of `DelayBroadcast`. Only the chain whose payload
    /// has this SHA-256 digest is delayed, allowing different signed values from
    /// an equivocator to follow different delivery schedules.
    DelayBroadcastCandidate {
        round: u32,
        sender: PartyId,
        relayer: Option<PartyId>,
        receiver: PartyId,
        payload_digest: [u8; 32],
        delay: u64,
    },
    /// Override one signed private input's send-to-receive delay. Delivery at or
    /// after the hard deadline is missing and triggers the complaint schedule.
    DelayPrivate {
        round: u32,
        from: PartyId,
        to: PartyId,
        delay: u64,
    },
    /// Accuse a dealer whose received private share actually verifies, choosing
    /// whether to supply authentic, absent, wrong-slot, or wrongly signed evidence.
    FalseComplaint {
        round: u32,
        accuser: PartyId,
        dealer: PartyId,
        evidence: ComplaintEvidenceFault,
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

#[derive(Clone, Debug)]
pub(crate) struct Complaint {
    pub(crate) dealer: PartyId,
    pub(crate) evidence: Option<PrivateMessage>,
}

type ShareAdoptions = Vec<(PartyId, PartyId, Scalar)>;

struct BroadcastBatch {
    values: BTreeMap<PartyId, OfflinePayload>,
    sender_chains: BTreeMap<PartyId, Chain>,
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

    fn false_complaint_evidence_fault(
        &self,
        round: u32,
        accuser: PartyId,
        dealer: PartyId,
    ) -> Option<ComplaintEvidenceFault> {
        self.faults.iter().find_map(|fault| match fault {
            OfflineFault::FalseComplaint {
                round: fault_round,
                accuser: fault_accuser,
                dealer: fault_dealer,
                evidence,
            } if *fault_round == round && *fault_accuser == accuser && *fault_dealer == dealer => {
                Some(*evidence)
            }
            _ => None,
        })
    }

    fn false_complaint_evidence(
        &self,
        private_round: u32,
        accuser: PartyId,
        dealer: PartyId,
        received: Option<&PrivateMessage>,
        fault: ComplaintEvidenceFault,
    ) -> Option<PrivateMessage> {
        match fault {
            ComplaintEvidenceFault::Original => received.cloned(),
            ComplaintEvidenceFault::Withheld => None,
            ComplaintEvidenceFault::WrongSlot => received.map(|message| {
                PrivateMessage::sign(
                    message.sid,
                    message.phase,
                    private_round + 1,
                    dealer,
                    accuser,
                    message.payload.clone(),
                    &self.transport_keys[dealer - 1],
                )
            }),
            ComplaintEvidenceFault::WrongSigner => received.map(|message| {
                PrivateMessage::sign(
                    message.sid,
                    message.phase,
                    message.round,
                    dealer,
                    accuser,
                    message.payload.clone(),
                    &self.transport_keys[dealer % self.params.n],
                )
            }),
        }
    }

    fn core(error: Error) -> RemediationError {
        match error {
            Error::Abort { abort } => RemediationError::ProtocolAbort(abort),
            other => RemediationError::Protocol(other.to_string()),
        }
    }

    fn broadcast_delay(
        &self,
        round: u32,
        sender: PartyId,
        relayer: Option<PartyId>,
        receiver: PartyId,
        chain: &Chain,
    ) -> u64 {
        let payload_digest = chain.payload_digest();
        if let Some(delay) = self.faults.iter().find_map(|fault| match fault {
            OfflineFault::DelayBroadcastCandidate {
                round: fault_round,
                sender: fault_sender,
                relayer: fault_relayer,
                receiver: fault_receiver,
                payload_digest: fault_digest,
                delay,
            } if *fault_round == round
                && *fault_sender == sender
                && *fault_relayer == relayer
                && *fault_receiver == receiver
                && *fault_digest == payload_digest =>
            {
                Some(*delay)
            }
            _ => None,
        }) {
            return delay;
        }
        self.faults
            .iter()
            .find_map(|fault| match fault {
                OfflineFault::DelayBroadcast {
                    round: fault_round,
                    sender: fault_sender,
                    relayer: fault_relayer,
                    receiver: fault_receiver,
                    delay,
                } if *fault_round == round
                    && *fault_sender == sender
                    && *fault_relayer == relayer
                    && *fault_receiver == receiver =>
                {
                    Some(*delay)
                }
                _ => None,
            })
            .unwrap_or(self.config.d)
    }

    fn private_delay(&self, round: u32, from: PartyId, to: PartyId) -> u64 {
        self.faults
            .iter()
            .find_map(|fault| match fault {
                OfflineFault::DelayPrivate {
                    round: fault_round,
                    from: fault_from,
                    to: fault_to,
                    delay,
                } if *fault_round == round && *fault_from == from && *fault_to == to => {
                    Some(*delay)
                }
                _ => None,
            })
            .unwrap_or(self.config.d)
    }

    fn arrival(&self, sent: u64, delay: u64) -> Result<u64> {
        sent.checked_add(delay)
            .ok_or_else(|| RemediationError::Protocol("message arrival overflow".into()))
    }

    fn corrupt_broadcast_sender(&self, round: u32, sender: PartyId) -> bool {
        self.faults.iter().any(|fault| match fault {
            OfflineFault::SilentBroadcast {
                round: fault_round,
                sender: fault_sender,
            }
            | OfflineFault::EquivocateBroadcast {
                round: fault_round,
                sender: fault_sender,
                ..
            }
            | OfflineFault::MalformedBroadcast {
                round: fault_round,
                sender: fault_sender,
                ..
            } => *fault_round == round && *fault_sender == sender,
            OfflineFault::BadTripleDegree {
                round: fault_round,
                dealer,
            }
            | OfflineFault::EmptyTripleDeal {
                round: fault_round,
                dealer,
            } => *fault_round == round && *dealer == sender,
            OfflineFault::FalseComplaint {
                round: fault_round,
                accuser,
                ..
            } => *fault_round == round && *accuser == sender,
            _ => false,
        })
    }

    /// Execute all sender slots through the actual DS state machines, including
    /// relay delays, final deadlines, and per-receiver output collection.
    fn broadcast(
        &self,
        phase: Phase,
        round: u32,
        initial: Vec<(PartyId, OfflinePayload)>,
    ) -> Result<BTreeMap<PartyId, OfflinePayload>> {
        self.broadcast_with_chains(phase, round, initial)
            .map(|batch| batch.values)
    }

    fn broadcast_with_chains(
        &self,
        phase: Phase,
        round: u32,
        initial: Vec<(PartyId, OfflinePayload)>,
    ) -> Result<BroadcastBatch> {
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
            match fault {
                OfflineFault::EquivocateBroadcast {
                    round: fault_round,
                    sender,
                    alternate,
                } if *fault_round == round => {
                    candidates
                        .entry(*sender)
                        .or_default()
                        .push(alternate.clone());
                }
                OfflineFault::MalformedBroadcast {
                    round: fault_round,
                    sender,
                    payload,
                } if *fault_round == round => {
                    candidates.insert(*sender, vec![payload.clone()]);
                }
                _ => {}
            }
        }

        let mut output: Option<BTreeMap<PartyId, OfflinePayload>> = None;
        let mut sender_chains = BTreeMap::new();
        for &sender in &self.committee {
            let slot_id = SlotId {
                sid: self.config.sid(),
                phase,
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
            let suppress_relays = self.faults.iter().any(|fault| {
                matches!(
                    fault,
                    OfflineFault::SuppressRelays {
                        round: fault_round,
                        sender: fault_sender
                    } if *fault_round == round && *fault_sender == sender
                )
            });
            let mut initial_chains = Vec::new();
            if !silent {
                for payload in candidates.get(&sender).into_iter().flatten() {
                    let chain = Chain::initial(
                        slot_id.clone(),
                        payload.clone(),
                        &self.transport_keys[sender - 1],
                    )?;
                    initial_chains.push(chain.clone());
                    for (receiver, slot) in slots.iter_mut().enumerate() {
                        if receiver + 1 == sender {
                            slot.send(origin, chain.clone(), &self.registry)?;
                        } else {
                            let delay =
                                self.broadcast_delay(round, sender, None, receiver + 1, &chain);
                            let arrival = self.arrival(origin, delay)?;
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
                    let relays = if suppress_relays { Vec::new() } else { relays };
                    for relay in relays {
                        for target in 0..self.params.n {
                            let delay = self.broadcast_delay(
                                round,
                                sender,
                                Some(receiver + 1),
                                target + 1,
                                &relay,
                            );
                            let arrival = self.arrival(now, delay)?;
                            next.push((arrival, target, relay.clone()));
                        }
                    }
                }
                for (arrival, target, relay) in next {
                    pending.entry(arrival).or_default().push((target, relay));
                }
            }

            let corrupt_sender = self.corrupt_broadcast_sender(round, sender);
            let mut agreed: Option<Vec<u8>> = None;
            let mut saw_bottom = false;
            let mut equivocation = false;
            let mut decision_count = 0;
            for (receiver, slot) in slots.iter_mut().enumerate() {
                // A corrupt designated sender's local slot is not an honest
                // receiver. In particular, its two local candidates must not
                // hide disagreement or evidence among the other receivers.
                if corrupt_sender && receiver + 1 == sender {
                    continue;
                }
                decision_count += 1;
                let Some((outcome, _too_late_relays)) =
                    slot.decide(deadline, &self.transport_keys[receiver])?
                else {
                    return Err(RemediationError::Protocol(
                        "scheduled broadcast failed to terminate".into(),
                    ));
                };
                match outcome {
                    BroadcastOutcome::Value(bytes) => {
                        if saw_bottom || agreed.as_ref().is_some_and(|previous| *previous != bytes)
                        {
                            return Err(RemediationError::Protocol(
                                "honest broadcast outputs disagree".into(),
                            ));
                        }
                        agreed = Some(bytes);
                    }
                    BroadcastOutcome::Bottom => {
                        if agreed.is_some() {
                            return Err(RemediationError::Protocol(
                                "honest broadcast outputs disagree".into(),
                            ));
                        }
                        saw_bottom = true;
                        equivocation |= slot.retained_count() == 2;
                    }
                }
            }
            if decision_count == 0 {
                return Err(RemediationError::Protocol(
                    "broadcast has no honest receiver slots".into(),
                ));
            }
            if saw_bottom {
                if equivocation {
                    return Err(self.abort(
                        phase,
                        sender,
                        "two conflicting sender-signed broadcast candidates",
                    ));
                }
                // Silence has a scheduled deadline but no transferable proof of
                // malice; do not blame a merely silent sender.
                return Err(RemediationError::Protocol(format!(
                    "broadcast slot for silent sender {sender} returned bottom"
                )));
            }
            let bytes = agreed.expect("nonempty honest-majority committee");
            let accepted_chain = initial_chains
                .into_iter()
                .find(|chain| chain.payload == bytes)
                .expect("a valued broadcast has an initial chain for its agreed payload");
            sender_chains.insert(sender, accepted_chain);
            let value = decode_payload(&bytes).ok_or_else(|| {
                self.abort(phase, sender, "sender-signed payload is non-canonical")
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
        Ok(BroadcastBatch {
            values: output,
            sender_chains,
        })
    }

    /// Execute every expected ordered pair through authenticated private slots.
    /// The complete signed message is retained so a receiver can later publish it
    /// as complaint evidence. No adjudicator needs access to this private map.
    fn private_round(
        &self,
        phase: Phase,
        round: u32,
        messages: Vec<(PartyId, PartyId, OfflinePayload)>,
    ) -> Result<Vec<BTreeMap<PartyId, PrivateMessage>>> {
        let deadline = self
            .config
            .private_deadline(round)
            .ok_or_else(|| RemediationError::Protocol("invalid private deadline".into()))?;
        let encoded: BTreeMap<(PartyId, PartyId), Vec<u8>> = messages
            .into_iter()
            .map(|(from, to, payload)| ((from, to), payload.encode()))
            .collect();
        let mut outputs = Vec::with_capacity(self.params.n);
        for &to in &self.committee {
            let mut received = BTreeMap::new();
            for &from in &self.committee {
                let mut slot = PrivateSlot::new(&self.config, phase, round, from, to)?;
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
                let mut delivered = None;
                if !dropped {
                    let payload = encoded.get(&(from, to)).ok_or_else(|| {
                        RemediationError::Protocol("missing driver private payload".into())
                    })?;
                    let message = PrivateMessage::sign(
                        self.config.sid(),
                        phase,
                        round,
                        from,
                        to,
                        payload.clone(),
                        &self.transport_keys[from - 1],
                    );
                    let delay = self.private_delay(round, from, to);
                    let origin = self.config.origin(round).ok_or_else(|| {
                        RemediationError::Protocol("invalid private origin".into())
                    })?;
                    let arrival = self.arrival(origin, delay)?;
                    if slot.receive(arrival, &message, &self.registry[&from]) {
                        delivered = Some(message);
                    }
                }
                match slot.outcome(deadline) {
                    PrivateOutcome::Accepted(_) => {
                        let message = delivered.ok_or_else(|| {
                            RemediationError::Protocol("missing accepted private evidence".into())
                        })?;
                        received.insert(from, message);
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
        let r1_wire = self.broadcast(phase, commit_round, commits)?;
        let mut reveals = Vec::with_capacity(self.params.n);
        let mut private = Vec::with_capacity(self.params.n * self.params.n);
        let mut dealt = BTreeMap::new();
        for instance in &instances {
            let (reveal, shares) = instance.reveal();
            reveals.push((instance.me, OfflinePayload::Dkg(DkgMessage::Reveal(reveal))));
            for mut share in shares {
                let original = share.share;
                let bad_wire = self.faults.iter().any(|fault| {
                    matches!(
                        fault,
                        OfflineFault::BadPrivateShare { round, from, to }
                        | OfflineFault::FramingPrivateShare { round, from, to }
                            if *round == reveal_round && *from == share.from && *to == share.to
                    )
                });
                let bad_defense = self.faults.iter().any(|fault| {
                    matches!(
                        fault,
                        OfflineFault::BadPrivateShare { round, from, to }
                            if *round == reveal_round && *from == share.from && *to == share.to
                    )
                });
                if bad_wire {
                    share.share += Scalar::ONE;
                }
                dealt.insert(
                    (share.from, share.to),
                    if bad_defense { share.share } else { original },
                );
                private.push((
                    share.from,
                    share.to,
                    OfflinePayload::Dkg(DkgMessage::Share(share)),
                ));
            }
        }
        let r2_batch = self.broadcast_with_chains(phase, reveal_round, reveals)?;
        let r2_wire = r2_batch.values;
        let reveal_chains = r2_batch.sender_chains;
        let private_wire = self.private_round(phase, reveal_round, private)?;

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
                let evidence = private_wire[position].get(&dealer).cloned();
                let valid = match evidence
                    .as_ref()
                    .and_then(|message| decode_payload(&message.payload))
                {
                    Some(OfflinePayload::Dkg(DkgMessage::Share(DkgP2P { from, to, share })))
                        if from == dealer && to == me =>
                    {
                        mine.insert(dealer, share);
                        r2[&dealer].com.verify_share(me, &share)
                    }
                    _ => false,
                };
                if !valid {
                    accused.push(Complaint { dealer, evidence });
                }
            }
            for &dealer in &self.committee {
                if let Some(evidence_fault) =
                    self.false_complaint_evidence_fault(complaint_round, me, dealer)
                {
                    if !accused.iter().any(|complaint| complaint.dealer == dealer) {
                        let evidence = self.false_complaint_evidence(
                            reveal_round,
                            me,
                            dealer,
                            private_wire[position].get(&dealer),
                            evidence_fault,
                        );
                        accused.push(Complaint { dealer, evidence });
                    }
                }
            }
            accused.sort_by_key(|complaint| complaint.dealer);
            shares_for.push(mine);
            complaints.push(accused);
        }
        let adoptions = self.complaint_round_at(
            phase,
            (reveal_round, complaint_round, defense_round),
            &reveal_chains,
            &complaints,
            |dealer, accuser| dealt.get(&(dealer, accuser)).copied(),
            |dealer, accuser, payload| match payload {
                OfflinePayload::Dkg(DkgMessage::Share(DkgP2P { from, to, share }))
                    if *from == dealer && *to == accuser =>
                {
                    Some(*share)
                }
                _ => None,
            },
            |dealer, accuser, share| r2[&dealer].com.verify_share(accuser, share),
        )?;
        for (accuser, dealer, share) in adoptions {
            shares_for[accuser - 1].insert(dealer, share);
        }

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

    #[allow(clippy::too_many_arguments)] // explicit phase/slot/evidence context
    fn complaint_round_at<D, S, V>(
        &self,
        phase: Phase,
        rounds: (u32, u32, u32),
        reveal_chains: &BTreeMap<PartyId, Chain>,
        complaints: &[Vec<Complaint>],
        defense_for: D,
        evidence_share: S,
        share_verifies: V,
    ) -> Result<ShareAdoptions>
    where
        D: Fn(PartyId, PartyId) -> Option<Scalar>,
        S: Fn(PartyId, PartyId, &OfflinePayload) -> Option<Scalar>,
        V: Fn(PartyId, PartyId, &Scalar) -> bool,
    {
        let (private_round, complaint_round, defense_round) = rounds;
        let complaint_messages = self
            .committee
            .iter()
            .zip(complaints)
            .map(|(&party, list)| {
                if list.windows(2).any(|w| w[0].dealer >= w[1].dealer)
                    || list
                        .iter()
                        .any(|complaint| !self.committee.contains(&complaint.dealer))
                {
                    Err(self.abort(phase, party, "non-canonical complaint set"))
                } else {
                    Ok((party, OfflinePayload::Complaints(list.clone())))
                }
            })
            .collect::<Result<Vec<_>>>()?;
        let complaint_wire = self.broadcast(phase, complaint_round, complaint_messages)?;
        let mut complaint_sets = BTreeMap::new();
        for (&accuser, payload) in &complaint_wire {
            match payload {
                OfflinePayload::Complaints(list)
                    if list.windows(2).all(|w| w[0].dealer < w[1].dealer)
                        && list
                            .iter()
                            .all(|complaint| self.committee.contains(&complaint.dealer)) =>
                {
                    complaint_sets.insert(accuser, list.clone());
                }
                _ => return Err(self.abort(phase, accuser, "malformed complaint round")),
            }
        }

        // H-2: adjudicate only from the broadcast complaint. A complete signed
        // private message for this exact slot is public evidence. If its payload
        // is malformed or its share fails the public commitment, the dealer is
        // blamed immediately; no correct defense can reframe that receiver.
        // Missing, forged, wrong-slot, or valid-share evidence supports no blame.
        for (&accuser, list) in &complaint_sets {
            for complaint in list {
                let dealer = complaint.dealer;
                let Some(message) = &complaint.evidence else {
                    continue;
                };
                if message.sid != self.config.sid()
                    || message.round != private_round
                    || message.from != dealer
                    || message.to != accuser
                    || !message.verify(&self.registry[&dealer])
                {
                    continue;
                }
                let share = decode_payload(&message.payload)
                    .and_then(|payload| evidence_share(dealer, accuser, &payload));
                match share {
                    Some(share) if share_verifies(dealer, accuser, &share) => {}
                    _ => {
                        let reveal = reveal_chains.get(&dealer).cloned().ok_or_else(|| {
                            RemediationError::Protocol(
                                "missing signed reveal for dealt-share evidence".into(),
                            )
                        })?;
                        let evidence =
                            ScheduledDealtShareBlameToken::new(phase, reveal, message.clone());
                        return Err(RemediationError::ProtocolAbortWithEvidence {
                            abort: IdentifiableAbort {
                                phase,
                                blamed: vec![dealer],
                                detail: "authenticated private share is invalid".into(),
                            },
                            evidence: Box::new(evidence),
                        });
                    }
                }
            }
        }

        let mut defense_messages = Vec::with_capacity(self.params.n);
        for &dealer in &self.committee {
            let mut defenses = Vec::new();
            for (&accuser, list) in &complaint_sets {
                if list.iter().any(|complaint| complaint.dealer == dealer) {
                    let share = defense_for(dealer, accuser).ok_or_else(|| {
                        self.abort(phase, dealer, "dealer lacks its dealt-share evidence")
                    })?;
                    defenses.push((accuser, share));
                }
            }
            defense_messages.push((dealer, OfflinePayload::Defenses(defenses)));
        }
        let defense_wire = self.broadcast(phase, defense_round, defense_messages)?;
        for (&dealer, payload) in &defense_wire {
            match payload {
                OfflinePayload::Defenses(defenses)
                    if defenses.windows(2).all(|w| w[0].0 < w[1].0)
                        && defenses
                            .iter()
                            .all(|(accuser, _)| self.committee.contains(accuser)) => {}
                _ => return Err(self.abort(phase, dealer, "non-canonical defense set")),
            }
        }

        // Every unresolved complaint is repaired by a valid public defense. In
        // particular, an accuser is never blamed: without evidence of a bad signed
        // original, "missing" and "falsely alleged missing" are indistinguishable.
        let mut adoptions = Vec::new();
        for (&accuser, list) in &complaint_sets {
            for complaint in list {
                let dealer = complaint.dealer;
                let Some(OfflinePayload::Defenses(defenses)) = defense_wire.get(&dealer) else {
                    return Err(self.abort(phase, dealer, "malformed defense round"));
                };
                let defense = defenses.iter().find(|(party, _)| *party == accuser);
                match defense {
                    Some((_, share)) if share_verifies(dealer, accuser, share) => {
                        adoptions.push((accuser, dealer, *share));
                    }
                    _ => {
                        return Err(self.abort(phase, dealer, "missing or invalid defense"));
                    }
                }
            }
        }
        Ok(adoptions)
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
            let bad_degree = self.faults.iter().any(|fault| {
                matches!(
                    fault,
                    OfflineFault::BadTripleDegree { round, dealer }
                        if *round == deal_round && *dealer == party
                )
            });
            let polynomial_len = if bad_degree {
                2 * self.params.t - 1
            } else {
                self.params.t
            };
            let polynomial = ShamirPoly::random(product, polynomial_len, &mut rngs[k]);
            let mut commitment = FeldmanCommitment::from_poly(&polynomial);
            if self.faults.iter().any(|fault| {
                matches!(
                    fault,
                    OfflineFault::EmptyTripleDeal { round, dealer }
                        if *round == deal_round && *dealer == party
                )
            }) {
                commitment.points.clear();
            }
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
                let original = polynomial.eval(receiver);
                let mut share = original;
                let bad_wire = self.faults.iter().any(|fault| {
                    matches!(
                        fault,
                        OfflineFault::BadPrivateShare { round, from, to }
                        | OfflineFault::FramingPrivateShare { round, from, to }
                            if *round == deal_round && *from == party && *to == receiver
                    )
                });
                let bad_defense = self.faults.iter().any(|fault| {
                    matches!(
                        fault,
                        OfflineFault::BadPrivateShare { round, from, to }
                            if *round == deal_round && *from == party && *to == receiver
                    )
                });
                if bad_wire {
                    share += Scalar::ONE;
                }
                dealt.insert(
                    (party, receiver),
                    if bad_defense { share } else { original },
                );
                private.push((party, receiver, OfflinePayload::Reshare(share)));
            }
        }
        let deal_batch = self.broadcast_with_chains(Phase::Triples, deal_round, deal_messages)?;
        let deal_wire = deal_batch.values;
        let reveal_chains = deal_batch.sender_chains;
        let private_wire = self.private_round(Phase::Triples, deal_round, private)?;
        let mut deals = BTreeMap::new();
        for &party in &self.committee {
            let Some(OfflinePayload::TripleDeal(deal)) = deal_wire.get(&party) else {
                return Err(self.abort(Phase::Triples, party, "malformed triple deal"));
            };
            let TripleDeal { com, x1, x2, proof } = deal.as_ref();
            // T2 requires a degree-(T−1) re-sharing. Every point can verify
            // against a higher-degree vector, so this check is load-bearing.
            if com.points.len() != self.params.t {
                return Err(self.abort(
                    Phase::Triples,
                    party,
                    "triple re-sharing commitment must contain exactly T points",
                ));
            }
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
                let evidence = private_wire[position].get(&dealer).cloned();
                let valid = match evidence
                    .as_ref()
                    .and_then(|message| decode_payload(&message.payload))
                {
                    Some(OfflinePayload::Reshare(share)) => {
                        mine.insert(dealer, share);
                        deals[&dealer].verify_share(me, &share)
                    }
                    _ => false,
                };
                if !valid {
                    accused.push(Complaint { dealer, evidence });
                }
            }
            for &dealer in &self.committee {
                if let Some(evidence_fault) =
                    self.false_complaint_evidence_fault(complaint_round, me, dealer)
                {
                    if !accused.iter().any(|complaint| complaint.dealer == dealer) {
                        let evidence = self.false_complaint_evidence(
                            deal_round,
                            me,
                            dealer,
                            private_wire[position].get(&dealer),
                            evidence_fault,
                        );
                        accused.push(Complaint { dealer, evidence });
                    }
                }
            }
            accused.sort_by_key(|complaint| complaint.dealer);
            mine_all.push(mine);
            complaints.push(accused);
        }
        let adoptions = self.complaint_round_at(
            Phase::Triples,
            (deal_round, complaint_round, defense_round),
            &reveal_chains,
            &complaints,
            |dealer, accuser| dealt.get(&(dealer, accuser)).copied(),
            |_, _, payload| match payload {
                OfflinePayload::Reshare(share) => Some(*share),
                _ => None,
            },
            |dealer, accuser, share| deals[&dealer].verify_share(accuser, share),
        )?;
        for (accuser, dealer, share) in adoptions {
            mine_all[accuser - 1].insert(dealer, share);
        }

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
        // Bind every hash commitment and DLEQ transcript to the full admitted
        // configuration (including X/epoch/id range), not a bare allocator id.
        let mut sid = b"OHM-ECDSA/remediation/presign/v1".to_vec();
        sid.extend_from_slice(&self.config.sid());
        sid.extend_from_slice(&id.to_be_bytes());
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
            Phase::Presign,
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
            Phase::Presign,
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
            Phase::Presign,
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
            Phase::Presign,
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
pub(crate) enum OfflinePayload {
    Dkg(DkgMessage),
    Complaints(Vec<Complaint>),
    Defenses(Vec<(PartyId, Scalar)>),
    TripleDeal(Box<TripleDeal>),
    Reshare(Scalar),
    BeaverOpen { first: Scalar, second: Scalar },
    OpenShare(Scalar),
    NoncePoint(ProjectivePoint),
}

#[derive(Clone, Debug)]
pub(crate) struct TripleDeal {
    pub(crate) com: FeldmanCommitment,
    pub(crate) x1: ProjectivePoint,
    pub(crate) x2: ProjectivePoint,
    pub(crate) proof: dleq::DleqProof,
}

impl OfflinePayload {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = b"OHM-ECDSA/remediation-offline/v1".to_vec();
        match self {
            Self::Dkg(message) => {
                out.push(1);
                message.encode(&mut out);
            }
            Self::Complaints(list) => {
                out.push(2);
                out.extend_from_slice(&(list.len() as u64).to_be_bytes());
                for complaint in list {
                    out.extend_from_slice(&(complaint.dealer as u64).to_be_bytes());
                    match &complaint.evidence {
                        None => out.push(0),
                        Some(message) => {
                            out.push(1);
                            encode_private_message(message, &mut out);
                        }
                    }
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

pub(crate) fn encode_private_message(message: &PrivateMessage, out: &mut Vec<u8>) {
    out.extend_from_slice(&message.sid);
    out.push(phase_to_byte(message.phase));
    out.extend_from_slice(&(message.round as u64).to_be_bytes());
    out.extend_from_slice(&(message.from as u64).to_be_bytes());
    out.extend_from_slice(&(message.to as u64).to_be_bytes());
    out.extend_from_slice(&(message.payload.len() as u64).to_be_bytes());
    out.extend_from_slice(&message.payload);
    message.signature.encode(out);
}

fn decode_private_message(cursor: &mut Cursor<'_>) -> Option<PrivateMessage> {
    let sid = cursor.take(32)?.try_into().ok()?;
    let phase = phase_from_byte(cursor.u8()?)?;
    let round = u32::try_from(cursor.u64()?).ok()?;
    let from = usize::try_from(cursor.u64()?).ok()?;
    let to = usize::try_from(cursor.u64()?).ok()?;
    let payload_len = usize::try_from(cursor.u64()?).ok()?;
    let payload = cursor.take(payload_len)?.to_vec();
    let signature = cursor.value::<Signature>()?;
    Some(PrivateMessage {
        sid,
        phase,
        round,
        from,
        to,
        payload,
        signature,
    })
}

pub(crate) fn decode_private_message_bytes(bytes: &[u8]) -> Option<PrivateMessage> {
    let mut cursor = Cursor::new(bytes);
    let message = decode_private_message(&mut cursor)?;
    cursor.empty().then_some(message)
}

pub(crate) fn decode_private_message_prefix(bytes: &[u8]) -> Option<(PrivateMessage, usize)> {
    let mut cursor = Cursor::new(bytes);
    let message = decode_private_message(&mut cursor)?;
    Some((message, cursor.position))
}

pub(crate) fn decode_payload(bytes: &[u8]) -> Option<OfflinePayload> {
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
                let dealer = usize::try_from(cursor.u64()?).ok()?;
                let evidence = match cursor.u8()? {
                    0 => None,
                    1 => Some(decode_private_message(&mut cursor)?),
                    _ => return None,
                };
                list.push(Complaint { dealer, evidence });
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
