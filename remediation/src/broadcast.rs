//! Scheduled Dolev–Strong broadcast with arithmetic origins and bounded relays.

use std::collections::BTreeSet;

use k256::ecdsa::signature::{Signer, Verifier};
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use ohm_ecdsa::{PartyId, Phase};

use crate::schedule::phase_to_byte;
use crate::{RemediationError, Result};

pub(crate) const MAX_PAYLOAD_BYTES: usize = 1 << 20;

/// Exact broadcast slot, signed into every chain link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotId {
    pub sid: [u8; 32],
    pub phase: Phase,
    pub protocol_round: u32,
    pub slot_id: u32,
    pub designated_sender: PartyId,
}

impl SlotId {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.sid);
        out.push(phase_to_byte(self.phase));
        out.extend_from_slice(&self.protocol_round.to_be_bytes());
        out.extend_from_slice(&self.slot_id.to_be_bytes());
        out.extend_from_slice(&(self.designated_sender as u64).to_be_bytes());
    }
}

/// One candidate payload and its ordered signature chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    pub slot: SlotId,
    pub payload: Vec<u8>,
    pub signers: Vec<PartyId>,
    pub signatures: Vec<Signature>,
}

impl Chain {
    pub fn initial(slot: SlotId, payload: Vec<u8>, key: &SigningKey) -> Result<Self> {
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(RemediationError::InvalidChain);
        }
        let sender = slot.designated_sender;
        let signers = vec![sender];
        let signature = key.sign(&Self::link_bytes(&slot, &payload, &signers));
        Ok(Self {
            slot,
            payload,
            signers,
            signatures: vec![signature],
        })
    }

    pub fn payload_digest(&self) -> [u8; 32] {
        Sha256::digest(&self.payload).into()
    }

    fn link_bytes(slot: &SlotId, payload: &[u8], prefix: &[PartyId]) -> Vec<u8> {
        let digest: [u8; 32] = Sha256::digest(payload).into();
        let mut out = b"OHM-ECDSA/ds-chain/v2".to_vec();
        slot.encode(&mut out);
        out.extend_from_slice(&digest);
        out.extend_from_slice(&(prefix.len() as u64).to_be_bytes());
        for signer in prefix {
            out.extend_from_slice(&(*signer as u64).to_be_bytes());
        }
        out
    }

    pub fn extend(&self, signer: PartyId, key: &SigningKey, max_len: usize) -> Result<Self> {
        if self.signers.len() >= max_len || self.signers.contains(&signer) {
            return Err(RemediationError::InvalidChain);
        }
        let mut extended = self.clone();
        extended.signers.push(signer);
        let signature = key.sign(&Self::link_bytes(
            &extended.slot,
            &extended.payload,
            &extended.signers,
        ));
        extended.signatures.push(signature);
        Ok(extended)
    }

    pub fn verify(
        &self,
        committee: &[PartyId],
        registry: &BTreeMap<PartyId, VerifyingKey>,
        max_len: usize,
    ) -> Result<()> {
        if self.payload.len() > MAX_PAYLOAD_BYTES
            || self.signers.is_empty()
            || self.signers.len() > max_len
            || self.signers.len() != self.signatures.len()
            || self.signers[0] != self.slot.designated_sender
        {
            return Err(RemediationError::InvalidChain);
        }
        let mut distinct = BTreeSet::new();
        for (position, signer) in self.signers.iter().enumerate() {
            if !committee.contains(signer) || !distinct.insert(*signer) {
                return Err(RemediationError::InvalidChain);
            }
            let key = registry.get(signer).ok_or(RemediationError::InvalidChain)?;
            let bytes = Self::link_bytes(&self.slot, &self.payload, &self.signers[..=position]);
            if key.verify(&bytes, &self.signatures[position]).is_err() {
                return Err(RemediationError::InvalidChain);
            }
        }
        Ok(())
    }
}

use std::collections::BTreeMap;

/// Final raw broadcast output; the caller applies the common public predicate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BroadcastOutcome {
    Value(Vec<u8>),
    Bottom,
}

/// One node's state for one scheduled broadcast slot.
pub struct DolevStrongSlot {
    slot: SlotId,
    self_id: PartyId,
    committee: Vec<PartyId>,
    threshold: usize,
    origin: u64,
    w: u64,
    deadline: u64,
    retained: Vec<Chain>,
    buffered: Vec<Chain>,
    opened: bool,
    decided: Option<BroadcastOutcome>,
}

impl DolevStrongSlot {
    pub fn new(
        slot: SlotId,
        self_id: PartyId,
        committee: Vec<PartyId>,
        threshold: usize,
        origin: u64,
        w: u64,
    ) -> Result<Self> {
        let duration = (threshold as u64)
            .checked_mul(w)
            .and_then(|duration| origin.checked_add(duration));
        if threshold == 0
            || w == 0
            || threshold > committee.len()
            || !committee.contains(&self_id)
            || !committee.contains(&slot.designated_sender)
            || committee.windows(2).any(|ids| ids[0] >= ids[1])
            || duration.is_none()
        {
            return Err(RemediationError::InvalidParams(
                "invalid DS slot parameters",
            ));
        }
        Ok(Self {
            slot,
            self_id,
            committee,
            threshold,
            origin,
            w,
            deadline: duration.expect("checked above"),
            retained: Vec::new(),
            buffered: Vec::new(),
            opened: false,
            decided: None,
        })
    }

    fn known(&self, payload: &[u8]) -> bool {
        self.retained
            .iter()
            .chain(self.buffered.iter())
            .any(|chain| chain.payload == payload)
    }

    fn accept(
        &mut self,
        chain: Chain,
        round: usize,
        signing_key: &SigningKey,
    ) -> Result<Vec<Chain>> {
        if self.retained.len() == 2 || self.retained.iter().any(|c| c.payload == chain.payload) {
            return Ok(Vec::new());
        }
        if chain.signers.contains(&self.self_id) {
            return Err(RemediationError::InvalidChain);
        }
        if chain.signers.len() < round {
            return Err(RemediationError::InvalidChain);
        }
        let incoming_len = chain.signers.len();
        self.retained.push(chain);
        if incoming_len < self.threshold {
            let relay = self.retained.last().expect("just retained").extend(
                self.self_id,
                signing_key,
                self.threshold,
            )?;
            Ok(vec![relay])
        } else {
            Ok(Vec::new())
        }
    }

    /// Open buffered chains as round-1 arrivals and return immediate relays.
    fn open(&mut self, signing_key: &SigningKey) -> Result<Vec<Chain>> {
        if self.opened {
            return Ok(Vec::new());
        }
        self.opened = true;
        let buffered = std::mem::take(&mut self.buffered);
        let mut relays = Vec::new();
        for chain in buffered {
            relays.extend(self.accept(chain, 1, signing_key)?);
        }
        Ok(relays)
    }

    /// Advance the local clock. The slot itself opens its buffer at the origin;
    /// callers do not need to perform a separate opening transition.
    pub fn poll(&mut self, now: u64, signing_key: &SigningKey) -> Result<Vec<Chain>> {
        if self.decided.is_some() || now < self.origin {
            return Ok(Vec::new());
        }
        self.open(signing_key)
    }

    /// Install the designated sender's own signed candidate locally. This is not
    /// a receive transition: the sender must not extend or relay its own initial
    /// chain back to itself. Receivers still obtain it through `receive`.
    pub fn send(
        &mut self,
        now: u64,
        chain: Chain,
        registry: &BTreeMap<PartyId, VerifyingKey>,
    ) -> Result<()> {
        if self.decided.is_some()
            || now < self.origin
            || now >= self.deadline
            || self.self_id != self.slot.designated_sender
            || chain.slot != self.slot
            || chain.signers != [self.self_id]
        {
            return Err(RemediationError::InvalidChain);
        }
        chain.verify(&self.committee, registry, self.threshold)?;
        if !self.known(&chain.payload) && self.retained.len() < 2 {
            self.retained.push(chain);
        }
        Ok(())
    }

    /// Receive a chain for this exact slot. Early valid chains are buffered;
    /// full-length chains are retained without extension; at most two candidates
    /// produce relays.
    pub fn receive(
        &mut self,
        now: u64,
        chain: Chain,
        registry: &BTreeMap<PartyId, VerifyingKey>,
        signing_key: &SigningKey,
    ) -> Result<Vec<Chain>> {
        if self.decided.is_some() {
            return Ok(Vec::new());
        }
        if chain.slot != self.slot {
            return Err(RemediationError::InvalidChain);
        }
        chain.verify(&self.committee, registry, self.threshold)?;
        if now < self.origin {
            if !self.known(&chain.payload) && self.buffered.len() < 2 {
                self.buffered.push(chain);
            }
            return Ok(Vec::new());
        }
        // Open before the duplicate-payload check: a later relay of an early
        // buffered value must not prevent the origin transition.
        let mut relays = self.poll(now, signing_key)?;
        if self.known(&chain.payload) || now >= self.deadline {
            return Ok(relays);
        }
        let round = std::cmp::min(((now - self.origin) / self.w) as usize + 1, self.threshold);
        relays.extend(self.accept(chain, round, signing_key)?);
        Ok(relays)
    }

    /// Finalize only at local `origin + T·W`; silent slots yield `⊥`. Any
    /// still-buffered chains are opened before deciding. Relays returned by a
    /// first opening at the deadline are observable but are too late to count
    /// toward the schedule; regular `poll` calls provide timely relays.
    pub fn decide(
        &mut self,
        now: u64,
        signing_key: &SigningKey,
    ) -> Result<Option<(BroadcastOutcome, Vec<Chain>)>> {
        if now < self.deadline {
            return Ok(None);
        }
        let relays = self.poll(now, signing_key)?;
        if let Some(outcome) = &self.decided {
            return Ok(Some((outcome.clone(), relays)));
        }
        let outcome = if self.retained.len() == 1 {
            BroadcastOutcome::Value(self.retained[0].payload.clone())
        } else {
            BroadcastOutcome::Bottom
        };
        self.decided = Some(outcome.clone());
        Ok(Some((outcome, relays)))
    }

    pub fn retained_count(&self) -> usize {
        self.retained.len()
    }

    /// The unique retained chain when this slot outputs a value. Evidence must
    /// use this accepted chain, not merely the first candidate seen at a sender.
    pub fn accepted_chain(&self) -> Option<&Chain> {
        if self.retained.len() == 1 {
            self.retained.first()
        } else {
            None
        }
    }
}
