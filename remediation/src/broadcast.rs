//! Scheduled Dolev–Strong broadcast with arithmetic origins and bounded relays.

use std::collections::BTreeSet;

use k256::ecdsa::signature::{Signer, Verifier};
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use ohm_ecdsa::PartyId;

use crate::{RemediationError, Result};

const MAX_PAYLOAD_BYTES: usize = 1 << 20;

/// Exact broadcast slot, signed into every chain link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotId {
    pub sid: [u8; 32],
    pub protocol_round: u32,
    pub slot_id: u32,
    pub designated_sender: PartyId,
}

impl SlotId {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.sid);
        out.extend_from_slice(&self.protocol_round.to_be_bytes());
        out.extend_from_slice(&self.slot_id.to_be_bytes());
        out.extend_from_slice(&(self.designated_sender as u64).to_be_bytes());
    }
}

/// One candidate payload and its ordered signature chain.
#[derive(Clone, Debug)]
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
        let mut out = b"OHM-ECDSA/ds-chain/v1".to_vec();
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
    self_id: PartyId,
    committee: Vec<PartyId>,
    threshold: usize,
    origin: u64,
    w: u64,
    retained: Vec<Chain>,
    buffered: Vec<Chain>,
    opened: bool,
    decided: Option<BroadcastOutcome>,
}

impl DolevStrongSlot {
    pub fn new(
        _slot: SlotId,
        self_id: PartyId,
        committee: Vec<PartyId>,
        threshold: usize,
        origin: u64,
        w: u64,
    ) -> Result<Self> {
        if threshold == 0 || w == 0 || !committee.contains(&self_id) {
            return Err(RemediationError::InvalidParams(
                "invalid DS slot parameters",
            ));
        }
        Ok(Self {
            self_id,
            committee,
            threshold,
            origin,
            w,
            retained: Vec::new(),
            buffered: Vec::new(),
            opened: false,
            decided: None,
        })
    }

    fn deadline(&self) -> u64 {
        self.origin + (self.threshold as u64) * self.w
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
    pub fn open(&mut self, signing_key: &SigningKey) -> Result<Vec<Chain>> {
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

    /// Receive a chain. Early valid chains are buffered; full-length chains are
    /// retained without extension; at most two candidates produce relays.
    pub fn receive(
        &mut self,
        now: u64,
        chain: Chain,
        registry: &BTreeMap<PartyId, VerifyingKey>,
        signing_key: &SigningKey,
    ) -> Result<Vec<Chain>> {
        if self.decided.is_some() || self.known(&chain.payload) {
            return Ok(Vec::new());
        }
        chain.verify(&self.committee, registry, self.threshold)?;
        if now < self.origin {
            if self.buffered.len() < 2 {
                self.buffered.push(chain);
            }
            return Ok(Vec::new());
        }
        let mut relays = self.open(signing_key)?;
        if now >= self.deadline() {
            return Ok(relays);
        }
        let round = std::cmp::min(((now - self.origin) / self.w) as usize + 1, self.threshold);
        relays.extend(self.accept(chain, round, signing_key)?);
        Ok(relays)
    }

    /// Finalize only at local `origin + T·W`; silent slots yield `⊥`.
    pub fn decide(&mut self, now: u64) -> Option<BroadcastOutcome> {
        if now < self.deadline() {
            return None;
        }
        if let Some(outcome) = &self.decided {
            return Some(outcome.clone());
        }
        let outcome = if self.retained.len() == 1 {
            BroadcastOutcome::Value(self.retained[0].payload.clone())
        } else {
            BroadcastOutcome::Bottom
        };
        self.decided = Some(outcome.clone());
        Some(outcome)
    }

    pub fn retained_count(&self) -> usize {
        self.retained.len()
    }
}
