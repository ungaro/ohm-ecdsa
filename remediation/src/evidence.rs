//! H-4: offline-verifiable dealt-share blame with an authenticated reveal.
//!
//! Unlike the legacy token, this object has no detached commitment field. The
//! commitment used for the failing share check comes from the dealer's signed
//! reveal envelope for the same session, phase, and logical round.

use std::collections::BTreeMap;

use k256::ecdsa::{Signature, VerifyingKey};
use ohm_ecdsa::transport::{Decode, DkgMessage, Encode, SignedEnvelope};
use ohm_ecdsa::{PartyId, Phase};

use crate::broadcast::{Chain, SlotId, MAX_PAYLOAD_BYTES};
use crate::intent::compute_committee_root;
use crate::offline::{
    decode_payload, decode_private_message_bytes, decode_private_message_prefix,
    encode_private_message, OfflinePayload,
};
use crate::schedule::{
    phase_from_byte, phase_to_byte, PrivateMessage, SessionConfig, MAX_SLOT_COUNT,
};

const TOKEN_DOMAIN: &[u8] = b"OHM-ECDSA/blame-token/v1";

/// Transferable evidence that a dealer signed a share invalid against its own
/// signed Feldman reveal. Construction is infallible; `verify` is fail-closed.
#[derive(Clone, Debug)]
pub struct DealtShareBlameToken {
    /// Abort phase, which must equal both signature-covered envelope phases.
    pub phase: Phase,
    /// Dealer-signed broadcast of the commitment vector.
    pub reveal: SignedEnvelope<DkgMessage>,
    /// Dealer-signed offending private share.
    pub share: SignedEnvelope<DkgMessage>,
}

impl DealtShareBlameToken {
    pub fn new(
        phase: Phase,
        reveal: SignedEnvelope<DkgMessage>,
        share: SignedEnvelope<DkgMessage>,
    ) -> Self {
        Self {
            phase,
            reveal,
            share,
        }
    }

    /// Party accused by this evidence (still subject to `verify`).
    pub fn dealer(&self) -> PartyId {
        self.share.envelope.from
    }

    /// Offline H-4 audit. No secret state or protocol transcript is needed.
    pub fn verify(&self, party_keys: &[(PartyId, VerifyingKey)]) -> bool {
        let mut registry = BTreeMap::new();
        for (party, key) in party_keys {
            if registry.insert(*party, *key).is_some() {
                return false;
            }
        }

        let dealer = self.share.envelope.from;
        let DkgMessage::Share(share) = &self.share.envelope.payload else {
            return false;
        };
        let DkgMessage::Reveal(reveal) = &self.reveal.envelope.payload else {
            return false;
        };

        if self.reveal.envelope.phase != self.phase
            || self.share.envelope.phase != self.phase
            || self.reveal.envelope.sid != self.share.envelope.sid
            || self.reveal.envelope.round != self.share.envelope.round
            || self.reveal.envelope.from != dealer
            || reveal.from != dealer
            || share.from != dealer
            || self.reveal.envelope.to.is_some()
            || self.share.envelope.to != Some(share.to)
            || !registry.contains_key(&share.to)
        {
            return false;
        }
        let Some(dealer_key) = registry.get(&dealer) else {
            return false;
        };
        if !self.reveal.verify_signature(dealer_key) || !self.share.verify_signature(dealer_key) {
            return false;
        }

        // The commitment is authenticated by the reveal signature above. A
        // correct honest share passes this check and cannot be made accusatory
        // by attaching an unrelated commitment vector.
        !reveal.com.verify_share(share.to, &share.share)
    }

    /// Canonical, self-delimiting offline evidence encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }

    /// Fail-closed exact decoder: malformed input and trailing bytes are rejected.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (token, used) = Self::decode(bytes)?;
        (used == bytes.len()).then_some(token)
    }

    /// Decode and audit an archived token in one fail-closed operation.
    pub fn audit(bytes: &[u8], party_keys: &[(PartyId, VerifyingKey)]) -> bool {
        Self::from_bytes(bytes).is_some_and(|token| token.verify(party_keys))
    }
}

impl Encode for DealtShareBlameToken {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(TOKEN_DOMAIN);
        out.push(phase_to_byte(self.phase));
        self.reveal.encode(out);
        self.share.encode(out);
    }
}

impl Decode for DealtShareBlameToken {
    fn decode(bytes: &[u8]) -> Option<(Self, usize)> {
        let domain = bytes.get(..TOKEN_DOMAIN.len())?;
        if domain != TOKEN_DOMAIN {
            return None;
        }
        let mut used = TOKEN_DOMAIN.len();
        let (&phase_tag, _) = bytes.get(used..)?.split_first()?;
        used += 1;
        let phase = phase_from_byte(phase_tag)?;
        let (reveal, reveal_used) = SignedEnvelope::<DkgMessage>::decode(bytes.get(used..)?)?;
        used = used.checked_add(reveal_used)?;
        let (share, share_used) = SignedEnvelope::<DkgMessage>::decode(bytes.get(used..)?)?;
        used = used.checked_add(share_used)?;
        Some((
            Self {
                phase,
                reveal,
                share,
            },
            used,
        ))
    }
}

const SCHEDULED_TOKEN_DOMAIN: &[u8] = b"OHM-ECDSA/scheduled-blame-token/v1";

/// H-4 evidence using the scheduled driver's actual reveal chain and signed
/// private message. It covers DKG dealt shares and triple product re-shares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledDealtShareBlameToken {
    pub phase: Phase,
    pub reveal: Chain,
    pub share: PrivateMessage,
}

impl ScheduledDealtShareBlameToken {
    pub fn new(phase: Phase, reveal: Chain, share: PrivateMessage) -> Self {
        Self {
            phase,
            reveal,
            share,
        }
    }

    pub fn dealer(&self) -> PartyId {
        self.share.from
    }

    /// Verify against the authenticated session configuration and registry.
    /// The reveal must be an accepted-form DKG reveal or triple deal, and the
    /// signed private payload must be malformed or fail its commitment check.
    pub fn verify(
        &self,
        config: &SessionConfig,
        committee: &[PartyId],
        registry: &BTreeMap<PartyId, VerifyingKey>,
    ) -> bool {
        let threshold = config.threshold as usize;
        if threshold == 0
            || threshold > committee.len()
            || registry.len() != committee.len()
            || compute_committee_root(committee, registry).ok() != Some(config.committee_root)
        {
            return false;
        }
        let dealer = self.share.from;
        if self.phase != self.reveal.slot.phase
            || self.phase != self.share.phase
            || self.reveal.slot.sid != config.sid()
            || self.share.sid != config.sid()
            || self.reveal.slot.protocol_round != self.share.round
            || self.reveal.slot.slot_id != 0
            || self.reveal.slot.designated_sender != dealer
            || !committee.contains(&share_receiver(self))
        {
            return false;
        }
        if self.reveal.verify(committee, registry, threshold).is_err() {
            return false;
        }
        let Some(dealer_key) = registry.get(&dealer) else {
            return false;
        };
        if !self.share.verify(dealer_key) {
            return false;
        }

        enum Kind {
            Dkg,
            Triple,
        }
        let (commitment, kind) = match decode_payload(&self.reveal.payload) {
            Some(OfflinePayload::Dkg(DkgMessage::Reveal(reveal))) if reveal.from == dealer => {
                (reveal.com, Kind::Dkg)
            }
            Some(OfflinePayload::TripleDeal(deal)) => (deal.com, Kind::Triple),
            _ => return false,
        };
        if commitment.points.len() != threshold {
            return false;
        }

        // A malformed or wrong-type signed private payload is itself the
        // authenticated fault. Otherwise the dealt scalar must fail EvalCom.
        let valid_share = match (kind, decode_payload(&self.share.payload)) {
            (Kind::Dkg, Some(OfflinePayload::Dkg(DkgMessage::Share(share))))
                if share.from == dealer && share.to == self.share.to =>
            {
                commitment.verify_share(share.to, &share.share)
            }
            (Kind::Triple, Some(OfflinePayload::Reshare(share))) => {
                commitment.verify_share(self.share.to, &share)
            }
            _ => false,
        };
        !valid_share
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (token, used) = Self::decode(bytes)?;
        (used == bytes.len()).then_some(token)
    }

    pub fn audit(
        bytes: &[u8],
        config: &SessionConfig,
        committee: &[PartyId],
        registry: &BTreeMap<PartyId, VerifyingKey>,
    ) -> bool {
        Self::from_bytes(bytes).is_some_and(|token| token.verify(config, committee, registry))
    }
}

fn share_receiver(token: &ScheduledDealtShareBlameToken) -> PartyId {
    token.share.to
}

impl Encode for ScheduledDealtShareBlameToken {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(SCHEDULED_TOKEN_DOMAIN);
        out.push(phase_to_byte(self.phase));
        encode_chain(&self.reveal, out);
        let mut private = Vec::new();
        encode_private_message(&self.share, &mut private);
        out.extend_from_slice(&(private.len() as u64).to_be_bytes());
        out.extend_from_slice(&private);
    }
}

impl Decode for ScheduledDealtShareBlameToken {
    fn decode(bytes: &[u8]) -> Option<(Self, usize)> {
        let mut cursor = EvidenceCursor::new(bytes);
        if cursor.take(SCHEDULED_TOKEN_DOMAIN.len())? != SCHEDULED_TOKEN_DOMAIN {
            return None;
        }
        let phase = phase_from_byte(cursor.u8()?)?;
        let reveal = decode_chain(&mut cursor)?;
        let private_len = usize::try_from(cursor.u64()?).ok()?;
        let share = decode_private_message_bytes(cursor.take(private_len)?)?;
        let used = cursor.position;
        Some((
            Self {
                phase,
                reveal,
                share,
            },
            used,
        ))
    }
}

fn encode_chain(chain: &Chain, out: &mut Vec<u8>) {
    out.extend_from_slice(&chain.slot.sid);
    out.push(phase_to_byte(chain.slot.phase));
    out.extend_from_slice(&chain.slot.protocol_round.to_be_bytes());
    out.extend_from_slice(&chain.slot.slot_id.to_be_bytes());
    out.extend_from_slice(&(chain.slot.designated_sender as u64).to_be_bytes());
    out.extend_from_slice(&(chain.payload.len() as u64).to_be_bytes());
    out.extend_from_slice(&chain.payload);
    out.extend_from_slice(&(chain.signers.len() as u64).to_be_bytes());
    for (signer, signature) in chain.signers.iter().zip(&chain.signatures) {
        out.extend_from_slice(&(*signer as u64).to_be_bytes());
        signature.encode(out);
    }
}

impl Encode for Chain {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_chain(self, out);
    }
}

impl Decode for Chain {
    fn decode(bytes: &[u8]) -> Option<(Self, usize)> {
        let mut cursor = EvidenceCursor::new(bytes);
        let chain = decode_chain(&mut cursor)?;
        Some((chain, cursor.position))
    }
}

impl Encode for PrivateMessage {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_private_message(self, out);
    }
}

impl Decode for PrivateMessage {
    fn decode(bytes: &[u8]) -> Option<(Self, usize)> {
        decode_private_message_prefix(bytes)
    }
}

fn decode_chain(cursor: &mut EvidenceCursor<'_>) -> Option<Chain> {
    let slot = SlotId {
        sid: cursor.take(32)?.try_into().ok()?,
        phase: phase_from_byte(cursor.u8()?)?,
        protocol_round: cursor.u32()?,
        slot_id: cursor.u32()?,
        designated_sender: usize::try_from(cursor.u64()?).ok()?,
    };
    let payload_len = usize::try_from(cursor.u64()?).ok()?;
    if payload_len > MAX_PAYLOAD_BYTES {
        return None;
    }
    let payload = cursor.take(payload_len)?.to_vec();
    let signer_count = cursor.u64()?;
    if signer_count == 0
        || signer_count > MAX_SLOT_COUNT as u64
        || signer_count > (cursor.bytes.len() - cursor.position) as u64 / 72
    {
        return None;
    }
    let mut signers = Vec::with_capacity(signer_count as usize);
    let mut signatures = Vec::with_capacity(signer_count as usize);
    for _ in 0..signer_count {
        signers.push(usize::try_from(cursor.u64()?).ok()?);
        signatures.push(cursor.value::<Signature>()?);
    }
    Some(Chain {
        slot,
        payload,
        signers,
        signatures,
    })
}

struct EvidenceCursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> EvidenceCursor<'a> {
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

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }

    fn value<T: Decode>(&mut self) -> Option<T> {
        let (value, used) = T::decode(self.bytes.get(self.position..)?)?;
        self.position = self.position.checked_add(used)?;
        Some(value)
    }
}
