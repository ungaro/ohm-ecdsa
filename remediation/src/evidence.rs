//! H-4: offline-verifiable dealt-share blame with an authenticated reveal.
//!
//! Unlike the legacy token, this object has no detached commitment field. The
//! commitment used for the failing share check comes from the dealer's signed
//! reveal envelope for the same session, phase, and logical round.

use std::collections::BTreeMap;

use k256::ecdsa::VerifyingKey;
use ohm_ecdsa::transport::{Decode, DkgMessage, Encode, SignedEnvelope};
use ohm_ecdsa::{PartyId, Phase};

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

fn phase_to_byte(phase: Phase) -> u8 {
    match phase {
        Phase::KeyGen => 1,
        Phase::Triples => 2,
        Phase::Presign => 3,
        Phase::Sign => 4,
        Phase::Refresh => 5,
    }
}

fn phase_from_byte(byte: u8) -> Option<Phase> {
    match byte {
        1 => Some(Phase::KeyGen),
        2 => Some(Phase::Triples),
        3 => Some(Phase::Presign),
        4 => Some(Phase::Sign),
        5 => Some(Phase::Refresh),
        _ => None,
    }
}
