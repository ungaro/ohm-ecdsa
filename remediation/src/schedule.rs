//! Arithmetic offline-session schedule and authenticated private-input slots.

use k256::ecdsa::signature::{Signer, Verifier};
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use ohm_ecdsa::{Params, PartyId, Phase};

use crate::{RemediationError, Result};

/// Admission caps; configured sessions may use smaller deployment limits.
pub const MAX_ID_RANGE: u64 = 4096;
pub const MAX_SLOT_COUNT: u32 = 4096;
/// Commit, reveal/private, complaint, and defense rounds.
pub const DKG_SLOT_COUNT: u32 = 4;
/// Two triple factories, two joint VSS sessions, and four opening/nonce rounds.
pub const PRESIGN_SLOT_COUNT: u32 = 34;

/// Offline session kind, bound into `sid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    Dkg,
    Triples,
    Presign,
}

/// Inclusive-start id range with an exact element count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdRange {
    pub start: u64,
    pub count: u64,
}

impl IdRange {
    pub fn exact(id: u64) -> Self {
        Self {
            start: id,
            count: 1,
        }
    }

    pub fn contains(&self, id: u64) -> bool {
        id >= self.start && id - self.start < self.count
    }

    fn validate(&self) -> Result<()> {
        if self.count == 0 || self.count > MAX_ID_RANGE {
            return Err(RemediationError::Admission(
                "id range exceeds admission cap",
            ));
        }
        if self.start.checked_add(self.count - 1).is_none() {
            return Err(RemediationError::Admission("id range overflow"));
        }
        Ok(())
    }
}

/// All timing and output bindings hashed into an offline session id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionConfig {
    pub protocol_version: u16,
    pub session_kind: SessionKind,
    pub x: Option<[u8; 33]>,
    pub epoch: u64,
    pub id_range: Option<IdRange>,
    pub committee_root: [u8; 32],
    pub threshold: u32,
    pub slot_count: u32,
    pub start_time: u64,
    pub sigma: u64,
    pub d: u64,
    pub w: u64,
    pub delta_prep: u64,
    pub delta_lead: u64,
}

impl SessionConfig {
    /// Keygen configuration with the fixed four-round VSS schedule.
    pub fn dkg(
        params: &Params,
        committee_root: [u8; 32],
        start_time: u64,
        sigma: u64,
        d: u64,
        delta_prep: u64,
    ) -> Self {
        Self {
            protocol_version: 5,
            session_kind: SessionKind::Dkg,
            x: None,
            epoch: 0,
            id_range: None,
            committee_root,
            threshold: params.t as u32,
            slot_count: DKG_SLOT_COUNT,
            start_time,
            sigma,
            d,
            w: sigma.saturating_add(d),
            delta_prep,
            delta_lead: delta_prep
                .checked_add(sigma)
                .and_then(|lead| lead.checked_add(d))
                .unwrap_or(u64::MAX),
        }
    }

    /// Conservative presign configuration; `w = σ+d` is the smallest permitted
    /// window and may be increased before use.
    #[allow(clippy::too_many_arguments)] // explicit SessionConfig fields
    pub fn presign(
        params: &Params,
        x: [u8; 33],
        epoch: u64,
        ids: IdRange,
        committee_root: [u8; 32],
        slot_count: u32,
        start_time: u64,
        sigma: u64,
        d: u64,
        delta_prep: u64,
    ) -> Self {
        Self {
            protocol_version: 5,
            session_kind: SessionKind::Presign,
            x: Some(x),
            epoch,
            id_range: Some(ids),
            committee_root,
            threshold: params.t as u32,
            slot_count,
            start_time,
            sigma,
            d,
            w: sigma.saturating_add(d),
            delta_prep,
            delta_lead: delta_prep
                .checked_add(sigma)
                .and_then(|lead| lead.checked_add(d))
                .unwrap_or(u64::MAX),
        }
    }

    /// Reserve the configured preparation bound as additional per-window local
    /// processing slack for the real-TCP adapter. The changed `w` is hashed into
    /// a fresh session id, so every party must apply the same transformation
    /// before admission. In-process boundary tests retain the minimal `σ+d`.
    pub fn with_processing_slack(mut self) -> Self {
        self.w = self.w.saturating_add(self.delta_prep);
        self
    }

    pub fn validate(&self, params: &Params, now: u64) -> Result<()> {
        if self.protocol_version != 5 {
            return Err(RemediationError::Admission("unsupported protocol version"));
        }
        let required_window = self
            .sigma
            .checked_add(self.d)
            .ok_or(RemediationError::Admission("timing bound overflow"))?;
        if self.w < required_window {
            return Err(RemediationError::Admission("W must be at least σ+d"));
        }
        let required_lead = self
            .delta_prep
            .checked_add(required_window)
            .ok_or(RemediationError::Admission("scheduling lead overflow"))?;
        if self.delta_lead < required_lead {
            return Err(RemediationError::Admission("insufficient scheduling lead"));
        }
        if now
            .checked_add(self.delta_lead)
            .map_or(true, |earliest| self.start_time < earliest)
        {
            return Err(RemediationError::Admission("stale or near start_time"));
        }
        if self.slot_count == 0 || self.slot_count > MAX_SLOT_COUNT {
            return Err(RemediationError::Admission(
                "slot schedule exceeds admission cap",
            ));
        }
        if let Some(ids) = self.id_range {
            ids.validate()?;
        }
        if self.session_kind == SessionKind::Presign {
            if self.x.is_none() {
                return Err(RemediationError::Admission("presign needs X"));
            }
            if self.id_range.is_none() {
                return Err(RemediationError::Admission("presign needs an id range"));
            }
        }
        if self.threshold != params.t as u32 {
            return Err(RemediationError::Admission(
                "threshold does not match params",
            ));
        }
        Ok(())
    }

    pub fn sid(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"OHM-ECDSA/offline-session/v5");
        self.encode(&mut h);
        h.finalize().into()
    }

    fn encode(&self, out: &mut impl Digest) {
        out.update(self.protocol_version.to_be_bytes());
        out.update([match self.session_kind {
            SessionKind::Dkg => 1,
            SessionKind::Triples => 2,
            SessionKind::Presign => 3,
        }]);
        match self.x {
            Some(x) => {
                out.update([1]);
                out.update(x);
            }
            None => out.update([0]),
        }
        out.update(self.epoch.to_be_bytes());
        match self.id_range {
            Some(ids) => {
                out.update([1]);
                out.update(ids.start.to_be_bytes());
                out.update(ids.count.to_be_bytes());
            }
            None => out.update([0]),
        }
        out.update(self.committee_root);
        out.update(self.threshold.to_be_bytes());
        out.update(self.slot_count.to_be_bytes());
        out.update(self.start_time.to_be_bytes());
        out.update(self.sigma.to_be_bytes());
        out.update(self.d.to_be_bytes());
        out.update(self.w.to_be_bytes());
        out.update(self.delta_prep.to_be_bytes());
        out.update(self.delta_lead.to_be_bytes());
    }

    pub fn origin(&self, round: u32) -> Option<u64> {
        if round == 0 || round > self.slot_count {
            return None;
        }
        let spacing = (self.w as u128) * (params_rounds(self) as u128) + self.delta_prep as u128;
        let offset = ((round - 1) as u128).checked_mul(spacing)?;
        (self.start_time as u128)
            .checked_add(offset)
            .and_then(|v| u64::try_from(v).ok())
    }

    pub fn broadcast_deadline(&self, round: u32) -> Option<u64> {
        let origin = self.origin(round)? as u128;
        let wait = (self.w as u128).checked_mul(params_rounds(self) as u128)?;
        u64::try_from(origin.checked_add(wait)?).ok()
    }

    pub fn private_deadline(&self, round: u32) -> Option<u64> {
        self.origin(round)?.checked_add(self.w)
    }

    pub fn next_origin_after_decision(&self, round: u32) -> Option<u64> {
        let decision = self.broadcast_deadline(round)?;
        decision.checked_add(self.delta_prep)
    }
}

fn params_rounds(config: &SessionConfig) -> u32 {
    config.threshold
}

/// Fixed VSS subsequence: missing private input complains before adjudication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VssSchedule {
    pub commit_round: u32,
}

impl VssSchedule {
    pub fn reveal_round(self) -> u32 {
        self.commit_round + 1
    }
    pub fn complaint_round(self) -> u32 {
        self.commit_round + 2
    }
    pub fn defense_round(self) -> u32 {
        self.commit_round + 3
    }
}

/// Canonical empty complaint/defense payloads are present in every session.
pub const NO_COMPLAINT: &[u8] = b"OHM-ECDSA/complaints/empty/v1";
pub const NO_DEFENSE: &[u8] = b"OHM-ECDSA/defenses/empty/v1";

pub(crate) fn phase_to_byte(phase: Phase) -> u8 {
    match phase {
        Phase::KeyGen => 1,
        Phase::Triples => 2,
        Phase::Presign => 3,
        Phase::Sign => 4,
        Phase::Refresh => 5,
    }
}

pub(crate) fn phase_from_byte(byte: u8) -> Option<Phase> {
    match byte {
        1 => Some(Phase::KeyGen),
        2 => Some(Phase::Triples),
        3 => Some(Phase::Presign),
        4 => Some(Phase::Sign),
        5 => Some(Phase::Refresh),
        _ => None,
    }
}

/// Signed private payload in a configured slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateMessage {
    pub sid: [u8; 32],
    pub phase: Phase,
    pub round: u32,
    pub from: PartyId,
    pub to: PartyId,
    pub payload: Vec<u8>,
    pub signature: Signature,
}

impl PrivateMessage {
    fn bytes(
        sid: &[u8; 32],
        phase: Phase,
        round: u32,
        from: PartyId,
        to: PartyId,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut out = b"OHM-ECDSA/private-input/v2".to_vec();
        out.extend_from_slice(sid);
        out.push(phase_to_byte(phase));
        out.extend_from_slice(&round.to_be_bytes());
        out.extend_from_slice(&(from as u64).to_be_bytes());
        out.extend_from_slice(&(to as u64).to_be_bytes());
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[allow(clippy::too_many_arguments)] // every field is signed slot context
    pub fn sign(
        sid: [u8; 32],
        phase: Phase,
        round: u32,
        from: PartyId,
        to: PartyId,
        payload: Vec<u8>,
        key: &SigningKey,
    ) -> Self {
        let signature = key.sign(&Self::bytes(&sid, phase, round, from, to, &payload));
        Self {
            sid,
            phase,
            round,
            from,
            to,
            payload,
            signature,
        }
    }

    pub fn verify(&self, key: &VerifyingKey) -> bool {
        key.verify(
            &Self::bytes(
                &self.sid,
                self.phase,
                self.round,
                self.from,
                self.to,
                &self.payload,
            ),
            &self.signature,
        )
        .is_ok()
    }
}

impl Drop for PrivateMessage {
    fn drop(&mut self) {
        self.payload.zeroize();
    }
}

/// Outcome of a private-input slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrivateOutcome {
    Pending,
    Accepted(Vec<u8>),
    Missing,
}

/// One expected private sender→receiver slot with origin and hard deadline.
pub struct PrivateSlot {
    sid: [u8; 32],
    phase: Phase,
    round: u32,
    from: PartyId,
    to: PartyId,
    origin: u64,
    deadline: u64,
    accepted: Option<Vec<u8>>,
}

impl Drop for PrivateSlot {
    fn drop(&mut self) {
        self.accepted.zeroize();
    }
}

impl PrivateSlot {
    pub fn new(
        config: &SessionConfig,
        phase: Phase,
        round: u32,
        from: PartyId,
        to: PartyId,
    ) -> Result<Self> {
        let origin = config
            .origin(round)
            .ok_or(RemediationError::Admission("invalid private round"))?;
        let deadline = config
            .private_deadline(round)
            .ok_or(RemediationError::Admission("private deadline overflow"))?;
        Ok(Self {
            sid: config.sid(),
            phase,
            round,
            from,
            to,
            origin,
            deadline,
            accepted: None,
        })
    }

    /// Early valid input is buffered. Invalid/wrong-sender/signature input has
    /// no effect. Input after the hard deadline is never accepted.
    pub fn receive(&mut self, now: u64, message: &PrivateMessage, key: &VerifyingKey) -> bool {
        if self.accepted.is_some() || now >= self.deadline {
            return false;
        }
        if message.sid != self.sid
            || message.phase != self.phase
            || message.round != self.round
            || message.from != self.from
            || message.to != self.to
            || !message.verify(key)
        {
            return false;
        }
        // `origin` is intentionally not a rejection condition: early valid
        // private input is buffered exactly like an early DS chain.
        let _ = self.origin;
        self.accepted = Some(message.payload.clone());
        true
    }

    pub fn outcome(&self, now: u64) -> PrivateOutcome {
        if let Some(value) = &self.accepted {
            PrivateOutcome::Accepted(value.clone())
        } else if now >= self.deadline {
            PrivateOutcome::Missing
        } else {
            PrivateOutcome::Pending
        }
    }

    /// Missing/invalid input creates a complaint obligation, never immediate
    /// silence before the fixed complaint round.
    pub fn complaint_required(&self, now: u64) -> bool {
        self.outcome(now) == PrivateOutcome::Missing
    }
}
