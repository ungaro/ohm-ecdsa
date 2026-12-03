//! Direct certified signing with positive in-memory presign provenance.

use std::collections::{BTreeMap, BTreeSet};

use k256::ecdsa::signature::{Signer, Verifier};
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{AffinePoint, Scalar};
use sha2::{Digest as Sha2Digest, Sha256};

use ohm_ecdsa::presign::Presignature;
use ohm_ecdsa::shamir::interpolate_at_zero;
use ohm_ecdsa::sign;
use ohm_ecdsa::vss::FeldmanCommitment;
use ohm_ecdsa::{scalar_from_digest, Params, PartyId};

use crate::offline::PresignCompletion;
use crate::schedule::{IdRange, SessionConfig, SessionKind};
use crate::{RemediationError, Result};

pub type KeyId = [u8; 33];
pub type Digest = [u8; 32];

const MAX_MESSAGE_BYTES: usize = 1 << 20;

pub fn key_id(x: &AffinePoint) -> KeyId {
    x.to_encoded_point(true)
        .as_bytes()
        .try_into()
        .expect("compressed secp256k1 point is 33 bytes")
}

/// Hash the committee ids and transport verifying keys into the registry root.
pub fn compute_committee_root(
    committee: &[PartyId],
    registry: &BTreeMap<PartyId, VerifyingKey>,
) -> Result<[u8; 32]> {
    if committee.is_empty() {
        return Err(RemediationError::InvalidParams("empty committee"));
    }
    if committee.windows(2).any(|w| w[0] >= w[1]) {
        return Err(RemediationError::InvalidParams(
            "committee ids not strictly sorted",
        ));
    }
    let mut h = Sha256::new();
    h.update(b"OHM-ECDSA/remediation-committee/v1");
    for id in committee {
        let key = registry.get(id).ok_or(RemediationError::InvalidParams(
            "missing committee transport key",
        ))?;
        h.update((*id as u64).to_be_bytes());
        h.update(key.to_encoded_point(true).as_bytes());
    }
    Ok(h.finalize().into())
}

/// Complete signing intent. `tweak = 0` is implicit in this profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignIntent {
    pub protocol_version: u16,
    pub x: KeyId,
    pub epoch: u64,
    pub committee_root: Digest,
    pub id: u64,
    pub presign_sid: Digest,
    pub message: Vec<u8>,
    pub eligible_signers: Vec<PartyId>,
    pub presig_digest: Digest,
}

impl SignIntent {
    #[allow(clippy::too_many_arguments)] // one canonical intent field per argument
    pub fn new(
        x: &AffinePoint,
        epoch: u64,
        committee_root: Digest,
        id: u64,
        presign_sid: Digest,
        message: Vec<u8>,
        eligible_signers: Vec<PartyId>,
        record: &PublicPresignature,
    ) -> Result<Self> {
        if message.len() > MAX_MESSAGE_BYTES {
            return Err(RemediationError::InvalidParams(
                "message exceeds profile bound",
            ));
        }
        if record.id != id || record.presign_sid != presign_sid {
            return Err(RemediationError::InvalidIntent);
        }
        Ok(Self {
            protocol_version: 3,
            x: key_id(x),
            epoch,
            committee_root,
            id,
            presign_sid,
            message,
            eligible_signers,
            presig_digest: record.digest,
        })
    }

    pub fn intent_sid(&self) -> Digest {
        let mut h = Sha256::new();
        h.update(b"OHM-ECDSA/sign-intent/v3");
        h.update(self.x);
        h.update(self.id.to_be_bytes());
        h.finalize().into()
    }

    pub fn message_hash(&self) -> Digest {
        Sha256::digest(&self.message).into()
    }

    pub fn message_scalar(&self) -> Scalar {
        scalar_from_digest(&self.message_hash())
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = b"OHM-ECDSA/sign-intent-payload/v3".to_vec();
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        out.extend_from_slice(&self.x);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.committee_root);
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.presign_sid);
        out.extend_from_slice(&(self.message.len() as u64).to_be_bytes());
        out.extend_from_slice(&self.message);
        out.extend_from_slice(&(self.eligible_signers.len() as u64).to_be_bytes());
        for id in &self.eligible_signers {
            out.extend_from_slice(&(*id as u64).to_be_bytes());
        }
        out.extend_from_slice(&self.presig_digest);
        out
    }

    pub fn digest(&self) -> Digest {
        Sha256::digest(self.encode()).into()
    }

    pub fn coordinator(committee: &[PartyId], id: u64) -> Option<PartyId> {
        if committee.is_empty() {
            None
        } else {
            Some(committee[(id as usize) % committee.len()])
        }
    }

    pub fn validate_public(
        &self,
        params: &Params,
        committee: &[PartyId],
        current_epoch: u64,
        current_root: &Digest,
    ) -> Result<()> {
        if self.protocol_version != 3 || self.message.len() > MAX_MESSAGE_BYTES {
            return Err(RemediationError::InvalidIntent);
        }
        if self.epoch != current_epoch || &self.committee_root != current_root {
            return Err(RemediationError::InvalidIntent);
        }
        if self.eligible_signers.len() < params.t
            || self.eligible_signers.windows(2).any(|w| w[0] >= w[1])
            || self
                .eligible_signers
                .iter()
                .any(|id| !committee.contains(id))
        {
            return Err(RemediationError::InvalidIntent);
        }
        Ok(())
    }
}

/// Coordinator signature over the exact intent encoding.
#[derive(Clone, Debug)]
pub struct SignedIntent {
    pub intent: SignIntent,
    pub signature: Signature,
}

impl SignedIntent {
    pub fn sign(intent: SignIntent, key: &SigningKey) -> Self {
        let signature = key.sign(&intent.encode());
        Self { intent, signature }
    }

    pub fn verify_coordinator(
        &self,
        committee: &[PartyId],
        registry: &BTreeMap<PartyId, VerifyingKey>,
    ) -> bool {
        let Some(coordinator) = SignIntent::coordinator(committee, self.intent.id) else {
            return false;
        };
        let Some(key) = registry.get(&coordinator) else {
            return false;
        };
        key.verify(&self.intent.encode(), &self.signature).is_ok()
    }
}

/// Signed acknowledgement event for one `(X,id,intent)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentAck {
    pub x: KeyId,
    pub id: u64,
    pub intent_sid: Digest,
    pub intent_digest: Digest,
    pub signer: PartyId,
}

impl IntentAck {
    pub fn new(intent: &SignIntent, signer: PartyId) -> Self {
        Self {
            x: intent.x,
            id: intent.id,
            intent_sid: intent.intent_sid(),
            intent_digest: intent.digest(),
            signer,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = b"OHM-ECDSA/sign-intent-ack/v3".to_vec();
        out.extend_from_slice(&self.x);
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.intent_sid);
        out.extend_from_slice(&self.intent_digest);
        out.extend_from_slice(&(self.signer as u64).to_be_bytes());
        out
    }
}

#[derive(Clone, Debug)]
pub struct SignedAck {
    pub ack: IntentAck,
    pub signature: Signature,
}

impl SignedAck {
    pub fn sign(intent: &SignIntent, signer: PartyId, key: &SigningKey) -> Self {
        Self::sign_event(IntentAck::new(intent, signer), key)
    }

    /// Sign an explicit acknowledgement event. This also models a Byzantine
    /// signer choosing inconsistent fields; receivers must call `matches`.
    pub fn sign_event(ack: IntentAck, key: &SigningKey) -> Self {
        let signature = key.sign(&ack.encode());
        Self { ack, signature }
    }

    /// Authenticate the event without constraining Byzantine current state.
    pub fn verify(&self, registry: &BTreeMap<PartyId, VerifyingKey>) -> bool {
        registry
            .get(&self.ack.signer)
            .is_some_and(|key| key.verify(&self.ack.encode(), &self.signature).is_ok())
    }

    pub fn matches(&self, intent: &SignIntent) -> bool {
        self.ack.x == intent.x
            && self.ack.id == intent.id
            && self.ack.intent_sid == intent.intent_sid()
            && self.ack.intent_digest == intent.digest()
    }
}

#[derive(Clone, Debug)]
pub struct Certificate {
    pub acks: Vec<SignedAck>,
}

impl Certificate {
    pub fn verify(
        &self,
        intent: &SignIntent,
        params: &Params,
        committee: &[PartyId],
        registry: &BTreeMap<PartyId, VerifyingKey>,
    ) -> bool {
        let f = params.t - 1;
        let q = (committee.len() + f) / 2 + 1;
        let mut distinct = BTreeSet::new();
        for signed in &self.acks {
            if !signed.matches(intent)
                || !signed.verify(registry)
                || !committee.contains(&signed.ack.signer)
                || !distinct.insert(signed.ack.signer)
            {
                return false;
            }
        }
        distinct.len() >= q
    }
}

/// Bind the exact record to its offline session and id.
pub fn presig_digest(presign_sid: Digest, id: u64, record: &Presignature) -> Digest {
    let mut h = Sha256::new();
    h.update(b"OHM-ECDSA/presig-record/v1");
    h.update(presign_sid);
    h.update(id.to_be_bytes());
    h.update(record.big_r.to_encoded_point(true).as_bytes());
    h.update(record.r.to_bytes());
    encode_commitment(&mut h, &record.u_com);
    encode_commitment(&mut h, &record.z_com);
    h.finalize().into()
}

fn encode_commitment(h: &mut Sha256, commitment: &FeldmanCommitment) {
    h.update((commitment.points.len() as u64).to_be_bytes());
    for point in &commitment.points {
        h.update(point.to_affine().to_encoded_point(true).as_bytes());
    }
}

/// Public verification context retained after secret erasure.
#[derive(Clone, Debug)]
pub struct PublicPresignature {
    pub presign_sid: Digest,
    pub id: u64,
    pub digest: Digest,
    pub r: Scalar,
    pub big_r: AffinePoint,
    pub u_com: FeldmanCommitment,
    pub z_com: FeldmanCommitment,
}

impl PublicPresignature {
    fn new(presign_sid: Digest, digest: Digest, record: &Presignature) -> Self {
        Self {
            presign_sid,
            id: record.id,
            digest,
            r: record.r,
            big_r: record.big_r,
            u_com: record.u_com.clone(),
            z_com: record.z_com.clone(),
        }
    }
}

#[derive(Clone, Debug, Default)]
struct PersistentIntent {
    burn: Option<Digest>,
    ack: Option<Digest>,
    released: bool,
}

/// Restorable public/durable state. Secret records are deliberately absent.
#[derive(Clone, Debug, Default)]
pub struct PersistentSnapshot {
    records: BTreeMap<(KeyId, u64), PersistentIntent>,
    known_ids: BTreeSet<(KeyId, u64)>,
    record_bindings: BTreeMap<(KeyId, Digest), u64>,
    public_records: BTreeMap<(KeyId, u64), PublicPresignature>,
}

struct LiveEntry {
    presign_sid: Digest,
    digest: Digest,
    record: Presignature,
}

/// One honest node's serialized signing state machine.
pub struct CertifiedNode {
    id: PartyId,
    params: Params,
    committee: Vec<PartyId>,
    current_epoch: u64,
    current_root: Digest,
    registry: BTreeMap<PartyId, VerifyingKey>,
    signing_key: SigningKey,
    ack_ttl: u64,
    live: BTreeMap<(KeyId, u64), LiveEntry>,
    admitted: BTreeMap<Digest, SessionConfig>,
    admitted_ranges: Vec<(KeyId, IdRange)>,
    persistent: PersistentSnapshot,
    ack_pool: BTreeMap<Digest, Vec<SignedAck>>,
    ack_deadlines: BTreeMap<(KeyId, u64), u64>,
}

impl CertifiedNode {
    pub fn new(
        id: PartyId,
        params: Params,
        committee: Vec<PartyId>,
        current_epoch: u64,
        signing_key: SigningKey,
        registry: BTreeMap<PartyId, VerifyingKey>,
        ack_ttl: u64,
    ) -> Result<Self> {
        if committee.len() != params.n || !committee.contains(&id) {
            return Err(RemediationError::InvalidParams("committee/node mismatch"));
        }
        let current_root = compute_committee_root(&committee, &registry)?;
        Ok(Self {
            id,
            params,
            committee,
            current_epoch,
            current_root,
            registry,
            signing_key,
            ack_ttl,
            live: BTreeMap::new(),
            admitted: BTreeMap::new(),
            admitted_ranges: Vec::new(),
            persistent: PersistentSnapshot::default(),
            ack_pool: BTreeMap::new(),
            ack_deadlines: BTreeMap::new(),
        })
    }

    pub fn id(&self) -> PartyId {
        self.id
    }

    pub fn committee(&self) -> &[PartyId] {
        &self.committee
    }

    pub fn registry(&self) -> &BTreeMap<PartyId, VerifyingKey> {
        &self.registry
    }

    pub(crate) fn params(&self) -> Params {
        self.params
    }

    pub(crate) fn transport_signing_key(&self) -> SigningKey {
        self.signing_key.clone()
    }

    /// Public verification context for a coordinator constructing an intent.
    pub fn public_record(&self, x: KeyId, id: u64) -> Option<PublicPresignature> {
        self.persistent.public_records.get(&(x, id)).cloned()
    }

    pub fn snapshot(&self) -> PersistentSnapshot {
        self.persistent.clone()
    }

    /// Admission refuses overlap with live, terminal, historical, bound, or
    /// already admitted ids.
    pub fn admit_session(&mut self, config: SessionConfig, now: u64) -> Result<Digest> {
        config.validate(&self.params, now)?;
        if config.committee_root != self.current_root {
            return Err(RemediationError::Admission("foreign committee root"));
        }
        if config.session_kind == SessionKind::Presign {
            let x = config.x.ok_or(RemediationError::Admission("missing X"))?;
            let range = config
                .id_range
                .ok_or(RemediationError::Admission("missing id range"))?;
            if config.epoch != self.current_epoch {
                return Err(RemediationError::Admission("non-current epoch"));
            }
            if self
                .admitted_ranges
                .iter()
                .any(|(other_x, other)| *other_x == x && ranges_overlap(*other, range))
            {
                return Err(RemediationError::Admission("admitted id overlap"));
            }
            for offset in 0..range.count {
                let id = range
                    .start
                    .checked_add(offset)
                    .ok_or(RemediationError::Admission("id range overflow"))?;
                if self.persistent.known_ids.contains(&(x, id)) {
                    return Err(RemediationError::Admission("known id overlap"));
                }
            }
            self.admitted_ranges.push((x, range));
        }
        let sid = config.sid();
        self.admitted.insert(sid, config);
        Ok(sid)
    }

    /// Consume the opaque capability issued by a successfully executing driver.
    /// Callers cannot construct, clone, serialize, or deserialize this token.
    pub fn complete_presign(&mut self, completion: PresignCompletion) -> Result<Digest> {
        let PresignCompletion { config, x, record } = completion;
        if config.session_kind != SessionKind::Presign
            || config.x != Some(key_id(&x))
            || config.epoch != self.current_epoch
            || !self.admitted.contains_key(&config.sid())
        {
            return Err(RemediationError::UnknownRecord);
        }
        let ids = config.id_range.ok_or(RemediationError::UnknownRecord)?;
        if !ids.contains(record.id) || record.index != self.id {
            return Err(RemediationError::UnknownRecord);
        }
        self.validate_completed_record(&x, &record)?;
        let key = (key_id(&x), record.id);
        if self.persistent.known_ids.contains(&key) {
            return Err(RemediationError::RecordConflict);
        }
        let sid = config.sid();
        let digest = presig_digest(sid, record.id, &record);
        if self
            .persistent
            .record_bindings
            .get(&(key.0, digest))
            .is_some_and(|existing| *existing != record.id)
        {
            return Err(RemediationError::RecordConflict);
        }
        self.persistent
            .record_bindings
            .insert((key.0, digest), record.id);
        self.persistent
            .public_records
            .insert(key, PublicPresignature::new(sid, digest, &record));
        self.persistent.known_ids.insert(key);
        self.live.insert(
            key,
            LiveEntry {
                presign_sid: sid,
                digest,
                record,
            },
        );
        Ok(digest)
    }

    fn validate_completed_record(&self, x: &AffinePoint, record: &Presignature) -> Result<()> {
        let encoded_r = record.big_r.to_encoded_point(false);
        let expected_r = encoded_r
            .x()
            .map(|bytes| scalar_from_digest(bytes))
            .ok_or(RemediationError::UnknownRecord)?;
        if record.r != expected_r
            || record.r == Scalar::ZERO
            || record.u_com.points.len() != self.params.t
            || record.z_com.points.len() != self.params.t
            || !record.u_com.verify_share(self.id, &record.u_share)
            || !record.z_com.verify_share(self.id, &record.z_share)
            || self.public_record(key_id(x), record.id).is_some()
        {
            return Err(RemediationError::UnknownRecord);
        }
        Ok(())
    }

    /// Process the first valid coordinator-signed intent. Invalid signatures and
    /// non-coordinator messages never burn. Invalid known intents do.
    pub fn receive_intent(&mut self, signed: &SignedIntent, now: u64) -> Option<SignedAck> {
        let intent = &signed.intent;
        let key = (intent.x, intent.id);
        if self.is_terminal(key) {
            return None;
        }
        let entry = self.live.get(&key)?;
        if !signed.verify_coordinator(&self.committee, &self.registry) {
            return None;
        }
        let digest = intent.digest();
        if intent
            .validate_public(
                &self.params,
                &self.committee,
                self.current_epoch,
                &self.current_root,
            )
            .is_err()
            || entry.presign_sid != intent.presign_sid
            || entry.digest != intent.presig_digest
        {
            self.burn_and_erase(key, digest);
            return None;
        }
        let persistent = self.persistent.records.entry(key).or_default();
        persistent.burn = Some(digest);
        persistent.ack = Some(digest);
        self.ack_deadlines
            .insert(key, now.saturating_add(self.ack_ttl));
        let ack = SignedAck::sign(intent, self.id, &self.signing_key);
        self.remember_ack(ack.clone());
        Some(ack)
    }

    fn remember_ack(&mut self, ack: SignedAck) {
        let pool = self.ack_pool.entry(ack.ack.intent_digest).or_default();
        if !pool
            .iter()
            .any(|existing| existing.ack.signer == ack.ack.signer)
        {
            pool.push(ack);
        }
    }

    /// Accept an authenticated event matching the intended certificate. Invalid,
    /// unknown-signer, and wrong-field events are dropped before pooling.
    pub fn receive_ack(&mut self, intent: &SignIntent, ack: SignedAck) -> bool {
        if !ack.matches(intent)
            || !ack.verify(&self.registry)
            || !self.committee.contains(&ack.ack.signer)
        {
            return false;
        }
        self.remember_ack(ack);
        true
    }

    pub fn certificate_for(&self, intent: &SignIntent) -> Option<Certificate> {
        let certificate = Certificate {
            acks: self
                .ack_pool
                .get(&intent.digest())
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|ack| ack.matches(intent))
                .collect(),
        };
        certificate
            .verify(intent, &self.params, &self.committee, &self.registry)
            .then_some(certificate)
    }

    /// Persist the release marker before computing and erasing the secret record.
    pub fn release<F>(
        &mut self,
        intent: &SignIntent,
        certificate: &Certificate,
        now: u64,
        authorize: F,
    ) -> Result<CertifiedShare>
    where
        F: FnOnce(&[u8]) -> bool,
    {
        let key = (intent.x, intent.id);
        self.expire_one(key, now);
        let digest = intent.digest();
        let persistent = self
            .persistent
            .records
            .get(&key)
            .cloned()
            .unwrap_or_default();
        if persistent.burn != Some(digest) || persistent.ack != Some(digest) || persistent.released
        {
            return Err(RemediationError::ReleaseDenied);
        }
        intent.validate_public(
            &self.params,
            &self.committee,
            self.current_epoch,
            &self.current_root,
        )?;
        if !intent.eligible_signers.contains(&self.id) {
            return Err(RemediationError::ReleaseDenied);
        }
        if !certificate.verify(intent, &self.params, &self.committee, &self.registry) {
            return Err(RemediationError::InvalidCertificate);
        }
        let entry = self.live.get(&key).ok_or(RemediationError::UnknownRecord)?;
        if entry.presign_sid != intent.presign_sid || entry.digest != intent.presig_digest {
            return Err(RemediationError::ReleaseDenied);
        }
        if !authorize(&intent.message) {
            return Err(RemediationError::Unauthorized);
        }
        self.persistent.records.entry(key).or_default().released = true;
        let entry = self.live.remove(&key).expect("live entry checked above");
        self.ack_deadlines.remove(&key);
        let permit = CertifiedSigningPermit::new(intent, self.id, entry.record);
        let share = permit.sign(&intent.message_scalar());
        Ok(CertifiedShare::sign(intent, share, &self.signing_key))
    }

    /// Expire uncertified acknowledgements, burning and erasing their secrets.
    pub fn expire(&mut self, now: u64) {
        let due: Vec<_> = self
            .ack_deadlines
            .iter()
            .filter(|(_, deadline)| **deadline <= now)
            .map(|(key, _)| *key)
            .collect();
        for key in due {
            self.expire_one(key, now);
        }
    }

    fn expire_one(&mut self, key: (KeyId, u64), now: u64) {
        if self
            .ack_deadlines
            .get(&key)
            .is_some_and(|deadline| *deadline <= now)
        {
            let digest = self
                .persistent
                .records
                .get(&key)
                .and_then(|state| state.ack)
                .unwrap_or([0; 32]);
            self.burn_and_erase(key, digest);
        }
    }

    fn burn_and_erase(&mut self, key: (KeyId, u64), digest: Digest) {
        self.persistent.records.entry(key).or_default().burn = Some(digest);
        self.persistent.known_ids.insert(key);
        self.live.remove(&key);
        self.ack_deadlines.remove(&key);
    }

    fn is_terminal(&self, key: (KeyId, u64)) -> bool {
        self.persistent
            .records
            .get(&key)
            .is_some_and(|state| state.burn.is_some() || state.ack.is_some() || state.released)
    }

    pub fn has_live(&self, x: KeyId, id: u64) -> bool {
        self.live.contains_key(&(x, id))
    }

    pub fn is_released(&self, x: KeyId, id: u64) -> bool {
        self.persistent
            .records
            .get(&(x, id))
            .is_some_and(|state| state.released)
    }

    pub fn acknowledged(&self, x: KeyId, id: u64) -> Option<Digest> {
        self.persistent.records.get(&(x, id))?.ack
    }

    /// Same-committee refresh retains `(X,id)` history and erases old live records.
    pub fn refresh(&mut self, epoch: u64) {
        self.current_epoch = epoch;
        self.live.clear();
        self.admitted.clear();
        self.admitted_ranges.clear();
        self.ack_deadlines.clear();
    }

    /// Restart/rollback restores no live eligibility, including absent old ids.
    pub fn rollback(self, restored: PersistentSnapshot) -> Self {
        Self {
            id: self.id,
            params: self.params,
            committee: self.committee,
            current_epoch: self.current_epoch,
            current_root: self.current_root,
            registry: self.registry,
            signing_key: self.signing_key,
            ack_ttl: self.ack_ttl,
            live: BTreeMap::new(),
            admitted: BTreeMap::new(),
            admitted_ranges: Vec::new(),
            persistent: restored,
            ack_pool: BTreeMap::new(),
            ack_deadlines: BTreeMap::new(),
        }
    }

    pub fn restart(self) -> Self {
        let snapshot = self.persistent.clone();
        self.rollback(snapshot)
    }

    /// Verify shares against this node's own digest-matching public context,
    /// interpolate any sufficient eligible subset, normalize low-s, and verify
    /// the final ECDSA signature under X.
    pub fn verify_and_combine(
        &self,
        intent: &SignIntent,
        certificate: &Certificate,
        shares: &[CertifiedShare],
    ) -> Result<Signature> {
        if !certificate.verify(intent, &self.params, &self.committee, &self.registry) {
            return Err(RemediationError::InvalidCertificate);
        }
        let public = self
            .persistent
            .public_records
            .get(&(intent.x, intent.id))
            .ok_or(RemediationError::UnknownRecord)?;
        if public.presign_sid != intent.presign_sid || public.digest != intent.presig_digest {
            return Err(RemediationError::ReleaseDenied);
        }
        let mut parties = Vec::new();
        let mut values = Vec::new();
        let mut seen = BTreeSet::new();
        let s_com = public
            .u_com
            .scale(&intent.message_scalar())
            .add(&public.z_com.scale(&public.r));
        for certified in shares {
            if certified.id != intent.id
                || certified.intent_digest != intent.digest()
                || !certified.verify(intent, &self.registry)
            {
                continue;
            }
            let share = &certified.share;
            if !intent.eligible_signers.contains(&share.from) || !seen.insert(share.from) {
                continue;
            }
            if !s_com.verify_share(share.from, &share.s) {
                return Err(RemediationError::InvalidShare(share.from));
            }
            parties.push(share.from);
            values.push(share.s);
        }
        if parties.len() < self.params.t {
            return Err(RemediationError::NotEnoughShares);
        }
        let s = interpolate_at_zero(&parties, &values);
        let mut signature = Signature::from_scalars(public.r.to_bytes(), s.to_bytes())
            .map_err(|_| RemediationError::InvalidSignature)?;
        if let Some(normalized) = signature.normalize_s() {
            signature = normalized;
        }
        let verifying = VerifyingKey::from_sec1_bytes(&intent.x)
            .map_err(|_| RemediationError::InvalidSignature)?;
        verifying
            .verify(&intent.message, &signature)
            .map_err(|_| RemediationError::InvalidSignature)?;
        Ok(signature)
    }
}

/// Private, single-use authorization to compute one certified signing share.
/// Construction is confined to `release` after its pre-send release marker.
/// Consumption by value makes permit reuse unrepresentable in safe Rust.
pub struct CertifiedSigningPermit {
    intent: SignIntent,
    signer: PartyId,
    record: Presignature,
}

impl CertifiedSigningPermit {
    fn new(intent: &SignIntent, signer: PartyId, record: Presignature) -> Self {
        Self {
            intent: intent.clone(),
            signer,
            record,
        }
    }

    fn sign(self, message_scalar: &Scalar) -> sign::SignShare {
        debug_assert_eq!(*message_scalar, self.intent.message_scalar());
        debug_assert!(self.intent.eligible_signers.contains(&self.signer));
        sign::SignShare {
            from: self.signer,
            s: *message_scalar * self.record.u_share + self.record.r * self.record.z_share,
        }
    }
}

/// A signed share bound to the certified intent, not a raw stored-record result.
#[derive(Clone, Debug)]
pub struct CertifiedShare {
    pub id: u64,
    pub intent_digest: Digest,
    pub share: sign::SignShare,
    pub signature: Signature,
}

impl CertifiedShare {
    fn bytes(
        intent: &SignIntent,
        id: u64,
        intent_digest: &Digest,
        share: &sign::SignShare,
    ) -> Vec<u8> {
        let mut out = b"OHM-ECDSA/certified-sign-share/v3".to_vec();
        out.extend_from_slice(&intent.x);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&intent.intent_sid());
        out.extend_from_slice(intent_digest);
        out.extend_from_slice(&(share.from as u64).to_be_bytes());
        out.extend_from_slice(&share.s.to_bytes());
        out
    }

    pub fn sign(intent: &SignIntent, share: sign::SignShare, key: &SigningKey) -> Self {
        let id = intent.id;
        let intent_digest = intent.digest();
        let signature = key.sign(&Self::bytes(intent, id, &intent_digest, &share));
        Self {
            id,
            intent_digest,
            share,
            signature,
        }
    }

    pub fn verify(&self, intent: &SignIntent, registry: &BTreeMap<PartyId, VerifyingKey>) -> bool {
        registry.get(&self.share.from).is_some_and(|key| {
            key.verify(
                &Self::bytes(intent, self.id, &self.intent_digest, &self.share),
                &self.signature,
            )
            .is_ok()
        })
    }
}

fn ranges_overlap(a: IdRange, b: IdRange) -> bool {
    let a_end = (a.start as u128) + (a.count as u128);
    let b_end = (b.start as u128) + (b.count as u128);
    (a.start as u128) < b_end && (b.start as u128) < a_end
}
