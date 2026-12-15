//! Durable public state for the isolated certified-signing profile.
//!
//! The journal contains only canonical [`PersistentSnapshot`] values: id-range
//! reservations, public record commitments, acknowledgement/burn choices, and
//! pre-send release markers. It never contains a presignature's secret scalars.
//! Every append is length-framed, hash-chained, and fsynced before the dependent
//! session, acknowledgement, or signing share may proceed. A torn final frame is
//! truncated to the last valid snapshot; malformed complete frames fail closed.
//!
//! Restart restores history but never `LivePresign`. Only a fresh current-process
//! driver completion can make a record signable. A whole-directory rollback to
//! an older self-consistent journal remains undetectable without external state;
//! running snapshots/clones stay outside the security model.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;

use k256::ecdsa::{SigningKey, VerifyingKey};
use k256::sha2::{Digest, Sha256};
use ohm_ecdsa::presign::KeyShare;
use ohm_ecdsa::transport::{Decode, Encode};
use ohm_ecdsa::{Params, PartyId};
use ohm_ecdsa_remediation::broadcast::Chain;
use ohm_ecdsa_remediation::distributed::NodeBroadcast;
use ohm_ecdsa_remediation::distributed_presign::{DistributedPresignFault, DistributedPresignNode};
use ohm_ecdsa_remediation::intent::{
    Certificate, CertifiedNode, CertifiedShare, PersistentEvent, PersistentSnapshot, SignIntent,
    SignedAck, SignedIntent,
};
use ohm_ecdsa_remediation::offline::PresignCompletion;
use ohm_ecdsa_remediation::schedule::{PrivateMessage, SessionConfig};
use ohm_ecdsa_remediation::{RemediationError, Result as RemediationResult};
use rand::rngs::StdRng;

pub const SCHEDULED_JOURNAL_FILE: &str = "scheduled-state.log";
const JOURNAL_TAG: &[u8] = b"OHM-ECDSA-node/scheduled-state/v1";
const MAX_SNAPSHOT_BYTES: usize = 16 << 20;
const ZERO_HASH: [u8; 32] = [0; 32];

#[derive(Debug)]
pub enum ScheduledStoreError {
    Io(io::Error),
    Integrity(String),
    Protocol(RemediationError),
}

impl core::fmt::Display for ScheduledStoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "scheduled-state I/O: {error}"),
            Self::Integrity(detail) => write!(f, "scheduled-state integrity: {detail}"),
            Self::Protocol(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ScheduledStoreError {}

impl From<io::Error> for ScheduledStoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<RemediationError> for ScheduledStoreError {
    fn from(error: RemediationError) -> Self {
        Self::Protocol(error)
    }
}

fn event_code(event: PersistentEvent) -> u8 {
    match event {
        PersistentEvent::Admit => 1,
        PersistentEvent::Complete => 2,
        PersistentEvent::Intent => 3,
        PersistentEvent::Release => 4,
        PersistentEvent::Expire => 5,
    }
}

fn entry_digest(seq: u64, event: u8, previous: &[u8; 32], snapshot: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(JOURNAL_TAG);
    hash.update(seq.to_be_bytes());
    hash.update([event]);
    hash.update(previous);
    hash.update((snapshot.len() as u64).to_be_bytes());
    hash.update(snapshot);
    hash.finalize().into()
}

struct ScheduledStateStore {
    #[cfg(test)]
    path: PathBuf,
    file: File,
    next_seq: u64,
    tip: [u8; 32],
    snapshot: PersistentSnapshot,
    #[cfg(test)]
    fail_next_append: bool,
}

impl ScheduledStateStore {
    fn open(dir: &Path) -> Result<Self, ScheduledStoreError> {
        fs::create_dir_all(dir)?;
        let path = dir.join(SCHEDULED_JOURNAL_FILE);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error.into()),
        };
        let mut next_seq = 1;
        let mut tip = ZERO_HASH;
        let mut snapshot = PersistentSnapshot::default();
        let mut valid_len = 0usize;
        let mut torn_tail = false;
        while valid_len < bytes.len() {
            let remaining = &bytes[valid_len..];
            if remaining.len() < 4 {
                torn_tail = true;
                break;
            }
            let frame_len =
                u32::from_be_bytes(remaining[..4].try_into().expect("four bytes")) as usize;
            if frame_len > MAX_SNAPSHOT_BYTES + 81 {
                return Err(ScheduledStoreError::Integrity(
                    "journal frame exceeds the snapshot bound".into(),
                ));
            }
            let Some(frame_end) = valid_len.checked_add(4 + frame_len) else {
                return Err(ScheduledStoreError::Integrity(
                    "journal length overflow".into(),
                ));
            };
            if frame_end > bytes.len() {
                torn_tail = true;
                break;
            }
            let body = &bytes[valid_len + 4..frame_end];
            let decoded = decode_entry(body, next_seq, &tip)?;
            snapshot = decoded;
            tip = entry_digest(next_seq, body[8], &tip, &body[49..body.len() - 32]);
            next_seq = next_seq.checked_add(1).ok_or_else(|| {
                ScheduledStoreError::Integrity("journal sequence overflow".into())
            })?;
            valid_len = frame_end;
        }
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = OpenOptions::new();
        options.create(true).read(true).write(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&path)?;
        if torn_tail {
            file.set_len(valid_len as u64)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::Start(valid_len as u64))?;
        Ok(Self {
            #[cfg(test)]
            path,
            file,
            next_seq,
            tip,
            snapshot,
            #[cfg(test)]
            fail_next_append: false,
        })
    }

    fn snapshot(&self) -> PersistentSnapshot {
        self.snapshot.clone()
    }

    fn append(&mut self, event: PersistentEvent, snapshot: &PersistentSnapshot) -> io::Result<()> {
        #[cfg(test)]
        if self.fail_next_append {
            self.fail_next_append = false;
            return Err(io::Error::other("injected scheduled-state append failure"));
        }
        let mut encoded = Vec::new();
        snapshot.encode(&mut encoded);
        if encoded.len() > MAX_SNAPSHOT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "scheduled-state snapshot exceeds its bound",
            ));
        }
        let event = event_code(event);
        let digest = entry_digest(self.next_seq, event, &self.tip, &encoded);
        let mut body = Vec::with_capacity(encoded.len() + 81);
        body.extend_from_slice(&self.next_seq.to_be_bytes());
        body.push(event);
        body.extend_from_slice(&self.tip);
        body.extend_from_slice(&(encoded.len() as u64).to_be_bytes());
        body.extend_from_slice(&encoded);
        body.extend_from_slice(&digest);
        let frame_len = u32::try_from(body.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "journal frame too large"))?;
        self.file.write_all(&frame_len.to_be_bytes())?;
        self.file.write_all(&body)?;
        self.file.sync_all()?;
        self.next_seq += 1;
        self.tip = digest;
        self.snapshot = snapshot.clone();
        Ok(())
    }

    #[cfg(test)]
    fn fail_next_append(&mut self) {
        self.fail_next_append = true;
    }
}

fn decode_entry(
    body: &[u8],
    expected_seq: u64,
    previous: &[u8; 32],
) -> Result<PersistentSnapshot, ScheduledStoreError> {
    if body.len() < 81 {
        return Err(ScheduledStoreError::Integrity(
            "complete journal frame is too short".into(),
        ));
    }
    let seq = u64::from_be_bytes(body[..8].try_into().expect("eight bytes"));
    if seq != expected_seq {
        return Err(ScheduledStoreError::Integrity(format!(
            "journal sequence {seq} does not match expected {expected_seq}"
        )));
    }
    let event = body[8];
    if !(1..=5).contains(&event) {
        return Err(ScheduledStoreError::Integrity(
            "unknown journal event".into(),
        ));
    }
    if &body[9..41] != previous {
        return Err(ScheduledStoreError::Integrity(
            "journal hash-chain predecessor mismatch".into(),
        ));
    }
    let snapshot_len = u64::from_be_bytes(body[41..49].try_into().expect("eight bytes")) as usize;
    if snapshot_len != body.len() - 81 {
        return Err(ScheduledStoreError::Integrity(
            "journal snapshot length mismatch".into(),
        ));
    }
    let snapshot_bytes = &body[49..body.len() - 32];
    let expected = entry_digest(seq, event, previous, snapshot_bytes);
    if body[body.len() - 32..] != expected {
        return Err(ScheduledStoreError::Integrity(
            "journal entry hash mismatch".into(),
        ));
    }
    let (snapshot, used) = PersistentSnapshot::decode(snapshot_bytes)
        .ok_or_else(|| ScheduledStoreError::Integrity("non-canonical snapshot".into()))?;
    if used != snapshot_bytes.len() {
        return Err(ScheduledStoreError::Integrity(
            "trailing bytes in journal snapshot".into(),
        ));
    }
    Ok(snapshot)
}

fn persist(
    store: &mut ScheduledStateStore,
    poisoned: &mut bool,
    event: PersistentEvent,
    snapshot: &PersistentSnapshot,
) -> RemediationResult<()> {
    if *poisoned {
        return Err(RemediationError::Protocol(
            "scheduled-state store is fail-closed".into(),
        ));
    }
    if let Err(error) = store.append(event, snapshot) {
        *poisoned = true;
        return Err(RemediationError::Protocol(format!(
            "scheduled-state persistence failed: {error}"
        )));
    }
    Ok(())
}

/// A certified node whose public transitions are journaled before use.
pub struct DurableCertifiedNode {
    inner: CertifiedNode,
    store: ScheduledStateStore,
    poisoned: bool,
}

impl DurableCertifiedNode {
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        dir: &Path,
        id: PartyId,
        params: Params,
        committee: Vec<PartyId>,
        current_epoch: u64,
        signing_key: SigningKey,
        registry: std::collections::BTreeMap<PartyId, VerifyingKey>,
        ack_ttl: u64,
    ) -> Result<Self, ScheduledStoreError> {
        let store = ScheduledStateStore::open(dir)?;
        let inner = CertifiedNode::new(
            id,
            params,
            committee,
            current_epoch,
            signing_key,
            registry,
            ack_ttl,
        )?
        .rollback(store.snapshot());
        Ok(Self {
            inner,
            store,
            poisoned: false,
        })
    }

    pub fn certified(&self) -> &CertifiedNode {
        &self.inner
    }

    pub(crate) fn certified_mut(&mut self) -> &mut CertifiedNode {
        &mut self.inner
    }

    pub fn admit_session(&mut self, config: SessionConfig, now: u64) -> RemediationResult<()> {
        let store = &mut self.store;
        let poisoned = &mut self.poisoned;
        self.inner
            .admit_session_with_persistence(config, now, |event, snapshot| {
                persist(store, poisoned, event, snapshot)
            })?;
        Ok(())
    }

    pub fn complete_presign(&mut self, completion: PresignCompletion) -> RemediationResult<()> {
        let store = &mut self.store;
        let poisoned = &mut self.poisoned;
        self.inner
            .complete_presign_with_persistence(completion, |event, snapshot| {
                persist(store, poisoned, event, snapshot)
            })?;
        Ok(())
    }

    pub fn receive_intent(
        &mut self,
        intent: &SignedIntent,
        now: u64,
    ) -> RemediationResult<Option<SignedAck>> {
        let store = &mut self.store;
        let poisoned = &mut self.poisoned;
        self.inner
            .receive_intent_with_persistence(intent, now, |event, snapshot| {
                persist(store, poisoned, event, snapshot)
            })
    }

    pub fn release<F>(
        &mut self,
        intent: &SignIntent,
        certificate: &Certificate,
        now: u64,
        authorize: F,
    ) -> RemediationResult<CertifiedShare>
    where
        F: FnOnce(&[u8]) -> bool,
    {
        let store = &mut self.store;
        let poisoned = &mut self.poisoned;
        self.inner.release_with_persistence(
            intent,
            certificate,
            now,
            authorize,
            |event, snapshot| persist(store, poisoned, event, snapshot),
        )
    }

    pub fn expire(&mut self, now: u64) -> RemediationResult<()> {
        let store = &mut self.store;
        let poisoned = &mut self.poisoned;
        self.inner.expire_with_persistence(now, |event, snapshot| {
            persist(store, poisoned, event, snapshot)
        })
    }

    /// Consume the offline object and retain the same journal for presign.
    pub fn into_presign(
        self,
        config: SessionConfig,
        key: KeyShare,
        rng: StdRng,
        faults: Vec<DistributedPresignFault>,
        now: u64,
    ) -> RemediationResult<DurablePresignNode> {
        let mut store = self.store;
        let mut poisoned = self.poisoned;
        let inner = DistributedPresignNode::new_with_persistence(
            config,
            key,
            self.inner,
            rng,
            faults,
            now,
            |event, snapshot| persist(&mut store, &mut poisoned, event, snapshot),
        )?;
        Ok(DurablePresignNode {
            inner,
            store,
            poisoned,
        })
    }

    #[cfg(test)]
    fn fail_next_append(&mut self) {
        self.store.fail_next_append();
    }
}

/// A presign driver with durable admission and public completion history.
pub struct DurablePresignNode {
    inner: DistributedPresignNode,
    store: ScheduledStateStore,
    poisoned: bool,
}

impl DurablePresignNode {
    pub fn round(&self) -> u32 {
        self.inner.round()
    }

    pub fn prepare_round(&mut self) -> RemediationResult<Vec<PrivateMessage>> {
        self.inner.prepare_round()
    }

    pub fn initial_chain(&mut self) -> RemediationResult<Chain> {
        self.inner.initial_chain()
    }

    pub fn receive_chain(&mut self, now: u64, chain: Chain) -> RemediationResult<Vec<Chain>> {
        self.inner.receive_chain(now, chain)
    }

    pub fn receive_private(&mut self, now: u64, message: PrivateMessage) -> bool {
        self.inner.receive_private(now, message)
    }

    pub fn decide_broadcast(&mut self) -> RemediationResult<NodeBroadcast> {
        self.inner.decide_broadcast()
    }

    pub fn accept_round(&mut self, batch: &NodeBroadcast) -> RemediationResult<()> {
        let store = &mut self.store;
        let poisoned = &mut self.poisoned;
        self.inner
            .accept_round_with_persistence(batch, |event, snapshot| {
                persist(store, poisoned, event, snapshot)
            })
    }

    pub fn certified(&self) -> &CertifiedNode {
        self.inner.certified()
    }

    pub fn into_certified(self) -> RemediationResult<DurableCertifiedNode> {
        let inner = self.inner.into_certified()?;
        Ok(DurableCertifiedNode {
            inner,
            store: self.store,
            poisoned: self.poisoned,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_open_recovers_a_torn_tail_and_rejects_hash_tampering() {
        let dir = std::env::temp_dir().join(format!(
            "ohm-scheduled-journal-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ScheduledStateStore::open(&dir).unwrap();
        let snapshot = PersistentSnapshot::default();
        store.append(PersistentEvent::Admit, &snapshot).unwrap();
        let len = fs::metadata(&store.path).unwrap().len();
        drop(store);

        let file = OpenOptions::new()
            .write(true)
            .open(&dir.join(SCHEDULED_JOURNAL_FILE))
            .unwrap();
        file.set_len(len + 3).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let recovered = ScheduledStateStore::open(&dir).unwrap();
        assert_eq!(recovered.snapshot(), snapshot);
        assert_eq!(fs::metadata(&recovered.path).unwrap().len(), len);
        drop(recovered);

        let mut bytes = fs::read(&dir.join(SCHEDULED_JOURNAL_FILE)).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&dir.join(SCHEDULED_JOURNAL_FILE), bytes).unwrap();
        assert!(matches!(
            ScheduledStateStore::open(&dir),
            Err(ScheduledStoreError::Integrity(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    struct Fixture {
        params: Params,
        x: k256::AffinePoint,
        config: SessionConfig,
        transport_keys: Vec<SigningKey>,
        registry: std::collections::BTreeMap<PartyId, VerifyingKey>,
        nodes: Vec<CertifiedNode>,
    }

    fn fixture() -> Fixture {
        use ohm_ecdsa_remediation::intent::{compute_committee_root, key_id};
        use ohm_ecdsa_remediation::schedule::{IdRange, PRESIGN_SLOT_COUNT};

        let params = Params::new(3, 2).unwrap();
        let transport_keys: Vec<_> = (1..=3)
            .map(|party| {
                let mut bytes = [0u8; 32];
                bytes[0] = party;
                bytes[31] = 1;
                SigningKey::from_bytes((&bytes).into()).unwrap()
            })
            .collect();
        let registry = transport_keys
            .iter()
            .enumerate()
            .map(|(index, key)| (index + 1, *key.verifying_key()))
            .collect();
        let root = compute_committee_root(&params.parties(), &registry).unwrap();
        let mut rngs = ohm_ecdsa::sim::make_rngs(3, 91);
        let key_shares = ohm_ecdsa_remediation::offline::run_keygen(
            &params,
            SessionConfig::dkg(&params, root, 100, 2, 3, 5),
            &mut rngs,
            transport_keys.clone(),
            registry.clone(),
            0,
        )
        .unwrap();
        let x = key_shares[0].com.points[0].to_affine();
        let config = SessionConfig::presign(
            &params,
            key_id(&x),
            0,
            IdRange::exact(1),
            root,
            PRESIGN_SLOT_COUNT,
            100,
            2,
            3,
            5,
        );
        let mut nodes: Vec<_> = params
            .parties()
            .iter()
            .map(|&id| {
                CertifiedNode::new(
                    id,
                    params,
                    params.parties(),
                    0,
                    transport_keys[id - 1].clone(),
                    registry.clone(),
                    100,
                )
                .unwrap()
            })
            .collect();
        ohm_ecdsa_remediation::offline::run_presign(
            &mut nodes,
            config.clone(),
            &key_shares,
            &mut rngs,
            0,
        )
        .unwrap();
        Fixture {
            params,
            x,
            config,
            transport_keys,
            registry,
            nodes,
        }
    }

    fn signed_intent(fixture: &Fixture) -> SignedIntent {
        use ohm_ecdsa_remediation::intent::key_id;
        let public = fixture.nodes[0]
            .public_record(key_id(&fixture.x), 1)
            .unwrap();
        let intent = SignIntent::new(
            &fixture.x,
            0,
            fixture.config.committee_root,
            1,
            fixture.config.sid(),
            b"durable signing".to_vec(),
            fixture.params.parties(),
            &public,
        )
        .unwrap();
        let coordinator = SignIntent::coordinator(&fixture.params.parties(), 1).unwrap();
        SignedIntent::sign(intent, &fixture.transport_keys[coordinator - 1])
    }

    fn attach(inner: CertifiedNode, dir: &Path) -> DurableCertifiedNode {
        DurableCertifiedNode {
            inner,
            store: ScheduledStateStore::open(dir).unwrap(),
            poisoned: false,
        }
    }

    fn reopen(fixture: &Fixture, dir: &Path) -> DurableCertifiedNode {
        DurableCertifiedNode::open(
            dir,
            1,
            fixture.params,
            fixture.params.parties(),
            0,
            fixture.transport_keys[0].clone(),
            fixture.registry.clone(),
            100,
        )
        .unwrap()
    }

    #[test]
    fn acknowledgement_and_release_fail_before_any_message() {
        use ohm_ecdsa_remediation::intent::key_id;
        let base = std::env::temp_dir().join(format!("ohm-scheduled-fail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let mut fixture = fixture();
        let signed = signed_intent(&fixture);
        let ack_dir = base.join("ack");
        let mut durable = attach(fixture.nodes.remove(0), &ack_dir);
        durable.fail_next_append();
        assert!(durable.receive_intent(&signed, 0).is_err());
        let reopened = reopen(&fixture, &ack_dir);
        assert!(!reopened.certified().has_live(key_id(&fixture.x), 1));
        assert_eq!(
            reopened.certified().acknowledged(key_id(&fixture.x), 1),
            None
        );
        drop(reopened);

        let mut fixture = self::fixture();
        let signed = signed_intent(&fixture);
        let release_dir = base.join("release");
        let acks: Vec<_> = fixture
            .nodes
            .iter_mut()
            .map(|node| node.receive_intent(&signed, 0).unwrap())
            .collect();
        let inner = fixture.nodes.remove(0);
        let mut store = ScheduledStateStore::open(&release_dir).unwrap();
        store
            .append(PersistentEvent::Complete, &inner.snapshot())
            .unwrap();
        store
            .append(PersistentEvent::Intent, &inner.snapshot())
            .unwrap();
        let mut durable = DurableCertifiedNode {
            inner,
            store,
            poisoned: false,
        };
        for ack in acks {
            assert!(durable.certified_mut().receive_ack(&signed.intent, ack));
        }
        let certificate = durable.certified().certificate_for(&signed.intent).unwrap();
        durable.fail_next_append();
        assert!(durable
            .release(&signed.intent, &certificate, 0, |_| true)
            .is_err());
        let reopened = reopen(&fixture, &release_dir);
        assert!(!reopened.certified().has_live(key_id(&fixture.x), 1));
        assert!(!reopened.certified().is_released(key_id(&fixture.x), 1));
        assert!(reopened
            .certified()
            .acknowledged(key_id(&fixture.x), 1)
            .is_some());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn reservations_survive_and_restores_never_revive_live_records() {
        use ohm_ecdsa_remediation::intent::key_id;
        let base =
            std::env::temp_dir().join(format!("ohm-scheduled-restore-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let mut fixture = fixture();
        let reserve_dir = base.join("reserve");
        let mut durable = reopen(&fixture, &reserve_dir);
        durable.admit_session(fixture.config.clone(), 0).unwrap();
        drop(durable);
        let mut restored = reopen(&fixture, &reserve_dir);
        assert!(restored.admit_session(fixture.config.clone(), 0).is_err());

        let inner = fixture.nodes.remove(0);
        let backup_dir = base.join("backup");
        let mut store = ScheduledStateStore::open(&backup_dir).unwrap();
        store
            .append(PersistentEvent::Complete, &inner.snapshot())
            .unwrap();
        drop(store);
        let restored = reopen(&fixture, &backup_dir);
        assert!(!restored.certified().has_live(key_id(&fixture.x), 1));
        assert!(restored
            .certified()
            .acknowledged(key_id(&fixture.x), 1)
            .is_none());
        assert!(restored
            .certified()
            .public_record(key_id(&fixture.x), 1)
            .is_some());
        let _ = fs::remove_dir_all(&base);
    }
}
