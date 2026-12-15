//! Scheduled-remediation DKG→presign→certified-sign over real TCP.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use k256::elliptic_curve::scalar::IsHigh;
use k256::sha2::{Digest, Sha256};
use k256::{AffinePoint, SecretKey};
use ohm_ecdsa::presign::KeyShare;
use ohm_ecdsa::{Params, PartyId, Phase};
use ohm_ecdsa_node::scheduled::now_millis;
use ohm_ecdsa_node::{CommitteeTls, DurableCertifiedNode, ScheduledMesh, ScheduledPayload};
use ohm_ecdsa_remediation::distributed::{DistributedDkgFault, DistributedDkgNode};
use ohm_ecdsa_remediation::distributed_presign::DistributedPresignNode;
use ohm_ecdsa_remediation::intent::{
    compute_committee_root, key_id, CertifiedNode, SignIntent, SignedIntent,
};
use ohm_ecdsa_remediation::schedule::{IdRange, SessionConfig, PRESIGN_SLOT_COUNT};
use ohm_ecdsa_remediation::RemediationError;
use rand::rngs::StdRng;
use rand::SeedableRng;

const MESSAGE: &[u8] = b"scheduled TCP full arc";

struct Committee {
    meshes: Vec<ScheduledMesh>,
    keys: Vec<SecretKey>,
    registry: BTreeMap<PartyId, VerifyingKey>,
    params: Params,
    dkg_config: SessionConfig,
    presign_start: u64,
}

fn committee(n: usize, t: usize) -> Committee {
    let params = Params::new(n, t).unwrap();
    let mut rng = StdRng::seed_from_u64(0x5343484544554c45);
    let keys: Vec<_> = (0..n).map(|_| SecretKey::random(&mut rng)).collect();
    let registry = keys
        .iter()
        .enumerate()
        .map(|(index, key)| (index + 1, *SigningKey::from(key).verifying_key()))
        .collect::<BTreeMap<_, _>>();
    let root = compute_committee_root(&params.parties(), &registry).unwrap();
    let now = now_millis();
    let dkg_config =
        SessionConfig::dkg(&params, root, now + 2_000, 100, 200, 100).with_processing_slack();
    let mut own_certs = BTreeMap::new();
    let mut pinned = BTreeMap::new();
    for id in params.parties() {
        let names = vec![ohm_ecdsa_node::tls::TLS_SERVER_NAME.to_string()];
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(names).unwrap();
        let cert = cert.der().as_ref().to_vec();
        own_certs.insert(id, (cert.clone(), signing_key.serialize_der()));
        pinned.insert(id, cert);
    }
    let meshes = keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            let id = index + 1;
            let (cert, tls_key) = &own_certs[&id];
            let tls =
                CommitteeTls::from_der(id, cert.clone(), tls_key.clone(), pinned.clone()).unwrap();
            ScheduledMesh::bind_tls(
                id,
                SocketAddr::from(([127, 0, 0, 1], 0)),
                key,
                registry.clone(),
                Arc::new(tls),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let addrs: Vec<_> = meshes
        .iter()
        .map(|mesh| (mesh.id(), mesh.local_addr()))
        .collect();
    for mesh in &meshes {
        mesh.connect(&addrs).unwrap();
    }
    Committee {
        meshes,
        keys,
        registry,
        params,
        dkg_config,
        presign_start: now + 8_000,
    }
}

struct ArcOutput {
    x: AffinePoint,
    signature: Signature,
}

#[test]
fn scheduled_full_arc_runs_over_real_tcp() {
    let mut committee = committee(3, 2);
    let mut threads = Vec::new();
    for index in 0..committee.params.n {
        let mesh = committee.meshes.remove(0);
        let secret = committee.keys[index].clone();
        let registry = committee.registry.clone();
        let params = committee.params;
        let dkg_config = committee.dkg_config.clone();
        let presign_start = committee.presign_start;
        threads.push(thread::spawn(move || -> ArcOutput {
            let signing_key = SigningKey::from(&secret);
            let dkg_session = dkg_config.clone();
            let mut dkg = DistributedDkgNode::new(
                params,
                dkg_config,
                index + 1,
                signing_key.clone(),
                registry.clone(),
                StdRng::seed_from_u64(30_000 + index as u64),
                Vec::new(),
                now_millis(),
            )
            .unwrap();
            mesh.run_dkg(&mut dkg, &dkg_session).unwrap();
            let key: KeyShare = dkg.output().unwrap().clone();
            let x = key.com.points[0].to_affine();
            let root = compute_committee_root(&params.parties(), &registry).unwrap();
            let presign_config = SessionConfig::presign(
                &params,
                key_id(&x),
                0,
                IdRange::exact(1),
                root,
                PRESIGN_SLOT_COUNT,
                presign_start,
                100,
                200,
                100,
            )
            .with_processing_slack();
            let certified = CertifiedNode::new(
                index + 1,
                params,
                params.parties(),
                0,
                signing_key,
                registry,
                10_000,
            )
            .unwrap();
            let mut presign = DistributedPresignNode::new(
                presign_config.clone(),
                key,
                certified,
                StdRng::seed_from_u64(40_000 + index as u64),
                Vec::new(),
                now_millis(),
            )
            .unwrap();
            mesh.run_presign(&mut presign, &presign_config).unwrap();
            assert!(presign.digest().is_some());
            let mut certified = presign.into_certified().unwrap();

            let public = certified.public_record(key_id(&x), 1).unwrap();
            let intent = SignIntent::new(
                &x,
                0,
                root,
                1,
                presign_config.sid(),
                MESSAGE.to_vec(),
                params.parties(),
                &public,
            )
            .unwrap();
            let coordinator = SignIntent::coordinator(&params.parties(), 1).unwrap();
            let signed = (coordinator == index + 1)
                .then(|| SignedIntent::sign(intent.clone(), &SigningKey::from(&secret)));
            let signature = mesh
                .sign(&mut certified, &intent, signed, Duration::from_secs(5))
                .unwrap();
            mesh.shutdown();
            ArcOutput { x, signature }
        }));
    }
    let outputs: Vec<_> = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect();
    let x = outputs[0].x;
    assert!(outputs.iter().all(|output| output.x == x));
    let verifying = VerifyingKey::from_affine(x).unwrap();
    let digest = Sha256::digest(MESSAGE);
    for output in outputs {
        assert!(!bool::from(output.signature.s().is_high()));
        verifying
            .verify_prehash(&digest, &output.signature)
            .unwrap();
    }
}

#[test]
fn scheduled_durable_full_arc_persists_public_state_without_restoring_live_records() {
    let base = std::env::temp_dir().join(format!("ohm-scheduled-full-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let mut committee = committee(3, 2);
    let mut threads = Vec::new();
    for index in 0..committee.params.n {
        let mesh = committee.meshes.remove(0);
        let secret = committee.keys[index].clone();
        let registry = committee.registry.clone();
        let params = committee.params;
        let dkg_config = committee.dkg_config.clone();
        let presign_start = committee.presign_start;
        let dir = base.join(format!("node-{}", index + 1));
        threads.push(thread::spawn(move || -> ArcOutput {
            let signing_key = SigningKey::from(&secret);
            let mut dkg = DistributedDkgNode::new(
                params,
                dkg_config.clone(),
                index + 1,
                signing_key.clone(),
                registry.clone(),
                StdRng::seed_from_u64(60_000 + index as u64),
                Vec::new(),
                now_millis(),
            )
            .unwrap();
            mesh.run_dkg(&mut dkg, &dkg_config).unwrap();
            let key: KeyShare = dkg.output().unwrap().clone();
            let x = key.com.points[0].to_affine();
            let root = compute_committee_root(&params.parties(), &registry).unwrap();
            let presign_config = SessionConfig::presign(
                &params,
                key_id(&x),
                0,
                IdRange::exact(1),
                root,
                PRESIGN_SLOT_COUNT,
                presign_start,
                100,
                200,
                100,
            )
            .with_processing_slack();
            let durable = DurableCertifiedNode::open(
                &dir,
                index + 1,
                params,
                params.parties(),
                0,
                signing_key.clone(),
                registry.clone(),
                10_000,
            )
            .unwrap();
            let mut presign = durable
                .into_presign(
                    presign_config.clone(),
                    key,
                    StdRng::seed_from_u64(70_000 + index as u64),
                    Vec::new(),
                    now_millis(),
                )
                .unwrap();
            mesh.run_presign_durable(&mut presign, &presign_config)
                .unwrap();
            let mut certified = presign.into_certified().unwrap();
            let public = certified.certified().public_record(key_id(&x), 1).unwrap();
            let intent = SignIntent::new(
                &x,
                0,
                root,
                1,
                presign_config.sid(),
                MESSAGE.to_vec(),
                params.parties(),
                &public,
            )
            .unwrap();
            let coordinator = SignIntent::coordinator(&params.parties(), 1).unwrap();
            let signed = (coordinator == index + 1)
                .then(|| SignedIntent::sign(intent.clone(), &SigningKey::from(&secret)));
            let signature = mesh
                .sign(&mut certified, &intent, signed, Duration::from_secs(5))
                .unwrap();

            let reopened = DurableCertifiedNode::open(
                &dir,
                index + 1,
                params,
                params.parties(),
                0,
                signing_key,
                registry,
                10_000,
            )
            .unwrap();
            assert!(!reopened.certified().has_live(key_id(&x), 1));
            assert!(reopened.certified().is_released(key_id(&x), 1));
            mesh.shutdown();
            ArcOutput { x, signature }
        }));
    }
    let outputs: Vec<_> = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect();
    let x = outputs[0].x;
    assert!(outputs.iter().all(|output| output.x == x));
    let verifying = VerifyingKey::from_affine(x).unwrap();
    let digest = Sha256::digest(MESSAGE);
    for output in outputs {
        assert!(!bool::from(output.signature.s().is_high()));
        verifying
            .verify_prehash(&digest, &output.signature)
            .unwrap();
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn scheduled_bad_signed_original_has_tcp_evidence_at_every_node() {
    let mut committee = committee(3, 2);
    let config = committee.dkg_config.clone();
    let registry = committee.registry.clone();
    let mut threads = Vec::new();
    for index in 0..committee.params.n {
        let mesh = committee.meshes.remove(0);
        let secret = committee.keys[index].clone();
        let registry = committee.registry.clone();
        let params = committee.params;
        let config = config.clone();
        threads.push(thread::spawn(move || {
            let faults = if index == 0 {
                vec![DistributedDkgFault::FramingPrivateShare { to: 2 }]
            } else {
                Vec::new()
            };
            let mut dkg = DistributedDkgNode::new(
                params,
                config.clone(),
                index + 1,
                SigningKey::from(&secret),
                registry,
                StdRng::seed_from_u64(50_000 + index as u64),
                faults,
                now_millis(),
            )
            .unwrap();
            let result = mesh.run_dkg(&mut dkg, &config);
            mesh.shutdown();
            result
        }));
    }
    let results: Vec<_> = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect();
    assert_eq!(results.len(), 3);
    for result in results {
        match result {
            Err(RemediationError::ProtocolAbortWithEvidence { abort, evidence }) => {
                assert_eq!(abort.phase, Phase::KeyGen);
                assert_eq!(abort.blamed, vec![1]);
                assert!(evidence.verify(&config, &[1, 2, 3], &registry));
            }
            other => panic!("expected the same TCP evidence at every node, got {other:?}"),
        }
    }
}

#[test]
fn scheduled_payload_family_is_bounded() {
    // The full arc exercises every variant on actual sockets. Pin the family
    // bound separately so a later payload addition cannot silently bypass it.
    assert_eq!(
        <ScheduledPayload as ohm_ecdsa_node::wire::FrameBound>::family_max(3),
        (1 << 20) + 4096 + 240
    );
}
