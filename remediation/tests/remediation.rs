//! Negative and mutation tests for the isolated C-1/H-1/H-2 remediation profile.

use std::collections::BTreeMap;

use k256::ecdsa::{SigningKey, VerifyingKey};
use k256::elliptic_curve::scalar::IsHigh;
use k256::AffinePoint;
use ohm_ecdsa::{sim, Params, PartyId, Phase};
use ohm_ecdsa_remediation::broadcast::{BroadcastOutcome, Chain, DolevStrongSlot, SlotId};
use ohm_ecdsa_remediation::intent::{
    compute_committee_root, key_id, Certificate, CertifiedNode, CertifiedShare, IntentAck,
    PersistentSnapshot, SignIntent, SignedAck, SignedIntent,
};
use ohm_ecdsa_remediation::offline::{self, ComplaintEvidenceFault, OfflineFault};
use ohm_ecdsa_remediation::schedule::{
    IdRange, PrivateMessage, PrivateOutcome, PrivateSlot, SessionConfig, VssSchedule, NO_COMPLAINT,
    NO_DEFENSE, PRESIGN_SLOT_COUNT,
};
use ohm_ecdsa_remediation::RemediationError;
use sha2::{Digest, Sha256};

fn transport_key(seed: u8, party: usize) -> SigningKey {
    let mut bytes = [0u8; 32];
    bytes[0] = seed;
    bytes[1] = party as u8;
    bytes[31] = 1;
    SigningKey::from_bytes((&bytes).into()).unwrap()
}

fn registry_for(n: usize, seed: u8) -> (Vec<SigningKey>, BTreeMap<PartyId, VerifyingKey>) {
    let keys: Vec<_> = (1..=n).map(|i| transport_key(seed, i)).collect();
    let registry = keys
        .iter()
        .enumerate()
        .map(|(i, key)| (i + 1, *key.verifying_key()))
        .collect();
    (keys, registry)
}

struct Fixture {
    params: Params,
    x: AffinePoint,
    nodes: Vec<CertifiedNode>,
    transport_keys: Vec<SigningKey>,
    intents: Vec<SignIntent>,
    signed: Vec<SignedIntent>,
    initial_snapshots: Vec<PersistentSnapshot>,
}

impl Fixture {
    fn new(n: usize, t: usize, seed: u8, messages: &[&[u8]]) -> Self {
        let params = Params::new(n, t).unwrap();
        let mut rngs = sim::make_rngs(n, seed as u64 + 100);
        let committee = params.parties();
        let (transport_keys, registry) = registry_for(n, seed);
        let root = compute_committee_root(&committee, &registry).unwrap();
        let dkg_config = SessionConfig::dkg(&params, root, 100, 2, 3, 5);
        let keys = offline::run_keygen(
            &params,
            dkg_config,
            &mut rngs,
            transport_keys.clone(),
            registry.clone(),
            0,
        )
        .unwrap();
        let x = keys[0].com.points[0].to_affine();
        let mut nodes: Vec<_> = committee
            .iter()
            .map(|id| {
                CertifiedNode::new(
                    *id,
                    params,
                    committee.clone(),
                    0,
                    transport_keys[*id - 1].clone(),
                    registry.clone(),
                    10,
                )
                .unwrap()
            })
            .collect();
        let initial_snapshots = nodes.iter().map(CertifiedNode::snapshot).collect();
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
        offline::run_presign(&mut nodes, config.clone(), &keys, &mut rngs, 0).unwrap();
        let public = nodes[0].public_record(key_id(&x), 1).unwrap();
        let intents: Vec<_> = messages
            .iter()
            .map(|message| {
                SignIntent::new(
                    &x,
                    0,
                    root,
                    1,
                    config.sid(),
                    message.to_vec(),
                    committee.clone(),
                    &public,
                )
                .unwrap()
            })
            .collect();
        let signed = intents
            .iter()
            .map(|intent| {
                let coordinator = SignIntent::coordinator(&committee, intent.id).unwrap();
                SignedIntent::sign(intent.clone(), &transport_keys[coordinator - 1])
            })
            .collect();
        Self {
            params,
            x,
            nodes,
            transport_keys,
            intents,
            signed,
            initial_snapshots,
        }
    }

    fn collect_and_distribute(&mut self, index: usize) -> Option<Certificate> {
        let intent = self.intents[index].clone();
        let acks: Vec<_> = self
            .nodes
            .iter_mut()
            .map(|node| node.receive_intent(&self.signed[index], 0).unwrap())
            .collect();
        for node in &mut self.nodes {
            for ack in &acks {
                node.receive_ack(&intent, ack.clone());
            }
        }
        self.nodes[0].certificate_for(&intent)
    }
}

fn faulted_presign(
    fault: OfflineFault,
) -> (
    AffinePoint,
    Vec<CertifiedNode>,
    Result<Vec<[u8; 32]>, RemediationError>,
) {
    presign_case(&[fault], |_| {})
}

fn presign_case(
    faults: &[OfflineFault],
    mutate_config: impl FnOnce(&mut SessionConfig),
) -> (
    AffinePoint,
    Vec<CertifiedNode>,
    Result<Vec<[u8; 32]>, RemediationError>,
) {
    presign_case_for(3, 2, 120, faults, mutate_config)
}

fn presign_case_for(
    n: usize,
    t: usize,
    seed: u8,
    faults: &[OfflineFault],
    mutate_config: impl FnOnce(&mut SessionConfig),
) -> (
    AffinePoint,
    Vec<CertifiedNode>,
    Result<Vec<[u8; 32]>, RemediationError>,
) {
    let params = Params::new(n, t).unwrap();
    let committee = params.parties();
    let (transport_keys, registry) = registry_for(n, seed);
    let root = compute_committee_root(&committee, &registry).unwrap();
    let mut rngs = sim::make_rngs(n, seed as u64 + 1);
    let keys = offline::run_keygen(
        &params,
        SessionConfig::dkg(&params, root, 100, 2, 3, 5),
        &mut rngs,
        transport_keys.clone(),
        registry.clone(),
        0,
    )
    .unwrap();
    let x = keys[0].com.points[0].to_affine();
    let mut nodes: Vec<_> = committee
        .iter()
        .map(|id| {
            CertifiedNode::new(
                *id,
                params,
                committee.clone(),
                0,
                transport_keys[*id - 1].clone(),
                registry.clone(),
                10,
            )
            .unwrap()
        })
        .collect();
    let mut config = SessionConfig::presign(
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
    mutate_config(&mut config);
    let result = offline::run_presign_with_faults(&mut nodes, config, &keys, &mut rngs, 0, faults);
    (x, nodes, result)
}

fn assert_live_record_signs(nodes: &mut [CertifiedNode], x: &AffinePoint, message: &[u8]) {
    let params = Params::new(3, 2).unwrap();
    let committee = params.parties();
    let (transport_keys, registry) = registry_for(3, 120);
    let root = compute_committee_root(&committee, &registry).unwrap();
    let public = nodes[0].public_record(key_id(x), 1).unwrap();
    let intent = SignIntent::new(
        x,
        0,
        root,
        1,
        public.presign_sid,
        message.to_vec(),
        committee.clone(),
        &public,
    )
    .unwrap();
    let coordinator = SignIntent::coordinator(&committee, 1).unwrap();
    let signed = SignedIntent::sign(intent.clone(), &transport_keys[coordinator - 1]);
    let acks: Vec<_> = nodes
        .iter_mut()
        .map(|node| node.receive_intent(&signed, 0).unwrap())
        .collect();
    for node in nodes.iter_mut() {
        for ack in &acks {
            node.receive_ack(&intent, ack.clone());
        }
    }
    let certificate = nodes[0].certificate_for(&intent).unwrap();
    let shares: Vec<_> = nodes[..2]
        .iter_mut()
        .map(|node| node.release(&intent, &certificate, 0, |_| true).unwrap())
        .collect();
    let signature = nodes[0]
        .verify_and_combine(&intent, &certificate, &shares)
        .unwrap();
    assert!(!bool::from(signature.s().is_high()));
}

fn evidence_context(
    x: &AffinePoint,
    nodes: &[CertifiedNode],
) -> (SessionConfig, BTreeMap<PartyId, VerifyingKey>) {
    let params = Params::new(3, 2).unwrap();
    let registry = nodes[0].registry().clone();
    let root = compute_committee_root(&params.parties(), &registry).unwrap();
    (
        SessionConfig::presign(
            &params,
            key_id(x),
            0,
            IdRange::exact(1),
            root,
            PRESIGN_SLOT_COUNT,
            100,
            2,
            3,
            5,
        ),
        registry,
    )
}

#[test]
fn certified_full_arc_and_non_vacuity() {
    let mut fixture = Fixture::new(3, 2, 1, &[b"certified remediation signing"]);
    assert!(fixture.nodes[0]
        .certificate_for(&fixture.intents[0])
        .is_none());
    let certificate = fixture.collect_and_distribute(0).expect("q=3 certificate");
    let mut shares = Vec::new();
    for node in &mut fixture.nodes[..2] {
        shares.push(
            node.release(&fixture.intents[0], &certificate, 0, |_| true)
                .unwrap(),
        );
        assert!(node.is_released(key_id(&fixture.x), 1));
        assert!(!node.has_live(key_id(&fixture.x), 1));
        assert!(matches!(
            node.release(&fixture.intents[0], &certificate, 0, |_| true),
            Err(RemediationError::ReleaseDenied)
        ));
    }
    let signature = fixture.nodes[0]
        .verify_and_combine(&fixture.intents[0], &certificate, &shares)
        .unwrap();
    assert!(!bool::from(signature.s().is_high()));
}

#[test]
fn silent_and_equivocating_offline_senders_never_create_provenance() {
    let (x, nodes, result) = faulted_presign(OfflineFault::SilentBroadcast {
        round: 1,
        sender: 1,
    });
    // A timeout is not transferable evidence of malice.
    assert!(matches!(result, Err(RemediationError::Protocol(_))));
    assert!(nodes.iter().all(|node| !node.has_live(key_id(&x), 1)));

    let (x, nodes, result) = faulted_presign(OfflineFault::EquivocateBroadcast {
        round: 1,
        sender: 1,
        alternate: b"not a canonical protocol payload".to_vec(),
    });
    match result {
        Err(RemediationError::ProtocolAbort(abort)) => {
            assert_eq!(abort.phase, Phase::Triples);
            assert_eq!(abort.blamed, vec![1]);
            assert_eq!(
                abort.detail,
                "two conflicting sender-signed broadcast candidates"
            );
        }
        other => panic!("expected attributed equivocation, got {other:?}"),
    }
    assert!(nodes.iter().all(|node| !node.has_live(key_id(&x), 1)));
}

#[test]
fn bad_private_share_evidence_blames_dealer_without_defense() {
    let (x, nodes, result) = faulted_presign(OfflineFault::BadPrivateShare {
        round: 2,
        from: 1,
        to: 2,
    });
    match result {
        Err(RemediationError::ProtocolAbortWithEvidence { abort, evidence }) => {
            assert_eq!(abort.phase, Phase::Triples);
            assert_eq!(abort.blamed, vec![1]);
            assert_eq!(abort.detail, "authenticated private share is invalid");
            let params = Params::new(3, 2).unwrap();
            let (config, registry) = evidence_context(&x, &nodes);
            assert!(evidence.verify(&config, &params.parties(), &registry));
            let bytes = evidence.to_bytes();
            let decoded =
                ohm_ecdsa_remediation::evidence::ScheduledDealtShareBlameToken::from_bytes(&bytes)
                    .expect("scheduled evidence roundtrip");
            assert_eq!(decoded, *evidence);
            assert!(
                ohm_ecdsa_remediation::evidence::ScheduledDealtShareBlameToken::audit(
                    &bytes,
                    &config,
                    &params.parties(),
                    &registry,
                )
            );
        }
        other => panic!("expected evidence-based dealer abort, got {other:?}"),
    }
    assert!(nodes.iter().all(|node| !node.has_live(key_id(&x), 1)));
}

#[test]
fn correct_defense_cannot_reframe_bad_signed_private_share() {
    // The original H-2 attack: the privately dealt scalar is wrong, but the
    // dealer retains a correct public defense. Signed evidence must blame the
    // dealer before that defense can be used to accuse the honest receiver.
    for round in [2, 9] {
        let (x, nodes, result) = faulted_presign(OfflineFault::FramingPrivateShare {
            round,
            from: 1,
            to: 2,
        });
        match result {
            Err(RemediationError::ProtocolAbortWithEvidence { abort, .. }) => {
                assert_eq!(abort.phase, Phase::Triples);
                assert_eq!(abort.blamed, vec![1]);
                assert_eq!(abort.detail, "authenticated private share is invalid");
            }
            other => panic!("expected H-2 dealer attribution, got {other:?}"),
        }
        assert!(nodes.iter().all(|node| !node.has_live(key_id(&x), 1)));
    }
}

#[test]
fn scheduled_h4_triple_reshare_evidence_roundtrips() {
    let (x, nodes, result) = faulted_presign(OfflineFault::BadPrivateShare {
        round: 9,
        from: 1,
        to: 2,
    });
    let Err(RemediationError::ProtocolAbortWithEvidence { abort, evidence }) = result else {
        panic!("expected triple re-share evidence");
    };
    assert_eq!(abort.phase, Phase::Triples);
    assert_eq!(abort.blamed, vec![1]);
    let params = Params::new(3, 2).unwrap();
    let (config, registry) = evidence_context(&x, &nodes);
    assert_eq!(evidence.reveal.slot.protocol_round, 9);
    assert!(evidence.verify(&config, &params.parties(), &registry));
    let bytes = evidence.to_bytes();
    assert!(
        ohm_ecdsa_remediation::evidence::ScheduledDealtShareBlameToken::audit(
            &bytes,
            &config,
            &params.parties(),
            &registry,
        )
    );
}

#[test]
fn scheduled_h4_signed_mutations_and_malformed_payload_controls() {
    let fault = OfflineFault::BadPrivateShare {
        round: 2,
        from: 1,
        to: 2,
    };
    let (x, nodes, result) = faulted_presign(fault.clone());
    let Err(RemediationError::ProtocolAbortWithEvidence {
        evidence: token, ..
    }) = result
    else {
        panic!("expected scheduled H-4 evidence");
    };
    let params = Params::new(3, 2).unwrap();
    let committee = params.parties();
    let (config, registry) = evidence_context(&x, &nodes);
    let (transport_keys, _) = registry_for(3, 120);
    let reject =
        |label: &str,
         candidate: &ohm_ecdsa_remediation::evidence::ScheduledDealtShareBlameToken| {
            assert!(
                !candidate.verify(&config, &committee, &registry),
                "accepted scheduled-token mutation: {label}"
            );
        };

    let mut tampered_reveal = token.clone();
    let last = tampered_reveal.reveal.payload.len() - 1;
    tampered_reveal.reveal.payload[last] ^= 1;
    reject("tampered reveal signature", &tampered_reveal);

    let mut wrong_phase_reveal = token.clone();
    wrong_phase_reveal.reveal = Chain::initial(
        SlotId {
            phase: Phase::Presign,
            ..token.reveal.slot.clone()
        },
        token.reveal.payload.clone(),
        &transport_keys[0],
    )
    .unwrap();
    reject("correctly signed wrong-phase reveal", &wrong_phase_reveal);

    for (label, phase, sid, round, from, to, signer) in [
        ("private phase", Phase::Presign, config.sid(), 2, 1, 2, 0),
        ("private round", Phase::Triples, config.sid(), 3, 1, 2, 0),
        ("private sid", Phase::Triples, [91; 32], 2, 1, 2, 0),
        ("private dealer", Phase::Triples, config.sid(), 2, 2, 2, 1),
    ] {
        let mut candidate = token.clone();
        candidate.share = PrivateMessage::sign(
            sid,
            phase,
            round,
            from,
            to,
            token.share.payload.clone(),
            &transport_keys[signer],
        );
        reject(label, &candidate);
    }

    let (_, other_nodes, other_result) = presign_case(&[fault], |other| {
        other.start_time += 1;
    });
    let Err(RemediationError::ProtocolAbortWithEvidence {
        evidence: other_token,
        ..
    }) = other_result
    else {
        panic!("expected other-session evidence");
    };
    assert_ne!(other_token.reveal.slot.sid, token.reveal.slot.sid);
    assert!(!other_nodes.is_empty());
    let mut foreign_reveal = token.clone();
    foreign_reveal.reveal = other_token.reveal;
    reject("foreign signed reveal", &foreign_reveal);

    // If the dealer itself signs a malformed private payload, that is genuine
    // evidence of the driver's authenticated-fault branch, not a forgery.
    let mut malformed = token.clone();
    malformed.share = PrivateMessage::sign(
        config.sid(),
        Phase::Triples,
        2,
        1,
        2,
        vec![0],
        &transport_keys[0],
    );
    assert!(malformed.verify(&config, &committee, &registry));

    let bytes = token.to_bytes();
    for end in 0..bytes.len() {
        assert!(
            ohm_ecdsa_remediation::evidence::ScheduledDealtShareBlameToken::from_bytes(
                &bytes[..end]
            )
            .is_none(),
            "scheduled token truncation at {end} decoded"
        );
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(
        ohm_ecdsa_remediation::evidence::ScheduledDealtShareBlameToken::from_bytes(&trailing)
            .is_none()
    );
}

#[test]
fn wrong_degree_and_empty_triple_deals_blame_dealer_without_panicking() {
    for fault in [
        // First triple: the former attack completed and failed only at signing.
        OfflineFault::BadTripleDegree {
            round: 9,
            dealer: 3,
        },
        // Second triple: the former attack was rejected only at completion.
        OfflineFault::BadTripleDegree {
            round: 31,
            dealer: 3,
        },
        OfflineFault::EmptyTripleDeal {
            round: 9,
            dealer: 3,
        },
    ] {
        let (x, nodes, result) = faulted_presign(fault);
        match result {
            Err(RemediationError::ProtocolAbort(abort)) => {
                assert_eq!(abort.phase, Phase::Triples);
                assert_eq!(abort.blamed, vec![3]);
                assert_eq!(
                    abort.detail,
                    "triple re-sharing commitment must contain exactly T points"
                );
            }
            other => panic!("expected attributed degree rejection, got {other:?}"),
        }
        assert!(nodes.iter().all(|node| !node.has_live(key_id(&x), 1)));
    }
}

#[test]
fn false_complaints_are_repaired_without_accuser_blame() {
    // A corrupt receiver may publish its valid original share, claim the share
    // was missing, or supply wrong-slot/wrongly-signed evidence. None proves a
    // bad original, so every case resolves through a valid defense without blame.
    for evidence in [
        ComplaintEvidenceFault::Original,
        ComplaintEvidenceFault::Withheld,
        ComplaintEvidenceFault::WrongSlot,
        ComplaintEvidenceFault::WrongSigner,
    ] {
        let (x, nodes, result) = faulted_presign(OfflineFault::FalseComplaint {
            round: 3,
            accuser: 2,
            dealer: 1,
            evidence,
        });
        let digests = result.expect("valid defense resolves false complaint");
        assert!(digests.windows(2).all(|pair| pair[0] == pair[1]));
        assert!(nodes.iter().all(|node| node.has_live(key_id(&x), 1)));
    }
}

#[test]
fn malformed_payload_is_attributed() {
    let (x, nodes, result) = faulted_presign(OfflineFault::MalformedBroadcast {
        round: 1,
        sender: 2,
        payload: b"not a canonical protocol payload".to_vec(),
    });
    match result {
        Err(RemediationError::ProtocolAbort(abort)) => {
            assert_eq!(abort.phase, Phase::Triples);
            assert_eq!(abort.blamed, vec![2]);
            assert_eq!(abort.detail, "sender-signed payload is non-canonical");
        }
        other => panic!("expected malformed-sender attribution, got {other:?}"),
    }
    assert!(nodes.iter().all(|node| !node.has_live(key_id(&x), 1)));
}

#[test]
fn missing_private_inputs_are_repaired_and_sign_without_blame() {
    // Two complaints exercise the all-complaints loop, not just the first one.
    let (x, mut nodes, result) = presign_case(
        &[
            OfflineFault::DropPrivate {
                round: 2,
                from: 1,
                to: 2,
            },
            OfflineFault::DropPrivate {
                round: 2,
                from: 1,
                to: 3,
            },
        ],
        |_| {},
    );
    let digests = result.expect("valid defenses repair both missing inputs");
    assert!(digests.windows(2).all(|pair| pair[0] == pair[1]));
    assert!(nodes.iter().all(|node| node.has_live(key_id(&x), 1)));

    // The recovered records must produce an ordinary valid signature, not merely
    // reach completion. This is AA-3 plus the multi-complaint AA-4 control.
    assert_live_record_signs(&mut nodes, &x, b"recovered through public defenses");
    // AA-3 and the no-evidence branch of BB-1/H-2 are repaired.
}

#[test]
fn nonuniform_delays_within_bounds_preserve_full_arc() {
    // Every initial chain, relay, and private input gets an independent delay in
    // 0..=d. This exercises split delivery rather than merely shifting all
    // deliveries by the same constant.
    let mut faults = Vec::new();
    for round in 1..=PRESIGN_SLOT_COUNT {
        for sender in 1..=3 {
            for receiver in 1..=3 {
                if receiver != sender {
                    faults.push(OfflineFault::DelayBroadcast {
                        round,
                        sender,
                        relayer: None,
                        receiver,
                        delay: if round == 1 && sender == 1 && receiver == 2 {
                            // Party 2 can learn this honest value only through
                            // party 3's relay; direct delivery is at the deadline.
                            10
                        } else {
                            (round as u64 + sender as u64 + receiver as u64) % 4
                        },
                    });
                }
            }
            for relayer in 1..=3 {
                if relayer == sender {
                    continue;
                }
                for receiver in 1..=3 {
                    faults.push(OfflineFault::DelayBroadcast {
                        round,
                        sender,
                        relayer: Some(relayer),
                        receiver,
                        delay: (round as u64 + 2 * relayer as u64 + receiver as u64) % 4,
                    });
                }
            }
        }
        for from in 1..=3 {
            for to in 1..=3 {
                faults.push(OfflineFault::DelayPrivate {
                    round,
                    from,
                    to,
                    delay: (round as u64 + from as u64 + 2 * to as u64) % 4,
                });
            }
        }
    }

    let (x, mut nodes, result) = presign_case(&faults, |_| {});
    let digests = result.expect("all per-link delays are at most d");
    assert!(digests.windows(2).all(|pair| pair[0] == pair[1]));
    assert_live_record_signs(&mut nodes, &x, b"nonuniform scheduled delivery");

    // Non-vacuity: suppressing every relay must strand party 2 and expose the
    // value-versus-bottom disagreement instead of completing the arc.
    let mut no_relay = faults.clone();
    no_relay.push(OfflineFault::SuppressRelays {
        round: 1,
        sender: 1,
    });
    let (x, nodes, result) = presign_case(&no_relay, |_| {});
    match result {
        Err(RemediationError::Protocol(detail)) => {
            assert_eq!(detail, "honest broadcast outputs disagree")
        }
        other => panic!("expected relay-required disagreement, got {other:?}"),
    }
    assert!(nodes.iter().all(|node| !node.has_live(key_id(&x), 1)));

    // The same asymmetric schedule must not split an equivocating sender's slot
    // into a value at one honest receiver and bottom at another.
    let mut split_faults = faults;
    split_faults.push(OfflineFault::EquivocateBroadcast {
        round: 1,
        sender: 1,
        alternate: b"conflicting candidate".to_vec(),
    });
    let (x, nodes, result) = presign_case(&split_faults, |_| {});
    match result {
        Err(RemediationError::ProtocolAbort(abort)) => {
            assert_eq!(abort.blamed, vec![1]);
            assert_eq!(
                abort.detail,
                "two conflicting sender-signed broadcast candidates"
            );
        }
        other => panic!("expected attributed split equivocation, got {other:?}"),
    }
    assert!(nodes.iter().all(|node| !node.has_live(key_id(&x), 1)));
}

#[test]
fn candidate_selective_equivocation_exercises_3_of_5_relay_chains() {
    let alternate = b"selective candidate B".to_vec();
    let alternate_digest = Sha256::digest(&alternate).into();
    let mut faults = vec![OfflineFault::EquivocateBroadcast {
        round: 1,
        sender: 1,
        alternate: alternate.clone(),
    }];

    // The unnamed candidate A goes initially only to party 2 and is relayed by
    // party 2. Candidate B goes initially only to party 3 and is relayed by party
    // 3. T=3 then requires length-three chains (1→2→4→5 and 1→3→4→5), exercising
    // a relay of a relay inside the executing driver rather than only slot tests.
    for receiver in 2..=5 {
        faults.push(OfflineFault::DelayBroadcast {
            round: 1,
            sender: 1,
            relayer: None,
            receiver,
            delay: if receiver == 2 { 0 } else { 15 },
        });
        faults.push(OfflineFault::DelayBroadcastCandidate {
            round: 1,
            sender: 1,
            relayer: None,
            receiver,
            payload_digest: alternate_digest,
            delay: if receiver == 3 { 0 } else { 15 },
        });
        for relayer in [2, 3] {
            faults.push(OfflineFault::DelayBroadcast {
                round: 1,
                sender: 1,
                relayer: Some(relayer),
                receiver,
                delay: if relayer == 2 { 0 } else { 15 },
            });
            faults.push(OfflineFault::DelayBroadcastCandidate {
                round: 1,
                sender: 1,
                relayer: Some(relayer),
                receiver,
                payload_digest: alternate_digest,
                delay: if relayer == 3 { 0 } else { 15 },
            });
        }
    }

    // With relays suppressed, parties 2 and 3 retain different single values.
    // The driver must inspect those honest receivers and report disagreement;
    // aborting from the corrupt sender's own two-value slot would hide this.
    let mut no_relay = faults.clone();
    no_relay.push(OfflineFault::SuppressRelays {
        round: 1,
        sender: 1,
    });
    let (x, nodes, result) = presign_case_for(5, 3, 130, &no_relay, |_| {});
    match result {
        Err(RemediationError::Protocol(detail)) => {
            assert_eq!(detail, "honest broadcast outputs disagree")
        }
        other => panic!("expected selective-delivery disagreement, got {other:?}"),
    }
    assert!(nodes.iter().all(|node| !node.has_live(key_id(&x), 1)));

    let (x, nodes, result) = presign_case_for(5, 3, 130, &faults, |_| {});
    match result {
        Err(RemediationError::ProtocolAbort(abort)) => {
            assert_eq!(abort.blamed, vec![1]);
            assert_eq!(
                abort.detail,
                "two conflicting sender-signed broadcast candidates"
            );
        }
        other => panic!("expected 3-of-5 selective-equivocation abort, got {other:?}"),
    }
    assert!(nodes.iter().all(|node| !node.has_live(key_id(&x), 1)));
}

#[test]
fn deadline_delivery_mutations_are_non_vacuous() {
    let payload = b"deadline candidate".to_vec();
    let payload_digest = Sha256::digest(&payload).into();
    let broadcast_faults = |direct_delay: u64, relay_delay: u64| {
        vec![
            OfflineFault::MalformedBroadcast {
                round: 1,
                sender: 1,
                payload: payload.clone(),
            },
            OfflineFault::DelayBroadcastCandidate {
                round: 1,
                sender: 1,
                relayer: None,
                receiver: 2,
                payload_digest,
                delay: direct_delay,
            },
            OfflineFault::DelayBroadcastCandidate {
                round: 1,
                sender: 1,
                relayer: Some(3),
                receiver: 2,
                payload_digest,
                delay: relay_delay,
            },
        ]
    };

    // Round 1 has origin 100 and deadline 110. The direct initial chain arrives
    // too late at 110, but party 3's length-two relay arrives at 109 and is
    // accepted, so the signed malformed payload reaches the common public-
    // validity check and is attributed to its sender.
    let (x, nodes, result) = presign_case(&broadcast_faults(10, 6), |_| {});
    match result {
        Err(RemediationError::ProtocolAbort(abort)) => {
            assert_eq!(abort.blamed, vec![1]);
            assert_eq!(abort.detail, "sender-signed payload is non-canonical");
        }
        other => panic!("expected accepted-before-deadline control, got {other:?}"),
    }
    assert!(nodes.iter().all(|node| !node.has_live(key_id(&x), 1)));

    // The same two paths arrive exactly at 110. Both are rejected; ignoring the
    // candidate delay would incorrectly take the attributed-malformed branch.
    let (x, nodes, result) = presign_case(&broadcast_faults(10, 7), |_| {});
    assert!(matches!(result, Err(RemediationError::Protocol(_))));
    assert!(nodes.iter().all(|node| !node.has_live(key_id(&x), 1)));

    let private_faults = |delay: u64| {
        vec![
            OfflineFault::BadPrivateShare {
                round: 2,
                from: 1,
                to: 2,
            },
            OfflineFault::DelayPrivate {
                round: 2,
                from: 1,
                to: 2,
                delay,
            },
        ]
    };

    // Round 2's private deadline is 120. Arrival at 119 accepts the bad signed
    // share as evidence, while arrival at 120 leaves only the bad public defense.
    let (x, nodes, result) = presign_case(&private_faults(4), |_| {});
    match result {
        Err(RemediationError::ProtocolAbortWithEvidence { abort, .. }) => {
            assert_eq!(abort.blamed, vec![1]);
            assert_eq!(abort.detail, "authenticated private share is invalid");
        }
        other => panic!("expected accepted private-share evidence, got {other:?}"),
    }
    assert!(nodes.iter().all(|node| !node.has_live(key_id(&x), 1)));

    let (x, nodes, result) = presign_case(&private_faults(5), |_| {});
    match result {
        Err(RemediationError::ProtocolAbort(abort)) => {
            assert_eq!(abort.blamed, vec![1]);
            assert_eq!(abort.detail, "missing or invalid defense");
        }
        other => panic!("expected late-input defense failure, got {other:?}"),
    }
    assert!(nodes.iter().all(|node| !node.has_live(key_id(&x), 1)));
}

#[test]
fn presign_admission_mutations_never_create_provenance() {
    type Mutation = fn(&mut SessionConfig);
    let cases: Vec<(Mutation, RemediationError)> = vec![
        (
            |config| config.slot_count = PRESIGN_SLOT_COUNT - 1,
            RemediationError::Admission(
                "this driver requires the fixed one-record presign schedule",
            ),
        ),
        (
            |config| config.id_range = Some(IdRange { start: 1, count: 2 }),
            RemediationError::Admission(
                "this driver requires the fixed one-record presign schedule",
            ),
        ),
        (
            |config| config.x = Some([0; 33]),
            RemediationError::InvalidParams("presign keys do not match the configured key"),
        ),
        (
            |config| config.epoch = 1,
            RemediationError::Admission("non-current epoch"),
        ),
        (
            |config| config.start_time = 0,
            RemediationError::Admission("stale or near start_time"),
        ),
    ];
    for (mutate, expected) in cases {
        let (x, nodes, result) = presign_case(&[], mutate);
        assert_eq!(result, Err(expected));
        assert!(nodes.iter().all(|node| !node.has_live(key_id(&x), 1)));
    }
}

#[test]
fn certificate_rejects_below_quorum_duplicates_and_mixed_intents() {
    let mut fixture = Fixture::new(3, 2, 2, &[b"one", b"two"]);
    let ack0 = fixture.nodes[0]
        .receive_intent(&fixture.signed[0], 0)
        .unwrap();
    let ack1 = fixture.nodes[1]
        .receive_intent(&fixture.signed[0], 0)
        .unwrap();
    let below = Certificate {
        acks: vec![ack0.clone(), ack1.clone()],
    };
    assert!(fixture.nodes[0]
        .release(&fixture.intents[0], &below, 0, |_| true)
        .is_err());
    let byz = SignedAck::sign(&fixture.intents[0], 3, &fixture.transport_keys[2]);
    let duplicate = Certificate {
        acks: vec![ack0, ack1, byz.clone(), byz],
    };
    assert!(!duplicate.verify(
        &fixture.intents[0],
        &fixture.params,
        fixture.nodes[0].committee(),
        fixture.nodes[0].registry(),
    ));
    let wrong = SignedAck::sign(&fixture.intents[1], 3, &fixture.transport_keys[2]);
    assert!(wrong.verify(fixture.nodes[0].registry()));
    assert!(!wrong.matches(&fixture.intents[0]));
}

#[test]
fn wrong_field_signed_ack_does_not_poison_certificate_pool() {
    let mut fixture = Fixture::new(7, 4, 10, &[b"quorum liveness"]);
    let intent = fixture.intents[0].clone();
    let acks: Vec<_> = fixture.nodes[..6]
        .iter_mut()
        .map(|node| node.receive_intent(&fixture.signed[0], 0).unwrap())
        .collect();
    for ack in &acks {
        assert!(fixture.nodes[0].receive_ack(&intent, ack.clone()));
    }

    // A valid signature over a wrong id must not enter this intent's pool.
    let mut event = IntentAck::new(&intent, 7);
    event.id = 2;
    let malformed = SignedAck::sign_event(event, &fixture.transport_keys[6]);
    assert!(malformed.verify(fixture.nodes[0].registry()));
    assert!(!malformed.matches(&intent));
    assert!(!fixture.nodes[0].receive_ack(&intent, malformed.clone()));

    let certificate = fixture.nodes[0]
        .certificate_for(&intent)
        .expect("six honest acknowledgements exceed q=5");
    assert_eq!(certificate.acks.len(), 6);
    let mut poisoned = certificate.acks.clone();
    poisoned.push(malformed);
    assert!(!Certificate { acks: poisoned }.verify(
        &intent,
        &fixture.params,
        fixture.nodes[0].committee(),
        fixture.nodes[0].registry(),
    ));
}

#[test]
fn original_cross_message_attack_has_no_second_certificate() {
    for (n, t, seed) in [(3, 2, 3), (5, 3, 4), (7, 4, 5)] {
        let mut fixture = Fixture::new(n, t, seed, &[b"message A", b"message B"]);
        let ack_a = fixture.nodes[0]
            .receive_intent(&fixture.signed[0], 0)
            .unwrap();
        let ack_b = fixture.nodes[1]
            .receive_intent(&fixture.signed[1], 0)
            .unwrap();
        let mut cert_a = vec![ack_a];
        for i in n - (t - 1) + 1..=n {
            cert_a.push(SignedAck::sign(
                &fixture.intents[0],
                i,
                &fixture.transport_keys[i - 1],
            ));
        }
        for ack in &cert_a {
            fixture.nodes[0].receive_ack(&fixture.intents[0], ack.clone());
        }
        let mut cert_b = vec![ack_b.clone()];
        for i in n - (t - 1) + 1..=n {
            cert_b.push(SignedAck::sign(
                &fixture.intents[1],
                i,
                &fixture.transport_keys[i - 1],
            ));
        }
        for ack in &cert_b {
            fixture.nodes[1].receive_ack(&fixture.intents[1], ack.clone());
        }
        assert!(fixture.nodes[0]
            .certificate_for(&fixture.intents[0])
            .is_none());
        assert!(fixture.nodes[1]
            .certificate_for(&fixture.intents[1])
            .is_none());
        assert_eq!(ack_b.ack.intent_digest, fixture.intents[1].digest());
    }
}

#[test]
fn backup_before_id_cannot_double_acknowledge() {
    let mut fixture = Fixture::new(5, 3, 6, &[b"D", b"D prime"]);
    let d = fixture.intents[0].clone();
    let d_prime = fixture.intents[1].clone();
    let r_ack = fixture.nodes[0]
        .receive_intent(&fixture.signed[0], 0)
        .unwrap();
    let a_ack = fixture.nodes[2]
        .receive_intent(&fixture.signed[0], 0)
        .unwrap();
    let mut events_a = vec![r_ack, a_ack];
    for i in [4, 5] {
        events_a.push(SignedAck::sign(&d, i, &fixture.transport_keys[i - 1]));
    }
    for ack in &events_a {
        fixture.nodes[2].receive_ack(&d, ack.clone());
    }
    let cert = fixture.nodes[2].certificate_for(&d).unwrap();
    fixture.nodes[2].release(&d, &cert, 0, |_| true).unwrap();

    let restored = fixture.initial_snapshots[0].clone();
    let r = std::mem::replace(
        &mut fixture.nodes[0],
        Fixture::new(5, 3, 6, &[b"unused"]).nodes.remove(0),
    );
    fixture.nodes[0] = r.rollback(restored);
    assert!(fixture.nodes[0]
        .receive_intent(&fixture.signed[1], 1)
        .is_none());
    let b_ack = fixture.nodes[1]
        .receive_intent(&fixture.signed[1], 1)
        .unwrap();
    let mut events_b = vec![b_ack];
    for i in [4, 5] {
        events_b.push(SignedAck::sign(&d_prime, i, &fixture.transport_keys[i - 1]));
    }
    for ack in &events_b {
        fixture.nodes[1].receive_ack(&d_prime, ack.clone());
    }
    assert!(fixture.nodes[1].certificate_for(&d_prime).is_none());
    assert!(fixture.nodes[1].has_live(key_id(&fixture.x), 1));
    assert_eq!(
        fixture.nodes[1].acknowledged(key_id(&fixture.x), 1),
        Some(d_prime.digest())
    );
}

#[test]
fn only_coordinator_signature_can_burn_invalid_intent() {
    let mut fixture = Fixture::new(3, 2, 7, &[b"intent"]);
    let mut invalid = fixture.intents[0].clone();
    invalid.epoch = 1;
    let noncoordinator = SignedIntent::sign(invalid.clone(), &fixture.transport_keys[0]);
    assert!(fixture.nodes[0]
        .receive_intent(&noncoordinator, 0)
        .is_none());
    assert!(fixture.nodes[0].has_live(key_id(&fixture.x), 1));
    let coordinator = SignedIntent::sign(invalid, &fixture.transport_keys[1]);
    assert!(fixture.nodes[0].receive_intent(&coordinator, 0).is_none());
    assert!(!fixture.nodes[0].has_live(key_id(&fixture.x), 1));
}

#[test]
fn refresh_ttl_and_authorization_fail_closed() {
    let mut fixture = Fixture::new(3, 2, 8, &[b"authorized", b"after refresh"]);
    let certificate = fixture.collect_and_distribute(0).unwrap();
    assert!(matches!(
        fixture.nodes[0].release(&fixture.intents[0], &certificate, 0, |_| false),
        Err(RemediationError::Unauthorized)
    ));
    fixture.nodes[0].expire(9);
    assert!(fixture.nodes[0].has_live(key_id(&fixture.x), 1));
    fixture.nodes[0].expire(10);
    assert!(!fixture.nodes[0].has_live(key_id(&fixture.x), 1));

    let ack = fixture.nodes[1].acknowledged(key_id(&fixture.x), 1);
    assert_eq!(ack, Some(fixture.intents[0].digest()));
    fixture.nodes[1].refresh(1);
    assert!(!fixture.nodes[1].has_live(key_id(&fixture.x), 1));
    assert!(fixture.nodes[1]
        .receive_intent(&fixture.signed[1], 1)
        .is_none());
}

#[test]
fn wrong_share_is_rejected_against_own_public_context() {
    let mut fixture = Fixture::new(3, 2, 9, &[b"point checked"]);
    let certificate = fixture.collect_and_distribute(0).unwrap();
    let mut shares = Vec::new();
    for node in &mut fixture.nodes[..2] {
        shares.push(
            node.release(&fixture.intents[0], &certificate, 0, |_| true)
                .unwrap(),
        );
    }
    shares[1].share.s += k256::Scalar::ONE;
    shares[1] = CertifiedShare::sign(
        &fixture.intents[0],
        shares[1].share.clone(),
        &fixture.transport_keys[1],
    );
    assert_eq!(
        fixture.nodes[0].verify_and_combine(&fixture.intents[0], &certificate, &shares),
        Err(RemediationError::InvalidShare(2))
    );
}

#[test]
fn forged_share_is_dropped_and_combine_requires_certificate() {
    let mut fixture = Fixture::new(3, 2, 11, &[b"authenticated shares"]);
    let certificate = fixture.collect_and_distribute(0).unwrap();
    let mut shares = Vec::new();
    for node in &mut fixture.nodes[..2] {
        shares.push(
            node.release(&fixture.intents[0], &certificate, 0, |_| true)
                .unwrap(),
        );
    }
    assert_eq!(
        fixture.nodes[0].verify_and_combine(
            &fixture.intents[0],
            &Certificate { acks: Vec::new() },
            &shares,
        ),
        Err(RemediationError::InvalidCertificate)
    );

    let mut forged = shares[0].clone();
    forged.share.from = 2;
    forged.share.s += k256::Scalar::ONE;
    assert!(!forged.verify(&fixture.intents[0], fixture.nodes[0].registry()));
    let mut delivered = vec![forged];
    delivered.extend(shares);
    fixture.nodes[0]
        .verify_and_combine(&fixture.intents[0], &certificate, &delivered)
        .unwrap();
}

#[test]
fn admission_rejects_range_overflow_excess_and_foreign_committee() {
    let mut fixture = Fixture::new(3, 2, 12, &[b"admission"]);
    let params = fixture.params;
    let root = compute_committee_root(&params.parties(), fixture.nodes[0].registry()).unwrap();
    let mut config = SessionConfig::presign(
        &params,
        key_id(&fixture.x),
        0,
        IdRange {
            start: u64::MAX,
            count: 2,
        },
        root,
        4,
        100,
        2,
        3,
        5,
    );
    assert!(matches!(
        fixture.nodes[0].admit_session(config.clone(), 0),
        Err(RemediationError::Admission("id range overflow"))
    ));

    config.id_range = Some(IdRange {
        start: 10,
        count: u64::MAX,
    });
    assert!(matches!(
        fixture.nodes[0].admit_session(config.clone(), 0),
        Err(RemediationError::Admission(
            "id range exceeds admission cap"
        ))
    ));

    config.id_range = Some(IdRange::exact(10));
    config.committee_root = [0xff; 32];
    assert!(matches!(
        fixture.nodes[0].admit_session(config, 0),
        Err(RemediationError::Admission("foreign committee root"))
    ));
}

fn ds_chain(slot: SlotId, payload: &[u8], signers: &[PartyId], keys: &[SigningKey]) -> Chain {
    let mut chain = Chain::initial(slot, payload.to_vec(), &keys[signers[0] - 1]).unwrap();
    for signer in &signers[1..] {
        chain = chain
            .extend(*signer, &keys[*signer - 1], signers.len())
            .unwrap();
    }
    chain
}

fn ds_slot(
    sid: u8,
    sender: PartyId,
    self_id: PartyId,
    n: usize,
    t: usize,
    origin: u64,
    w: u64,
) -> (DolevStrongSlot, BTreeMap<PartyId, VerifyingKey>) {
    let (_, registry) = registry_for(n, 44);
    let slot = SlotId {
        sid: [sid; 32],
        phase: Phase::KeyGen,
        protocol_round: 1,
        slot_id: 0,
        designated_sender: sender,
    };
    (
        DolevStrongSlot::new(slot, self_id, (1..=n).collect(), t, origin, w).unwrap(),
        registry,
    )
}

#[test]
fn cross_slot_chain_replay_is_rejected() {
    let (keys, _) = registry_for(5, 44);
    let target = SlotId {
        sid: [1; 32],
        phase: Phase::KeyGen,
        protocol_round: 2,
        slot_id: 5,
        designated_sender: 1,
    };
    let foreign = SlotId {
        sid: [9; 32],
        phase: Phase::KeyGen,
        protocol_round: 7,
        slot_id: 5,
        designated_sender: 3,
    };
    let replay = Chain::initial(foreign, b"replayed".to_vec(), &keys[2]).unwrap();
    let (_, registry) = registry_for(5, 44);
    let mut slot = DolevStrongSlot::new(target.clone(), 2, (1..=5).collect(), 3, 100, 5).unwrap();
    assert!(matches!(
        slot.receive(100, replay, &registry, &keys[1]),
        Err(RemediationError::InvalidChain)
    ));
    assert_eq!(slot.retained_count(), 0);

    let valid = Chain::initial(target, b"current slot".to_vec(), &keys[0]).unwrap();
    assert!(matches!(
        slot.send(100, valid.clone(), &registry),
        Err(RemediationError::InvalidChain)
    ));
    assert_eq!(
        slot.receive(100, valid, &registry, &keys[1]).unwrap().len(),
        1
    );
    assert_eq!(
        slot.decide(115, &keys[1])
            .unwrap()
            .map(|(outcome, _)| outcome),
        Some(BroadcastOutcome::Value(b"current slot".to_vec()))
    );
}

#[test]
fn early_buffer_opens_before_duplicate_check_and_before_decision() {
    let (keys, _) = registry_for(5, 44);
    let id = SlotId {
        sid: [82; 32],
        phase: Phase::KeyGen,
        protocol_round: 1,
        slot_id: 0,
        designated_sender: 1,
    };
    let initial = Chain::initial(id.clone(), b"early".to_vec(), &keys[0]).unwrap();
    let (mut slot, registry) = ds_slot(82, 1, 3, 5, 3, 100, 5);
    slot.receive(99, initial.clone(), &registry, &keys[2])
        .unwrap();

    let relayed_by_2 = initial.extend(2, &keys[1], 3).unwrap();
    let relays = slot
        .receive(100, relayed_by_2, &registry, &keys[2])
        .unwrap();
    assert_eq!(relays.len(), 1);
    assert_eq!(relays[0].signers, vec![1, 3]);
    assert_eq!(slot.retained_count(), 1);
    assert_eq!(
        slot.decide(115, &keys[2])
            .unwrap()
            .map(|(outcome, _)| outcome),
        Some(BroadcastOutcome::Value(b"early".to_vec()))
    );

    let (mut direct, _) = ds_slot(82, 1, 4, 5, 3, 100, 5);
    direct.receive(99, initial, &registry, &keys[3]).unwrap();
    let (outcome, late_relays) = direct.decide(115, &keys[3]).unwrap().unwrap();
    assert_eq!(outcome, BroadcastOutcome::Value(b"early".to_vec()));
    assert_eq!(late_relays.len(), 1);
    assert_eq!(late_relays[0].signers, vec![1, 4]);
}

fn assert_t1_boundary(t: usize) {
    let n = 2 * t - 1;
    let sigma = 2;
    let d = 3;
    let w = sigma + d;
    let (keys, _) = registry_for(n, 44);
    let slot = SlotId {
        sid: [77; 32],
        phase: Phase::KeyGen,
        protocol_round: 1,
        slot_id: 0,
        designated_sender: 1,
    };
    let chain = Chain::initial(slot.clone(), b"boundary".to_vec(), &keys[0]).unwrap();
    let (mut p, registry) = ds_slot(77, 1, 2, n, t, 100 + sigma, w);
    let (mut q, _) = ds_slot(77, 1, 3, n, t, 100, w);
    let relay = p
        .receive(100 + sigma + w - 1, chain, &registry, &keys[1])
        .unwrap();
    assert_eq!(relay.len(), 1);
    assert_eq!(relay[0].signers.len(), 2);
    q.receive(
        100 + sigma + w - 1 + d,
        relay[0].clone(),
        &registry,
        &keys[2],
    )
    .unwrap();
    assert_eq!(
        p.decide(100 + sigma + t as u64 * w, &keys[1])
            .unwrap()
            .map(|(outcome, _)| outcome),
        Some(BroadcastOutcome::Value(b"boundary".to_vec()))
    );
    assert_eq!(
        q.decide(100 + t as u64 * w, &keys[2])
            .unwrap()
            .map(|(outcome, _)| outcome),
        Some(BroadcastOutcome::Value(b"boundary".to_vec()))
    );
}

#[test]
fn t1_boundary_holds_at_t3_and_t4() {
    assert_t1_boundary(3);
    assert_t1_boundary(4);
}

#[test]
fn t1_mutation_with_short_window_splits() {
    let t = 3;
    let n = 5;
    let w = 4; // mutation: W < σ+d
    let (keys, _) = registry_for(n, 44);
    let slot = SlotId {
        sid: [78; 32],
        phase: Phase::KeyGen,
        protocol_round: 1,
        slot_id: 0,
        designated_sender: 1,
    };
    let chain = Chain::initial(slot, b"mutation".to_vec(), &keys[0]).unwrap();
    let (mut p, registry) = ds_slot(78, 1, 2, n, t, 102, w);
    let (mut q, _) = ds_slot(78, 1, 3, n, t, 100, w);
    let relay = p
        .receive(105, chain, &registry, &keys[1])
        .unwrap()
        .remove(0);
    assert!(q.receive(108, relay, &registry, &keys[2]).is_err());
    assert_eq!(
        p.decide(114, &keys[1]).unwrap().map(|(outcome, _)| outcome),
        Some(BroadcastOutcome::Value(b"mutation".to_vec()))
    );
    assert_eq!(
        q.decide(112, &keys[2]).unwrap().map(|(outcome, _)| outcome),
        Some(BroadcastOutcome::Bottom)
    );
}

#[test]
fn silent_sender_full_length_and_candidate_cap() {
    let t = 3;
    let n = 5;
    let (keys, _) = registry_for(n, 44);
    let (mut silent, registry) = ds_slot(79, 1, 2, n, t, 100, 5);
    assert!(silent.decide(114, &keys[1]).unwrap().is_none());
    assert_eq!(
        silent
            .decide(115, &keys[1])
            .unwrap()
            .map(|(outcome, _)| outcome),
        Some(BroadcastOutcome::Bottom)
    );

    let slot = SlotId {
        sid: [80; 32],
        phase: Phase::KeyGen,
        protocol_round: 1,
        slot_id: 0,
        designated_sender: 1,
    };
    let full = ds_chain(slot.clone(), b"full", &[1, 2, 3], &keys);
    let (mut early, _) = ds_slot(80, 1, 4, n, t, 100, 5);
    early.receive(99, full, &registry, &keys[3]).unwrap();
    assert!(early.poll(99, &keys[3]).unwrap().is_empty());
    assert_eq!(early.retained_count(), 0);
    assert!(early.poll(100, &keys[3]).unwrap().is_empty());
    assert_eq!(early.retained_count(), 1);

    let (mut flood, _) = ds_slot(81, 1, 2, n, t, 100, 5);
    for value in [b"a".as_slice(), b"b", b"c"] {
        let chain = Chain::initial(
            SlotId {
                sid: [81; 32],
                phase: Phase::KeyGen,
                protocol_round: 1,
                slot_id: 0,
                designated_sender: 1,
            },
            value.to_vec(),
            &keys[0],
        )
        .unwrap();
        flood.receive(100, chain, &registry, &keys[1]).unwrap();
    }
    assert_eq!(flood.retained_count(), 2);
    assert_eq!(
        flood
            .decide(115, &keys[1])
            .unwrap()
            .map(|(outcome, _)| outcome),
        Some(BroadcastOutcome::Bottom)
    );
}

#[test]
fn private_deadline_complaint_and_fixed_empty_rounds() {
    let params = Params::new(3, 2).unwrap();
    let (keys, registry) = registry_for(3, 90);
    let x = [7; 33];
    let root = compute_committee_root(&params.parties(), &registry).unwrap();
    let config = SessionConfig::presign(&params, x, 0, IdRange::exact(4), root, 4, 100, 2, 3, 5);
    let mut slot = PrivateSlot::new(&config, Phase::Presign, 1, 1, 2).unwrap();
    let early = PrivateMessage::sign(
        config.sid(),
        Phase::Presign,
        1,
        1,
        2,
        b"share".to_vec(),
        &keys[0],
    );
    assert!(slot.receive(90, &early, &registry[&1]));
    assert_eq!(slot.outcome(0), PrivateOutcome::Accepted(b"share".to_vec()));

    let mut missing = PrivateSlot::new(&config, Phase::Presign, 1, 1, 2).unwrap();
    assert_eq!(missing.outcome(104), PrivateOutcome::Pending);
    assert_eq!(missing.outcome(105), PrivateOutcome::Missing);
    assert!(missing.complaint_required(105));
    let late = PrivateMessage::sign(
        config.sid(),
        Phase::Presign,
        1,
        1,
        2,
        b"late".to_vec(),
        &keys[0],
    );
    assert!(!missing.receive(105, &late, &registry[&1]));

    let schedule = VssSchedule { commit_round: 1 };
    assert_eq!(schedule.reveal_round(), 2);
    assert_eq!(schedule.complaint_round(), 3);
    assert_eq!(schedule.defense_round(), 4);
    assert!(!NO_COMPLAINT.is_empty());
    assert!(!NO_DEFENSE.is_empty());
    assert_eq!(config.next_origin_after_decision(1), Some(100 + 2 * 5 + 5));
    assert_ne!(
        config.sid(),
        SessionConfig {
            start_time: 101,
            ..config
        }
        .sid()
    );
}
