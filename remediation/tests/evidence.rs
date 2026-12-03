//! H-4 positive, forgery, binding-mutation, and decoder tests.

use k256::ecdsa::{SigningKey, VerifyingKey};
use k256::Scalar;
use ohm_ecdsa::dkg::{DkgBcast2, DkgInstance, DkgP2P};
use ohm_ecdsa::transport::{DkgMessage, Envelope, SignedEnvelope};
use ohm_ecdsa::{tags, Params, PartyId, Phase};
use ohm_ecdsa_remediation::evidence::DealtShareBlameToken;
use rand::rngs::StdRng;
use rand::SeedableRng;

const SID: &[u8] = b"OHM-ECDSA/H-4/token-test";
const ROUND: u8 = 2;

fn transport_key(party: PartyId) -> SigningKey {
    let mut bytes = [0u8; 32];
    bytes[0] = 94;
    bytes[1] = party as u8;
    bytes[31] = 1;
    SigningKey::from_bytes((&bytes).into()).unwrap()
}

struct Fixture {
    keys: Vec<SigningKey>,
    registry: Vec<(PartyId, VerifyingKey)>,
    reveal: DkgBcast2,
    correct_share: DkgP2P,
}

impl Fixture {
    fn new() -> Self {
        let params = Params::new(3, 2).unwrap();
        let keys: Vec<_> = (1..=3).map(transport_key).collect();
        let registry = keys
            .iter()
            .enumerate()
            .map(|(i, key)| (i + 1, *key.verifying_key()))
            .collect();
        let mut rng = StdRng::seed_from_u64(9401);
        let (instance, _) = DkgInstance::start(params, SID, tags::DKG_COMMIT, 1, &mut rng);
        let (reveal, mut shares) = instance.reveal();
        let correct_share = shares.remove(1);
        Self {
            keys,
            registry,
            reveal,
            correct_share,
        }
    }

    fn reveal_envelope(
        &self,
        sid: &[u8],
        phase: Phase,
        round: u8,
        dealer: PartyId,
        reveal: DkgBcast2,
        broadcast: bool,
    ) -> SignedEnvelope<DkgMessage> {
        let envelope = if broadcast {
            Envelope::broadcast(sid, phase, round, dealer, DkgMessage::Reveal(reveal))
        } else {
            Envelope::p2p(sid, phase, round, dealer, 2, DkgMessage::Reveal(reveal))
        };
        SignedEnvelope::sign(envelope, &self.keys[dealer - 1])
    }

    fn share_envelope(
        &self,
        sid: &[u8],
        phase: Phase,
        round: u8,
        dealer: PartyId,
        share: DkgP2P,
        addressed: bool,
    ) -> SignedEnvelope<DkgMessage> {
        let envelope = if addressed {
            Envelope::p2p(
                sid,
                phase,
                round,
                dealer,
                share.to,
                DkgMessage::Share(share),
            )
        } else {
            Envelope::broadcast(sid, phase, round, dealer, DkgMessage::Share(share))
        };
        SignedEnvelope::sign(envelope, &self.keys[dealer - 1])
    }

    fn token_with(
        &self,
        reveal: SignedEnvelope<DkgMessage>,
        share: SignedEnvelope<DkgMessage>,
    ) -> DealtShareBlameToken {
        DealtShareBlameToken::new(Phase::KeyGen, reveal, share)
    }

    fn token(&self, share: DkgP2P) -> DealtShareBlameToken {
        self.token_with(
            self.reveal_envelope(SID, Phase::KeyGen, ROUND, 1, self.reveal.clone(), true),
            self.share_envelope(SID, Phase::KeyGen, ROUND, 1, share, true),
        )
    }

    fn bad_token(&self) -> DealtShareBlameToken {
        let mut share = self.correct_share.clone();
        share.share += Scalar::ONE;
        self.token(share)
    }

    fn assert_rejected(&self, label: &str, token: &DealtShareBlameToken) {
        assert!(!token.verify(&self.registry), "accepted mutation: {label}");
        assert!(
            !DealtShareBlameToken::audit(&token.to_bytes(), &self.registry),
            "audited mutation as valid: {label}"
        );
    }
}

#[test]
fn genuine_bad_share_has_offline_verifiable_evidence() {
    let fixture = Fixture::new();
    let token = fixture.bad_token();
    assert_eq!(token.dealer(), 1);
    assert!(token.verify(&fixture.registry));

    let bytes = token.to_bytes();
    let decoded = DealtShareBlameToken::from_bytes(&bytes).expect("canonical token decodes");
    assert!(decoded.verify(&fixture.registry));
    assert_eq!(decoded.to_bytes(), bytes);
    assert!(DealtShareBlameToken::audit(&bytes, &fixture.registry));

    let mut wrong_registry = fixture.registry.clone();
    wrong_registry[0].1 = *fixture.keys[1].verifying_key();
    assert!(!token.verify(&wrong_registry));
    assert!(!token.verify(&[]));
    let mut duplicate_registry = fixture.registry.clone();
    duplicate_registry.push(duplicate_registry[0]);
    assert!(!token.verify(&duplicate_registry));
}

#[test]
fn original_detached_commitment_forgery_is_rejected() {
    let fixture = Fixture::new();

    // Exact H-4 starting point: an honest dealer's correct signed share. With
    // its actual signed reveal, the required failing-share check is false.
    fixture.assert_rejected(
        "correct signed share",
        &fixture.token(fixture.correct_share.clone()),
    );

    // Replacing the commitment without a fresh dealer signature is the old
    // detached-commitment forgery. The reveal authentication now rejects it.
    let mut forged = fixture.bad_token();
    forged.share = fixture.share_envelope(
        SID,
        Phase::KeyGen,
        ROUND,
        1,
        fixture.correct_share.clone(),
        true,
    );
    let DkgMessage::Reveal(reveal) = &mut forged.reveal.envelope.payload else {
        unreachable!()
    };
    reveal.com = reveal.com.add_const(&Scalar::ONE);
    fixture.assert_rejected("tampered detached commitment", &forged);

    // A genuine reveal from another session cannot authenticate the vector for
    // this share, even though both signatures are valid under the dealer's key.
    let mut rng = StdRng::seed_from_u64(9402);
    let params = Params::new(3, 2).unwrap();
    let (other, _) = DkgInstance::start(params, b"other-session", tags::DKG_COMMIT, 1, &mut rng);
    let (other_reveal, _) = other.reveal();
    let foreign = fixture.reveal_envelope(
        b"other-session",
        Phase::KeyGen,
        ROUND,
        1,
        other_reveal,
        true,
    );
    let cross_session = fixture.token_with(
        foreign,
        fixture.share_envelope(
            SID,
            Phase::KeyGen,
            ROUND,
            1,
            fixture.correct_share.clone(),
            true,
        ),
    );
    fixture.assert_rejected("foreign signed reveal", &cross_session);
}

#[test]
fn signed_session_phase_round_and_sender_mutations_are_rejected() {
    let fixture = Fixture::new();
    let bad_share = || {
        let mut share = fixture.correct_share.clone();
        share.share += Scalar::ONE;
        share
    };
    let reveal = |sid: &[u8], phase, round| {
        fixture.reveal_envelope(sid, phase, round, 1, fixture.reveal.clone(), true)
    };
    let share =
        |sid: &[u8], phase, round| fixture.share_envelope(sid, phase, round, 1, bad_share(), true);

    // Every input below is correctly signed by its claimed sender. Rejection
    // therefore exercises the binding rule, not merely signature verification.
    fixture.assert_rejected(
        "share sid",
        &fixture.token_with(
            reveal(SID, Phase::KeyGen, ROUND),
            share(b"other", Phase::KeyGen, ROUND),
        ),
    );
    fixture.assert_rejected(
        "reveal sid",
        &fixture.token_with(
            reveal(b"other", Phase::KeyGen, ROUND),
            share(SID, Phase::KeyGen, ROUND),
        ),
    );
    fixture.assert_rejected(
        "share phase",
        &fixture.token_with(
            reveal(SID, Phase::KeyGen, ROUND),
            share(SID, Phase::Triples, ROUND),
        ),
    );
    fixture.assert_rejected(
        "reveal phase",
        &fixture.token_with(
            reveal(SID, Phase::Triples, ROUND),
            share(SID, Phase::KeyGen, ROUND),
        ),
    );
    fixture.assert_rejected(
        "share round",
        &fixture.token_with(
            reveal(SID, Phase::KeyGen, ROUND),
            share(SID, Phase::KeyGen, ROUND + 1),
        ),
    );
    fixture.assert_rejected(
        "reveal round",
        &fixture.token_with(
            reveal(SID, Phase::KeyGen, ROUND + 1),
            share(SID, Phase::KeyGen, ROUND),
        ),
    );

    let other_reveal = fixture.reveal_envelope(
        SID,
        Phase::KeyGen,
        ROUND,
        2,
        DkgBcast2 {
            from: 2,
            com: fixture.reveal.com.clone(),
        },
        true,
    );
    fixture.assert_rejected(
        "different reveal dealer",
        &fixture.token_with(other_reveal, share(SID, Phase::KeyGen, ROUND)),
    );

    let other_share = fixture.share_envelope(
        SID,
        Phase::KeyGen,
        ROUND,
        2,
        DkgP2P {
            from: 2,
            to: 2,
            share: bad_share().share,
        },
        true,
    );
    fixture.assert_rejected(
        "different share dealer",
        &fixture.token_with(reveal(SID, Phase::KeyGen, ROUND), other_share),
    );

    let mut token_label_mismatch = fixture.bad_token();
    token_label_mismatch.phase = Phase::Triples;
    fixture.assert_rejected("token phase label", &token_label_mismatch);
}

#[test]
fn signed_envelope_shape_and_payload_binding_mutations_are_rejected() {
    let fixture = Fixture::new();
    let reveal =
        || fixture.reveal_envelope(SID, Phase::KeyGen, ROUND, 1, fixture.reveal.clone(), true);
    let mut bad_share = fixture.correct_share.clone();
    bad_share.share += Scalar::ONE;
    let share = || fixture.share_envelope(SID, Phase::KeyGen, ROUND, 1, bad_share.clone(), true);

    let p2p_reveal =
        fixture.reveal_envelope(SID, Phase::KeyGen, ROUND, 1, fixture.reveal.clone(), false);
    fixture.assert_rejected(
        "point-to-point reveal",
        &fixture.token_with(p2p_reveal, share()),
    );
    let broadcast_share =
        fixture.share_envelope(SID, Phase::KeyGen, ROUND, 1, bad_share.clone(), false);
    fixture.assert_rejected(
        "broadcast share",
        &fixture.token_with(reveal(), broadcast_share),
    );

    let wrong_payload_sender = fixture.share_envelope(
        SID,
        Phase::KeyGen,
        ROUND,
        1,
        DkgP2P {
            from: 2,
            ..bad_share.clone()
        },
        true,
    );
    fixture.assert_rejected(
        "share payload sender",
        &fixture.token_with(reveal(), wrong_payload_sender),
    );

    let wrong_reveal_sender = fixture.reveal_envelope(
        SID,
        Phase::KeyGen,
        ROUND,
        1,
        DkgBcast2 {
            from: 2,
            com: fixture.reveal.com.clone(),
        },
        true,
    );
    fixture.assert_rejected(
        "reveal payload sender",
        &fixture.token_with(wrong_reveal_sender, share()),
    );

    let addressee_mismatch = SignedEnvelope::sign(
        Envelope::p2p(
            SID,
            Phase::KeyGen,
            ROUND,
            1,
            3,
            DkgMessage::Share(DkgP2P {
                to: 2,
                ..bad_share.clone()
            }),
        ),
        &fixture.keys[0],
    );
    fixture.assert_rejected(
        "share addressee mismatch",
        &fixture.token_with(reveal(), addressee_mismatch),
    );

    let unknown_receiver = fixture.share_envelope(
        SID,
        Phase::KeyGen,
        ROUND,
        1,
        DkgP2P {
            to: 4,
            ..bad_share.clone()
        },
        true,
    );
    fixture.assert_rejected(
        "unregistered receiver",
        &fixture.token_with(reveal(), unknown_receiver),
    );

    let wrong_reveal_variant = SignedEnvelope::sign(
        Envelope::broadcast(
            SID,
            Phase::KeyGen,
            ROUND,
            1,
            DkgMessage::Share(bad_share.clone()),
        ),
        &fixture.keys[0],
    );
    fixture.assert_rejected(
        "share in reveal position",
        &fixture.token_with(wrong_reveal_variant, share()),
    );
    let wrong_share_variant = SignedEnvelope::sign(
        Envelope::p2p(
            SID,
            Phase::KeyGen,
            ROUND,
            1,
            2,
            DkgMessage::Reveal(fixture.reveal.clone()),
        ),
        &fixture.keys[0],
    );
    fixture.assert_rejected(
        "reveal in share position",
        &fixture.token_with(reveal(), wrong_share_variant),
    );
}

#[test]
fn token_decoder_rejects_truncation_bad_phase_and_trailing_bytes() {
    let fixture = Fixture::new();
    let bytes = fixture.bad_token().to_bytes();
    for end in 0..bytes.len() {
        assert!(
            DealtShareBlameToken::from_bytes(&bytes[..end]).is_none(),
            "truncation at {end} decoded"
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(DealtShareBlameToken::from_bytes(&trailing).is_none());

    let phase_offset = b"OHM-ECDSA/blame-token/v1".len();
    for bad_phase in [0, 6, u8::MAX] {
        let mut malformed = bytes.clone();
        malformed[phase_offset] = bad_phase;
        assert!(DealtShareBlameToken::from_bytes(&malformed).is_none());
    }
    assert!(DealtShareBlameToken::from_bytes(&bytes).is_some());
}
