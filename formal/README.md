# OHM-ECDSA formal core (Lean 4)

> **Protocol status: UNSOUND.** These theorems check honest-case algebra and
> abstract transitions under explicit hypotheses. They do not establish
> adversarial C1, privacy, unforgeability, framing-freeness, or safe deployment.
> Read [`../docs/SECURITY.md`](../docs/SECURITY.md) and finding M-9 in the
> external review before interpreting the results.

This is a separate **Lean 4 + Mathlib** Lake package, not a member of the
Rust Cargo workspace. It machine-checks the mathematical model described below.
A separate hax/Aeneas track now connects selected **pure Rust protocol kernels**
to this model, but does not prove whole-session Rust implementation equivalence.

See [`formal/PROOF.md`](./PROOF.md) for the theorem-by-theorem explanation and
assurance boundaries, or read the [typeset PDF](./PROOF.pdf). The hax/Aeneas
extraction packages, direct cross-package
bridge, and explicit trusted boundary are documented in
[`formal/RUST_REFINEMENT.md`](./RUST_REFINEMENT.md) and
[`proofs/README.md`](../proofs/README.md). For the complete reviewer reading
order, see [`docs/README.md`](../docs/README.md).

The toolchain is pinned to Lean **4.36.0** and Mathlib **v4.36.0**;
`lake-manifest.json` pins the complete dependency graph.

## Build and audit

With `elan`, `lean`, and `lake` on `PATH`:

```bash
cd formal
lake exe cache get   # download Mathlib's prebuilt artifacts
lake build
lake env lean Audit.lean
```

`Audit.lean` prints the axioms used by every exported theorem. The expected
output contains only Lean's standard logical axioms (`propext`,
`Classical.choice`, and `Quot.sound` as needed). No `sorry`, new `axiom`, or
additional assumption is used by the proof modules.

For a project-local toolchain instead of a global `elan` installation:

```bash
cd formal
curl -sSf https://elan.lean-lang.org/elan-init.sh | \
  ELAN_HOME="$PWD/.elan" sh -s -- -y --no-modify-path --default-toolchain stable
export ELAN_HOME="$PWD/.elan"
.elan/bin/lake exe cache get
.elan/bin/lake build
.elan/bin/lake env lean Audit.lean
```

`.elan/` and `.lake/` are gitignored; source files, `lean-toolchain`, and the
Lake manifests are committed.

## Checked results

- `OhmEcdsa/Shamir.lean` (SPEC §4.1)
  - `reconstruct_eq_eval`: Lagrange interpolation over distinct nodes
    reconstructs a low-degree polynomial at an arbitrary point, including the
    secret point zero and packed slot points.
  - `eq_of_degree_lt_of_eval_eq_on`: two low-degree polynomials agreeing on
    the same distinct nodes are identical.
  - `eval_basis_eq_lagrangeCoefficient` / `reconstruct_eq_explicit_sum`: the
    nested-product coefficient and reconstruction formulas implemented in Rust
    are identified with Mathlib's Lagrange basis and interpolation.
- `OhmEcdsa/Feldman.lean` (SPEC §4.2)
  - `evalCommitment_eq_eval_smul`: `Σ_e x^e • (a_e • g) = p(x) • g`.
  - `accepts_eval`: the correct scalar share passes point-equality
    verification.
  - `accepts_iff`: under the explicit prime-order-group abstraction
    (`NoZeroSMulDivisors` and a nonzero generator), exactly the correct scalar
    share is accepted.
  - `evalCommitment_add`: commitment evaluation is additive.
- `OhmEcdsa/Pedersen.lean` (C-3/H-3 candidate; see
  [`../docs/remediation/C3-H3.md`](../docs/remediation/C3-H3.md))
  - `pedersenEvalCommitment_eq_eval` / `pedersen_accepts_eval`: commitment and
    correct pair-share equations for value/blinding polynomials.
  - `pedersenEvalCommitment_add`, `_smul`, `_add_const`, and `_combined`:
    linear operations and the combined polynomial `ω + ζω′` used by the proposed
    simulator.
  - `sigmaExtract_accepted` / `sigmaPairExtract_accepted`: generic algebraic
    extraction from two accepting transcripts with distinct challenges.
  - `openPower_complete` / `openPower_extract` and `pedersenProduct_complete` /
    `pedersenProduct_extract`: completeness and algebraic extraction equations
    for the proposed power-opening and product proofs.
  - `pedersen_product_relation` / `pedersen_sign_pair_relation`: the exact
    product-witness and online value/blind-pair linear identities.
  These are not proofs of computational binding, Fiat–Shamir soundness, zero
  knowledge, auxiliary-view privacy, or unforgeability.
- `OhmEcdsa/Secp256k1Primality.lean` and `OhmEcdsa/Secp256k1.lean`
  - `secp256k1Order_prime`: primality of the secp256k1 subgroup order via a
    Lucas certificate, with all numeric residue checks kernel-decided, making
    `Secp256k1Scalar := ZMod secp256k1Order` a field.
  - `secp256k1_accepts_iff`: the Feldman consistency theorem specialized to
    secp256k1 scalars and an exponent-form representative of its prime-order
    cyclic group. This models group algebra, not curve coordinates or DLP.
- `OhmEcdsa/Robustness.lean` (SPEC §10.4, the algebraic part of C6)
  - `honest_majority_survivors`: `n ≥ 2T−1` and at most `T−1` expelled parties
    leave at least `T` survivors.
  - `robust_reconstruct`: interpolation over those surviving distinct party
    points still reconstructs the polynomial at every point.
- `OhmEcdsa/Shamir.lean` also proves the explicit Lagrange-coefficient formula,
  congruence of reconstruction under equal share values, and linearity under
  addition and scalar multiplication.
- `OhmEcdsa/Open.lean` (SPEC §4.6, §10.4, C3/C6 composition)
  - `mem_acceptedSenders_iff` / `accepted_share_eq`: accepted senders supply
    exactly the scalar evaluations fixed by the public commitment.
  - `mem_rejectedSenders_of_ne`: every wrong scalar from a committee member is
    rejected.
  - `sdiff_rejectedSenders`: removing rejected senders leaves exactly the
    accepted set.
  - `robust_open_correct`: the accepted honest-majority quorum reconstructs the
    committed value at an arbitrary point after filtering every bad share.
- `OhmEcdsa/Triples.lean` (SPEC §7.2)
  - `product_degree_lt_card`: two degree-`(T−1)` input sharings have a product
    of degree at most `2T−2`, hence below the committee size when
    `n ≥ 2T−1`, including the zero-polynomial cases.
  - `degreeReduction_eval` / `degreeReduction_degree_lt`: each output share is
    the Lagrange-weighted sum of its received re-shares, and the combined
    polynomial retains degree below `T`.
  - `degreeReduction_eval_zero` / `triple_factory_correct`: the per-dealer
    product bindings make the combined re-sharing a fresh low-degree sharing of
    `α·β`.
- `OhmEcdsa/Refresh.lean` (SPEC §13.4)
  - `refreshPolynomial_eval` / `refreshPolynomial_degree_lt`: refresh computes
    `xⱼ′ = xⱼ + Σᵢ zᵢ(j)` while preserving the degree bound.
  - `refresh_preserves_secret` / `refresh_preserves_commitment`: zero-constant
    deals preserve both `x` and the public commitment `X`.
  - `reshare_correct` / `reshare_preserves_commitment`: old-share-bound deals
    produce a new-committee sharing of the same `x` with the requested degree.
- `OhmEcdsa/Sign.lean` (SPEC §9, invariant I4)
  - `reconstruct_signShares`: interpolating `s_j = m·u_j + r·z_j` yields
    `s = k⁻¹·(m + r·x)` from low-degree sharings of `k⁻¹` and `k⁻¹x`.
  - `ecdsa_verification_scalar` / `ecdsa_verification_point`: the standard
    verification equation reconstructs the nonce scalar/point for nonzero
    nonce and signature scalar.
  - `signShare_smul`: the local share formula corresponds to the public
    linear combination of the `u` and `z` commitment points.
  - `accepts_signShare` / `accepts_signShare_iff`: correct signature shares
    pass against `A[s] = m·A[u] + r·A[z]`, and only the correct scalar share
    passes under the prime-order-group abstraction.
- `OhmEcdsa/Presign.lean` (SPEC §8, C1 invariants I1–I4)
  - `BeaverOpening.result_eq`: the verified Beaver-opening formula yields
    `v = a·u` and, with the second triple, `z = u·x`.
  - `nonce_eq_inverse`: nonzero `v = a·u` gives `k = v⁻¹·a = u⁻¹`.
  - `c1_correctness`: the complete composition from two valid Beaver openings
    through nonce inversion, key binding, and online interpolation to
    `s = k⁻¹·(m + r·x)`.
- `OhmEcdsa/Tweak.lean` (SPEC §9.4)
  - `tweakedZ_eval` / `tweakedZ_degree_lt`: the local update is
    `zⱼ′ = zⱼ + τuⱼ` and retains the sharing degree.
  - `tweakedZ_eval_zero`: `z = k⁻¹x` becomes `z′ = k⁻¹(x + τ)`.
  - `additive_tweak_sign_correct`: online signing produces the ECDSA scalar for
    the child key `x + τ`.
- `OhmEcdsa/State.lean` (SPEC §8.6, §10.3)
  - `consume_accepted_iff` / `consume_consumed`: only fresh records can be
    consumed, and a second consume is rejected.
  - `insert_not_absent`: duplicate insertion is rejected without changing the
    existing state.
  - `runRecord_poisoned` / `runRecord_consumed_ne_fresh`: poisoned ids stay
    burned and consumed records never return to fresh under finite traces.
  - `restartCommittee_eq_some_iff` / `restartCommittee_zero_slack`: successful
    restart returns exactly the unblamed survivors at unchanged `T`; zero-slack
    expulsion is refused.
- `OhmEcdsa/IntentSafety.lean` (local remediation invariants I1–I4)
  - `acknowledgementQuorum_intersection` / `certificates_share_honest`: two
    `q = ⌊(n+f)/2⌋+1` certificates share an honest signer.
  - `certified_intents_unique` / `certified_states_intents_unique`: persistent
    honest acknowledgement uniqueness makes two certificates agree on the intent;
    the latter constrains only honest certificate members and uses their shared
    honest signer explicitly.
  - `signingTrace_ack_stable` / `signingTrace_released_stable`: acknowledgement
    and release choices remain fixed under finite valid traces without rollback.
  - `acknowledge_requires_live`: acknowledgement requires positive current-
    process live provenance and record/intent matching.
  - `signingTrace_releaseSafe`: every release has the matching acknowledgement
    and burn; `signingTrace_retired`: process-start retirement prevents new
    acknowledgement or release for old state.
- `OhmEcdsa/IntentSystem.lean` (event-sourced system model, I5)
  - `IntentNodeState` carries append-only acknowledgement/release histories;
    `HonestLocalStep.rollback` clears live/persistent fields and retires the id
    without deleting history.
  - `CertifiedBy` requires `q` distinct signers with actual acknowledgement
    events; Byzantine nodes may append arbitrary events, while honest nodes use
    guarded per-node traces.
  - `intentSystemTrace_nodeSafe` / `intentSystemTrace_releaseCertified`: finite
    interleavings preserve honest history safety and certificate persistence.
  - `honest_two_release_intents_unique`: two honest release events at arbitrary
    times have the same intent, closing the abstract I5 theorem under the model's
    non-rewound-machine and signature-authenticity assumptions.
  - `honest_release_reachable_2_of_3`: a concrete trace completes and acknowledges
    at honest parties 0 and 1, appends the same acknowledgement at Byzantine
    party 2, and releases at party 0. Thus the release guards are non-vacuous.

  **Per-id rollback boundary:** at least one honest node must retain the id, so
  the full-member fail-fast presign session refuses an overlapping rerun. If all
  honest nodes roll back together, the lemma must instead be read per record
  digest and the rerun must produce an independent fresh record/nonce. The
  id-keyed Lean model does not prove that fresh-rerun property.
- `OhmEcdsa/RobustTriples.lean` (SPEC §7.2, §10.4)
  - `robust_triple_factory_correct`: accepted shares reconstruct every dealer's
    committed re-sharing everywhere, and the filtered factory still outputs a
    low-degree sharing of `α·β`.
- `OhmEcdsa/Packed.lean` (SPEC §7.4)
  - `constantPack_eval` / `constantPack_degree_lt`: constant packs hit each
    vanishing slot and retain degree below `T+B−1`.
  - `packed_triple_slot_correct`: the FY committee bound and slot bindings give
    `γ_slot = α_slot·β_slot` at the required degree.
  - `packed_sign_correct`: slot-point online interpolation with quorum `T+B−1`
    yields the ECDSA scalar.
- `OhmEcdsa/Ki.lean` (SPEC §8.7)
  - `BeaverOpening.sharing_eval` / `sharing_degree_lt` / `sharing_eval_zero`:
    the online Beaver polynomial has the exact local shares, degree, and opened
    result required for `z = u·x`.
  - `ki_sign_correct`: a key-free `u` record composed with online key binding
    produces the correct signature under the key supplied at signing time.
- `OhmEcdsa/Dleq.lean` (SPEC §4.4, §7.3)
  - `dleq_complete`: both Chaum–Pedersen verification equations accept for an
    honest response `z = w + c·x`.
  - `dleqResidual_eq_zero_iff` / `dleq_batch_complete`: acceptance means zero
    residual, and every weighted aggregate accepts when all proofs do.
- `OhmEcdsa/Secp256k1FieldPrimality.lean` and `OhmEcdsa/Secp256k1Curve.lean`
  - `secp256k1FieldOrder_prime`: a kernel-checked Lucas chain proves the actual
    base-field modulus prime.
  - `secp256k1Curve`: the explicit affine curve `y² = x³ + 7` over `ZMod p`,
    with a proved nonsingular group law and kernel-checked standard base-point
    equation.
  - `secp256k1XCoordinate_eq_iff`: before reduction mod `q`, equal x-coordinates
    imply equality up to sign, with infinity handled separately.
  - `secp256k1Conversion_neg`: ECDSA's `x.val mod q` conversion is invariant
    under point negation. No exact two-to-one claim is made after reduction.
- `OhmEcdsa/Secp256k1Linkage.lean`
  - `secp256k1BasePoint_nsmul_order`: the full `q • G = 0` scalar multiplication
    is checked by kernel reduction, without `native_decide`.
  - `secp256k1BasePoint_addOrderOf`: primality and nonzeroness then prove that
    the standard base point has exact order `q`.
  - `secp256k1ExponentEquivBaseSubgroup`: an additive isomorphism between the
    exponent-form model and the explicit subgroup generated by the base point.
  - `secp256k1ExponentToPoint_apply_intCast` /
    `secp256k1ExponentToPoint_injective`: the induced embedding into actual curve
    points sends exponent `i` to `i • G` and is injective.
- `OhmEcdsa/Secp256k1Subgroup.lean`
  - `secp256k1Subgroup_nsmul_order`: every base-point-subgroup point is
    annihilated by `q`, giving its natural `ZMod q`-module structure.
  - `secp256k1_subgroup_accepts_iff` /
    `secp256k1_subgroup_accepts_signShare_iff`: exact Feldman and signing-share
    acceptance on actual curve-subgroup points, not just exponent representatives.
  - `secp256k1_subgroup_ecdsa_verification_point`: ECDSA verification algebra
    instantiated at the explicit subgroup generator.
  - `secp256k1ExponentEquivBaseSubgroup_map_smul`: the exponent/subgroup
    equivalence respects the natural scalar action.
- `OhmEcdsa/LowS.lean`
  - `lowS_val_le` / `lowS_idempotent`: normalization chooses between `s` and
    `-s`, produces canonical value at most `⌊q/2⌋`, and is idempotent.
  - `ecdsa_verification_scalar_neg` / `ecdsa_verification_point_neg`: the
    negated signature scalar verifies against the negated nonce, whose explicit
    curve x-coordinate conversion is unchanged.
- `OhmEcdsa/Secp256k1Verification.lean`
  - `secp256k1EcdsaVerify`: actual ECDSA verification checks the converted
    x-coordinate of the reconstructed explicit nonce point, plus nonzero key and
    signature conditions.
  - `secp256k1EcdsaVerify_of_signature` / `secp256k1EcdsaVerify_lowS`: correct
    signatures verify, and low-`s` normalization preserves actual verification.
  - `secp256k1ThresholdEcdsaVerify`: threshold online-share reconstruction
    composes directly with explicit curve-coordinate ECDSA verification.

## Scope and non-claims

This milestone proves algebraic properties over an abstract field and scalar
module and instantiates the secp256k1 scalar field. Its `Secp256k1Point` is an
exponent-form cyclic-group representative, not itself an elliptic-curve point
type; it must not be used to claim discrete-log hardness. The explicit affine
model now checks secp256k1's equation, conversion, low-`s` algebra, and exact
base-point order. A scalar-linear additive equivalence identifies the exponent
model with the **base-point subgroup**, whose natural `ZMod q` module supports
exact Feldman/sign-share checks and ECDSA verification on actual curve points.
The verification predicate includes the real affine x-coordinate conversion,
low-`s` handling, and a threshold-share reconstruction wrapper. Whole-curve
cardinality, cofactor, and cyclicity remain unproved. Full Rust session or
compiled-code equivalence, transport, evidence, computational
privacy/unforgeability, ROM/AGM/EC-GGM reductions, UC security, adaptive
corruption, and the G1 heuristic remain unformalized. Selected pure Rust
kernels are separately extraction-verified as described below. The robustness theorems cover deterministic
share filtering and quorum reconstruction, not network liveness, public
evidence, or blame-token soundness. The triple theorem treats product-proof
bindings as explicit hypotheses; DLEQ completeness is checked, but
proof-of-knowledge extraction, zero knowledge, and Fiat–Shamir soundness are
not. The record/restart model does not establish Rust storage atomicity,
durability, or crash recovery. `IntentSafety` and `IntentSystem` assume
authentic acknowledgement signatures and continuous non-rewound execution;
`IntentSystem` models disk rollback as history-preserving retirement. They prove
abstract certificate and trace invariants, not Rust networking/storage
conformance, snapshot/clone safety, P1–P4 split-view privacy, or the scheduled
Dolev–Strong theorem. Session-validity and record-uniqueness predicates (I11)
remain explicit assumptions rather than proved cryptographic facts.

The newer `Pedersen` module is algebraic evidence for an unreviewed C-3/H-3
candidate, not an implementation or security theorem. Its two-challenge results
prove only the extraction equations; random-oracle and hardness arguments remain
external obligations.

The planned non-curve roadmap and the explicit-curve/low-`s`/subgroup-linkage/
actual-verification extensions are complete. Whole-curve cyclicity and
computational reductions remain separate, substantially larger efforts. The
hax/Aeneas track now checks the pure Shamir/VSS, opening, signing, DLEQ, triple
T3, presign Beaver/nonce, refresh, and re-sharing kernels and directly bridges
them to this model; full commit–reveal/RNG orchestration and compiled-code
equivalence remain unproved. See `RUST_REFINEMENT.md` for exact coverage and
trusted boundaries. External cryptographer review is still required.
