# OHM-ECDSA in Lean — statements, scope, and roadmap

> **Protocol status: UNSOUND.** “Complete C1 chain” below means honest-case
> algebraic composition under hypotheses, not adversarial non-aborting
> correctness. DLEQ completeness is not special soundness. See
> [`../docs/SECURITY.md`](../docs/SECURITY.md) and external finding M-9.

This document explains what the Lean 4 development in `formal/` actually
proves. The build instructions are in `formal/README.md`; this page is about
mathematical meaning and assurance boundaries.

## 1. The one-sentence status

The Lean development machine-checks the complete planned **non-curve
algebraic and state-machine core** of OHM-ECDSA: C1 presignature-to-signature
correctness, verified and robust openings, robust triples, committee
maintenance, single-use/restart policy, packed/KI signing, HD tweaks, and DLEQ
verification algebra.

The explicit secp256k1 extension is also checked: affine points, conversion,
low-`s` normalization, the base point's exact prime order, an isomorphism from
the exponent-form model to the base-point subgroup, and the subgroup's natural
scalar module. Feldman and signing checks are instantiated on those explicit
curve points. Actual x-coordinate ECDSA verification, including low-`s` and a
threshold-reconstruction wrapper, is also proved. This is not a computational
cryptographic security proof. A separate extraction bridge checks selected pure
Rust kernels against these models; whole-session Rust conformance remains
unproved (see [`RUST_REFINEMENT.md`](./RUST_REFINEMENT.md)).

## 2. Model and trusted base

Most results are generic over:

- a field `F`, representing the secp256k1 scalar field;
- an additive group `G` with an `F`-module structure, representing points in
  exponent form;
- a finite set `s` of party identifiers and a node map `v : ι → F` that is
  injective on `s`.

Where unique share recovery is required, `G` carries an explicit
`NoZeroSMulDivisors F G` hypothesis and the generator is nonzero. These are
ordinary theorem parameters, not hidden axioms. They abstract the relevant
property of a prime-order cyclic group.

`Secp256k1Scalar` is concretely `ZMod secp256k1Order`. A Lucas/Pratt certificate
in `OhmEcdsa/Secp256k1Primality.lean` proves the order prime; all numerical
checks are kernel-decided. `Secp256k1Point` is an exponent-form representative
of the same cyclic group, **not** a curve-coordinate type. It must never be
used to claim discrete-log hardness.

`OhmEcdsa/Secp256k1Curve.lean` defines actual affine points on `y² = x³ + 7`
over `ZMod p`, with both `p` and `q` proved prime.
`OhmEcdsa/Secp256k1Linkage.lean` kernel-computes `q • G = 0` and uses primality
to prove `addOrderOf G = q`. It then constructs an additive equivalence between
`Secp256k1Point` and `AddSubgroup.zmultiples G`, plus an injective homomorphism
into the explicit curve points sending exponent `i` to `i • G`. This identifies
the exponent model with the **base-point subgroup**, not the whole curve group.
`OhmEcdsa/Secp256k1Subgroup.lean` proves every subgroup element is `q`-torsion,
obtains its natural `ZMod q`-module structure, and instantiates exact share
acceptance and ECDSA verification there. The exponent/subgroup equivalence is
also proved scalar-linear. Whole-curve cardinality, cofactor, and cyclicity are
not proved.

All 161 principal exported theorems are covered by `Audit.lean`. The audit
reports only Lean's standard logical axioms (`propext`, `Classical.choice`,
`Quot.sound`); there are no `sorry` placeholders, project-defined axioms, or
`native_decide` proofs.

## 3. Checked theorem map

| Module | Representative results | Meaning |
|---|---|---|
| `OhmEcdsa/Shamir.lean` | `reconstruct_eq_eval`, `eq_of_degree_lt_of_eval_eq_on`, `reconstruct_eq_explicit_sum`, `reconstruct_add`, `reconstruct_smul` | Distinct-node interpolation reconstructs low-degree polynomials uniquely and linearly; the explicit nested-product form matches the Rust coefficient loop |
| `OhmEcdsa/Feldman.lean` | `evalCommitment_eq_eval_smul`, `accepts_eval`, `accepts_iff`, `evalCommitment_add` | `EvalCom(A[p],x) = p(x)•G`; exactly the correct scalar share passes in the prime-order-group model |
| `OhmEcdsa/Pedersen.lean` | `pedersen_accepts_eval`, `pedersenEvalCommitment_combined`, `sigmaPairExtract_accepted`, `openPower_extract`, `pedersenProduct_extract`, `pedersen_sign_pair_relation` | C-3/H-3 candidate only: value/blind-pair algebra, combined commitments, and two-challenge extraction equations; no computational security claim |
| `OhmEcdsa/Robustness.lean` | `honest_majority_survivors`, `robust_reconstruct` | Honest majority leaves at least `T` survivors after at most `T−1` expulsions, and their shares reconstruct correctly |
| `OhmEcdsa/Open.lean` | `mem_acceptedSenders_iff`, `mem_rejectedSenders_of_ne`, `robust_open_correct` | Point checks accept exactly the committed scalar evaluations, reject every wrong scalar, and leave an honest-majority quorum that reconstructs the committed value |
| `OhmEcdsa/Triples.lean` | `product_degree_lt_card`, `degreeReduction_degree_lt`, `triple_factory_correct` | Local products lie on `pα·pβ`; the Lagrange-weighted re-sharings form a fresh degree-`(T−1)` sharing of `α·β` |
| `OhmEcdsa/Refresh.lean` | `refresh_preserves_secret`, `reshare_correct`, `refresh_preserves_commitment`, `reshare_preserves_commitment` | Zero-constant refresh and old-share-bound re-sharing preserve `x` and `X` while producing fresh sharings of the required degree |
| `OhmEcdsa/Secp256k1.lean` | `secp256k1_accepts_iff` | Feldman consistency instantiated at secp256k1's scalar field and cyclic-group algebra |
| `OhmEcdsa/Secp256k1Curve.lean` | `secp256k1Generator_equation`, `secp256k1XCoordinate_eq_iff`, `secp256k1Conversion_neg` | Actual affine `y² = x³ + 7` points over proved-prime `ZMod p`; x-coordinate determines a point up to sign before mod-`q` reduction; conversion ignores negation |
| `OhmEcdsa/Secp256k1Linkage.lean` | `secp256k1BasePoint_nsmul_order`, `secp256k1BasePoint_addOrderOf`, `secp256k1ExponentEquivBaseSubgroup`, `secp256k1ExponentToPoint_injective` | Kernel-checked `q • G = 0`; `G` has exact order `q`; exponents are isomorphic to the subgroup generated by `G` and embed injectively into actual curve points |
| `OhmEcdsa/Secp256k1Subgroup.lean` | `secp256k1Subgroup_nsmul_order`, `secp256k1_subgroup_accepts_iff`, `secp256k1_subgroup_accepts_signShare_iff`, `secp256k1ExponentEquivBaseSubgroup_map_smul` | The explicit subgroup has its natural `ZMod q` module; exact Feldman/sign-share checks and ECDSA verification apply to actual curve-subgroup points; exponent linkage is scalar-linear |
| `OhmEcdsa/LowS.lean` | `lowS_val_le`, `lowS_idempotent`, `ecdsa_verification_point_neg` | Canonical `s`/`-s` selection and ECDSA verification against the negated nonce point |
| `OhmEcdsa/Secp256k1Verification.lean` | `secp256k1EcdsaVerify_of_signature`, `secp256k1EcdsaVerify_lowS`, `secp256k1ThresholdEcdsaVerify` | Actual x-coordinate ECDSA verification on explicit curve-subgroup points; low-`s` preservation; threshold-share reconstruction composed with real verification |
| `OhmEcdsa/Sign.lean` | `reconstruct_signShares`, `accepts_signShare_iff`, `ecdsa_verification_scalar`, `ecdsa_verification_point` | Online shares interpolate to ECDSA; exactly the correct share passes against `A[s]`; standard ECDSA verification reconstructs the nonce |
| `OhmEcdsa/Presign.lean` | `BeaverOpening.result_eq`, `nonce_eq_inverse`, `c1_correctness` | Beaver multiplication, nonce inversion, key binding, and their composition into the complete C1 equation |
| `OhmEcdsa/Tweak.lean` | `tweakedZ_eval_zero`, `additive_tweak_sign_correct` | The local update `z′ = z + τu` signs correctly under the child key `x + τ` |
| `OhmEcdsa/State.lean` | `consume_accepted_iff`, `runRecord_poisoned`, `restartCommittee_zero_slack` | Only fresh records can be consumed; poisoned ids stay burned; restart preserves survivor ids and refuses zero-slack expulsion |
| `OhmEcdsa/IntentSafety.lean` | `certificates_share_honest`, `certified_states_intents_unique`, `signingTrace_ack_stable`, `signingTrace_releaseSafe`, `signingTrace_retired` | Local certificate intersection, honest-only persistent acknowledgement/release uniqueness, positive live provenance, release guards, and restart retirement under the abstract transition relation |
| `OhmEcdsa/IntentSystem.lean` | `certified_histories_unique`, `intentSystemTrace_nodeSafe`, `intentSystemTrace_releaseCertified`, `honest_two_release_intents_unique` | Append-only per-node event histories, actual q-event certificates, history-preserving rollback, and the two-honest-release I5 theorem over finite system traces |
| `OhmEcdsa/RobustTriples.lean` | `robust_triple_factory_correct` | Accepted shares reconstruct every committed re-sharing, and the filtered triple factory still outputs a low-degree sharing of `α·β` |
| `OhmEcdsa/Packed.lean` | `constantPack_eval`, `packed_triple_slot_correct`, `packed_sign_correct` | Constant packs hit every slot; FY degree reduction and signing work at slot points with quorum `T+B−1` |
| `OhmEcdsa/Ki.lean` | `BeaverOpening.sharing_eval_zero`, `ki_sign_correct` | A fresh online Beaver opening constructs `z = u·x` and composes with the key-free `u` record into a correct signature |
| `OhmEcdsa/Dleq.lean` | `dleq_complete`, `dleqResidual_eq_zero_iff`, `dleq_batch_complete` | Both Chaum–Pedersen equations and arbitrary weighted aggregate residuals accept for honest proofs |

## 4. The C1 proof

A `BeaverOpening` packages these protocol-established relations:

```text
product = maskLeft·maskRight
delta   = left − maskLeft
epsilon = right − maskRight
```

`BeaverOpening.result_eq` proves that the opened result

```text
product + delta·maskRight + epsilon·maskLeft + delta·epsilon
```

equals `right·left`. Instantiating this for P2 gives `v = a·u`; instantiating
it for P4 gives `z = u·x`.

`nonce_eq_inverse` proves that nonzero `v = a·u` gives

```text
k = v⁻¹·a = (a·u)⁻¹·a = u⁻¹.
```

Therefore `u = k⁻¹` and `z = k⁻¹·x`. Since each party computes

```text
sⱼ = m·uⱼ + r·zⱼ,
```

linearity of interpolation gives

```text
s = m·u + r·z
  = m·k⁻¹ + r·k⁻¹·x
  = k⁻¹·(m + r·x).
```

`c1_correctness` packages exactly this composition. Its assumptions describe
correctly verified algebraic relations; it does not assert that an adversarial
network execution establishes them. That connection belongs to the protocol's
broader security argument.

The companion `accepts_signShare_iff` proves the online F6 equation: against
`A[s] = m·A[u] + r·A[z]`, exactly the correctly computed scalar share passes.

### 4.1 Revision-7 certified-intent state machines

`OhmEcdsa/IntentSafety.lean` addresses a different invariant family from the
honest-case C1 algebra above. It models the remediation design's direct signing
certificates and positive presign provenance:

- `acknowledgementQuorum_intersection` proves `2q−n ≥ f+1` for
  `q = ⌊(n+f)/2⌋+1`; `certificates_share_honest` lifts this to an honest signer
  shared by two certificates over one fixed committee.
- `certified_intents_unique` and `certified_states_intents_unique` show that two
  certificates agree on one intent when each honest node has one persistent
  acknowledgement choice per `(X,id)`. The latter constrains only honest
  certificate members and explicitly uses the honest signer in their
  intersection; it does not constrain Byzantine nodes' current states.
- `signingStep_ack_stable` and `signingTrace_ack_stable` prove that no valid
  transition or finite trace changes an acknowledgement. The corresponding
  `released_stable` theorems give at-most-once release.
- `acknowledge_requires_live` proves that acknowledgement requires positive live
  provenance and record/intent matching.
- `signingStep_releaseSafe` and `signingTrace_releaseSafe` show that every release
  has the same acknowledgement and a prior burn.
- `signingStep_retired` and `signingTrace_retired` show that process-start
  retirement prevents new acknowledgement or release for old state.

These are kernel-checked properties of an inductive abstract transition
relation. They assume unforgeable acknowledgement signatures and continuous non-
rewound execution. `IntentSafety` has no rollback transition and is used only
for the local I1–I4 pieces.

`OhmEcdsa/IntentSystem.lean` supplies the separate event-sourced I5 result:

- `IntentNodeState` contains append-only acknowledgement and release histories.
  `HonestLocalStep.rollback` clears live/persistent fields and sets `retired`,
  while retaining those histories. Honest acknowledgement and release are
  disabled by retirement; Byzantine nodes may append arbitrary events.
- `CertifiedBy` means that a `q`-sized set of distinct committee signers has
  actual acknowledgement events for the intent. Honest release requires this
  predicate, replacing the former opaque `certified` assumption.
- `intentSystemStep_ack_mono` and `certifiedBy_mono` prove that events and
  certificates persist under local steps, release, restart, rollback, and
  arbitrary Byzantine appends.
- `intentSystemTrace_nodeSafe` and `intentSystemTrace_releaseCertified` preserve
  honest history safety and release certificates through finite interleavings.
- `honest_two_release_intents_unique` proves that if honest nodes `j` and `k`
  release intents `D1` and `D2` at arbitrary points in a valid system trace, then
  `D1 = D2`. The proof uses the actual certificates and the unique acknowledgement
  history of their shared honest signer, not a common instantaneous state.
- `honest_release_reachable_2_of_3` exhibits a concrete 2-of-3 trace ending in an
  honest release after two honest acknowledgements and one Byzantine
  acknowledgement. Safety is therefore not vacuous. Decorative completion
  propositions were removed; real session/record admission remains outside this
  model.

**Per-id rollback boundary:** at least one honest node must retain the id, so the
fixed full-member fail-fast presign session refuses an overlapping rerun. If all
honest nodes roll back together, safety must instead be read per record digest and
requires an independent fresh rerun record/nonce. This id-keyed Lean model does
not prove that fresh-rerun property.

The model excludes running-machine snapshot/clone/fork rewind. It does not prove
Rust conformance, actual durable storage, offline scheduled broadcast, P1–P4
split-view privacy, ECDSA unforgeability, or the session/record predicates behind
I11; those remain explicit assumptions or separate proof obligations.

## 5. Assurance boundaries by paper claim

- **C1 correctness:** the algebraic invariant chain I1–I4 is checked. Explicit
  conversion, low-`s` algebra, base-point order, and subgroup linkage are also
  checked, including exact share acceptance and actual x-coordinate signature
  verification on the explicit subgroup. Rust conformance and whole-curve
  cardinality/cyclicity are not.
- **C3 attribution:** unique scalar acceptance is checked by `accepts_iff` and
  `accepts_signShare_iff`. Sender authentication, transcript evidence, and the
  computational framing-freeness argument are not modeled.
- **C6 robustness:** `robust_open_correct` composes exact share acceptance with
  quorum reconstruction; `robust_triple_factory_correct` additionally proves
  public reconstruction of every committed triple re-sharing and continued
  triple correctness. Public evidence, network continuation, and restart
  execution are not modeled.
- **Committee maintenance:** zero-constant refresh and bound re-sharing are
  proved to preserve `x` and `X`. Presignature-store invalidation and the
  complaint/evidence protocol are not modeled.
- **HD tweaks:** the local `z′ = z + τu` update and child-key signing equation
  are checked. GS21 AKD security and the G1 re-randomization heuristic are not.
- **C2 privacy / C5 unforgeability:** not formalized. In particular, no Lean
  result here establishes ROM, AGM, EC-GGM, Groth–Shoup, UC, or adaptive
  security.
- **Storage and restart:** the abstract transition system rejects duplicate
  insertion and second consumption, keeps poisoned ids terminal, and refuses
  zero-slack restart. This does not prove Rust atomicity, crash recovery, or
  durable storage behavior.
- **Packed/KI and DLEQ:** their algebraic correctness is checked. Slot/party
  separation assumptions, packed privacy, KI pool behavior, DLEQ extraction,
  zero knowledge, and Fiat–Shamir soundness are not.
- **Implementation assurance:** Lean verifies this mathematical model. The
  separate hax/Aeneas track checks selected pure Rust kernels and bridges their
  specifications into this model; full orchestration, transport, storage, and
  compiled-code equivalence are not claimed. Rust tests, property tests,
  vectors, fuzzing, and the testnet demo are additional independent evidence.

## 6. Completed non-curve milestones

All planned milestones are now checked. They use only field arithmetic,
polynomials, finite sets, scalar modules, and explicit state machines.

### A. Verified openings and full robust reconstruction — checked

`OhmEcdsa/Open.lean` composes `accepts_iff`, interpolation, and
`robust_reconstruct`:

- `mem_acceptedSenders_iff` and `accepted_share_eq` show that every accepted
  opening share equals the committed polynomial's evaluation;
- `mem_rejectedSenders_of_ne` shows that every wrong scalar is rejected;
- `sdiff_rejectedSenders` identifies the survivors with the accepted set;
- `robust_open_correct` proves that the surviving honest quorum reconstructs
  the committed value at an arbitrary point.

This directly joins the C3 detection and C6 reconstruction arguments. It does
not model the network messages or evidence establishing who supplied a share.

### B. Triple-factory correctness — checked

`OhmEcdsa/Triples.lean` formalizes SPEC §7.2's degree-reduction argument:

- `product_degree_lt_card` proves that `pα·pβ` has degree at most `2T−2`, hence
  below `n` when `n ≥ 2T−1`, including zero-polynomial edge cases;
- `localProduct_eq_eval` identifies local products with evaluations of `pα·pβ`;
- the `hbind` hypothesis records each product proof's algebraic binding
  `gⱼ(0) = αⱼ·βⱼ`;
- `degreeReduction_eval` proves the per-receiver output-share formula;
- `degreeReduction_degree_lt` proves that the output remains degree below `T`;
- `triple_factory_correct` combines these facts to prove that the Lagrange
  combination is a fresh low-degree sharing of `α·β`.

The DLEQ relation is deliberately an explicit hypothesis. No DLEQ security
proof is needed for this correctness statement, and none is claimed.

`OhmEcdsa/RobustTriples.lean` extends this to §10.4 continuation:
`robust_triple_factory_correct` proves both that every dealer's accepted shares
reconstruct its committed re-sharing at every point and that the original
triple correctness statement still holds. Invalid product proofs do not satisfy
the binding hypothesis and remain aborting faults.

### C. Committee refresh, re-sharing, and HD-tweak correctness — checked

`OhmEcdsa/Refresh.lean` and `OhmEcdsa/Tweak.lean` now prove:

- `refresh_preserves_secret` / `refresh_preserves_commitment`: zero-constant
  refresh preserves both the shared secret and public commitment;
- `refreshPolynomial_eval` / `refreshPolynomial_degree_lt`: every refreshed
  share has the specified additive form and the original degree bound;
- `reshare_correct` / `reshare_preserves_commitment`: re-sharing over a new
  committee preserves the secret and public commitment under the old
  committee's Lagrange coefficients, with the new degree bound;
- `tweakedZ_eval_zero` / `additive_tweak_sign_correct`: for an additive tweak
  `τ`, `z′ = z + τu` binds the presignature to `x + τ` and online interpolation
  yields the corresponding ECDSA scalar.

These are correctness results only. Store invalidation, complaint evidence,
GS21 AKD security, the G1 heuristic, and re-randomization security remain
outside the model.

### D. Single-use and restart state machines — checked

`OhmEcdsa/State.lean` models the protocol state independently of cryptography:

- `consume_accepted_iff` and `consume_consumed` permit consumption only from
  `fresh`, with a second consume rejected;
- `insert_accepted_iff` and `insert_not_absent` reject duplicate identifiers;
- `poisoned_step` and `runRecord_poisoned` keep poisoned identifiers terminal
  under arbitrary finite operation sequences;
- `runRecord_consumed_ne_fresh` prevents consumed records from returning to
  `fresh`;
- `restartCommittee_eq_some_iff` shows that a successful restart returns exactly
  the unblamed survivors under the unchanged threshold;
- `restartCommittee_zero_slack` proves refusal after any nonempty expulsion from
  a minimal committee.

Rejected operations are explicit no-ops. The model does not claim Rust storage
atomicity, crash recovery, or persistence equivalence.

### E. Packed sharing and key-independent signing — checked

`OhmEcdsa/Packed.lean` proves:

- `constantPack_eval`: `q = value + V·r` has `q(point) = value` whenever
  `V(point) = 0`;
- `slotVanishing_eval`: the constructed product polynomial vanishes at every
  selected slot;
- `constantPack_degree_lt`: the strict degree bound is `T+B−1`;
- `packed_triple_slot_correct`: under `n ≥ 2T+2B−3`, slot-bound re-sharings
  combine to a degree-`d` sharing of `α_slot·β_slot`;
- `packed_sign_correct`: online signing at the slot point with quorum `T+B−1`
  yields the ECDSA scalar.

`OhmEcdsa/Ki.lean` defines the actual online Beaver polynomial and proves its
per-party formula, degree bound, and opened value. `ki_sign_correct` then
composes this key-binding step with the existing complete C1 chain. KI records
are key-free before this online operation; that is a modeling boundary, not a
storage proof.

### F. DLEQ verification algebra — checked

`OhmEcdsa/Dleq.lean` proves both Chaum–Pedersen verification equations for
`z = w + c·x`, the zero-residual characterization, and completeness of arbitrary
weighted aggregate verification. Extraction, zero knowledge, Fiat–Shamir
challenge security, and invalid-batch soundness remain out of scope.

### G. Pedersen remediation algebra — checked equations only

`OhmEcdsa/Pedersen.lean` supports the unreviewed construction in
[`../docs/remediation/C3-H3.md`](../docs/remediation/C3-H3.md). It checks pair
verification, linear and combined-polynomial commitment identities, honest
`OpenPower` and product-proof completeness, the product-witness relation, and the
online signing value/blind-pair relation. Generic one- and two-base extraction
lemmas show that two accepting transcripts with distinct challenges determine
witnesses satisfying the public statements.

These results deliberately stop before computational binding, DLOG extraction,
random-oracle programming, HVZK, Fiat–Shamir soundness, distribution
indistinguishability, and the external ECDSA reduction. They are algebraic
evidence for review, not a C2/C5 upgrade.

## 7. Status after the non-curve roadmap

The planned non-curve roadmap is complete, as are the explicit-curve,
conversion, low-`s`, base-point-order, exponent/subgroup-linkage, and actual
ECDSA-verification extensions. Further formalization would be a new scope:
whole-curve cardinality/cofactor and cyclicity, computational ROM/AGM/EC-GGM
reductions, or expansion of the partial Rust$\leftrightarrow$Lean refinement track toward
full-crate equivalence. The current 161 theorems make those boundaries precise. External
review remains necessary, particularly for the computational proof and G1.
