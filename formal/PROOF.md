# OHM-ECDSA in Lean — statements, scope, and roadmap

This document explains what the Lean 4 development in `formal/` actually
proves. The build instructions are in `formal/README.md`; this page is about
mathematical meaning and assurance boundaries.

## 1. The one-sentence status

The Lean development machine-checks the **algebraic correctness core** of
OHM-ECDSA, including the complete C1 presignature-to-signature chain, verified
openings with robust filtering, and Beaver-triple degree reduction.

It is not yet a cryptographic security proof, a secp256k1 curve formalization,
or a proof that the Rust implementation matches this model.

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

All 46 principal exported theorems are covered by `Audit.lean`. The audit
reports only Lean's standard logical axioms (`propext`, `Classical.choice`,
`Quot.sound`); there are no `sorry` placeholders, project-defined axioms, or
`native_decide` proofs.

## 3. Checked theorem map

| Module | Representative results | Meaning |
|---|---|---|
| `OhmEcdsa/Shamir.lean` | `reconstruct_eq_eval`, `eq_of_degree_lt_of_eval_eq_on`, `reconstruct_add`, `reconstruct_smul` | Distinct-node interpolation reconstructs low-degree polynomials uniquely and linearly, at zero or any other point |
| `OhmEcdsa/Feldman.lean` | `evalCommitment_eq_eval_smul`, `accepts_eval`, `accepts_iff`, `evalCommitment_add` | `EvalCom(A[p],x) = p(x)•G`; exactly the correct scalar share passes in the prime-order-group model |
| `OhmEcdsa/Robustness.lean` | `honest_majority_survivors`, `robust_reconstruct` | Honest majority leaves at least `T` survivors after at most `T−1` expulsions, and their shares reconstruct correctly |
| `OhmEcdsa/Open.lean` | `mem_acceptedSenders_iff`, `mem_rejectedSenders_of_ne`, `robust_open_correct` | Point checks accept exactly the committed scalar evaluations, reject every wrong scalar, and leave an honest-majority quorum that reconstructs the committed value |
| `OhmEcdsa/Triples.lean` | `product_degree_lt_card`, `degreeReduction_degree_lt`, `triple_factory_correct` | Local products lie on `pα·pβ`; the Lagrange-weighted re-sharings form a fresh degree-`(T−1)` sharing of `α·β` |
| `OhmEcdsa/Refresh.lean` | `refresh_preserves_secret`, `reshare_correct`, `refresh_preserves_commitment`, `reshare_preserves_commitment` | Zero-constant refresh and old-share-bound re-sharing preserve `x` and `X` while producing fresh sharings of the required degree |
| `OhmEcdsa/Secp256k1.lean` | `secp256k1_accepts_iff` | Feldman consistency instantiated at secp256k1's scalar field and cyclic-group algebra |
| `OhmEcdsa/Sign.lean` | `reconstruct_signShares`, `accepts_signShare_iff`, `ecdsa_verification_scalar`, `ecdsa_verification_point` | Online shares interpolate to ECDSA; exactly the correct share passes against `A[s]`; standard ECDSA verification reconstructs the nonce |
| `OhmEcdsa/Presign.lean` | `BeaverOpening.result_eq`, `nonce_eq_inverse`, `c1_correctness` | Beaver multiplication, nonce inversion, key binding, and their composition into the complete C1 equation |
| `OhmEcdsa/Tweak.lean` | `tweakedZ_eval_zero`, `additive_tweak_sign_correct` | The local update `z′ = z + τu` signs correctly under the child key `x + τ` |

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

## 5. Assurance boundaries by paper claim

- **C1 correctness:** the algebraic invariant chain I1–I4 is checked. The
  conversion `r = F(k•G)`, low-`s` normalization, and Rust conformance are not.
- **C3 attribution:** unique scalar acceptance is checked by `accepts_iff` and
  `accepts_signShare_iff`. Sender authentication, transcript evidence, and the
  computational framing-freeness argument are not modeled.
- **C6 robustness:** the survivor-count argument is composed with exact share
  acceptance and rejection in `robust_open_correct`. Public evidence, network
  continuation, robust triple reconstruction, and restart execution are not
  modeled.
- **Committee maintenance:** zero-constant refresh and bound re-sharing are
  proved to preserve `x` and `X`. Presignature-store invalidation and the
  complaint/evidence protocol are not modeled.
- **HD tweaks:** the local `z′ = z + τu` update and child-key signing equation
  are checked. GS21 AKD security and the G1 re-randomization heuristic are not.
- **C2 privacy / C5 unforgeability:** not formalized. In particular, no Lean
  result here establishes ROM, AGM, EC-GGM, Groth–Shoup, UC, or adaptive
  security.
- **Implementation assurance:** Lean verifies this mathematical model only.
  Rust tests, property tests, vectors, fuzzing, and the testnet demo are
  separate evidence, not a Lean-to-Rust equivalence proof.

## 6. Non-curve milestones: completed and remaining

The first three milestones are now checked. The remaining milestones use only
field arithmetic, polynomials, finite sets, scalar modules, and explicit state
machines. They are ordered by expected value to OHM-ECDSA, not by novelty.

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

### D. Single-use and restart state machines

Model the protocol state independently of cryptography:

- `fresh → consumed` is atomic and a consumed record cannot be consumed again;
- duplicate identifiers cannot be inserted;
- restart poisoned identifiers never become fresh again;
- expel-and-restart preserves identifiers of survivors and never lowers `T`;
- zero slack correctly causes refusal rather than an undersized committee.

These results would formalize important implementation obligations without
claiming that the Rust storage engine itself is verified.

### E. Packed sharing and key-independent signing

Two comparatively direct extensions are:

- constant-pack correctness: `q = value + V·r` has `q(e_b) = value` whenever
  `V(e_b) = 0`, with the specified degree bound;
- KI signing correctness: the online Beaver binding establishes `z = u·x`, so
  the existing C1/signing theorem applies after key binding.

The packed-slot distinctness and quorum side conditions should be explicit.
Neither result requires curve geometry.

### F. DLEQ verification algebra (optional)

Chaum–Pedersen completeness and the two verification equations can be checked
in a scalar module. Extraction, zero knowledge, and Fiat–Shamir security would
remain out of scope because they require the ROM/proof-system model.

## 7. Recommended order

1. Single-use and restart state machines.
2. Robust reconstruction of a cheating triple dealer's committed re-sharing.
3. Packed/KI correctness; optional DLEQ verification algebra.

This expands the parts that are specifically OHM-ECDSA while avoiding both
elliptic-curve infrastructure and premature attempts at full computational
reductions.
