# Rust→Lean refinement track

> **Protocol status: UNSOUND.** This partial refinement work does not model the
> confirmed C-1/H-1 attacks or full sessions. Finding M-9 also identifies RNG,
> batch-weight, and coverage corrections. See `../docs/SECURITY.md`.

This document defines the scope of the hax/Aeneas verification track. It is a
**partial pure-kernel refinement result**, not a claim of full Rust session,
whole-crate, or compiled-code equivalence. Package-level build commands and the
directory guide are in [`../proofs/README.md`](../proofs/README.md).

## Extraction targets

`hax.toml` pins two narrow scenarios:

- `sign-share`: despite its historical name, this scenario now covers the
  extracted pure protocol kernels: `sign_share`, `sign::combine`, `open::open`,
  `open_at`, `open_robust`, DLEQ `prove`/`verify`/`verify_batch`, the triple
  factory's T3 product/share checks and weighted recombination, presign's
  Beaver share/commitment formulas and nonce-point check, and committee
  refresh/re-sharing formulas. It also extracts the required VSS helpers,
  including constant-term addition, commitment evaluation, share verification,
  scaling, zero-padded addition, verified share filtering, quorum checks,
  truncation, and Shamir interpolation.
- `shamir-lagrange`: extracts `lagrange_coeffs_at`, `interpolate_at`, and
  `interpolate_at_zero`, targeting explicit finite products and weighted sums.

With hax 0.5.0 installed, regenerate both Lean packages with:

```bash
cargo hax extract --locked sign-share shamir-lagrange
```

Each package pins its own Lean, Aeneas, hax-lean, and Mathlib revisions. Build
with `lake exe cache get` followed by `lake build` in the generated package.
Local tool installations and caches belong under the gitignored `.tools/`.

## Current checked results

The `shamir-lagrange` package proves:

- `inner_loop_spec` and `outer_loop_spec`: the extracted nested loops compute
  the explicit numerator/denominator products and ordered coefficient vector;
- `denominator_ne_zero_of_nodup`: distinct party identifiers and an in-range
  selected position make the denominator nonzero;
- `lagrange_coeffs_at_correct`: for a nodup party slice, the extracted Rust
  function returns exactly `coefficientVector x parties.val`;
- `outer_body_zero_denominator_panics`: a zero inner denominator follows the
  extracted `Option.expect` failure path and returns `Error.panic`;
- `outer_loop_panics_of_repeated`: the outer loop advances through earlier
  distinct parties and propagates the panic from the first repeated party;
- `lagrange_coeffs_at_panics_of_not_nodup`: every duplicate-party input returns
  `Error.panic` at the top level;
- `interpolation_loop_spec`: the extracted zip loop computes the weighted sum,
  including shortest-input termination for unequal lists;
- `interpolate_at_correct` and `interpolate_at_zero_correct`: for distinct
  parties and equally long party/share slices, interpolation returns exactly
  `interpolationSpec`;
- `interpolate_at_panics_of_length_ne`: the extracted length assertion returns
  `Error.panic` before coefficient generation on unequal slice lengths.

The `sign-share` package proves `ohm_ecdsa.sign_share_correct`: extracted
`sign_share` preserves the party index and returns exactly
`signShareSpec m r u z = m·u + r·z`. It also proves:

- `open_at_loop_spec` and `open_robust_loop_spec`: opening filters compute the
  valid parties, valid scalars, and blamed parties in BTreeMap iteration order;
- `open_at_success` and `open_success`: valid openings with a distinct-party
  quorum return the specified interpolation at an arbitrary point or zero;
- `open_at_aborts_of_invalid` and `open_aborts_of_invalid`: fail-fast openings
  return the supplied phase with exactly the invalid senders blamed;
- `open_at_not_enough` and `open_not_enough`: all-valid openings with too few
  entries report `NotEnoughShares`;
- `open_robust_success`: robust opening returns both the interpolation of the
  first `t` valid entries and the invalid-sender blame list, without requiring
  all entries to be valid;
- `open_robust_not_enough`: robust opening reports the exact valid count when
  filtering leaves fewer than `t` entries;
- `mem_openingValidPartiesFrom` and `mem_openingBlamedPartiesFrom`: the
  extracted list filters have exactly the membership conditions of the main
  development's `acceptedSenders` and `rejectedSenders`;
- `opening_valid_or_blamed` and `opening_valid_blamed_disjoint_of_nodup`:
  represented keys are classified, and BTreeMap key uniqueness makes the valid
  and blamed lists disjoint;
- `eval_at_point_loop_spec` and `eval_at_point_correct`: commitment evaluation
  computes the explicit polynomial sum;
- `eval_at_correct` and `verify_share_correct`: share verification is exactly
  exponent equality against `EvalCom`;
- `scale_loop_spec` and `scale_correct`: commitment scaling maps scalar
  multiplication over every coefficient;
- `add_loop_spec` and `add_correct`: commitment addition performs componentwise
  addition with the shorter vector zero-padded, in either length order;
- `combine_verified_loop_spec`: the filtering loop computes exactly the valid
  parties, valid scalar shares, and blamed parties in input order;
- `combine_verified_aborts_of_invalid`: any invalid share produces a
  `Phase.Sign` identifiable abort with exactly the invalid parties blamed;
- `combine_verified_not_enough`: an all-valid input shorter than the quorum
  returns `NotEnoughShares`;
- `combine_verified_success`: an all-valid, sufficiently large quorum with
  distinct selected party IDs returns the specified weighted interpolation;
- `combine_success`, `combine_aborts_of_invalid`, and `combine_not_enough`: the
  same three branches for the public `sign::combine` wrapper at point zero,
  under the explicit signing commitment `m·A[u] + r·A[z]`.
- `prove_correct`, `verify_eq`, and `prove_verify_complete`: extracted DLEQ
  proving computes the specified Chaum–Pedersen response, verification is
  exactly the two group equations, and honestly generated proofs verify;
- `verify_batch_length_mismatch` and `verify_batch_complete`: unequal batch
  lengths reject, and an all-valid equal-length batch passes aggregate
  verification when its allocation bound holds;
- `verify_batch_false_has_invalid`: aggregate rejection yields a particular
  invalid statement/proof pair, supplying the witness needed by the triple
  factory's per-proof fallback. This is not a standalone proof of aggregate
  soundness for accepting executions.
- `add_const_loop_spec` and `add_const_correct`: constant-term commitment
  addition preserves all nonconstant coefficients and the vector length;
- `product_proof_valid_eq`, `batch_product_proof_valid_of_aggregate_false`,
  and `batch_product_proof_valid_of_aggregate_true`: the triple factory's F3
  check is exactly its two public bindings plus individual DLEQ verification,
  with the aggregate fast path and individual fallback distinguished;
- `classify_reshares_loop_spec` and `classify_reshares_correct`: the common
  fail-fast/robust T3 scan returns exactly the valid parties, valid scalars,
  blamed receivers, and first invalid receiver position in input order;
- `recombine_share_loop_spec`/`recombine_share_correct` and their batch
  counterparts: output shares are the explicit Lagrange-weighted dealer-share
  sums, with shortest-input zip behavior and explicit receiver/batch bounds;
- `beaver_opening_share_correct` and `beaver_opening_commitment_correct`:
  presign Beaver consumption computes `c + δb + εa + δε` and the corresponding
  homomorphic commitment, including the public `δε` constant;
- `nonce_point_valid_eq`: P3 accepts exactly `R_j = EvalCom(A[k], j)`;
- `refreshed_share_correct`, `refresh_zero_constant_valid_eq`,
  `reshare_commitment_valid_eq`, and `reshare_share_correct`: committee
  maintenance computes `x'_j = x_j + z_j`, checks the public zero-constant and
  old-share bindings, and returns `Σ_j λ_j·p_j(m)`.

The proofs are in the packages' respective
`Verification/ProofObligations.lean` files. Their list-indexed specifications
mirror the main `OhmEcdsa/Shamir.lean` development. The signing package imports
the shared `ShamirLagrange` package rather than carrying a second copy of its
Shamir development.

The `proofs/bridge/lean` package imports both the extraction packages and the
main formal development. It directly proves:

- `lagrangeCoefficient_bridge`, `interpolationSpec_eq_explicit_sum`, and
  `interpolationSpec_eq_reconstruct`: the extracted finite-product and
  weighted-sum specifications are the main development's Lagrange coefficient
  and reconstruction, using `OhmEcdsa.reconstruct_eq_explicit_sum` directly;
- `acceptedSenders_bridge`, `rejectedSenders_bridge`, and their party-id image
  forms: extracted opening filters are the main model's accepted/rejected
  sender sets on the ordered entry-list representation;
- `verify_true_iff_main_accepts` and `verify_complete_via_main`: extracted DLEQ
  verification is the main two-sided predicate, and main-model completeness
  implies acceptance by the extracted verifier;
- `batchPairValid_iff_main_accepts` and `verify_batch_complete_via_main`:
  main-model validity of every batch pair implies extracted aggregate
  acceptance.
- `classify_reshares_main_sets`: the actual extracted T3 classifier returns
  the main model's accepted/rejected sender sets, ready for
  `robust_triple_factory_correct`; `product_proof_valid_main` identifies F3
  verification with the main DLEQ predicate;
- `weightedColumnSum_map_main_sum` and
  `weightedColumnSum_eq_degreeReduction_eval`: extracted receiver-share
  recombination is evaluation of the main degree-reduced polynomial;
- `beaver_opening_share_main`: extracted presign Beaver consumption returns
  `opening.right * opening.left` via the main `BeaverOpening.result_eq`
  theorem; `nonce_point_valid_main` identifies the nonce check with main
  commitment-polynomial evaluation;
- `refreshed_share_main`, `reshare_share_main`, and
  `reshare_commitment_valid_main`: extracted committee-maintenance formulas
  are the main refreshed/degree-reduced polynomial evaluations and public
  dealer binding.

The bridge compiles its required source modules with Lean 4.35 because the
pinned Aeneas revision requires that toolchain; the main package continues to
build natively with Lean 4.36. `robust_open_correct` and the triple-factory
theorems remain separate polynomial-level results: the bridge identifies the
extracted specifications with their main-model formulas, while the main
package supplies reconstruction and robustness under their explicit quorum
and degree hypotheses.

The checked principal theorems report only `propext`, `Classical.choice`
(displayed as `choice` in the signing package), and `Quot.sound` from
`#print axioms`.

## Trusted boundary

Extraction validates that the supported Rust functions have Lean models; it does
not prove those models faithful to Rust or machine code by itself. The following
must remain explicit in any resulting theorem:

- hax/Charon/Aeneas translation and their models of Rust core/std;
- the `ZMod q` models of k256 scalar conversion, arithmetic, inversion,
  equality, and `CtOption`;
- the signing package's exponent-form model of the prime-order point group,
  including its identity, generator, addition, scalar multiplication, and
  equality operations; this is not a verification of k256's affine/projective
  representation or curve implementation;
- the opening scenario's ordered-entry-list model of `BTreeMap` and its
  iterator; ordering is preserved by the supplied entry list, while key
  uniqueness is an explicit hypothesis of the disjointness theorem rather than
  an encoded type invariant;
- the DLEQ challenge and batch-weight functions are deterministic functional
  models, not SHA-256 implementations or random-oracle security proofs; RNG
  sampling is a state-transition contract, not a uniformity or CSPRNG proof;
- the Rust `batch_equations` loop remains opaque because Aeneas cannot
  translate its nested borrow structure. Its Lean definition computes the
  specified weighted equations and allocation-overflow behavior, but that loop
  body is not extraction-verified;
- full commit–reveal/RNG orchestration for keygen, triple generation, presign,
  refresh, and re-sharing is not extraction-verified. The pinned Aeneas backend
  rejects early returns inside those loops. The checked protocol coverage is
  the pure T3, Beaver, nonce-check, refresh, and re-sharing kernels above, not
  a whole-session refinement theorem;
- the ASCII model of the static abort-detail string conversion;
- panic freedom beyond the proved cases; other functions and failure sources
  need separate proofs;
- randomness, erasure, side-channel resistance, and persistent/network behavior,
  which are outside these functional formulas.

The checked goals remain deliberately narrow. For `lagrange_coeffs_at`, the two
top-level theorems cover both sides of the party-list uniqueness split within
the external model. For `combine`, the theorems cover valid quorum success,
identifiable abort, and insufficient all-valid inputs, subject to their stated
validity and nodup preconditions. For openings, the theorems cover fail-fast
success and abort plus robust filtering, returned blame, reconstruction, and
insufficient valid quorums.

No full-crate, `k256`-internal, node-transport, or compiled-code equivalence is
claimed by this track.
