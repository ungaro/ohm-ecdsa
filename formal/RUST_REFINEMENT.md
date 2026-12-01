# Rust→Lean refinement track

This document defines the scope of the hax/Aeneas verification track. It is not
currently a claim of full Rust implementation equivalence.

## Extraction targets

`hax.toml` pins two narrow scenarios:

- `sign-share`: extracts `sign_share`, `sign::combine`, and the required VSS
  helpers, including commitment evaluation, share verification, scaling,
  zero-padded addition, verified share filtering, quorum checks, truncation,
  and Shamir interpolation.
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

The proofs are in the packages' respective
`Verification/ProofObligations.lean` files. Their list-indexed specifications
mirror the main `OhmEcdsa/Shamir.lean` development. The generated packages use
separate builds and do not import that package, so no direct cross-package
equality theorem is claimed. The signing package contains its own checked copy
of the required Shamir results rather than relying on an unverified linkage.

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
- the ASCII model of the static abort-detail string conversion;
- panic freedom beyond the proved cases; other functions and failure sources
  need separate proofs;
- randomness, erasure, side-channel resistance, and persistent/network behavior,
  which are outside these functional formulas.

The checked goals remain deliberately narrow. For `lagrange_coeffs_at`, the two
top-level theorems cover both sides of the party-list uniqueness split within
the external model. For `combine`, the theorems cover valid quorum success,
identifiable abort, and insufficient all-valid inputs, subject to their stated
validity and nodup preconditions.

No full-crate, `k256`-internal, node-transport, or compiled-code equivalence is
claimed by this track.
