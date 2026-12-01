# Rust→Lean refinement track

This document defines the scope of the hax/Aeneas verification track. It is not
currently a claim of full Rust implementation equivalence.

## Extraction targets

`hax.toml` pins two narrow scenarios:

- `sign-share`: `ohm_ecdsa::protocol::sign::sign_share`, whose target is the
  existing Lean `signShare` equation `m·u + r·z`.
- `shamir-lagrange`:
  `ohm_ecdsa::primitives::shamir::lagrange_coeffs_at`, whose target is the
  explicit nested-product `lagrangeCoefficient` and
  `reconstruct_eq_explicit_sum` in `OhmEcdsa/Shamir.lean`.

With hax 0.5.0 installed, regenerate both Lean packages with:

```bash
cargo hax extract --locked sign-share shamir-lagrange
```

Each package pins its own Lean, Aeneas, hax-lean, and Mathlib revisions. Build
with `lake exe cache get` followed by `lake build` in the generated package.
Local tool installations and caches belong under the gitignored `.tools/`.

## Current checked results

The `sign-share` package proves `ohm_ecdsa.sign_share_correct`: the extracted
Rust function returns the original party index and exactly
`signShareSpec m r u z = m·u + r·z`. The proof is in
`proofs/sign-share/lean/SignShare/Verification/ProofObligations.lean`.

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
  `Error.panic` at the top level.

These results are in
`proofs/shamir-lagrange/lean/ShamirLagrange/Verification/ProofObligations.lean`.
The list-indexed `lagrangeCoefficient` mirrors the explicit finite-product
specification in the main `OhmEcdsa/Shamir.lean` development. The generated
package has a separate Lean toolchain and does not import that package, so no
direct cross-package equality theorem is claimed.

Both external models identify scalars with `ZMod q`; Shamir also models integer
conversion, subtraction, inversion, and `CtOption` mathematically. These are
proofs about extracted Rust control flow **relative to the k256 contract**, not
verification of k256 itself. The checked `sign_share`,
`lagrange_coeffs_at_correct`, and `lagrange_coeffs_at_panics_of_not_nodup`
theorems report only `propext`, `Classical.choice`, and `Quot.sound` from
`#print axioms`.

## Trusted boundary

Extraction validates that the supported Rust functions have Lean models; it does
not prove those models faithful to Rust or machine code by itself. The following
must remain explicit in any resulting theorem:

- hax/Charon/Aeneas translation and their models of Rust core/std;
- `k256` scalar and curve operations, until those external primitives are
  separately verified;
- panic freedom beyond the proved `lagrange_coeffs_at` nodup success and
  duplicate-input failure cases; other functions and failure sources need
  separate proofs;
- randomness, erasure, side-channel resistance, and persistent/network behavior,
  which are outside these functional formulas.

The checked goals are deliberately narrow: extracted `sign_share` returns a
share whose scalar is `signShare m r u z`, and extracted `lagrange_coeffs_at`
returns the explicit finite-product coefficients for distinct parties or panics
for every duplicate-party input. Together the two Shamir theorems cover both
cases of the party-list uniqueness split, within the external primitive model.

No full-crate, `k256`-internal, node-transport, or compiled-code equivalence is
claimed by this spike.
