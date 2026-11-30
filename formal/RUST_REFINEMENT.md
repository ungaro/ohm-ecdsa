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

## Current checked result

The `sign-share` package proves `ohm_ecdsa.sign_share_correct`: the extracted
Rust function returns the original party index and exactly
`signShareSpec m r u z = m·u + r·z`. Its `#print axioms` output contains only
`propext`, `Classical.choice`, and `Quot.sound`.

The proof is in
`proofs/sign-share/lean/SignShare/Verification/ProofObligations.lean`. The
handwritten external model identifies scalars with `ZMod q` and models Rust
scalar addition/multiplication by the corresponding ring operations. This is a
proof about the extracted Rust control flow **relative to that k256 contract**,
not a verification of k256 itself. The Shamir scenario is currently extracted
but not yet proved.

## Trusted boundary

Extraction validates that the supported Rust functions have Lean models; it does
not prove those models faithful to Rust or machine code by itself. The following
must remain explicit in any resulting theorem:

- hax/Charon/Aeneas translation and their models of Rust core/std;
- `k256` scalar and curve operations, until those external primitives are
  separately verified;
- panic freedom, which requires proofs beyond successful extraction;
- randomness, erasure, side-channel resistance, and persistent/network behavior,
  which are outside these functional formulas.

The initial proof goal is deliberately narrow: extracted `sign_share` returns a
share whose scalar is `signShare m r u z`. The Shamir goal is larger because the
extracted nested loops must also be shown equivalent to the explicit finite
products and to handle the zero-denominator panic correctly.

No full-crate, `k256`-internal, node-transport, or compiled-code equivalence is
claimed by this spike.
