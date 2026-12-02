# Rust→Lean extraction packages

> **Protocol status: UNSOUND.** These packages verify selected pure-kernel
> models only. They do not cover the confirmed signing, broadcast, storage, or
> proof failures. See [`../docs/SECURITY.md`](../docs/SECURITY.md) and M-9.

This directory contains the hax/Aeneas extraction packages and the handwritten
bridge that identifies extracted pure-kernel specifications with the main Lean
model. **This is a partial Rust→Lean refinement result, not whole-session or
compiled-code equivalence.** Start with
[`../formal/RUST_REFINEMENT.md`](../formal/RUST_REFINEMENT.md) for theorem-level
coverage and the complete trusted boundary.

## Package layout

| Package | Toolchain | Role |
|---|---|---|
| `shamir-lagrange/lean` | Lean 4.35 + pinned Aeneas/Mathlib | Extracted Lagrange coefficient and interpolation loops, including specified panic branches |
| `sign-share/lean` | Lean 4.35 + pinned Aeneas/Mathlib | Extracted VSS/opening/signing helpers, DLEQ and batch fallback, triple T3, presign Beaver/nonce, refresh and re-sharing kernels |
| `bridge/lean` | Lean 4.35 | Imports both extraction packages and the main `formal/` development; proves direct specification bridges |

The main mathematical package in `formal/` uses Lean 4.36. The extraction and
bridge packages use Lean 4.35 because their pinned Aeneas revision requires it;
each package's `lean-toolchain` and `lake-manifest.json` fixes its own graph.
Do not treat these version differences as interchangeable toolchain targets.

Generated extraction files are committed for review and reproducibility.
`.lake/`, local toolchains, LLBC output, and extraction logs are gitignored.

## Checked coverage

The current packages check:

- Shamir coefficient/interpolation formulas and documented failure branches;
- Feldman evaluation, share verification, scaling, mixed-length addition, and
  constant addition;
- fail-fast and robust opening filters, exact blame, insufficient quorums, and
  reconstruction;
- `sign_share` and `sign::combine` success, abort, and insufficient-quorum
  branches;
- DLEQ `prove`, `verify`, all-valid `verify_batch` completeness, and the
  invalid-proof witness used by the individual fallback;
- triple T3 product/share classification, first-fault selection, and ordinary
  or batched weighted recombination;
- presign Beaver share/commitment formulas and nonce-point verification;
- refreshed shares, zero-constant and old-share public bindings, and weighted
  committee re-sharing;
- direct bridges to the main Lagrange, accepted/rejected-sender, DLEQ,
  degree-reduction, Beaver-opening, refresh, and re-sharing specifications.

The exact theorem names are indexed in
[`../formal/RUST_REFINEMENT.md`](../formal/RUST_REFINEMENT.md).

## Build the committed packages

With `elan`/`lake` available and dependencies restored:

```bash
cd proofs/shamir-lagrange/lean
lake exe cache get
lake build

cd ../../sign-share/lean
lake exe cache get
lake build

cd ../../bridge/lean
lake exe cache get
lake build
```

The bridge also audits its principal theorems. Expected axiom dependencies are
only Lean's standard logical axioms (`propext`, `Classical.choice`/`choice`,
and `Quot.sound`), as documented in the refinement guide.

## Regenerate extraction output

Install the pinned hax 0.5 toolchain, then run from the repository root:

```bash
cargo hax extract --locked sign-share shamir-lagrange
```

`hax.toml` is the extraction manifest. Local binaries/caches belong under the
gitignored `.tools/`. Regeneration can change generated files; review those
changes together with the handwritten verification and bridge modules.

## Trusted and unverified boundaries

The resulting theorems still rely on explicit models for:

- hax/Charon/Aeneas and Rust core/std translation;
- k256 scalar conversion/arithmetic/inversion and `CtOption` as `ZMod q`;
- the extraction package's exponent-form prime-order point group, not k256's
  internal affine/projective implementation;
- ordered-entry-list `BTreeMap` iteration, with key uniqueness supplied as a
  hypothesis where required;
- deterministic hash/challenge/batch-weight functions and an RNG transition
  contract, not SHA-256, random-oracle security, uniformity, or a CSPRNG;
- the opaque `batch_equations` functional contract, whose nested-borrow loop is
  not extraction-verified;
- the static abort-detail string model and only the explicitly proved panic
  cases.

Full commit–reveal/RNG orchestration for keygen, triple generation, presign,
refresh, and re-sharing is **not** extraction-verified: the pinned Aeneas
backend rejects early returns in those loops. Network behavior, persistence,
zeroization, side channels, whole-crate/k256 equivalence, and compiled machine
code are likewise outside the claim.

The main model's explicit secp256k1 curve/subgroup results are separately
documented in [`../formal/PROOF.md`](../formal/PROOF.md). Connecting those
mathematical results to this extraction track does not turn either track into
a computational security proof or a full implementation-refinement framework.
