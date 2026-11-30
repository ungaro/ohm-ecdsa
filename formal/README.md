# OHM-ECDSA formal core (Lean 4)

This is a separate **Lean 4 + Mathlib** Lake package, not a member of the
Rust Cargo workspace. It machine-checks a growing mathematical model of the
protocol; it does not yet prove that the Rust implementation implements that
model.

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
- `OhmEcdsa/Feldman.lean` (SPEC §4.2)
  - `evalCommitment_eq_eval_smul`: `Σ_e x^e • (a_e • g) = p(x) • g`.
  - `accepts_eval`: the correct scalar share passes point-equality
    verification.
  - `accepts_iff`: under the explicit prime-order-group abstraction
    (`NoZeroSMulDivisors` and a nonzero generator), exactly the correct scalar
    share is accepted.
  - `evalCommitment_add`: commitment evaluation is additive.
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
- `OhmEcdsa/Shamir.lean` also proves that reconstruction commutes with
  addition and scalar multiplication of share functions.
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

## Scope and non-claims

This milestone proves algebraic properties over an abstract field and scalar
module and instantiates the secp256k1 scalar field. Its `Secp256k1Point` is an
exponent-form cyclic-group representative, not an elliptic-curve point type;
it must not be used to claim discrete-log hardness. The conversion function
`r = F(k•G)`, low-`s` normalization, and Rust implementation equivalence are
not yet formalized. Neither are transport, evidence, computational
privacy/unforgeability, ROM/AGM/EC-GGM reductions, UC security, adaptive
corruption, or the G1 heuristic. The robustness theorem covers quorum
reconstruction, not network liveness or blame-token soundness.

The next useful milestone is an explicit elliptic-curve point model and the
ECDSA conversion-function correctness statement. Full computational
reductions remain a separate, substantially larger formalization effort.
