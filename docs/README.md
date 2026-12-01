# Documentation and external-review guide

This is the documentation index and recommended reading order for an external
cryptographer. OHM-ECDSA is an **unreviewed protocol draft with an unaudited
reference implementation**. Nothing in this repository is a production-security
certification, a UC-security theorem, or a freedom-to-operate opinion.

## 1. Reviewer reading order

1. **Scope and adversary:** [`THREATMODEL.md`](./THREATMODEL.md). Start here for
   static corruptions, honest majority, rushing behavior, timing, channels,
   storage obligations, and explicit non-claims.
2. **Protocol:** [`../SPEC.md`](../SPEC.md), especially §2–§10. This is the
   normative protocol specification and notation source.
3. **Claimed security result:** [`proof/PROOF.md`](./proof/PROOF.md), with
   [`PROOF_STATUS.md`](./PROOF_STATUS.md) alongside it. The status ledger is the
   quickest way to distinguish proved statements, named assumptions, proof
   sketches, and UC roadmap items.
4. **Paper presentation:** [`paper/OHM-ECDSA.md`](./paper/OHM-ECDSA.md) or the
   typeset [`paper/main.pdf`](./paper/main.pdf). The paper is a summary; the
   proof working document and status ledger carry the finer-grained claims.
5. **Machine-checked mathematics:** [`../formal/README.md`](../formal/README.md)
   and [`../formal/PROOF.md`](../formal/PROOF.md). These explain the 117-theorem
   Lean development and its exact curve/subgroup model.
6. **Rust extraction boundary:**
   [`../formal/RUST_REFINEMENT.md`](../formal/RUST_REFINEMENT.md) and
   [`../proofs/README.md`](../proofs/README.md). These distinguish checked pure
   protocol kernels from unverified session orchestration and trusted models.
7. **Implementation evidence:** [`TRACEABILITY.md`](./TRACEABILITY.md), mapping
   claims to code and positive/negative tests, and
   [`ARCHITECTURE.md`](./ARCHITECTURE.md) for repository and module navigation.
8. **Deployment interpretation:** [`runbook.md`](./runbook.md). This is operator
   guidance for research deployments, not evidence of production readiness.

## 2. Separate the assurance layers

The repository deliberately contains several kinds of evidence. They are not
interchangeable:

| Layer | Artifact | What it supports | What it does not establish |
|---|---|---|---|
| Protocol specification | `SPEC.md` | Message flows, formulas, fault rules, deployment MUSTs | Security merely by being specified |
| Manuscript proof | `docs/proof/PROOF.md` | Game-based arguments with per-lemma model labels | External validation, UC security, adaptive security |
| Lean model | `formal/` | Kernel-checked algebra, explicit curve/subgroup results, abstract state machines | Computational ROM/AGM/EC-GGM reductions |
| Rust→Lean extraction | `proofs/` | Functional formulas and branches for selected pure Rust kernels | Whole-session, whole-crate, `k256`-internal, network, storage, or compiled-code equivalence |
| Rust tests and fuzzing | `tests/`, `node/tests/`, `fuzz/` | Behavioral corroboration, fault attribution, regression detection | Cryptographic proof obligations |
| Sage probe | `analysis/` | Small-scale empirical evidence about G1 and a positive control | A proof at secp256k1 scale |
| EVM/frontend demos | `demo-evm/`, `frontend/` | End-to-end interoperability and interactive explanation | Mainnet readiness or protocol security |

The main implementation entry points are the core library at the repository
root and the networked companion in [`../node/README.md`](../node/README.md).

## 3. Current claim boundaries

- The game-based manuscript claim is stated in **AGM+ROM under ECDLP and the
  Groth–Shoup presignature-ECDSA assumption**; the later U1 assembly is stated
  in **EC-GGM+ROM**. Neither is a plain-ROM theorem.
- Corruptions are **static**, malicious, and rushing, with at most `T−1`
  corrupted parties and `n ≥ 2T−1`.
- Overall **UC realization is not proved**. U3 is explicitly proved only at the
  hybrid-argument level, with the realization/indexing items listed in the
  proof and status ledger.
- Multiplicative nonce re-randomization is **experimental and default-off**.
  Its lemma remains a proof sketch with the named G1 heuristic and a GGM model
  note. The Sage results are small-scale evidence only.
- The Lean development proves algebraic and state-machine properties. The
  extraction bridge adds selected Rust-kernel conformance results, but full
  commit–reveal/RNG orchestration remains outside that proof.
- Key-dependent presignatures are single-use and key-equivalent. Storage
  rollback detection is not whole-directory rollback prevention.
- Patent material is engineering analysis for counsel, not legal advice. Open
  source and defensive publication do not by themselves establish FTO.

See [`PROOF_STATUS.md`](./PROOF_STATUS.md) for the authoritative per-lemma
labels and [`THREATMODEL.md`](./THREATMODEL.md) for operational assumptions.

## 4. High-value external-review questions

1. Is the game sequence and session-composition argument sufficient for the
   claimed game-based functionality, especially the extra transcript beyond
   the Groth–Shoup oracle interface?
2. Is the AGM representation extraction and simultaneous-embedding argument in
   proof §7.3 faithful to the model and free of hidden adaptive-choice issues?
3. Is the corrected simulator-trapdoor treatment of the P4 `ε′` opening in
   proof §§12–13 valid, and exactly which privacy statement does it establish?
4. Does the U3 write-up support its stated hybrid-argument-level UC claim, and
   what precisely remains for a full UC realization theorem?
5. Can G1 be proved, replaced by a standard assumption, or sharply bounded?
   Are the small-field probe and its random-function/Wagner controls modeling
   the intended adversary?
6. Are the single-use, poisoning, restart, refresh, and re-sharing obligations
   sufficient at the protocol/implementation boundary?

These are review questions, not assertions that a defect is known.

## 5. Reproduce the public artifacts

```bash
# Rust core + node: 233 tests at the documented revision
cargo test --workspace

# Main Lean development and theorem-axiom audit
cd formal
lake build
lake env lean Audit.lean

# EVM demo, without a live RPC endpoint
cd ../demo-evm
cargo test

# Browser/wasm wrapper checks (build frontend/pkg first)
cd ../frontend
node smoke.mjs
```

Formal extraction build/regeneration instructions are in
[`../proofs/README.md`](../proofs/README.md). Fuzzing instructions and the
archived run scope are in [`../fuzz/README.md`](../fuzz/README.md). The G1 probe
is run with `sage analysis/g1_probe.sage`; see
[`../analysis/README.md`](../analysis/README.md).

Tests, builds, empirical probes, and testnet transactions corroborate different
parts of the system. None substitutes for external cryptographic review.

## 6. Complete document index

### Protocol and security

- [`../SPEC.md`](../SPEC.md) — authoritative protocol specification, security
  sketch/pointers, patent analysis, deployment topologies, comparison.
- [`THREATMODEL.md`](./THREATMODEL.md) — concise security model and non-claims.
- [`proof/PROOF.md`](./proof/PROOF.md) — game-based proof working document and
  UC roadmap/framework.
- [`PROOF_STATUS.md`](./PROOF_STATUS.md) — per-claim status ledger.
- [`TRACEABILITY.md`](./TRACEABILITY.md) — claims → implementation → tests.
- [`USE_CASES.md`](./USE_CASES.md) — dated protocol/implementation comparisons
  and informative deployment scenarios (not security or legal evidence).
- [`paper/OHM-ECDSA.md`](./paper/OHM-ECDSA.md), `paper/main.tex`, and
  `paper/main.pdf` — paper source and typeset output.

### Implementation and operation

- [`../README.md`](../README.md) — project overview and quick start.
- [`ARCHITECTURE.md`](./ARCHITECTURE.md) — implementation status, module map,
  and known engineering limitations.
- [`../node/README.md`](../node/README.md) — real TCP/mTLS node, ceremony,
  durable stores, robust drivers, CLI, and tests.
- [`runbook.md`](./runbook.md) — research-deployment operations and incidents.
- [`diagrams.md`](./diagrams.md) — Mermaid walkthroughs.
- [`../demo-evm/README.md`](../demo-evm/README.md) — Sepolia/Plume testnet demo
  and the nonce-reuse incident retrospective.
- [`../frontend/README.md`](../frontend/README.md) — wasm explainer and live
  testnet visualization; vendored three.js provenance is in
  `frontend/vendor/README.md`.

### Formal and empirical assurance

- [`../formal/README.md`](../formal/README.md) — Lean build and checked results.
- [`../formal/PROOF.md`](../formal/PROOF.md) — theorem meanings and boundaries.
- [`../formal/RUST_REFINEMENT.md`](../formal/RUST_REFINEMENT.md) — extraction
  coverage, direct theorem bridges, and trusted base.
- [`../proofs/README.md`](../proofs/README.md) — extraction package layout and
  reproducible builds.
- [`../analysis/README.md`](../analysis/README.md) — G1 probe design/results.
- [`../fuzz/README.md`](../fuzz/README.md) — decoder fuzzing scope and setup.

### Project and legal

- [`../AGENTS.md`](../AGENTS.md) — contributor/agent conventions and exhaustive
  test inventory.
- [`fto-briefing.md`](./fto-briefing.md) — materials and questions for patent
  counsel; not legal advice.
- [`../LICENSE`](../LICENSE) — Apache-2.0 code license. The paper states its
  separate CC-BY-4.0 license.
