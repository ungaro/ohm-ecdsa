# Documentation and security-review guide

> **CURRENT STATUS: UNSOUND.** Begin with [`SECURITY.md`](./SECURITY.md), not
> the historical protocol or proof claims. The external review confirmed key
> recovery and invalid security arguments. Nothing here is production-security
> certification, a UC-security theorem, or a freedom-to-operate opinion.

## 1. Reviewer reading order

1. **Current security status:** [`SECURITY.md`](./SECURITY.md).
2. **External cryptographic review:**
   [`reviews/2026-12-01-external-review.md`](./reviews/2026-12-01-external-review.md).
3. **Post-review claim ledger:** [`PROOF_STATUS.md`](./PROOF_STATUS.md). This
   supersedes historical labels elsewhere.
4. **Active remediation design:** [`remediation/C1-H1.md`](./remediation/C1-H1.md)
   and [`remediation/STATE_MACHINES.md`](./remediation/STATE_MACHINES.md), covering
   asynchronous online signing and scheduled offline broadcast, together with
   the [R-1–R-8](./reviews/2026-12-02-c1-h1-design-review.md),
   [S-1–S-6](./reviews/2026-12-02-c1-h1-design-review-2.md),
   [T-1–T-6](./reviews/2026-12-02-c1-h1-design-review-3.md),
   [U-1/U-2](./reviews/2026-12-02-c1-h1-design-review-4.md),
   [V-1–V-4](./reviews/2026-12-02-c1-h1-design-review-5.md),
   [W-1–W-4](./reviews/2026-12-02-c1-h1-design-review-6.md), and
   [X-1/X-2](./reviews/2026-12-02-c1-h1-design-review-7.md) reviews. Evidence:
   [`remediation/DOLEV_STRONG_PROOF.md`](./remediation/DOLEV_STRONG_PROOF.md),
   [`../formal/OhmEcdsa/IntentSafety.lean`](../formal/OhmEcdsa/IntentSafety.lean), and
   [`../formal/OhmEcdsa/IntentSystem.lean`](../formal/OhmEcdsa/IntentSystem.lean).
   Reference implementation: [`../remediation/README.md`](../remediation/README.md).
5. **Historical threat model and protocol:** [`THREATMODEL.md`](./THREATMODEL.md)
   and [`../SPEC.md`](../SPEC.md). Read their withdrawal notices; the legacy
   flows are not deployment instructions.
6. **Withdrawn proof manuscript:** [`proof/PROOF.md`](./proof/PROOF.md), useful
   for locating the failed G4/L2/§13 arguments and the surviving algebra.
7. **Paper history:** [`paper/OHM-ECDSA.md`](./paper/OHM-ECDSA.md) and
   [`paper/main.pdf`](./paper/main.pdf), both marked with the security
   withdrawal.
8. **Machine-checked mathematics:** [`../formal/README.md`](../formal/README.md),
   [`../formal/PROOF.md`](../formal/PROOF.md), and
   [`../formal/RUST_REFINEMENT.md`](../formal/RUST_REFINEMENT.md). These cover
   honest-case algebra and selected pure kernels under explicit hypotheses.
9. **Implementation evidence:** [`TRACEABILITY.md`](./TRACEABILITY.md) and
   [`ARCHITECTURE.md`](./ARCHITECTURE.md). Tests demonstrate behavior, not the
   missing adversarial guarantees.
10. **Deployment interpretation:** [`runbook.md`](./runbook.md) is frozen and
    must not be used to operate a signing committee.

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
| Remediation reference | `remediation/` | Isolated certified-signing/scheduled-broadcast state machines, signed complaint evidence, driver-bound H-4 tokens, Pedersen/`OpenPower`/product-proof primitives, strict per-node scheduled DKG→presign→certified-sign plus real-TCP and public-state journal integration, and 65 remediation tests | Pedersen protocol drivers, secret/mid-round recovery, or production security |
| Sage probe | `analysis/` | Small-scale empirical evidence about G1 and a positive control | A proof at secp256k1 scale |
| EVM/frontend demos | `demo-evm/`, `frontend/` | End-to-end interoperability and interactive explanation | Mainnet readiness or protocol security |

The main implementation entry points are the core library at the repository
root and the networked companion in [`../node/README.md`](../node/README.md).

## 3. Current claim boundaries

- **C1–C6 are withdrawn as system-security claims.** See the finding-by-finding
  ledger in [`PROOF_STATUS.md`](./PROOF_STATUS.md).
- **Packed mode is broken**, legacy S1 signing is unsafe, and the KI storage
  relaxation is revoked.
- **No valid unforgeability reduction remains.** The actual auxiliary
  `(R, k⁻¹·G, k⁻¹·X, share points)` view needs a new argument or a hiding-
  commitment redesign.
- **Offline broadcast and key safety depend on timing.** Scheduled DKG/presign
  rounds use `sid = H(SessionConfig)`, arithmetic origins
  `O_k = start_time + (k−1)·(T·W + Δ_prep)`, bounded early buffering, and
  `W ≥ σ + d`, where `d` is accept-to-accept and includes relay signing.
  Private, complaint, and defense slots have fixed schedules and deadlines.
  P1–P4 split-view privacy is unproved, so this is a key-safety assumption.
- **Online signing-key uniqueness is designed to be asynchronous.** Direct
  signed intents require `q = ⌊(n+f)/2⌋ + 1` durable, at-most-once
  acknowledgements. Positive current-process presign provenance blocks restored
  or unknown ids, and `(X,id)`-keyed consumption survives same-committee
  refresh. Running-machine snapshot/clone/fork rollback is excluded.
- Secret presignatures in the remediation profile are memory-only; persistent
  storage retains tombstones and public accountability state.
- The Lean development checks honest-case algebraic and abstract state-machine
  properties. Extraction covers selected pure kernels; it does not establish
  adversarial sessions, storage, networking, or compiled-code equivalence.
- Re-randomization and G1 remain frozen research items, not mitigations for the
  confirmed attacks.
- Patent material is engineering analysis for counsel, not legal advice or FTO.

## 4. Active review questions

1. Do `formal/OhmEcdsa/IntentSafety.lean` and `IntentSystem.lean` establish the
   local I1–I4 invariants and the event-sourced two-release I5 theorem without
   constraining Byzantine histories, with rollback, signature authenticity, and
   continuous non-rewound execution left explicit?
2. Does [`remediation/DOLEV_STRONG_PROOF.md`](./remediation/DOLEV_STRONG_PROOF.md)
   prove agreement, validity, and termination for the exact arithmetic-origin,
   preparation-gap, early-buffering, two-candidate schedule, including full-length
   chains accepted early and the earlier-honest-signer argument?
3. Can split-view privacy for P1–P4 be proved, or must every offline theorem
   retain the timing bound as a key-safety assumption?
4. Is the [`C-3/H-3 game sequence`](./remediation/C3-H3-GAMES.md) valid hop by
   hop: public bad-event checks, straight-line EC-GGM extraction, exact OHM joint
   distributions, abort/query accounting with capped `U`, and the `Q_X` Theorem-3
   reduction?
5. The isolated signed-private-message complaint rule is confirmed at `9c34f8f`;
   can it be composed under the explicit CC-1 defense-revelation/timing assumption?
   Review of `7cd4276` found no honest-dealer framing in the
   [H-4 token candidates](./remediation/H4.md), subject to their one-reveal-per-slot
   premise. Does the newly documented premise cover standalone and scheduled use,
   and does the driver retain the chain for the agreed payload rather than merely
   the first candidate?

These questions follow the confirmed break; they are not assertions that the
current implementation is safe.

## 5. Reproduce the public artifacts

```bash
# Rust core + node + isolated remediation: 268 tests at the documented revision
cargo test --workspace

# Remediation profile only
cargo test -p ohm-ecdsa-remediation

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

- [`SECURITY.md`](./SECURITY.md) — **current authoritative UNSOUND status**.
- [`reviews/2026-12-01-external-review.md`](./reviews/2026-12-01-external-review.md) — full external cryptographic review.
- [`reviews/2026-12-02-c1-h1-design-review.md`](./reviews/2026-12-02-c1-h1-design-review.md) — R-1–R-8 review of the first remediation design.
- [`reviews/2026-12-02-c1-h1-design-review-2.md`](./reviews/2026-12-02-c1-h1-design-review-2.md) — conditional C-1 assessment and S-1–S-6 review of revision 2.
- [`reviews/2026-12-02-c1-h1-design-review-3.md`](./reviews/2026-12-02-c1-h1-design-review-3.md) — conditional signing assessment and T-1–T-6 review of revision 3.
- [`reviews/2026-12-02-c1-h1-design-review-4.md`](./reviews/2026-12-02-c1-h1-design-review-4.md) — conditional assessment and U-1/U-2 review of revision 4.
- [`reviews/2026-12-02-c1-h1-design-review-5.md`](./reviews/2026-12-02-c1-h1-design-review-5.md) — conditional assessment and V-1–V-4 review of revision 5.
- [`reviews/2026-12-02-c1-h1-design-review-6.md`](./reviews/2026-12-02-c1-h1-design-review-6.md) — executed Lean checks and W-1–W-4 review of revision 6.
- [`reviews/2026-12-02-c1-h1-design-review-7.md`](./reviews/2026-12-02-c1-h1-design-review-7.md) — clean rebuild and X-1/X-2 review of revision 7.
- [`reviews/2026-12-02-remediation-implementation-changelog.md`](./reviews/2026-12-02-remediation-implementation-changelog.md) — baseline reviewer changelog for the isolated C-1/H-1 implementation and C-3/H-3 candidate.
- [`reviews/2026-12-02-remediation-implementation-review.md`](./reviews/2026-12-02-remediation-implementation-review.md) — executed Y-1–Y-5 implementation review and conditionally-sound C-3/H-3 plan assessment with Z-1–Z-4.
- [`reviews/2026-12-02-yz-remediation-changelog.md`](./reviews/2026-12-02-yz-remediation-changelog.md) — implementation corrections, the executing Y-4 reference driver/capability boundary, regression tests, and C-3/H-3 documentation responses.
- [`reviews/2026-12-03-offline-driver-review.md`](./reviews/2026-12-03-offline-driver-review.md) — executed AA-1–AA-4 offline-driver findings and Z-3 source-verification request.
- [`reviews/2026-12-03-aa-remediation-changelog.md`](./reviews/2026-12-03-aa-remediation-changelog.md) — degree checks, defense-based recovery, all-complaints adjudication, transcript binding, and pinned Theorem 3 evidence.
- [`reviews/2026-12-03-bb1-review.md`](./reviews/2026-12-03-bb1-review.md) — BB-1 private-state complaint-adjudication finding and confirmation that Z-1–Z-4 are closed.
- [`reviews/2026-12-03-bb1-h2-remediation-changelog.md`](./reviews/2026-12-03-bb1-h2-remediation-changelog.md) — signed private-message evidence, framing-free defense outcomes, and regression evidence.
- [`reviews/2026-12-03-cc1-review.md`](./reviews/2026-12-03-cc1-review.md) — BB-1/H-2 confirmation and the CC-1 public-defense/timing key-safety consequence.
- [`reviews/2026-12-03-c3-h3-games-changelog.md`](./reviews/2026-12-03-c3-h3-games-changelog.md) — cover note and review scope for the C-3/H-3 game-sequence/query-accounting proof draft.
- [`reviews/2026-12-03-dd-review.md`](./reviews/2026-12-03-dd-review.md) — conditional game-sequence assessment and DD-1–DD-4 soundness/state/sign/`U` findings.
- [`reviews/2026-12-03-dd-remediation-changelog.md`](./reviews/2026-12-03-dd-remediation-changelog.md) — straight-line EC-GGM extraction and DD-1–DD-4 responses for line-by-line review.
- [`reviews/2026-12-03-h4-remediation-changelog.md`](./reviews/2026-12-03-h4-remediation-changelog.md) — isolated H-4 signed-reveal token implementation, original-forgery regression, signed mutations, and verification results.
- [`reviews/2026-12-03-ee-review.md`](./reviews/2026-12-03-ee-review.md) — DD closure confirmation and EE-1/EE-2 challenge-grinding/generic-model findings.
- [`reviews/2026-12-03-ee-h4-integration-changelog.md`](./reviews/2026-12-03-ee-h4-integration-changelog.md) — EE proof corrections and scheduled-driver H-4 evidence integration for external review.
- [`reviews/2026-12-13-ff-review.md`](./reviews/2026-12-13-ff-review.md) — EE closure and conditional H-4 assessment, with FF-1–FF-3 premise/evidence-chain/delivery findings.
- [`reviews/2026-12-13-ff-remediation-changelog.md`](./reviews/2026-12-13-ff-remediation-changelog.md) — FF-1–FF-3 responses, candidate-selective 3-of-5 schedules, matched deadline controls, and verification.
- [`reviews/2026-12-13-gg-review.md`](./reviews/2026-12-13-gg-review.md) — GG-1 confirmed that the driver tests could pass without relaying.
- [`reviews/2026-12-13-gg-remediation-changelog.md`](./reviews/2026-12-13-gg-remediation-changelog.md) — honest-receiver decision aggregation and built-in relay-suppression non-vacuity controls.
- [`remediation/C1-H1.md`](./remediation/C1-H1.md) — revision 8 asynchronous online-signing, scheduled offline-broadcast, and public complaint-evidence repair.
- [`remediation/STATE_MACHINES.md`](./remediation/STATE_MACHINES.md) — normative admission, slot, signing, release, restart, and refresh transitions.
- [`remediation/DOLEV_STRONG_PROOF.md`](./remediation/DOLEV_STRONG_PROOF.md) — exact scheduled-broadcast proof draft.
- [`remediation/H4.md`](./remediation/H4.md) — conditionally reviewed core-envelope and scheduled-driver dealt-share token repairs binding signed reveals and private evidence; the one-reveal premise is documented, legacy H-4 remains unchanged.
- [`remediation/C3-H3.md`](./remediation/C3-H3.md) — full-Pedersen construction, `OpenPower`/product proofs, and external-challenge simulation; Z-1–Z-4 are closed at the design level.
- [`remediation/C3-H3-GAMES.md`](./remediation/C3-H3-GAMES.md) — G0–G6 proof draft with public bad events, straight-line EC-GGM extraction, exact `(v,R)`/P4/signing distributions, capped abort/query accounting, and the assembled candidate bound; EE-1/EE-2 closed at `7cd4276`, with §6/G6 still requiring a complete proof.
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
- [`../remediation/README.md`](../remediation/README.md) — isolated certified-
  signing and scheduled-broadcast implementation, tests, and integration limits.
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
