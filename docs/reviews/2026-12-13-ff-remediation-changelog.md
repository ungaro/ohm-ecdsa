# Reviewer cover note — FF-1 through FF-3

**Baseline:** `7cd4276`.
**Review record:** [`2026-12-13-ff-review.md`](./2026-12-13-ff-review.md).
**Objects:** [`../remediation/H4.md`](../remediation/H4.md),
`remediation/src/offline.rs`, and `remediation/tests/remediation.rs`.
**Status:** unreviewed remediation; the repository remains **UNSOUND**.

## FF-1 — one-reveal premise

`H4.md` §5 now states explicitly that an honest dealer must produce at most one
reveal per `(sid, phase, round, dealer)` slot. Re-running a slot with fresh
randomness could otherwise mix an authentic reveal from one run with an authentic
share from another. The scheduled profile's admission/start-time rules supply the
premise. The standalone core-envelope token remains excluded from the legacy
auditor until the legacy path provides the same guarantee.

## FF-2 — agreed-value chain selection

`broadcast_with_chains` no longer stores the first initial candidate blindly. It
retains the initial chains and selects the one whose payload equals the final
agreed bytes. This is the evidence-chain rule a distributed node must implement;
it does not claim to provide per-node storage itself.

## FF-3 — adversarial delivery coverage

- Added `OfflineFault::DelayBroadcastCandidate`, keyed by the SHA-256 payload
  digest in addition to round/sender/relayer/receiver. Candidate-specific delays
  take precedence over link-wide delays for both initial chains and relays.
- Generalized the presign fixture and added a 3-of-5 (`T = 3`) driver execution.
  Candidate A travels initially through party 2 and candidate B through party 3;
  the schedule exercises length-three chains and relays of relays before the
  equivocation is blamed with no live records.
- Added matched accept/reject controls for the same delivery paths. A length-two
  broadcast relay arriving at `deadline−1` is accepted and its malformed payload
  is attributed; arrival at `deadline` is rejected. A bad private share at
  `deadline−1` produces signed evidence; at `deadline` it is missing and the bad
  public defense instead determines the attributed abort.

The full remediation suite now has **35 tests**: 29 scheduled/intent integration
cases, 5 evidence cases, and one internal completion-capability mutation test.

## Verification

- `cargo test --workspace`: **268 passed** — 123 core, 110 node, 35 remediation.
- `cargo clippy -p ohm-ecdsa-remediation --all-targets --no-deps -- -D warnings`:
  passed.
- `cargo +1.75.0 check --workspace --all-targets`: passed.
- Formatting and `git diff --check`: passed.
- The 11-page paper rebuilt successfully after the test-count update.

## Requested review and boundaries

Please check the one-reveal premise, agreed-payload chain selection, candidate-
specific delay precedence, and whether the 3-of-5 and matched-boundary schedules
cover FF-3 without overclaiming security outside the timing model.

This remains an in-process reference model. There is no mesh, per-process key
separation, durable remediation journal, or measured preparation bound. The
standalone token is still not integrated into the legacy auditor. No Pedersen
protocol code, complete C2/C5 proof, or security-status upgrade is claimed.
