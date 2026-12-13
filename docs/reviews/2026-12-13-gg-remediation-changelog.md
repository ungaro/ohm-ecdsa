# Reviewer cover note — GG-1 relay-test non-vacuity

**Baseline:** `86448cc`.
**Review record:** [`2026-12-13-gg-review.md`](./2026-12-13-gg-review.md).
**Objects:** `remediation/src/offline.rs` and `remediation/tests/remediation.rs`.
**Status:** unreviewed test-evidence remediation; the repository remains **UNSOUND**.

## Decision-loop correction

`broadcast_with_chains` no longer lets the designated sender's own slot determine
an equivocation result before any honest receiver is examined:

- Slots whose sender is marked corrupt by the active fault are excluded from the
  decision set. Relay suppression and delivery delays do not mark a sender corrupt.
- Every remaining receiver slot is decided before the function returns. Values
  must be byte-identical, and value-versus-`⊥` is an explicit disagreement.
- Equivocation abort is emitted only after collecting the honest-receiver
  outcomes, when their retained evidence contains two sender-signed candidates.

## Relay-required non-vacuity controls

Added `OfflineFault::SuppressRelays`, which retains accepted chains but discards
every relay in one sender's slot, matching the reviewer's scratch mutation without
changing `DolevStrongSlot::accept`.

- In the nonuniform honest full arc, round-1 direct delivery from party 1 to party
  2 arrives exactly at the deadline. Party 2 can therefore learn the value only
  through party 3's relay. The full presign and certified signature complete with
  relaying; `SuppressRelays` instead produces value-versus-`⊥` disagreement and no
  live records.
- In the 3-of-5 candidate-selective schedule, suppressing relays leaves parties 2
  and 3 with different values. The driver now reads those honest receivers and
  reports disagreement rather than aborting from the corrupt sender's own slot.
  With relaying enabled, length-three chains propagate both candidates and the
  honest receivers consistently reach the attributed equivocation abort.

The existing matched `deadline−1`/`deadline` controls are unchanged. Test count
remains **35 remediation tests** because the new controls are additional
executions inside the existing delivery tests.

## Verification

- `cargo test --workspace`: **268 passed** — 123 core, 110 node, 35 remediation.
- `cargo clippy -p ohm-ecdsa-remediation --all-targets --no-deps -- -D warnings`:
  passed.
- `cargo +1.75.0 check --workspace --all-targets`: passed.

## Requested review and boundaries

Please repeat the no-relay mutation or inspect the equivalent `SuppressRelays`
executions. Both driver-level delivery tests now depend on relaying, and the
3-of-5 selective case cannot pass by inspecting only the equivocator's own slot.

This is still an in-process reference harness, not a distributed implementation
or a new proof of the broadcast logic. Legacy core/node paths are unchanged.
