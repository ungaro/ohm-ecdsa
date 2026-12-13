# Reviewer cover note — EE-1/EE-2 and scheduled H-4 integration

**Baselines:** `894fca8` (proof review) and `13bd894` (standalone H-4 token).
**Review record:** [`2026-12-03-ee-review.md`](./2026-12-03-ee-review.md).
**Objects:** [`../remediation/C3-H3-GAMES.md`](../remediation/C3-H3-GAMES.md),
[`../remediation/H4.md`](../remediation/H4.md), and `remediation/src/evidence.rs`.
**Status:** unreviewed revisions; the repository remains **UNSOUND**.

## EE proof-draft corrections

1. **EE-1 — challenge grinding.** The primary soundness allowance is now
   `Δ_sound ≤ δ_GG + (2·Q_H + Q_Σ)/q`. The generic collision/DLOG event is charged
   once globally; `Q_H` covers repeated Fiat–Shamir queries against false
   statements; `Q_Σ/q` retains the zero-challenge allowance. There is no per-proof
   generic-collision multiplier and no square-root forking term in the main bound.
2. **EE-2 — exact generic model.** Fresh unseen encodings are assigned
   challenger-known random scalars and therefore have logged constant
   representations. `Q_G` counts group-oracle queries, charging every adversarial,
   simulator, and transport scalar multiplication at `O(log q)` queries.
3. **DD-3 clarification.** The pinned Groth–Shoup oracle returns raw `s` in
   `(R,s,t)`. The public `±s` recovery rule is retained only for a normalized
   external-oracle variant.

At `q≈2²⁵⁶`, `Q_G=2⁸⁰`, `Q_H=2⁶⁰`, and `Q_Σ=2³⁰`, direct evaluation of the new
expression is approximately `2⁻⁹⁶`; the previous `2⁻⁶⁵` statement remains a valid
looser upper bound. Neither number is a complete-protocol security level.

## Scheduled H-4 integration

`ScheduledDealtShareBlameToken` now uses the driver's actual artifacts rather than
standalone core envelopes:

- the accepted reveal's signed Dolev–Strong `Chain` and the offending signed
  `PrivateMessage`;
- explicit signed phase in both formats (DS chain v2 and private-input v2);
- `SessionConfig` sid/committee root, common reveal/private round, slot zero,
  dealer, receiver, threshold, and registry binding;
- DKG reveals and triple deals with exactly `T` commitment points;
- DKG dealt shares and triple re-shares that are malformed or fail `EvalCom`.

The driver retains the sender's actual initial chain for each valued broadcast and
returns `ProtocolAbortWithEvidence { abort, evidence }` for authenticated invalid
private inputs. Correct defenses and false complaints still complete without
accuser blame. A malformed receiver/payload combination is accepted as evidence
only when the dealer actually signed it; that is the driver's authenticated-fault
branch, not an honest-dealer forgery.

Both token formats have canonical `Encode`/`Decode` implementations and are
compile-checked in `decode_arbitrary`. The scheduled tests cover DKG and triple
re-share evidence, roundtrip/audit, foreign signed reveals, correctly signed phase/
sid/round/sender mutations, malformed-payload positive control, every truncation
offset, and trailing bytes.

## Verification

- `cargo test --workspace`: **265 passed** — 123 core, 110 node, 32 remediation.
- `cargo clippy -p ohm-ecdsa-remediation --all-targets --no-deps -- -D warnings`:
  passed.
- `cargo +1.75.0 check --workspace --all-targets`: passed.
- `cargo +nightly check --manifest-path fuzz/Cargo.toml --bin decode_arbitrary`:
  passed with both token decoders; no new timed fuzz run is claimed.
- Formatting and `git diff --check` passed; **268 local links across 54 Markdown
  documents** validated.
- Direct evaluation of the revised illustrative soundness expression returned
  `log2(Δ_sound) = -96.000000`.
- The 11-page paper rebuilt successfully and its updated implementation page was
  visually inspected.

## Boundaries and requested review

The legacy core token and node auditor remain unchanged and forgeable. The core-
envelope candidate is still standalone; the scheduled candidate is integrated only
into the in-process driver, not the mesh or durable archive. Neither covers
Pedersen value/blind pairs or other fault classes. No global C3 or C2/C5 upgrade is
claimed.

Please review the global EE soundness expression and model accounting line by
line. For H-4, check that emitted evidence is the actual accepted wire artifact,
that malformed-payload acceptance mirrors the driver, and that no valid-defense or
false-complaint path emits blame.

## Post-EE delivery hardening (2026-12-11)

The reference driver no longer exercises only uniform delivery at `d`:

- `OfflineFault::DelayBroadcast` independently overrides each initial-chain and
  per-relayer/per-receiver accept-to-accept delay.
- `OfflineFault::DelayPrivate` independently overrides each signed private
  input's delivery delay.
- A full presign plus certified signature runs with every initial chain, relay,
  and private input assigned independent delays in `0..=d`. Repeating the same
  asymmetric schedule with an equivocating sender produces attributed abort,
  not divergent live records.
- Exact-deadline negative controls close alternate relay paths and distinguish
  late private input from accepted signed-share evidence. They fail if the new
  delay faults are ignored, so the delivery tests are non-vacuous.

Verification after this addition:

- `cargo test --workspace`: **267 passed** — 123 core, 110 node, 34 remediation.
- `cargo clippy -p ohm-ecdsa-remediation --all-targets --no-deps -- -D warnings`:
  passed.
- `cargo +1.75.0 check --workspace --all-targets`: passed.

This remains an in-process schedule harness. It does not add a mesh, per-process
key separation, a durable journal, measured preparation bounds, or a proof of
split-view privacy. Late-delivery controls do not weaken or remove the offline
key-safety timing assumption, and the legacy node remains unchanged and UNSOUND.
