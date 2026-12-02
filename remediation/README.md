# Isolated C-1/H-1 remediation profile

> **Research code under review. The overall protocol remains UNSOUND.** This crate
> does not make the legacy core or node safe, and it is not a deployable wallet.

This third workspace crate implements the revision-7 state machines without
exposing a legacy raw-record signing API. It is intentionally separate from the
broken pre-review flows.

## Implemented

### Direct certified signing (`src/intent.rs`)

- Canonical signed `SignIntentV3` carrying exact bounded message bytes, key,
  epoch, committee root, id, presign sid, eligible signers, and record digest.
- Record digests bind `presign_sid`, exact id, `R`, `r`, `A[u]`, and `A[z]`.
- Positive `LivePresign` provenance through current-process session admission and
  driver completion only; restart/rollback restores no live entries.
- Freshness guards against known, terminal, bound, live, and admitted id overlap.
- Coordinator-authenticated intent burns; malformed or non-coordinator messages
  cannot burn a live id.
- At most one acknowledgement per honest node and `(X,id)`, independent of epoch.
- Actual ECDSA-signed acknowledgement events and `q = ⌊(n+f)/2⌋+1` certificate
  verification with distinct current-committee signers.
- Local `authorize(M)`, current-epoch/committee, record, certificate, and
  pre-send release guards. Release erases the secret record and retains only the
  public verification context.
- `ack_ttl` expiry, same-committee refresh invalidation, and history-preserving
  persistent snapshots without secret records.
- Share verification against the receiver's own digest-matching public record,
  interpolation of at least `T` eligible shares, low-`s` normalization, and final
  `k256` ECDSA verification.

### Scheduled offline primitives (`src/broadcast.rs`, `src/schedule.rs`)

- `SessionConfigV5` binds session kind, `X`, epoch, exact id/range, committee,
  threshold, complete slot count, and all timing bounds; `sid = H(config)`.
- Arithmetic origins `O_k = start_time + (k−1)·(T·W+Δ_prep)`, broadcast deadlines
  `O_k+T·W`, and private-input deadlines `O_k+W`.
- Dolev–Strong chain authentication, distinct signers, `length ≥ current round`,
  maximum length `T`, receiver-not-in-chain, early buffering, immediate relay of
  at most two candidates, and no relay of an already length-`T` chain.
- Silent-sender `⊥` at the deadline and no early quorum return.
- Signed P2P input with hard deadlines and complaint obligations before the fixed
  defense/adjudication round.
- Fixed complaint/defense rounds with canonical empty values.

## Negative and mutation evidence

`tests/remediation.rs` currently has 11 tests covering:

- a non-vacuous 2-of-3 full arc with a valid low-`s` signature;
- the original cross-message C-1 attack at 2-of-3, 3-of-5, and 4-of-7;
- the S-1 restore-from-before-the-id attack at 3-of-5;
- below-quorum, duplicate, mixed-intent, forged, and wrong-signer certificate
  inputs;
- non-coordinator burn attempts, refresh, TTL expiry, and denied authorization;
- wrong signature shares and final ECDSA verification;
- the T-1 boundary at T = 3 and T = 4, plus the known-bad `W < σ+d` split;
- silent senders, full-length early chains, candidate floods, early private input,
  missing private input, fixed empty complaints/defenses, and sid separation.

These tests exercise the reference implementation; they do not prove the design
or cover every mutation listed in `docs/remediation/C1-H1.md` §8.3.

## Deliberate implementation boundaries

- **Not mesh-integrated.** The scheduled engines are local primitives; the legacy
  node crate does not run DKG/presign over them yet.
- **Persistence is a state model, not a production store.** Snapshots contain no
  secrets and preserve transition history, but this crate does not implement an
  fsynced journal. No actual crash-durability claim is made.
- **Typed in-process messages.** There is no network decoder, peer reconnection,
  or process-separation integration here.
- **Preparation bounds are configured, not measured.** A deployment must measure
  the heaviest batch-DLEQ round and enforce `Δ_prep`.
- **Environmental assumptions remain:** honest time source, offline timing bounds,
  and no snapshot/clone/fork of a running node. At least one honest node retaining
  an id is required for the per-id rollback argument; collective rollback needs a
  separate per-record/fresh-nonce proof.
- **All other findings remain open**, including C-3 unforgeability, H-2 complaint
  framing, H-3, H-4, packed mode, and the first review's medium items. A separate
  unreviewed C-3/H-3 construction and proof plan is in
  [`../docs/remediation/C3-H3.md`](../docs/remediation/C3-H3.md); no Pedersen
  protocol code is implemented here.

## Run

```bash
cargo test -p ohm-ecdsa-remediation
cargo clippy -p ohm-ecdsa-remediation --all-targets --no-deps -- -D warnings
cargo +1.75.0 check --workspace --all-targets
```

Read `../docs/remediation/C1-H1.md`, `STATE_MACHINES.md`, and
`DOLEV_STRONG_PROOF.md` alongside the code.
