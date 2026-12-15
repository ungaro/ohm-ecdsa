# Isolated security-remediation profile

> **Research code under review. The overall protocol remains UNSOUND.** This crate
> does not make the legacy core or node safe, and it is not a deployable wallet.

This third workspace crate implements the revision-8 state machines without
exposing a legacy raw-record signing API. It is intentionally separate from the
broken pre-review flows.

## Implemented

### Direct certified signing (`src/intent.rs`)

- Canonical signed `SignIntentV3` carrying exact bounded message bytes, key,
  epoch, committee root, id, presign sid, eligible signers, and record digest.
- Record digests bind `presign_sid`, exact id, `R`, `r`, `A[u]`, and `A[z]`.
- Positive `LivePresign` provenance through current-process session admission and
  an opaque, non-cloneable `PresignCompletion` issued only by the executing
  driver; restart/rollback restores no live entries. Completion re-checks the
  record id/index, nonce encoding, commitment shapes, and local `u_j/z_j` shares.
- Freshness guards against known, terminal, bound, live, and admitted id overlap.
- Coordinator-authenticated intent burns; malformed or non-coordinator messages
  cannot burn a live id.
- At most one acknowledgement per honest node and `(X,id)`, independent of epoch.
- Actual ECDSA-signed acknowledgement events and `q = ⌊(n+f)/2⌋+1` certificate
  verification with distinct current-committee signers. Wrong-field events are
  dropped before pooling and cannot poison an otherwise sufficient certificate.
- Local `authorize(M)`, current-epoch/committee, record, certificate, and
  pre-send release guards. Release constructs a private `CertifiedSigningPermit`,
  consumes it by value to compute `s_j`, erases the secret record, and retains
  only the public verification context. No raw-record signing method is exposed
  by this crate.
- `ack_ttl` expiry, same-committee refresh invalidation, and history-preserving
  persistent snapshots without secret records.
- Share authentication over `(X,id,intent_sid,intent_digest,from,s)`, certificate-
  gated combination, verification against the receiver's own digest-matching
  public record, interpolation of at least `T` eligible shares, low-`s`
  normalization, and final `k256` ECDSA verification. Forged shares are dropped
  without blaming the named party.

### Executing offline driver (`src/offline.rs`)

- Real DKG and one-record key-dependent presign execution through the scheduled
  primitives; test records no longer come from `sim::run_keygen` or
  `sim::run_presign`.
- The fixed four-round DKG and 34-round presign schedules execute two Beaver
  triple factories, joint VSS for `u/a`, every Beaver opening, nonce-point checks,
  and P4 key binding. Core Feldman, DLEQ, and `open::open` verification remains
  normative.
- Every broadcast is decided by per-receiver `DolevStrongSlot` instances with
  independently configurable initial-chain and per-relayer link delays and
  agreement checks. Every dealt/re-shared scalar crosses a signed `PrivateSlot`
  with its own delivery delay; complaint and defense rounds run even when empty.
  Complaints carry the complete signed original private message when available.
- Authenticated malformed or commitment-invalid original shares blame the dealer
  before a defense can reframe the receiver. Otherwise a valid public defense is
  adopted with no accuser blame; a missing or invalid defense blames the dealer.
  The verdict function receives no private inbox or receiver-only classification.
- Silent/equivocating senders and bad private shares fail without creating live
  provenance. False complaints, including false missing-input claims, resolve
  through valid defenses without blaming either party. This is the isolated BB-1/
  H-2 repair confirmed at `9c34f8f`; the legacy core/node paths remain
  framing-faulty.
- **CC-1:** a defense publicly reveals the complainant's share. If an honest
  receiver's private input arrives late, this can give the adversary a `T`-th
  share and expose the dealer polynomial or joint secret. Adopt-and-continue is
  therefore explicitly conditional on the offline timing key-safety assumption;
  defense-triggered presign abort is optional hardening, not current behavior.
- This is an in-process reference orchestrator, not strict process separation or
  a production network. Its internal payload codec is bounded and canonical, but
  is not a deployed wire interface.

### Strict per-node distributed DKG (`src/distributed.rs`)

- Each `DistributedDkgNode` owns only its own transport key, RNG, DKG instance,
  private inbox, dealt shares, broadcast slots, and stage. No orchestration API
  receives all parties' keys/RNGs or computes another party's messages.
- Four one-shot scheduled stages execute commit → reveal/private → complaint →
  defense. Nodes exchange only signed `Chain` and `PrivateMessage` values; local
  decisions are bound to the deciding node and exact round, and an honest node
  signs at most one initial value per slot.
- Complaint adjudication uses only accepted broadcast evidence. Genuine bad
  signed shares emit the scheduled H-4 token; correct defenses cannot reframe
  the dealer, while missing inputs and false complaints complete without
  accuser blame. The joint identity key is rejected with no same-session retry.
- Private-message payloads and accepted private-slot bytes erase on drop, as do
  node-held dealt scalar maps. Six tests cover 2-of-3/3-of-5 key agreement,
  missing/false complaints, H-2/H-4 evidence, one-shot stages, identity checks,
  and cross-node/round decision substitution.
- The in-memory harness and `node/src/party/scheduled.rs` both drive this API.
  The node crate supplies real TCP inside mandatory committee-pinned mTLS,
  not durable state.

### Strict per-node distributed presign and signing (`src/distributed_presign.rs`)

- Each `DistributedPresignNode` executes the exact 34-round schedule using only its
  own key share, RNG, transport key, private inbox, and active VSS/triple state:
  two Beaver factories, `u/a` dealings, P2/P4 openings, nonce-point checks, and
  local record completion.
- Initial payloads remain inside the preparing node until signed. Decisions are
  bound to node and round. The delivery layer sees signed chains/private messages,
  never a raw presignature or another party's secret state.
- A successful round 34 constructs the opaque `PresignCompletion` locally and
  immediately consumes it through the same node's `CertifiedNode`. Every VSS,
  Beaver, nonce-inverse, and long-term key scalar is then erased from the offline
  object; `into_certified` ends that object's lifetime before online signing.
  The signed-intent → acknowledgement-certificate → permit-release → signed-share
  path produces and verifies the online signature at every node.
- Ten tests cover the independent 2-of-3 DKG→presign→certified-sign arc, a 3-of-5
  full presign schedule, missing triple inputs and false complaints, high-degree
  and empty deals with no live provenance, H-2/H-4 triple evidence, malformed
  opening/nonce/product/reveal attribution, invalid evidence signatures, identity
  rejection, secret erasure, and cross-node/round decision substitution.
- This remains a message-driven reference with in-memory and real-TCP harnesses,
  not a durable journal, measured-preparation deployment, or Pedersen protocol.

### Scheduled offline primitives (`src/broadcast.rs`, `src/schedule.rs`)

- `SessionConfigV5` binds session kind, `X`, epoch, exact id/range, committee,
  threshold, complete slot count, and all timing bounds; `sid = H(config)`.
- Arithmetic origins `O_k = start_time + (k−1)·(T·W+Δ_prep)`, broadcast deadlines
  `O_k+T·W`, and private-input deadlines `O_k+W`.
- Dolev–Strong chain authentication bound to the exact received slot, distinct
  signers, `length ≥ current round`, maximum length `T`, receiver-not-in-chain,
  early buffering with automatic opening at the origin, immediate relay of at
  most two candidates, and no relay of an already length-`T` chain.
- Silent-sender `⊥` at the deadline and no early quorum return.
- Signed P2P input with hard deadlines and complaint obligations before the fixed
  defense/adjudication round.
- Fixed complaint/defense rounds with canonical empty values.

### Bound dealt-share evidence (`src/evidence.rs`)

- `DealtShareBlameToken` carries a signed reveal envelope and signed private-share
  envelope for one dealer, with no detached commitment field.
- Offline verification binds phase, sid, logical round, dealer, receiver,
  broadcast/P2P shape, payload fields, and both registry signatures before
  requiring the share to fail against the signed reveal's commitment.
- Versioned canonical encoding, exact-consumption decoding, and one-call audit.
- `ScheduledDealtShareBlameToken` uses the driver's actual signed reveal `Chain`
  and `PrivateMessage`; both formats sign phase explicitly. The driver emits
  `ProtocolAbortWithEvidence` for DKG shares and triple re-shares, with canonical
  archiving and offline verification against the authenticated session config.
- Review of `7cd4276` found no honest-dealer framing and rated both H-4 candidates
  conditionally sound subject to the one-reveal premise in `../docs/remediation/H4.md`.
  That premise clarification is unreviewed. The legacy auditor is unchanged; the
  scheduled form is integrated only into this in-process driver.

### Isolated Pedersen primitives (`src/pedersen.rs`)

- Fixed secp256k1 Pedersen CRS using k256's RFC-9380 hash-to-curve implementation;
  callers cannot supply `h` or its discrete logarithm, every challenge binds
  the CRS digest and caller-supplied session/sharing context, and a byte-pinned
  `h` test detects any CRS change caused by a library or derivation update.
- Value/blind polynomial sharings, pair verification, homomorphic linear
  operations, exact-degree checked opening, and exponent interpolation for
  `OpenPower(Q)`. Secret pairs and polynomials have no `Debug` output; pairs erase
  both scalars on drop.
- Response-based Fiat–Shamir `OpenPower` and Pedersen product proofs matching
  `docs/remediation/C3-H3.md` §2.2–§2.3, including local-product certification
  and Lagrange degree reduction to a multiplicative Beaver triple.
- Canonical bounded codecs for pairs, commitments, power shares, and product
  proofs. Mutation tests cover every announcement/response, wrong bases,
  contexts, parties, degrees, duplicate senders, malformed/non-canonical input,
  and two-transcript witness extraction.
- These are gate-2 primitives only. There is no Pedersen DKG/presign driver,
  black-box simulator harness, accepted C2/C5 proof, or legacy integration.

## Negative and mutation evidence

The remediation suite currently has 65 tests (34 integration tests plus 31
internal unit tests) covering:

- a non-vacuous scheduled DKG→presign→certified-sign full arc with a valid low-`s`
  signature and single-use permit enforcement;
- the original cross-message C-1 attack at 2-of-3, 3-of-5, and 4-of-7;
- the S-1 restore-from-before-the-id attack at 3-of-5;
- below-quorum, duplicate, mixed-intent, forged, and wrong-signer certificate
  inputs, plus the Y-3 wrong-id signed-ack pool-poisoning attempt at 3-of-7;
- non-coordinator burn attempts, refresh, TTL expiry, and denied authorization;
- authenticated wrong-share attribution, forged-share dropping, mandatory
  certificates, and final ECDSA verification;
- Y-1 cross-session/round/sender chain replay rejection and Y-2 automatic early-
  buffer opening on both duplicate relay and direct decision paths;
- range-overflow/unbounded-range/foreign-committee admission rejection;
- the T-1 boundary at T = 3 and T = 4, plus the known-bad `W < σ+d` split;
- nonuniform initial-chain, relay, and private-input delays throughout a full
  presign, candidate-selective equivocation paths in a 3-of-5 driver schedule
  exercising relays of relays, honest-receiver-only outcome aggregation, relay-
  suppression controls that must expose disagreement, and accept/reject controls
  at `deadline−1` and `deadline` for both broadcast and private inputs;
- silent senders, full-length early chains, candidate floods, early private input,
  missing private input, fixed empty complaints/defenses, and sid separation;
- executing-driver silent/equivocating/malformed broadcast failures, high-degree
  and empty triple commitments blamed to their dealer, and bad private shares,
  all without live-record insertion;
- BB-1/H-2 signed-evidence adjudication for bad DKG shares and triple re-shares,
  including a correct-defense framing attempt; false complaints with valid,
  withheld, wrong-slot, or wrongly signed evidence complete without accuser blame;
- H-4 dealt-share tokens: a genuine bad signed share audits offline, while the
  original correct-share/detached-commitment forgery, correctly signed cross-slot
  and wrong-sender combinations, envelope/payload mutations, duplicate registries,
  truncation, bad phases, and trailing bytes are rejected;
- valid defense recovery of multiple missing private inputs, followed by a valid
  certified signature (AA-3);
- wrong-node, wrong-key, unadmitted-session, tampered-record, and duplicate
  completion capabilities, plus fixed-schedule/id-range/key/epoch/start-time
  admission mutations;
- strict independent-node scheduled DKG at 2-of-3 and 3-of-5, public defense
  recovery, false complaints with present/withheld evidence, the H-2 correct-defense
  framing attack with valid H-4 evidence, one-shot stages, and cross-node/round
  decision substitution;
- independent-node 34-round presign and certified signing at 2-of-3, full 3-of-5
  presign, triple-input defense recovery, high-degree/empty-deal aborts with no
  live records, triple H-2/H-4 evidence, and decision substitution.

These tests exercise the reference implementation; they do not prove the design
or cover every mutation listed in `docs/remediation/C1-H1.md` §8.3.

## Deliberate implementation boundaries

- **The legacy node remains unrepaired.** Protocol logic lives in this isolated
  crate; `node/src/party/scheduled.rs` is a separate real-TCP adapter. Legacy core/
  node signing and echo-broadcast paths are unchanged and prohibited by the freeze.
- **TCP is loopback reference evidence.** The adapter requires committee-pinned
  mTLS and signed P2P envelopes, rejects legacy echo traffic, timestamps arrivals
  monotonically, and uses bounded per-peer send/receive queues. It is not a
  separate-process deployment or a CLI.
- **Public-history durability only.** `node/src/store/scheduled.rs` fsyncs id
  reservations, public completion bindings, acknowledgement/burn choices, and
  pre-send release markers with torn-tail recovery. Secret records and partial
  offline state are never persisted; restart restores no live eligibility and
  mid-round recovery is not claimed. Whole-directory rollback still needs
  external monotonic state for prevention.
- **Preparation bounds are configured, not measured.** A deployment must measure
  the heaviest batch-DLEQ round and enforce `Δ_prep`.
- **Environmental assumptions remain:** honest time source, offline timing bounds
  (including the CC-1 defense-revelation mechanism), and no snapshot/clone/fork of
  a running node. At least one honest node retaining
  an id is required for the per-id rollback argument; collective rollback needs a
  separate per-record/fresh-nonce proof.
- **All other findings remain open**, including C-3 unforgeability, legacy H-2
  complaint framing, legacy H-4, packed mode, and the first review's medium items.
  `evidence.rs` implements the isolated H-4 candidates in
  `../docs/remediation/H4.md`. The scheduled form is wired into this driver's
  actual `PrivateMessage`/`Chain` artifacts; neither form is wired into the legacy
  auditor, and neither covers Pedersen pairs. The isolated evidence rule is a
  candidate repair, not a global C3 upgrade. The
  C-3/H-3 construction and proof plan in
  [`../docs/remediation/C3-H3.md`](../docs/remediation/C3-H3.md) is judged
  conditionally sound as a plan with Z-1–Z-4 met at the design level. The
  [game-sequence draft](../docs/remediation/C3-H3-GAMES.md) supplies the requested
  proof object. Review of `4ecd74d` confirmed its game order, distributions, and
  query accounting subject to DD-1–DD-4. Review of `7cd4276` closed EE-1/EE-2 and
  reported no open finding against the draft; §6/G6 remain arguments rather than
  a complete proof. Gate-2 Pedersen primitives are implemented as described above;
  no Pedersen DKG/presign driver, simulator harness, or legacy integration exists.

## Run

```bash
cargo test -p ohm-ecdsa-remediation
cargo clippy -p ohm-ecdsa-remediation --all-targets --no-deps -- -D warnings
cargo +1.75.0 check --workspace --all-targets
```

Read `../docs/remediation/C1-H1.md`, `STATE_MACHINES.md`, and
`DOLEV_STRONG_PROOF.md` alongside the code.
