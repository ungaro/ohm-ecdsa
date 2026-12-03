# Reviewer changelog — Y/Z remediation response

**Baseline:** `7e62f19`.
**Review addressed:** [`2026-12-02-remediation-implementation-review.md`](./2026-12-02-remediation-implementation-review.md).
**Project status:** **UNSOUND**. These changes are new review objects, not an
accepted security repair. No legacy core/node protocol path was changed.

## 1. C-1/H-1 implementation corrections

### Y-1 — exact broadcast-slot binding

`DolevStrongSlot` now stores its configured `SlotId` and rejects every chain whose
authenticated slot differs before buffering, retention, relay, or output. Slot
construction also validates the designated sender, committee shape, and deadline
arithmetic. `cross_slot_chain_replay_is_rejected` reproduces the cross-session,
cross-round, cross-sender replay and checks an exact-slot control.

### Y-2 — automatic early-buffer opening

The slot now opens early chains through its own `poll` transition at the local
origin. `receive` polls before its duplicate-payload check, and `decide` polls
before reading retained values. A decision therefore never silently ignores an
unopened buffer. `early_buffer_opens_before_duplicate_check_and_before_decision`
covers both a later same-payload relay and a direct deadline decision with no
separate caller-driven open.

`decide` returns any relays produced by a first deadline-driven opening for
observability; such relays are too late to satisfy the broadcast schedule. Normal
operation uses `poll` at the origin for timely relay.

### Y-3 — acknowledgement-pool poisoning

`receive_ack` now requires the expected intent, drops wrong-field events before
pooling, and `certificate_for` additionally filters by `matches(intent)`.
`wrong_field_signed_ack_does_not_poison_certificate_pool` reproduces the 3-of-7
case with six honest acknowledgements and a validly signed wrong-id event from
party 7. The pool returns a valid certificate; an explicitly mixed certificate
still fails strict `Certificate::verify`.

### Y-5 — executable guard repairs

- Id ranges have a 4096-element admission cap and checked end arithmetic; the
  former `u64::MAX` overflow and unbounded-count cases are rejected.
- Session admission checks the configured committee root against the node's own
  authenticated registry and requires a current presign epoch.
- Slot schedules have a 4096-slot cap and checked timing/lead arithmetic.
- `CertifiedShare` now carries an ECDSA signature over
  `(X,id,intent_sid,intent_digest,from,s)`. Unauthenticated shares are dropped
  without blaming the party named by an attacker-controlled `from` field;
  authenticated wrong scalars still produce `InvalidShare(from)`.
- `verify_and_combine` now requires a valid certificate before share processing.

The regression tests cover all of these behaviors, including successful
combination when a forged share is delivered alongside enough valid shares.

### Y-4 — executing reference driver and capability boundary

The isolated remediation crate now contains a real DKG/presign driver in
`remediation/src/offline.rs`; this is a new review object, not an accepted repair.

- **Actual protocol execution.** Keygen uses the fixed commit, reveal/P2P,
  complaint, and defense schedule. Presign executes two triple factories, the
  `u/a` joint VSS sessions, every Beaver opening, nonce-point verification, and
  P4 key binding over 34 scheduled rounds. Broadcast outputs come from per-
  receiver DS state machines; private scalars use signed, deadline-bound slots.
- **No simulator-produced records.** The remediation full arc now calls
  `offline::run_keygen` and `offline::run_presign`. Core Feldman, DLEQ, and
  verified-opening checks are reused rather than replaced with assertions.
- **Opaque completion.** `complete_presign` now consumes a non-cloneable,
  non-serializable `PresignCompletion` with no public constructor. The node
  revalidates id/index, `R/r`, commitment lengths, and local `u_j/z_j` point
  equality before creating live provenance.
- **Single-use permit.** After the pre-send release marker, `release` moves the
  record into a private `CertifiedSigningPermit`; its by-value consumption computes
  `s_j = m·u_j + r·z_j` directly and drops/zeroizes the record. The remediation
  crate exposes no raw-record share-computation entry point. A second release is
  rejected.
- **Negative execution evidence.** Silent and equivocating offline senders create
  no live records. A bad private share reaches the fixed complaint/defense path
  and aborts with dealer blame, also without provenance. Additional mutations
  cover missing-private-input adjudication, wrong-node/key/session/tampered/
  duplicate completion capabilities, and fixed-schedule/admission guards. The
  suite now has 21 tests.

Remaining Y-4/system boundaries:

- This is an **in-process reference orchestrator**, not process-separated or
  mesh-integrated. The legacy node and its prohibited legacy paths are unchanged;
  H-1 is not repaired in those running protocols.
- Authenticated configuration distribution, authenticated time-source measurement,
  measured `Δ_prep` enforcement, and an fsynced journal remain absent. The permit
  enforces ordering in memory, not durable crash recovery.
- The complete C-1/H-1 §8.3 mutation matrix is still not covered, and H-2
  complaint framing remains open. No global security-status upgrade is claimed.

## 2. C-3/H-3 candidate revisions

No Pedersen protocol code was added. `docs/remediation/C3-H3.md` now includes:

- **Z-1:** a fixed-domain hash-to-curve CRS `h = H_𝔾*(tag ‖ g)`, non-identity and
  canonical-encoding requirements, and explicit programmable-RO simulation with
  simulator-only `ζ`;
- **Z-2:** challenger-checkable `BadBind`, `BadPower`, and `BadMul` events based on
  public statements and corrupt parties' shares to honest receivers; a standard
  two-challenge forking loss; and explicit global `Q_H`/`Q_Σ` accounting across
  concurrent and aborted sessions before trapdoor simulation;
- **Z-3:** the April 27, 2022 Groth–Shoup Theorem 3 statement and hash-security
  terms, an explicit EC-GGM+ROM/generic-adversary boundary, and a `Q_X` bounded
  multi-ceremony guessing reduction rather than relying on fail-closed keygen;
- **Z-4:** removal of the redundant hash commit–reveal round and its associated
  extraction/error term from this hiding-commitment profile.

These are design responses awaiting external confirmation, not a completed C2/C5
proof. Lean remains unchanged at 161 audited declarations and establishes only
the previously documented algebra.

## 3. Normative documentation alignment

- `C1-H1.md` and `STATE_MACHINES.md` now specify signed share authentication,
  certificate-gated combination, exact received-slot equality, and drop-versus-
  blame behavior for unauthenticated shares.
- Current READMEs and security/proof ledgers link the review and retain UNSOUND
  status. Historical review counts and verdicts remain unchanged.

## 4. Verification

- `cargo test -p ohm-ecdsa-remediation`: **21 passed**, including the Y-1–Y-3/Y-5
  regressions and executing-driver/capability/schedule mutation tests.
- `cargo test --workspace`: **254 passed** — 123 core, 110 node, 21 remediation.
- `cargo +1.75.0 check --workspace --all-targets`: passed.
- `cargo clippy -p ohm-ecdsa-remediation --all-targets --no-deps -- -D warnings`:
  passed. No unrelated legacy warning cleanup is included.
- Full project-local Lean build: passed, **18,302 jobs**; `formal/Audit.lean`
  remains at **161 declarations** using only standard axioms or no axioms where
  applicable.
- Project-local Markdown validation: **228 links across 41 documents** passed;
  rustfmt check and `git diff --check` passed.
- `docs/paper/main.pdf` rebuilt successfully with XeLaTeX (11 pages); the changed
  implementation page was rendered and visually inspected.

Tests do not substitute for independent cryptographic or implementation review.
