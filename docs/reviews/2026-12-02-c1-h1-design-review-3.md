# External design review — C-1/H-1 remediation, revision 3

**Reviewed revision:** `20e2633`
**Verdict:** **CONDITIONALLY SOUND**
**Scope:** design-text review only; no implementation existed to run.

The signing path now holds up: the reviewer could not break the unique-polynomial
lemma with delay, partition, disk rollback, refresh or record regeneration, and
it no longer needs any broadcast or timing assumption. S-1, S-3, S-5 and S-6 are
resolved. The scheduled broadcast layer is not: the new origin rule breaks
agreement at T ≥ 3 as written (S-2 and S-4 are reopened by T-1 below).

## Findings

### [HIGH] [CONFIRMED FLAW] T-1. The extra window does not absorb start skew

- Location: §4.2 ("within the one-window start margin", deadline
  `(T+1)·W`), §4.3 rule 3.
- Claim vs. Reality: With origins taken from start_time, honest origins differ
  by a clock skew σ. The per-hop condition for agreement is `W ≥ σ + d`. The
  design allows σ up to W with W = 2d, and adds one window to the total instead.
  A longer total does not help, because `length ≥ r` is checked per round.
  Revision 2 was safe only because first-chain clocks forced `σ ≤ d`.
- Attack Trace (T = 3, σ = W, d = W/2, honest p and q with `O_q = O_p − σ`):
  1. The corrupt sender delivers a length-1 chain to p just before the end of
     p's round 1.
  2. p relays a length-2 chain. It reaches q at `O_q + 2W + d`, which is q's
     round 3.
  3. q requires length ≥ 3 and rejects. p outputs the value and q outputs ⊥.

  The same split occurs whether the extra window is placed first or last; the
  document does not say which.
- Required Fix: Name σ as a parameter and require `W ≥ σ + d`, with T rounds
  and no extra window needed.

### [MEDIUM] [PROOF GAP] T-2. Round origins and early arrivals are underspecified

- Location: §4.2 "Later rounds".
- Technical Analysis:
  - A later origin is "the node's own final decision time". That is a real
    event with scheduling and fsync jitter, so skew grows by up to Δ_proc per
    protocol round, and presign has many rounds.
  - A peer with an earlier origin sends next-round chains before the receiver
    has opened that slot. No rule says to buffer them.
- Required Fix: Define origins arithmetically,
  `O_r = start_time + (r−1)·T·W`, so skew stays at σ. Buffer chains that arrive
  before the local origin and treat them as round 1.

### [MEDIUM] [UNSTATED ASSUMPTION] T-3. In-memory provenance does not survive machine-level rollback or cloning

- Location: §2.2, §5.1 step 4.
- Technical Analysis: A VM snapshot restore, live-migration clone or process
  fork restores memory and disk together. The live set and the journal both
  roll back inside one "process lifetime", so an honest node can acknowledge
  twice. At 3-of-5 one such node is enough to complete the S-1 attack.
- Required Fix: State that a running node is never snapshotted, cloned or
  forked, or bind acknowledgement to a monotonic counter outside the machine.

### [MEDIUM] [PROOF GAP] T-4. Key safety of presign under a timing failure is not addressed

- Location: §1 last paragraph, §5.2.
- Technical Analysis: The document says a timing failure "can invalidate
  offline-session correctness or liveness". Presign step P4 opens
  `ε′ = x − β′`, which involves the long-term key. Whether honest parties with
  split views can be made to open values that leak x is not argued. The reviewer
  did not derive an attack on the fail-fast path and did not rule one out.
- Required Fix: Either prove that split views in P1–P4 leak nothing about x, or
  state that the offline timing bound is a key-safety assumption.

### [LOW] [PROOF GAP] T-5. SessionConfig agreement is assumed

- Location: §4.2 first paragraph.
- Required Fix: Set `sid = H(SessionConfig)` so that different configurations
  become disjoint sessions that each time out. Require start_time to be at
  least a fixed margin in the future.

### [INFO] [HARDENING] T-6. Two simplifications follow from this revision

- Disk copies of secret presignature records can no longer sign. Stop persisting
  them and keep only tombstones; that removes key-equivalent material at rest.
- With expel-and-restart out of the profile, one corrupt party can abort every
  presign session and so halt all signing. State this alongside the other
  liveness costs.

## Test and mutation additions

- A T = 3 and T = 4 run with origin skew at its bound and each hop at d; this is
  the T-1 schedule.
- A mutation where `σ + d > W`, which must fail.
- A long presign with per-round decision jitter (T-2).
- A snapshot-restore of a running node between acknowledgement and replay (T-3).
- Split views in P4 with the opened values recorded (T-4).

## Blocking questions

1. What is the clock-skew bound σ, and how do nodes enforce it before joining a
   session?
2. Is the offline timing bound a key-safety assumption or only a liveness one
   (T-4)?
3. Is VM snapshot or cloning excluded by policy, or handled with external
   state?
