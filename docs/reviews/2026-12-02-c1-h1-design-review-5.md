# External design review — C-1/H-1 remediation, revision 5

**Reviewed revision:** `cb92dbe`
**Verdict:** **CONDITIONALLY SOUND**
**Scope:** design-text review only; no implementation existed to run.

U-1 and U-2 are resolved. The reviewer rechecked the schedule with the
preparation gap: an honest sender's first chain and every relay now land in a
round that accepts them, and private shares meet their `O_k + W` deadline.
Commit-before-reveal still holds under skew: a slot's outcome is fixed by the
earliest honest deadline, so an honest reveal cannot be used to change a
commitment. The state machines match the design except for the four points below,
none of which breaks the unique-polynomial lemma.

## Findings

### [MEDIUM] [PROOF GAP] V-1. SessionConfigV5 does not bind what the session produces

- Location: STATE_MACHINES.md §2.1, §4 ("insert `LivePresign[(X,id)]`").
- Technical Analysis: The configuration has no session kind, no X or epoch, and
  no presignature id. The id comes from each node's allocator, whose metadata is
  on disk and can be restored. Two honest nodes can therefore file the same
  record under different ids. This does not reopen C-1: two certificates for one
  record under two ids would need an honest node holding that record under both.
  But that rests on an invariant the document never states.
- Required Fix: Put the session kind, X, epoch and the exact id (or id range)
  into `SessionConfigV5`. Add an invariant: an honest node holds each record
  digest under exactly one id. Include id and sid in presig_digest.

### [MEDIUM] [CONFIRMED FLAW] V-2. Burn rules in the intent table omit the coordinator-signature guard

- Location: STATE_MACHINES.md §5.2, rows 3 and 4.
- Claim vs. Reality: C1-H1.md §3.3 step 4 burns only on a coordinator-signed
  invalid intent. The table says "live entry exists but public intent is
  invalid" and "digest differs", with no signer condition.
- Technical Analysis: As written, any committee member can send a malformed or
  mismatched intent for any live id and make every honest node burn it. One
  corrupt party can then destroy the whole pool, not only its own allocation.
- Required Fix: Rows 3 and 4 require a valid signature from the id's
  coordinator. Anything else is dropped with no state change.

### [LOW] [PROOF GAP] V-3. Missing private input: abort or complain?

- Location: STATE_MACHINES.md §4 ("any required slot ⊥/missing/invalid →
  ABORTED") against §3.4 and C1-H1.md §4.1 ("complaints are formed only after
  the private-input deadline").
- Technical Analysis: Under the driver rule, a receiver with a missing share
  aborts and goes silent, so the complaint round never carries that complaint
  and the other nodes see only an unattributable ⊥.
- Required Fix: A missing or invalid private input produces a complaint in round
  j+2; the abort follows adjudication.

### [LOW] [HARDENING] V-4. Erasure and share verification are not specified

- Location: STATE_MACHINES.md §5.4, §5.5.
- Technical Analysis:
  - Nothing says when `u_j` and `z_j` are erased. A node that acknowledged but
    never receives a certificate holds the record indefinitely.
  - §5.5 checks shares "against the commitments carried by D", but D carries
    only a digest.
- Required Fix: Zeroize the secret shares immediately after computing `s_j` and
  on every terminal burn, with a time limit on uncertified acknowledgements.
  Verify shares against the receiver's own record whose digest equals
  `D.presig_digest`.

## Where this stands

- With V-1 to V-4 folded in, another document-only review is not recommended.
- The next evidence to review is:
  1. the Dolev–Strong proof against the exact schedule;
  2. the Lean or state-machine proofs of I1–I5;
  3. the implementation, with negative and mutation tests.
- Three assumptions still carry key safety: offline timing bounds, an honest
  time source, and no snapshot of a running node. The first two go away only
  with a split-view privacy proof for P1–P4.
- This closes none of the other first-review findings. The unforgeability proof
  (C-3), complaint framing (H-2), the false hiding lemma (H-3), blame-token
  forgery (H-4) and the medium items are untouched, and the project status stays
  UNSOUND until they are addressed.
