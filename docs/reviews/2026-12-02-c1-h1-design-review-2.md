# External design review — C-1/H-1 remediation, revision 2

**Verdict:** **CONDITIONALLY SOUND (for the C-1 lemma only)**
**Scope:** design-text review of the certificate and broadcast construction.

The certificate argument is correct: `2q − n ≥ f + 1` for every n and f, so two
certificates share an honest party, and the lemma no longer depends on timing or
participation. The Dolev–Strong schedule with local clocks, length ≥ r,
immediate relay and the two-candidate cap was rechecked; agreement and validity
go through. One hole remains in the restart rule, and two parts of the broadcast
layer are still unspecified.

R-2, R-5, R-6, R-7 and R-8 are resolved as designed. R-1, R-3 and R-4 are
resolved except for the findings below.

## Findings

### [HIGH] [CONFIRMED FLAW] S-1. The restart rule misses ids that are absent from a restored directory

- Location: §0 item 1, §2.2 ("every id already present"), §5.1 step 3
  ("missing … local records … do not prevent … acknowledgement"), §6.1 step 4.
- Claim vs. Reality: The claim is that whole-directory restores need no
  detection. The rule is negative (retire what the journal lists), and
  acknowledgement does not require a local record. An id created after the
  backup is not in the restored journal, so it is not retired and the node can
  acknowledge it again.
- Attack Trace (3-of-5, q = 4, corrupt c1, c2, c1 coordinates the id):
  1. R acknowledges D. Certificate `{c1, c2, R, A}` forms and A releases.
  2. R is restored from a backup taken before the id existed.
  3. c1 replays D′ to R and to B, which was partitioned during step 1. Both
     decide and acknowledge D′.
  4. Certificate `{c1, c2, R, B}` forms and B releases. The intersection is
     `{c1, c2, R}`; R double-acknowledged without knowing it. The adversary has
     two polynomials.
- Required Fix: Make eligibility positive. A node acknowledges an id only if it
  completed that id's presign in the current process lifetime, tracked in
  memory. Unknown ids get no acknowledgement. Add this restore-to-before-the-id
  case to §8.1.

### [MEDIUM] [PROOF GAP] S-2. Silent senders in scheduled slots never produce ⊥

- Location: §3.1 last paragraph, §3.3 step 1.
- Technical Analysis: The clock starts at the first valid chain. For the intent
  slot that is fine. For DKG and presign rounds, a corrupt party that sends
  nothing leaves every honest node with no output and no deadline, so the
  session hangs with no blame. "Local timeout yields ⊥" in §5.1 step 2 has no
  defined trigger.
- Required Fix: For slots that a protocol round expects, start the clock at the
  node's own decision time for the previous round, and add one window to T·W
  for the start skew. Define the origin of a session's first round.

### [MEDIUM] [UNSTATED ASSUMPTION] S-3. At-most-once is keyed per epoch, but the record is valid across epochs

- Location: §4.1 intent_sid, §5.1 step 2 tombstone key, §5.2.
- Technical Analysis: Refresh changes the shares of x, not x, so `[u]` and `[z]`
  still sign correctly afterwards. A node may then acknowledge one intent for
  `(epoch e, id)` and another for `(epoch e+1, id)`. Safety across the boundary
  rests only on every honest node clearing its store at refresh. The same
  applies to a change of committee_root.
- Required Fix: Key the tombstone, acknowledgement and release marker by
  `(X, id)` alone.

### [LOW] [PROOF GAP] S-4. The window bound should count processing on both hops

- Location: §2.3, §3.4.
- Technical Analysis: The proof needs `W ≥ 2d`, where d bounds send-to-accepted
  time. That is `2·(Δ_net + Δ_proc)` unless round membership is judged by an
  arrival timestamp taken before queueing. The looser `2·Δ_net + Δ_proc` was a
  suggestion in the last review; it is only right under that timestamp rule.
- Required Fix: Use `W ≥ 2·(Δ_net + Δ_proc)`, or specify arrival-time stamping.

### [INFO] [HARDENING] S-5. Dolev–Strong is now redundant on the signing path

- With the certificate rule, the coordinator can send the intent directly. Each
  node acknowledges the first valid intent it sees for the id, and equivocation
  yields at most one certificate.
- Dolev–Strong adds only consistent tombstoning when the coordinator is corrupt,
  at a cost of T·W per signature before any acknowledgement.
- Sign shares are checked against public commitments and need no agreement
  either.
- Keeping Dolev–Strong only for DKG and presign would remove the timing
  assumption from signing entirely. This is a protocol decision.

### [INFO] S-6. Liveness consequences to state

- At 2-of-3, q = 3, so one silent or restarted node stops all signing and kills
  every pooled record committee-wide.
- With n = 3T − 2 (2-of-4, 3-of-7) the same rule gives q = n − f, which stays
  live with f silent parties.
- The recipient of IntentAckV2 is not specified; send it to all eligible
  signers.

## Blocking questions

1. Is positive eligibility in S-1 adopted? It costs acknowledgements from nodes
   that lack the record.
2. Is Dolev–Strong kept on the signing path (S-5)?
3. What starts the clock for a DKG or presign slot whose sender is silent?
