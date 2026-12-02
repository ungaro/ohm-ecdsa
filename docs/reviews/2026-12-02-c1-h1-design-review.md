# External design review — C-1/H-1 remediation

**Reviewed revision:** `8104a7b`
**Verdict:** **INCOMPLETE**
**Scope:** design-text review only; no implementation existed to run.

I pulled commit `8104a7b` and reviewed `docs/remediation/C1-H1.md`. Nothing here
was run, because there is no implementation yet; every attack below is traced on
the design text.

The direction is right. Dolev–Strong works at `n = 2T−1` with `f+1 = T` rounds,
the agreement argument is the standard one, and the message-independent intent
slot is the correct way to stop a coordinator splitting intents across sessions.
But as written the design does not fully block C-1: three gaps reopen the
key-recovery attack, and the round schedule is not yet specified tightly enough
to implement.

## Findings

### [HIGH] [UNSTATED ASSUMPTION] R-1. A node that missed the intent slot reopens C-1

- Location: §3.4, §4 step 4 ("every other honest party eventually reaches the
  same intent decision").
- Claim vs. Reality: The lemma assumes every honest node took part in the slot.
  A node that was down, restarting, or restored from an old directory still has
  the id as fresh.
- Attack Trace:
  1. A corrupt coordinator C broadcasts intent D (message m) while honest R is
     down. Honest A decides, burns, and releases `s_A`.
  2. R returns. C sends D′ (message m′, quorum containing R) to R alone.
  3. The other honest nodes "ignore all later intents", so nothing contradicts
     D′. R's set is `{D′}`; it decides, burns, and releases `s_R` for m′.
  4. The adversary holds T points on each of two polynomials, which is the C-1
     key recovery.
- Required Fix: On any restart, a node poisons every live record locally: it
  still takes part in broadcasts but never releases a share for them. A node
  releases only for ids it has been continuously up for since presign.
  Alternatively, state that one crash plus T−1 corruptions is key-fatal.

### [HIGH] [PROOF GAP] R-2. ⊥ and invalid outcomes are not burned or durable

- Location: §3.3 steps 2–3, §3.4 state diagram.
- Claim vs. Reality: Burn happens "on the accepted intent". After an
  equivocation (⊥) or a malformed payload, the id stays fresh and the
  key-equivalent record stays on disk. If slot state is in memory and evicted
  (the node has a 4096-entry session cap), the coordinator can later resend a
  single candidate and nodes that evicted at different times decide differently.
- Required Fix: Every slot outcome, including ⊥, durably tombstones the id at
  every honest node. Checks that depend only on public agreed state belong in
  the broadcast validity rule; only the local record check gates release.

### [HIGH] [UNSTATED ASSUMPTION] R-3. A timing violation is now key-fatal

- Location: §2.2.
- Claim vs. Reality: Withdrawing "safety does not depend on timing" is honest,
  but the consequence is not stated. If one honest link exceeds `Δ_net` once (a
  GC pause, a targeted DoS), two honest nodes can decide different intents and
  T−1 corruptions recover x.
- Required Fix: State it, or change the release rule. An alternative that keeps
  safety without timing:
  - Each honest node durably acknowledges at most one intent per id.
  - A node releases only on a certificate of `q = ⌊(n+f)/2⌋ + 1` signed
    acknowledgements. Two certificates would share an honest signer, so they
    cannot conflict.
  - The cost is liveness: q is 3 of 3, 4 of 5, 6 of 7, so it stalls if more
    than n − q parties are silent.
  - It also removes R-1.

For custody, a stuck signature is a better failure than a lost key. This is a
protocol decision.

### [MEDIUM] [PROOF GAP] R-4. The round schedule is underspecified

- Location: §2.3 steps 2–4.
- Technical Analysis:
  - Time origin. The intent slot starts whenever the coordinator chooses, so
    there is no shared round-1 start. `Δ_start` is assumed, not derived.
  - Chain length. "The required length for that round" must be "at least r
    signatures in round r". With exact length, a relay that arrives one local
    round early under clock skew is rejected and agreement breaks.
  - Relay timing. Whether a node relays on acceptance or at the next round
    boundary is not stated.
- Required Fix: Start a node's clock at its first valid sender-signed chain.
  Accept length ≥ r. Relay immediately. Set the window
  `W ≥ 2·Δ_net + Δ_proc`, and release only after local time `T·W`.

### [MEDIUM] [CONFIRMED FLAW] R-5. Relaying every candidate is an amplification vector

- Location: §2.3 step 3.
- Technical Analysis: A corrupt sender can sign unboundedly many candidates and
  each honest node relays all of them to everyone.
- Required Fix: Relay only the first two distinct candidates. Two are enough to
  force ⊥. The test expectation then becomes "identical outputs", not
  "identical accepted sets".

### [MEDIUM] [UNSTATED ASSUMPTION] R-6. Existing sign paths bypass the intent machine

- Location: Scope line; §3.1.
- Technical Analysis: "Outside the profile" is not removal. `sign`,
  `sign_stored`, `sign_over`, `sign_stored_scalar`, the robust, KI, tweak and
  re-randomized variants, and the soak SIGN command can each still call
  `sign_share` on a stored record.
- Required Fix: Make `sign_share` reachable only with a value that the
  burned-intent state produces, and compile the other paths out.

### [MEDIUM] [UNSTATED ASSUMPTION] R-7. An honest node releases for whatever the coordinator proposes

- Location: §3.2 last sentence.
- Technical Analysis: The intent carries only H(M), and authorization is
  declared out of scope. One corrupt coordinator plus T−1 corrupt parties needs
  a single honest share, so it can sign any message.
- Required Fix: Add a local `authorize(M)` gate before release (burn regardless),
  and carry enough of M to evaluate it.

### [LOW] [HARDENING] R-8. Liveness costs with no safety gain

- Exactly-T quorums let one silent named member burn the record. Any T valid
  shares give the same scalar, so allow any superset.
- Corrupt coordinators control about `(T−1)/n` of all ids and can waste them.
  Restart id-shifting lets a corrupt party steer which ids those are.

## Whether burn-before-release blocks C-1

It does, given three conditions: every honest node took part in the slot, slot
outcomes are durable, and timing held. Those are R-1, R-2 and R-3.

The ordering of burns between nodes is not what carries the argument. The
invariant to formalize is per node: release only after its own final decision,
only for the decided intent, at most once, with the decision durable first.

## Additions to the test matrix

- Missed slot: a node down during the slot, then a conflicting intent replayed
  to it alone; the same after a whole-directory restore.
- ⊥ then replay: equivocate, wait for the slot to end, flood 4096 sessions,
  resend one candidate.
- Chain edge cases: longer than the round, containing the receiver's own
  signature, a non-committee signer, a non-canonical encoding of the same
  payload.
- Candidate flood: many signed candidates; relays stay bounded.
- Mutation controls: the suite must fail against known-bad variants (T−1
  rounds, single-candidate relay, early return, the old echo acceptor). Without
  these, a passing suite proves little.
- Bypass: every public signing entry point called without an accepted intent.
- Unauthorized message, and an intent in flight across a refresh.
- One run beyond the timing bound, to document what fails.

## Blocking questions

1. Is a single honest crash during a slot inside the model? If yes, which R-1
   fix is adopted?
2. Is a timing violation accepted to cost the key, or is the certificate rule
   in R-3 adopted?
3. Where is the slot's time origin defined, and what is W in terms of the
   bounds?
