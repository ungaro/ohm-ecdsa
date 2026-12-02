# External evidence review — C-1/H-1 remediation, revision 6

**Reviewed revision:** `0265795`
**Verdict:** **CONDITIONALLY SOUND**
**Evidence:** the reviewer installed Lean in the review folder, built
`OhmEcdsa.IntentSafety` from a repository copy, and compiled two independent
check theorems. The Dolev–Strong proof and state machines were also reviewed by
analysis.

V-1 to V-4 are resolved in the design. The Lean module builds and uses only the
standard axioms, but it proves less than the documentation says: the unique-
polynomial invariant (I5) is not stated as a theorem, and the composition theorem
is degenerate. The Dolev–Strong proof has one repairable corner-case gap.

## Findings

### [MEDIUM] [CONFIRMED FLAW] W-1. certified_states_intents_unique does not use honesty

- Location: `formal/OhmEcdsa/IntentSafety.lean:237-252`; `formal/PROOF.md` §4.1;
  `formal/README.md:153`.
- Claim vs. Reality: The documentation says two certificates agree "when each
  honest node has one persistent acknowledgement choice". The hypotheses
  `hack₁` and `hack₂` constrain the state of every certificate member, including
  corrupt ones. A single-valued state cannot represent a corrupt signer who
  acknowledges two intents, so the conclusion follows from any shared signer.
- Technical Analysis (ran): the reviewer proved the same conclusion from only
  "some i is in both certificates", with no committee, quorum or corruption
  bound. It compiles. The quorum arithmetic in that theorem therefore does no
  work.
- Required Fix: Constrain only honest members:
  `∀ i ∈ C₁, i ∉ corrupt → (states i).acked = some intent₁`. This form is
  provable from `certificates_share_honest`. `certified_intents_unique`, which
  uses a relation, is already correct.

### [MEDIUM] [PROOF GAP] W-2. I5 is not proved; only its pieces are

- Location: `IntentSafety.lean:93-121`; `formal/README.md:150`.
- Technical Analysis:
  - `certified` is an opaque predicate in `SigningStep`. Nothing links it to a
    certificate set.
  - The certificate theorems take all states at one instant. Certificates form
    at different times, and no theorem bridges them through
    `signingTrace_ack_stable`.
  - There is no theorem of the form "honest j releases D and honest k releases
    D′ implies D = D′".
  - There is no disk-rollback step. Acknowledgement stability is the stand-in for
    at-most-once, and it is false under the rollback the design claims to cover.
  - `sessionValid` and `recordUnique` are opaque, so I11 is assumed, not proved.
- Required Fix:
  1. Model a system of per-node traces, with acknowledgement signatures as
     events.
  2. Define certified as the existence of q such events.
  3. Add a rollback step that clears the persistent fields and sets retired.
  4. Prove the two-release theorem.

Until then, claim I1–I4 as kernel-checked and I5 as a paper argument.

### [LOW] [PROOF GAP] W-3. Lemma 2 fails for a full-length chain accepted early

- Location: DOLEV_STRONG_PROOF.md Lemma 2; used by Lemma 4, first case.
- Technical Analysis: If honest p accepts a chain that already has length T in a
  round r < T, its relay has length T+1 and every receiver rejects it. Lemma 2
  says the relay is valid. The theorem survives: that chain contains an honest
  signer other than p who accepted a shorter chain earlier, and that relay
  reached everyone.
- Required Fix: Restrict Lemma 2 to incoming length < T. State Lemma 3 for any
  accepted chain of length T, in any round. Have a node skip the relay when the
  incoming length is T.

### [LOW] [PROOF GAP] W-4. Session admission has no freshness guard on ids

- Location: STATE_MACHINES.md §2.2 admission guards.
- Technical Analysis: Nothing refuses a presign session whose id range overlaps
  an id the node already holds live, tombstoned or bound. This does not break the
  lemma, because acknowledgement is at most once per `(X,id)` and the digest
  binds the session. The Lean complete step does require live = none and no prior
  burn, so the model and document disagree.
- Required Fix: Add an admission guard that refuses any overlap with a known id.

## What the reviewer confirmed

- `lake build OhmEcdsa.IntentSafety` succeeds. Four spot-checked theorems depend
  only on `propext`, `Classical.choice` and `Quot.sound`.
- `certificates_share_honest` and `certified_intents_unique` say what they claim.
- Stability, release-guard and retirement theorems say what they claim for a
  single node without rollback.
- Dolev–Strong lemmas 1, 3 and 5 and the commit-before-reveal section hold.
  Lemma 4 holds once W-3 is repaired.

The reviewer did not rebuild the other 117 theorems or run the full Audit.lean.

## Next gate

After W-1 to W-3, the remaining evidence gap is the implementation and its
negative and mutation tests. Everything outside C-1 and H-1 from the first review
is still open, so the status stays UNSOUND.
