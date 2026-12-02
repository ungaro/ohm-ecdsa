# External evidence review — C-1/H-1 remediation, revision 7

**Reviewed revision:** `8e864ae`
**Verdict:** **CONDITIONALLY SOUND**
**Evidence:** the reviewer ran the full Lean build and full axiom audit from a
clean copy of the committed sources, and reviewed the broadcast proof and state
machines by analysis.

W-1 to W-4 are resolved. Verification claims reproduce, the new system theorem
says what the documentation says, and no remaining flaw was found in the
Dolev–Strong proof. The conditional status now concerns the three standing
assumptions and absence of implementation, not open defects in these documents.

## Independently reproduced

| Claim | Result |
|---|---|
| Full Lean build | Passed, 18,300 jobs, no errors |
| Audited declarations | 144 |
| Axiom profile | 143 use only `propext`, `Classical.choice`, `Quot.sound`; `honestLocalStep_releaseEvents` is axiom-free |
| Forbidden proof constructs | No `sorry`, project axiom, or `native_decide` found |

The reviewer also confirmed the two-release I5 statement, real certificate
events and monotonicity, honest-only state composition, the repaired full-length
Dolev–Strong lemmas, and admission id-overlap refusal.

## Findings

### [LOW] [UNSTATED ASSUMPTION] X-1. Rollback sets a flag the real node cannot hold

- Location: `formal/OhmEcdsa/IntentSystem.lean:50-52` (rollback sets
  `retired := true`).
- Technical Analysis: After a real disk rollback to before the id existed, the
  node has forgotten the id and nothing on that node marks it retired. In the
  model, the flag stands for a system property: the node never completes a
  presign for that id again. That holds because the other honest nodes refuse
  the overlapping session (guard 8) and fail-fast presign needs every member. It
  does not hold if every honest node is rolled back together. That case is still
  safe, but for a different reason: the rerun produces a different record, so
  the two signatures share no nonce. The Lean model is keyed by id and cannot
  express that.
- Required Fix: State next to the theorem in `formal/README.md`: at least one
  honest node retains the id, or the lemma is read per record digest.

### [LOW] [PROOF GAP] X-2. No theorem shows that an honest release is reachable

- Location: `IntentSystem.lean:35-40, 76-85`.
- Technical Analysis: The safety theorem would also hold if release guards could
  never be met. By inspection they can (complete, acknowledge, q
  acknowledgements, honestRelease), but this is not checked. Separately,
  `sessionValid` and `recordUnique` in complete are arbitrary propositions
  supplied by the caller, so they constrain nothing.
- Required Fix: Add a small reachability example, such as a 2-of-3 trace ending
  in an honest release. Remove the two decorative hypotheses or bind them to real
  predicates.

## Where this stands

The design, state machines, broadcast proof and signing-safety proof for C-1/H-1
are consistent. No further reading-only review is recommended. What remains:

1. Implementation and negative/mutation tests. No protocol code changed since
   the first review.
2. Three key-safety assumptions: offline timing bounds, an honest time source,
   and no running-node snapshot. The first two fall away only with a P1–P4
   split-view privacy proof.
3. Everything else from the first review remains open: C-3, H-2, H-3, H-4, and
   the medium items. The project stays UNSOUND until they are addressed.
