# External design review — C-1/H-1 remediation, revision 4

**Verdict:** **CONDITIONALLY SOUND**
**Scope:** design-text review only; no implementation existed to run.

The relay schedule is now correct. The reviewer rechecked agreement with
arithmetic origins, skew σ, `W ≥ σ + d`, exactly T rounds, pre-origin buffering
and the two-candidate cap, including the T = 3 schedule that broke revision 3;
relays now arrive in a round that accepts them. The signing path is unchanged
from revision 3 apart from memory-only records, and the unique-polynomial lemma
still could not be broken under its stated assumptions.

T-1, T-2, T-5 and T-6 are resolved. T-3 and T-4 are resolved by declaring
assumptions rather than by design, which is legitimate but leaves two findings
and three standing assumptions.

## Findings

### [MEDIUM] [PROOF GAP] U-1. The window does not cover the sender's preparation time

- Location: §4.2 (`O_k`, d), §4.4 step 4, §4.5 intended argument.
- Claim vs. Reality: The argument covers relays only. An honest sender for round
  k cannot send at `O_k`: it must first decide round k−1 (at the same instant),
  persist that outcome, and compute its payload (polynomials, commitments, DLEQ
  proofs). d is defined as send-to-accepted, so this time is not counted.
- Technical Analysis: If the sender sends at `O_s + c`, a receiver gets the
  length-1 chain by `O_q + σ + c + d`. For any c > 0 at the bound this lands in
  round 2, where length 1 is rejected. An honest sender's slot then outputs ⊥,
  so validity fails and an honest party looks silent. The same applies, to a
  smaller degree, to the signing time between a relay's acceptance and its send.
- Required Fix: Name a bound `Δ_prep` on decision-to-send time and insert a gap:
  `O_k = start_time + (k−1)·(T·W + Δ_prep)`. Define d as accept-to-accept so it
  includes relay signing.

### [MEDIUM] [PROOF GAP] U-2. Private messages and complaint rounds have no schedule

- Location: §4.1 ("conditional or dynamically numbered slots … are not silently
  admitted").
- Technical Analysis: DKG and triple generation send dealt shares point-to-point
  and resolve bad shares through the §6.1 complaint and defense rounds. The
  design gives broadcast slots origins and deadlines but says nothing about when
  a private share is late, or whether complaint and defense are fixed slots.
  Until that is specified, the offline protocol cannot be laid onto this
  schedule. It also interacts with the open framing finding (H-2 in the first
  review).
- Required Fix: Give private messages the same origin and a deadline. Make
  complaint and defense fixed slots in every session, with an explicit "no
  complaint" value.

## Standing assumptions that now carry key safety

| Assumption | Where | What fails without it |
|---|---|---|
| Offline timing bounds `(σ, d, W)` hold in every DKG and presign session | §5.2 | Possibly the key. The split-view privacy of P1–P4 is unproven and was not attempted in this review. |
| The time source is honest | §4.2 | The same. Whoever controls it can push honest nodes past σ. If all nodes share one source, it is a single point of failure. |
| No snapshot, clone or fork of a running node | §2.2 | The signing lemma. |

The first row matters most. Revision 2 adopted the rule "a timing failure may
stall signing but must not cost the key". That is now true for signing only. For
the system as a whole it becomes true only if the split-view question (T-4) is
closed by proof.

## Where this leaves the design

- The prose design has converged on these two findings. Further rounds on this
  document will return less each time.
- The next thing worth reviewing is the normative state machines in gate 2, with
  U-1 and U-2 folded in, and then the Dolev–Strong proof against the exact
  schedule.
- This design addresses C-1 and H-1 only. C-3 (the unforgeability proof), H-2
  to H-6 and the medium findings from the first review are untouched, and packed
  mode stays withdrawn.

## Blocking questions

1. What is `Δ_prep` for the heaviest round (batch triples with DLEQ proofs), and
   is it measured or assumed?
2. Are complaint and defense fixed slots in every session, or conditional?
3. Is split-view privacy for P1–P4 intended to be proved, or kept as a permanent
   key-safety assumption?
