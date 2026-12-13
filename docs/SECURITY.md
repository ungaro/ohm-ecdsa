# Security Status — UNSOUND

**Status date:** 2026-12-01
**Reviewed revision:** `73d5107`
**Authoritative external report:** [`reviews/2026-12-01-external-review.md`](./reviews/2026-12-01-external-review.md)

> **OHM-ECDSA is cryptographically unsound as currently specified and
> implemented. Do not deploy it, do not use it to authorize transactions, and
> do not rely on any previous security theorem or identifiable-abort claim.**
> Testnet transactions and deterministic demos are historical interoperability
> artifacts, not evidence that the protocol is safe.

This notice supersedes every conflicting statement in the repository. Older
sections are retained as design history and must be read through this notice and
[`PROOF_STATUS.md`](./PROOF_STATUS.md). No Rust or Lean source is changed by the
security freeze.

## 1. Independently reproduced findings

The project reran the reviewer's principal proofs of concept against the
reviewed revision. The results included:

- long-term key recovery in 2-of-3, 3-of-5, and 4-of-7 when two honest parties
  signed different messages with one presignature (**C-1**);
- recovery of packed nonces from public broadcasts, followed by long-term key
  recovery from one signature (**C-2**);
- all five node attack tests, including echo-broadcast splitting, framing an
  honest accuser, cross-message key recovery, and SID-cap exhaustion
  (**C-1**, **H-1**, **H-2**, **H-6**);
- all nine core attack tests, including the blame-token forgery (**H-4**);
- additional reproductions of KI-pool key recovery, nonce reuse after abort,
  deterministic-RNG nonce reuse, invalid signatures without blame, and panics
  on adversarial inputs.

The proof inspection also confirmed that the §13 reduction samples the key and
nonces itself rather than embedding an external unforgeability challenge. The
§5 claim that the full transcript is simulatable from `(R, r)` is incompatible
with the public points `k⁻¹·G` and `k⁻¹·X`, and with the obstruction recorded in
§12.2 (**C-3**).

Not every medium/low item has been independently rederived. The critical
verdict is already established by the reproduced items above.

## 2. Immediate normative changes

Until a redesigned protocol receives a new proof and independent review:

1. **All C1–C6 system-security claims are withdrawn.** Honest-case algebraic
   identities are not security theorems for adversarial executions.
2. **Packed presign/sign is prohibited.** SPEC §7.4.3 leaks cross-slot secrets;
   its `T−1` privacy claim is false. Packed code remains only as a broken
   research artifact and regression-test target.
3. **The KI storage relaxation is revoked.** Treat every presignature or pool
   share as key-share-grade secret material and invalidate it on epoch change.
   A record that is key-free before binding becomes key-equivalent in effect
   once any later signature can use it (**H-5**).
4. **No signing request may release a share using the legacy S1 flow.** Per-node
   consumption is insufficient. A future implementation must use positive
   current-process presign provenance, one certified signing intent, and durable
   `(X,id)` burn/at-most-once acknowledgement before release (**C-1**).
5. **The current echo acceptor is not a consistent-broadcast primitive.** It can
   return different values at `n = 2T−1`; safety is not timing-independent
   (**H-1**).
6. **HD tweaks, re-randomization, robust continuation, restart, and testnet
   operation inherit the freeze.** They are not independent safe modes.
7. **All blame guarantees are suspended.** A corrupt dealer can frame an honest
   accuser, and the current blame-token format does not authenticate its
   commitment reference (**H-2**, **H-4**).

## 3. What remains valid

The following narrower statements are not withdrawn:

- Feldman point equality rejects a wrong scalar share against an authenticated
  commitment. This detection fact does not by itself establish framing-free
  attribution or protocol security.
- The Lean development checks honest-case algebraic and abstract state-machine
  properties under explicit hypotheses. It does not machine-check adversarial
  C1, DLEQ special soundness, computational privacy/unforgeability, transport,
  storage, or whole-session Rust conformance.
- Rust tests demonstrate intended behavior and interoperability. Passing tests
  do not cover the adversarial schedules exploited by the review.
- The reviewer did **not** find an attack on base, non-packed signing when all
  honest parties already agree on `(M, id)` and broadcast is consistent. That
  narrow configuration is **unproven**, not a supported deployment mode.

## 4. Remediation order

The first design milestone is restricted to the two failures on which the rest
of the system depends:

- [`remediation/C1-H1.md`](./remediation/C1-H1.md) and
  [`remediation/STATE_MACHINES.md`](./remediation/STATE_MACHINES.md) — direct
  asynchronous online signing with positive current-process presign provenance,
  durable acknowledgement certificates keyed by `(X,id)`, and burn-before-
  release. Scheduled Dolev–Strong broadcast is confined to DKG/presign, with
  preparation gaps, accept-to-accept delay, and fixed P2P/complaint/defense
  rounds. Its timing bound is explicitly a **key-safety assumption** for P1–P4.
  Secret presignatures are memory-only; running-machine rollback is excluded.
  Evidence for review is in [`remediation/DOLEV_STRONG_PROOF.md`](./remediation/DOLEV_STRONG_PROOF.md),
  `formal/OhmEcdsa/IntentSafety.lean`, `formal/OhmEcdsa/IntentSystem.lean`, and
  the isolated [`../remediation/README.md`](../remediation/README.md) reference
  implementation. That crate now executes DKG/presign over the scheduled slots
  and uses opaque completion capabilities plus single-use signing permits. It is
  still an in-process, non-mesh, non-fsynced reference; the legacy node remains
  unrepaired, and none of this upgrades the security status. Revision 8 adds an
  isolated complaint-evidence rule: complaints carry the dealer's signed private
  message, authenticated bad shares blame the dealer before defense, and every
  other valid defense is adopted without accuser blame. External review at
  `9c34f8f` confirms this isolated BB-1/H-2 repair; it does not change the legacy
  framing fault or H-4. CC-1 additionally records that a defense publishes the
  complainant's share. A delayed honest private input can therefore expose a
  dealer polynomial or joint secret once timing fails, so adopt-and-continue is
  explicitly covered by the offline key-safety assumption. A separate, unreviewed
  [H-4 candidate](./remediation/H4.md) now binds each dealt-share token to the
  dealer's signed reveal and signed private-share envelopes; the legacy token and
  auditor remain forgeable and unchanged.

No protocol implementation should begin from the legacy acceptor or legacy S1
flow. After C-1/H-1 are specified and independently checked, the cryptographic
proof must be rebuilt with the actual auxiliary view, or the construction must
change to make that view simulatable. The candidate is
[`remediation/C3-H3.md`](./remediation/C3-H3.md): full Pedersen VSS,
proof-carrying `OpenPower`, Pedersen product proofs, and a simulator that never
learns the external key or nonce. External review judges the plan conditionally
sound with Z-1–Z-4 met at the design level. The
[game-sequence draft](./remediation/C3-H3-GAMES.md) supplies explicit hybrids,
query counts, and a candidate bound. Review of `4ecd74d` found no flaw in its game
order and distributions. Review of `894fca8` closed DD-2–DD-4 and confirmed DD-1's
straight-line approach. Review of `7cd4276` closed EE-1 challenge grinding and
EE-2 fresh-encoding/query-cost accounting and reported no open finding against
the draft. Its §6/G6 arguments are not yet a complete proof.
Its Lean module checks algebraic equations only. This is
not an accepted reduction or a security-status upgrade. Packed mode, legacy complaint
paths, blame tokens, storage lifecycle, and medium/low implementation findings
remain separate remediation work.

## 5. Disclosure policy

The full external review is included verbatim for transparency. Historical
commits and papers are not rewritten or hidden. Any future revision that lifts
this notice must identify the exact construction and proof changes, include the
negative regression tests, and obtain a fresh independent review; green unit
tests alone cannot lift it.
