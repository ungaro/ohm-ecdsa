# External review — scheduled offline driver

**Reviewed revision:** `39374ed`.
**Reviewer verdict:** C-1/H-1 implementation **INCOMPLETE**; C-3/H-3 candidate
**CONDITIONALLY SOUND as a plan**, unchanged.

The review below is preserved verbatim.

---

I reviewed 39374ed: the earlier findings Y-1, Y-2, Y-3 and Y-5 are fixed, but the new offline driver has one high-severity flaw and two medium ones, all of which I ran.

Verdict

- C-1/H-1 implementation: INCOMPLETE. The driver accepts a product re-share of the wrong degree, which lets one corrupt party silently ruin every presignature.
- C-3/H-3 candidate: CONDITIONALLY SOUND as a plan, unchanged. Z-1, Z-2 and Z-4 are closed; Z-3 is closed in structure, but I could not check the theorem quote.

What I ran: your 18 remediation tests pass. I did not rerun the 251 workspace tests or the Lean build; formal/ changed only in its README. My six earlier audit tests no longer compile against the new API and I did not port them, so the Y fixes are confirmed by your regression tests plus reading the code.

Findings: offline driver

[HIGH] [CONFIRMED FLAW] AA-1. The triple re-share commitment has no degree check
- Location: remediation/src/offline.rs:764-785. The joint-VSS path checks points.len() == t at line 568; the triple deal path does not.
- Claim vs. Reality: The changelog says core Feldman and verified-opening checks are reused. A corrupt dealer can re-share its product α_j·β_j on a polynomial of degree 2T−2. Every share verifies and the DLEQ proof holds, because the constant term is correct.
- Attack Trace (ran, 2-of-3, corrupt dealer 3):
  - First triple (round 9): open interpolates v from the first T shares of a higher-degree polynomial, so all parties agree on a wrong v. The presign completes and three live records are installed with u ≠ k⁻¹. After a valid certificate and honest releases by parties 1 and 2, verify_and_combine returns InvalidSignature.
  - Second triple (round 31): z_com comes out too long and complete_presign rejects every record with UnknownRecord.
- Impact:
  - One corrupt party can make every presignature unusable.
  - The first-triple failure appears only at signing time, after the id is burned.
  - Nobody is blamed in either case, because every share check passes.
  - I found no key leak by analysis: the released value is still u·(m + r·x) for a secret u, used once.
- Required Fix: Reject any triple deal whose commitment length is not exactly T, blaming the dealer. Add a test that deals degree 2T−2.

[MEDIUM] [CONFIRMED FLAW] AA-2. An empty re-share commitment panics the driver
- Location: offline.rs:771 (com.points[0]).
- Attack Trace (ran): A dealer broadcasts a triple deal with zero commitment points. The decoder accepts it and the driver panics with "index out of bounds". In a real node this is a remote crash.
- Required Fix: The length check from AA-1 covers it.

[MEDIUM] [CONFIRMED FLAW] AA-3. A withheld private share gets the honest receiver blamed
- Location: offline.rs:692-698.
- Claim vs. Reality: STATE_MACHINES.md says a valid defense "supplies the required correct share" and the session continues. The driver instead aborts and blames the accuser.
- Attack Trace (ran): Dealer 1 withholds its share to party 2 in round 2. Party 2 complains as required, dealer 1 publishes a valid share, and the driver returns an abort blaming party 2 for "false accusation".
- Note: H-2 is declared open, but this goes further than leaving it open: the driver hard-codes the framing outcome. No test uses DropPrivate.
- Required Fix: On a valid defense, the accuser adopts the published share and the session continues with no blame.

[LOW] AA-4. Smaller points (by reading)
- Unattributed ⊥: A silent or equivocating sender produces a generic protocol error with no blame, although the sender is identifiable.
- Single adjudication: Only the first complaint is adjudicated.
- Internal session string: Presign proofs and hash commitments use ohm-ecdsa/presign/{id}, which is not bound to the configuration sid or the key. The transport layer blocks replay today; bind it anyway.
- Narrow fault injection: The four fault types all use uniform delivery at delay d. The driver never exercises split delivery, malformed payloads or false complaints, which is why AA-1 to AA-3 were not caught.

Conforming by reading
- PresignCompletion has no public constructor.
- complete_presign revalidates R, r, commitment lengths and local share points.
- release sets the marker, removes the record, then consumes the permit by value.
- The core's sign::sign_share is still public, as you state.

C-3/H-3 revisions

- Z-1, Z-2, Z-4: Closed. The hash-to-curve derivation of h, the checkable bad events with a global forking bound, and the removal of commit–reveal are what I asked for.
- Z-3: The model boundary (generic group plus random oracle) and the ceremony-guessing reduction with failed ceremonies counted are correct in structure. I could not verify the quoted Theorem 3 text: ePrint returned 403 for the PDF, and only the abstract page loaded. Treat the quote as unverified by me.
- No new findings in this document.

Blocking question

Can you paste the Theorem 3 page from the 2022-04-27 version of ePrint 2021/1330, or save the PDF locally and tell me where it is? That is the only way I can close Z-3.

The reproductions are in /Users/alp/Desktop/_dev/_personal/ohm-review/poc/remediation-patched: tests audit_g, audit_h and audit_i in tests/remediation.rs. That copy adds two corrupt-dealer fault variants to src/offline.rs and changes no verification code. The repo clone is unmodified.
