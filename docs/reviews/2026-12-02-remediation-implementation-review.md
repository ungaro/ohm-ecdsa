# External review — remediation implementation and C-3/H-3 candidate

**Reviewed commit:** `7e62f19`
**Review date:** 2026-12-02

I've finished both review objects at 7e62f19. For the C-1/H-1 implementation I ran your tests and six of my own; the C-3/H-3 candidate is reviewed by analysis only.

## Verdict

- C-1/H-1 implementation: INCOMPLETE. The certified-signing state machine matches the design and I could not get a second certificate or release out of it. The broadcast primitive has one confirmed flaw that breaks its slot binding, and several guards from the state-machine document are missing.
- C-3/H-3 candidate: CONDITIONALLY SOUND as a plan. The construction removes the two obstructing points and the simulation strategy holds up against everything I tried. It is not a proof yet, and three obligations below must be closed before it can be one.

Your verification claims reproduce: 11 remediation tests pass, the full Lean build passes (18,302 jobs), and the audit lists 161 declarations on standard axioms only.

## Part 1: C-1/H-1 implementation

### [HIGH] [CONFIRMED FLAW] Y-1. A broadcast slot accepts chains signed for any other slot

- Location: remediation/src/broadcast.rs:141-148 (new discards its _slot argument), :223-247 (receive never compares chain.slot).
- Claim vs. Reality: The design binds a chain to "the exact slot". Chain::verify checks the signatures against the slot named inside the chain, and nothing checks that this is the slot being run.
- Attack Trace (ran): A slot for session [1;32], round 2, designated sender 1 received a chain that party 3 had signed for session [9;32], round 7, slot 5. It was retained, relayed, and output as the slot's value.
- Impact:
  - Anyone holding an old signed chain can replay it into a live slot.
  - Replaying a second value into an honest sender's slot forces ⊥, which breaks validity.
  - A slot can output a value its designated sender never sent.
- Required Fix: Store the SlotId and reject any chain whose slot differs. Your sid test only checks that two configurations hash differently; add a cross-slot replay test.

### [MEDIUM] [CONFIRMED FLAW] Y-2. An early chain from an honest sender is silently lost

- Location: broadcast.rs:230 (the known check returns before open), :250-264 (decide reads only retained).
- Attack Trace (ran): A chain arrived one tick before the receiver's origin and was buffered. Every later relay carried the same payload, so receive returned early and never opened the buffer. decide returned ⊥. No adversary is needed; a sender whose clock is slightly ahead triggers it.
- Required Fix: Open the buffer at the origin inside the slot, not as a caller obligation. decide must not run with an unopened buffer.

### [MEDIUM] [CONFIRMED FLAW] Y-3. One signed acknowledgement with a wrong field blocks the certificate

- Location: intent.rs:550-556 (receive_ack checks only the signature), :277-284 (Certificate::verify fails on any non-matching entry).
- Attack Trace (ran): At 3-of-7 (q = 5), six honest nodes acknowledged. Party 7 sent an acknowledgement with the right digest, a wrong id, and a valid signature over its own bytes. It entered the pool and certificate_for returned nothing. This removes the liveness that n = 3T − 2 was chosen to provide.
- Required Fix: Check matches(intent) before pooling, or have certificate_for skip non-matching entries.

### [MEDIUM] [PROOF GAP] Y-4. The signing boundary and the offline layer are not implemented

- No permit. There is no CertifiedSigningPermit. release calls the core's public sign::sign_share, which any caller can still call with a raw record.
- No provenance token. complete_presign is a public method that accepts any Presignature for an admitted session, and it does not verify the record.
- No offline driver. The broadcast and private slots are primitives. No DKG or presign runs over them; the tests take presignatures from the legacy sim::run_presign.
- Consequence: H-1 is not fixed in any executing protocol, and the legacy node is unchanged. Your changelog says most of this; I am confirming it.

### [LOW] Y-5. Missing guards and smaller defects

- Admission arithmetic (ran): IdRange { start: u64::MAX, count: 2 } panics at intent.rs:432; a huge count loops without bound.
- Committee root (ran): admit_session accepts a configuration with a foreign committee_root.
- Admission guards 1, 4, 6, 7 from STATE_MACHINES.md §2.2 (authenticated configuration, time-source check, measured preparation bound, caps) are absent.
- Unauthenticated shares (ran): CertifiedShare carries no signature. A forged share naming honest party 2 made verify_and_combine return InvalidShare(2) and abort, although two valid shares were present.
- Combine without a certificate (ran): verify_and_combine does not require one, contrary to §5.5. I found no safety consequence.
- Mutation tests: only the short-window mutation exists. The suite would not catch Y-1 to Y-3.

## Part 2: C-3/H-3 candidate

### What I checked and found correct

- The public view. I looked for a linear or exponent-level route from the new transcript to k⁻¹·g or k⁻¹·X and found none. The values that become computable (a·g, β·g for the first triple, the blinding polynomials of x and a in base h) all follow from R, X and opened scalars.
- The simulation table (§5.3). The joint distribution is right: δ, ε, δ′, ε′ are padded by fresh triple values, v is uniform and independent of R, and the implied triple relation γ = αβ holds automatically for the prescribed openings.
- OpenPower and the product relation. Both are special-sound and response-first simulatable as written. y = c′ − a′·b is the correct witness.
- Signing blinds. Publishing t_j leaks nothing beyond what the opening simulation already produces.
- §1.1 hiding is the standard argument and replaces the false lemma (H-3) correctly.

### [MEDIUM] [UNSTATED ASSUMPTION] Z-1. How h is produced is not specified

- Location: §0 item 8.
- Technical Analysis: "Nobody knows ζ" needs a mechanism. Whoever knows ζ can open any commitment to any value, which defeats every share check.
- Required Fix: Derive h by hash-to-curve from a fixed domain tag, and model that hash as a random oracle the simulator programs.

### [MEDIUM] [PROOF GAP] Z-2. Soundness alongside simulated proofs needs a stated mechanism

- Location: §5 opening paragraph, §5.4 item 4.
- Technical Analysis: Ordering the games is necessary but not enough. In the final game the adversary sees simulated proofs and must still be unable to pass a false product or power proof. This works if each bad event is defined from values the challenger can compute in every game (the corrupt party's dealt shares and the shares it gave honest receivers). Then the event's probability carries across the perfect-indistinguishability hops and is bounded once, by forking, in a game without ζ.
- Required Fix: State the bad events in that checkable form and give the forking loss with concurrent sessions.

### [MEDIUM] [PROOF GAP] Z-3. The external theorem and its model need to be pinned down

- Location: §5.4.
- Technical Analysis:
  - I have not checked the statement or numbering of "Groth–Shoup Theorem 3" against the paper in this review. Quote it verbatim, including its assumptions on the hash.
  - That result is in the elliptic-curve generic group model, so the final theorem is too, and the protocol adversary must be generic. Say so.
  - "Fail the ceremony permanently" does not stop operators from running a new ceremony. The theorem needs either a bound on ceremonies with a guessing loss, or an argument about the adversary's choice among keys.
- Required Fix: As above.

### [LOW] [HARDENING] Z-4. Commit–reveal is redundant with hiding commitments

- Pedersen commitments already hide each dealer's contribution, so the hash-commit round and the simulator's extraction from oracle queries add a round and an error term for no gain.

## Short answers to your seven questions

| # | Answer |
|---|---|
| 1 | Yes, as far as I can find. |
| 2 | Yes for the relations. Z-2 covers the soundness argument. |
| 3 | Yes. |
| 4 | Not by itself; see Z-3. Presign abort accounting as written is right. |
| 5 | No extra leakage. |
| 6 | Cite the Pedersen share and opening machinery. P2 to P4 need a new proof, because the direct-inverse layout is yours. |
| 7 | P3 is unchanged: the legacy R_j = k_j·G was already v⁻¹·a_j·G. The E5 argument in SPEC §12.2 rests on unconditional Feldman point equality, which this profile gives up, so that row must be rewritten. This is for counsel to assess. |

## Next steps

1. Fix Y-1 to Y-3 and add tests that fail without the fixes.
2. Decide whether the remediation crate will get a real offline driver or stay a model; until then H-1 remains unfixed in running code.
3. For C-3/H-3, close Z-1 to Z-3 in the document before writing any Pedersen code.

My audit tests are in /Users/alp/Desktop/_dev/_personal/ohm-review/poc/remediation-audit/tests/audit.rs. The repo clone is unmodified.
