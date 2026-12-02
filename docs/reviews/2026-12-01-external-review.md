# OHM-ECDSA — External Cryptographic Review

Target: `github.com/ungaro/ohm-ecdsa` at commit `73d5107`. Reviewed: `SPEC.md`, `docs/proof/PROOF.md`, `docs/THREATMODEL.md`, `docs/PROOF_STATUS.md`, the core crate `src/`, the node crate `node/` (security-relevant paths), and the Lean artifacts in `formal/` and `proofs/` (statements only).

How to read the evidence labels: **ran** means a program in `poc/` executed against the real crate and produced the stated result, and I reran it myself. **traced** means established by reading the code or by algebra, not executed. Baseline: `cargo test --workspace` passes (233 tests). The Lean build was not run (no Lean toolchain on the review machine), so the Lean track is a static audit.

---

## 1. Verdict

**UNSOUND.**

Two constructions leak the long-term key inside the stated threat model: packed mode (SPEC §7.4.3) leaks every nonce from public broadcast values, and base signing has no agreement on `(M, id)`, so two honest parties signing different messages on one presignature hand `x` to `T−1` corrupt parties. The unforgeability proof (PROOF §5, §8.3, §13) does not establish its claim: the §13 reduction samples the key itself, and the "simulatable from `(R, r)`" step is contradicted by the document's own Lemma §12.2. Framing-freeness (C3) is false: a corrupt dealer gets an honest accuser blamed under SPEC §6.1 as written. Broadcast consistency fails at `n = 2T−1` without synchrony, which contradicts "safety does not depend on timing".

No attack was found on the base (non-packed) protocol when honest parties agree on `(M, id)` and broadcast is consistent. That configuration is unproven, not broken.

---

## 2. Findings

### CRITICAL

- **[CRITICAL] [CONFIRMED FLAW] C-1. No agreement on `(M, id)`: honest parties signing different messages on one presignature reveal `x`**
- **Location:** SPEC §9 S1 ("Coordinator (or any party) selects … and broadcasts `(Sign, M, id)`"), §8.6(1); PROOF §1 and §10.3 (`ℱ_TECDSA.Sign`); `node/src/party/party.rs:3243-3313`, `:3374-3427`; `node/src/main.rs:1136-1146`, `:1722-1742`; `src/runtime/sim.rs:463-475`.
- **Claim vs. Reality:** SPEC §2.3 claims a signature exists only after `T` parties sign the same message, and §8.6 treats single-use as a per-party store property. In reality each honest party consumes the id locally and releases `s_j` at once, with no check that other honest parties are signing the same `M`. The `SignShare` wire payload and the sign `sid` do not contain the message.
- **Technical Analysis / Attack Trace:**
  1. Corrupt set `C`, `|C| = T−1`. Honest `h1` is asked to sign `M1` with `id`; honest `h2` is asked to sign `M2` with the same `id`. Each uses its record once.
  2. `S_i(X) = m_i·u(X) + r·z(X)` has degree `T−1`. The adversary knows `S_i(j)` for `j ∈ C` from its own shares, and receives `S_1(h1)`, `S_2(h2)`. It interpolates `σ_i = S_i(0) = u·(m_i + r·x)`.
  3. `u = (σ_1 − σ_2)/(m_1 − m_2)`, `x = (σ_1·u⁻¹ − m_1)/r`.
  - **ran** (core): `poc/split-message`, 2-of-3, 3-of-5, 4-of-7, `x·G == X` each time.
  - **ran** (node, real TCP, `PartyNode`): `poc/node/harness`, test `cross_message_presig_reuse_extracts_key`.
  - **ran** (two quorums `{c,h1}` on `M1`, `{c,h2}` on `M2`, each store consumed once): `poc/protocol`, T8.
  - How honest nodes get there: a corrupt coordinator, which S1 permits; or store divergence, since the shipped nodes each pick `oldest_live_id()` locally and TTL expiry runs on local clocks, and a split in the last presign round (H-1) leaves one node with a record the other lacks. **traced**, not run end to end.
  - The proof hides this in an environment restriction: PROOF §10.3 requires `Z` to be "globally consistent … justified in the realization by `ℱ_BC`". Per-slot consistent broadcast does not give cross-session agreement on which message an id is bound to.
  - The §9.4 re-randomization does not help: `σ_i = γ_i⁻¹·u·(m_i + r_i′·x)` for two messages is still two equations in `u, x` (derivation, not run). The same attack applies to two different tweaks `τ`.
- **Required Fix:** Make `(id, H(M), τ, quorum)` an agreed value before any share is released: an echo-broadcast intent round whose acceptance is a precondition for `sign_share`, with `H(M)` in the sign `sid`, in the `SignShare` payload, and in the consume tombstone. Consume globally: every honest party burns `id` on accepting the request, whether or not it is in the quorum. Remove per-node id selection. State the resulting synchrony requirement (see H-1) in the theorem, not in the environment.

- **[CRITICAL] [CONFIRMED FLAW] C-2. Packed mode leaks all slot nonces and then the key from broadcast values**
- **Location:** SPEC §7.4.1 ("privacy unchanged at `T−1`"), §7.4.3; `src/protocol/presign.rs:870-942`, `:985-1036`; `src/protocol/triples.rs:950-1086`.
- **Claim vs. Reality:** The spec claims packed presign yields `B` independent presignatures with `T−1` privacy. In reality one polynomial per value (`u, a, α, β, …`) serves all slots, and each slot's Beaver opening publishes a polynomial whose values at the other slots depend on secrets.
- **Technical Analysis / Attack Trace:**
  1. For slot `b`: `v_b(X) = γ_b(X) + δ_b·β(X) + ε_b·α(X) + δ_b·ε_b`, with `γ_b` slot-constant. All `n` shares of `v_b(X)` are broadcast; `d+1` determine it everywhere.
  2. With `α_c = u_c − δ_c`, `β_c = a_c − ε_c`: `v_b(e_c) − v_b − 2δ_bε_b + δ_bε_c + ε_bδ_c = ε_b·(u_c − u_b) + δ_b·(a_c − a_b)`.
  3. Slots `(0,1)` and `(1,0)` give a 2×2 linear system for `Δu, Δa`. Then `v_0 = u_0a_0`, `v_1 = (u_0+Δu)(a_0+Δa)` give a quadratic in `u_0`; the root matching `R_0` gives `k_0, k_1`.
  4. One signature on slot 0 gives `x = (s·k_0 − m)/r`.
  - No corruption is required; any party that sees the broadcasts can do this.
  - **ran**: `poc/protocol/packed`, 2-of-5, `B = 2`. Nonces recovered from presign broadcasts, then `x·G == X` from one honest signature. The run uses an instrumented copy of the crate that only exports the broadcast `δ, ε, v`-shares.
- **Required Fix:** Withdraw §7.4.3 packed presign/sign until redesigned. A repair must ensure every opened polynomial is uniformly random at all slots other than the one being opened, for example by adding a fresh packed sharing that is zero at `e_b` and uniform elsewhere before each opening. The `s_b(X)` opening at sign time has the same defect and needs the same treatment.

- **[CRITICAL] [CONFIRMED FLAW] C-3. The unforgeability reduction (C5) is invalid**
- **Location:** PROOF §5 (G4, G5, "Interface accounting"), §8.3, §12.1, §12.2, §13.2–§13.4; SPEC §11.2 C5.
- **Claim vs. Reality:** §8.3 claims the game-based theorem is "proved in the AGM+ROM under ECDLP and the Groth–Shoup presignature-ECDSA assumption"; §13.4 claims Theorem U1 (game-based) in EC-GGM+ROM. Neither reduction embeds a Groth–Shoup challenge.
- **Technical Analysis / Attack Trace:**
  1. §5 states every extra in the adversary's view "is simulatable from `(R, r)` and public parameters alone". The view contains `A[u]_0 = k⁻¹·G` and `A[z]_0 = k⁻¹·X` (**ran**: printed by `poc/split-message`). Computing `k⁻¹·G` from `R = k·G` is the inverse-Diffie–Hellman problem. The claim is false.
  2. §5 G4 states honest shares of `ε′ = x − β′` are produced by freedom counting. PROOF §12.2 proves the opposite: against the fixed `A[x]`, honest `ε′` shares are affine in `x*` with nonzero coefficient and cannot be produced without `x*`. §5 and §12.2 cannot both stand, and §8.3 rests on §5.
  3. §13.2 resolves this by having the reduction "sample `x*` in its challenger role" and deal `u, a` with known discrete logs (§12.1: "`R = k·G` computed by `S` (no oracle needed)"). The reduction then knows the key and every nonce. That is the real experiment, not a reduction: a forgery under a key the reduction chose breaks nothing. §13.4's own closing remark says "a forgery under the reduction's own key is meaningless".
  4. What the protocol actually needs is unforgeability of ECDSA when the adversary additionally receives, per presignature and before choosing `M`, the points `k⁻¹·G` and `k⁻¹·X`. Groth–Shoup's presignature result does not cover that view, so it cannot be cited "unchanged".
  - I looked for a generic attack from the extra points and found none: after a signing query the new elements are multiples of `1/(m_i + r_i·x)·G`, which are linearly independent of the polynomials in `x` a forgery relation needs. This is an informal symbolic argument, not a proof.
- **Required Fix:** Either (a) state and prove, in the EC-GGM, unforgeability of ECDSA with the auxiliary view `(R_i, k_i⁻¹·G, k_i⁻¹·X)` plus the per-party share points, as a new theorem replacing the Groth–Shoup citation; or (b) adopt PROOF §12.3 Path A (Pedersen commitments for `⟦x⟧`, and hiding commitments for `⟦u⟧`, `⟦z⟧`) so the view is simulatable from `(X, R)`. Delete §13 and correct §5 and §8.3. Change every status label that says C5 or U1 is proved.

### HIGH

- **[HIGH] [CONFIRMED FLAW] H-1. Broadcast consistency fails at `n = 2T−1`; safety depends on timing**
- **Location:** SPEC §2.2 ("safety … does not depend on timing"), §4.7; THREATMODEL §1; PROOF §1, §10.2; `node/src/party/party.rs:615`, `:662-668`, `:1232-1238`; `node/src/net/mesh.rs:996-1008`; `node/src/net/transport.rs:117`, `:398-402`.
- **Claim vs. Reality:** §4.7 claims no two honest parties accept different values because each `T−1` echo quorum contains an honest echoer whose echo reaches everyone. The acceptor's own echo counts, so honest `A`'s quorum can be `A` plus the `T−2` other corrupt parties. Nothing forces `B` to see `A`'s echo before `B` finalizes.
- **Technical Analysis / Attack Trace:**
  1. Corrupt sender sends signed `m` to `A` and signed `m′` to `B`; other corrupt parties echo `m` only to `A`, `m′` only to `B`. Each honest node has the sender's signature plus `T−1` echoes and returns as soon as its round is complete.
  2. Quorum intersection needs `2Q − n > f` and liveness needs `Q ≤ n − f`, so consistent broadcast without a synchrony bound needs `n > 3f`. Here `n = 2f + 1`.
  - **ran**: `poc/node/harness`, test `echo_broadcast_split`, 2-of-3 over TCP: honest nodes returned different values for the corrupt sender in every trial run (0 ms and 5 ms link delay). Both nodes record F8 evidence afterwards, after the round has returned. `T ≥ 3` was **traced**, not run.
  - Consequence, **traced** not run: in the robust presign driver each honest node needs only its own share plus `T−1` corrupt shares, so both can complete the same `id` in different views with `u′ = u + Δ`, `Δ` known to the adversary. Their sign shares then give `σ_1 = u(m + r_1x)`, `σ_2 = (u+Δ)(m + r_2x)`, a quadratic in `x`. Unverified at wire level.
  - A split in a final round also yields divergent blame and divergent stores, which feeds C-1.
- **Required Fix:** State synchrony (a known bound `Δ` on honest-to-honest delivery) as a safety assumption in SPEC §2.2, THREATMODEL §1 and the theorem. After acceptance, wait `Δ` (or run an echo-of-acceptance round) before finalizing, and re-check for conflicts. Do not count the acceptor's own echo. Alternatively require `n ≥ 3T−2`.

- **[HIGH] [CONFIRMED FLAW] H-2. A corrupt dealer frames an honest accuser (C3 framing-freeness is false)**
- **Location:** SPEC §6.1 step 2, §10.1 F2, §2.3; PROOF §3.2; `src/protocol/dkg.rs:482-510`; `node/src/party/party.rs:1647-1671`, `:1980-1988`.
- **Claim vs. Reality:** PROOF §3.2 claims every blame verdict names a deviating party. §6.1 blames the accuser whenever the dealer's public defense share verifies. The verdict never consults the signed P2P share the accuser actually received.
- **Technical Analysis / Attack Trace:** Dealer `D` sends honest `J` a wrong share privately. `J` complains. `D` broadcasts the correct `f_D(J)`. It verifies, so `J` is blamed and, under §10.3, expelled. `D` repeats until slack is exhausted. PROOF §3.2 covers only the blamed-dealer branch.
  - **ran**: `poc/core-primitives` (`malicious_dealer_frames_honest_accuser`) and `poc/node/harness` (`framing_honest_accuser_via_correct_defense`): both honest nodes blame the honest party.
- **Required Fix:** A complaint carries the dealer-signed share envelope. If the signature verifies and the share fails `EvalCom`, blame the dealer with no defense round. If the complaint carries no valid evidence, do not blame anyone: the dealer publishes the share and the accuser adopts it. Rewrite §6.1 and PROOF §3.2.

- **[HIGH] [CONFIRMED FLAW] H-3. Lemma L2 (§7.3) is false; the functionality understates what the adversary learns**
- **Location:** PROOF §7.3, §6.3, §8.1(3), §12.4 (C2); SPEC §11.1, §11.2 C2, §11.6; PROOF §1 (`ℱ_TECDSA`: "the adversary learns only `X`, `(R, r)`, and signatures").
- **Claim vs. Reality:** §7.3 claims that replacing every commitment to a never-opened scalar by a commitment to zero is indistinguishable to an algebraic adversary, with any distinguisher yielding ECDLP.
- **Technical Analysis / Attack Trace:**
  1. Counterexample: the key instance is named as never-opened. Zeroizing it makes `X` the identity, which KeyGen itself tests for. Likewise after signing, `s·G = m·A[u]_0 + r·A[z]_0` is publicly checkable and fails for zeroized `A[u], A[z]`.
  2. Proof step 4 argues that a relation true in one world and false in the other yields `log_G Y`. A relation that holds in only one world gives no equation in the world the reduction runs in.
  3. The AGM constrains adversaries that output group elements. It says nothing about a distinguisher that outputs a bit. The view contains `(αG, βG, αβG)` and `(k⁻¹G, kG)`; hiding these is DDH-type, not implied by ECDLP in the AGM.
  4. So C2 as a simulation statement from `(X, R, r, signatures)` does not hold under ECDLP, and the protocol does not realize an `ℱ_TECDSA` that leaks only `(R, r)`.
- **Required Fix:** Delete §7.3. Either add the leakage `(k⁻¹·G, k⁻¹·X, share points)` to the functionality and prove unforgeability directly (C-3 option a), or move to hiding commitments. Remove "ECDLP as the sole hardness assumption".

- **[HIGH] [CONFIRMED FLAW] H-4. Blame tokens are forgeable against an honest dealer**
- **Location:** SPEC §10.2, §A.4; `src/runtime/transport.rs:841-865`; reused by `node/src/store/persist.rs` `audit_token`.
- **Claim vs. Reality:** A blame token is claimed to be offline-verifiable proof of misbehavior. `BlameToken::verify` checks the dealer's signature on the share and that the share fails against `self.com`, but `com` is not authenticated and the token is not bound to a session.
- **Technical Analysis / Attack Trace:** Take a correct share signed by an honest dealer, attach any other commitment vector. The token verifies. **ran**: `poc/core-primitives`, `blame_token_forgery_against_honest_dealer`.
- **Required Fix:** The token must include the dealer's signed reveal envelope for the same `sid` and phase; `verify` checks that signature, that `com` equals the revealed vector, and that both envelopes share `sid`.

- **[HIGH] [CONFIRMED FLAW] H-5. Key-independent pool records are key-equivalent in effect**
- **Location:** SPEC §8.7 "Storage relaxation"; `src/runtime/store.rs:87-96`.
- **Claim vs. Reality:** §8.7 claims `T` pool shares reveal no key, so pool storage can be relaxed and need not be cleared on refresh. `T` shares of `u` give `k`; any later signature spending that record gives `x = (s·k − m)/r` for whichever key signed.
- **Technical Analysis / Attack Trace:** **ran**: `poc/protocol`, T7: one pool share taken before a refresh, one after, then one honest KI signature, `x` recovered.
- **Required Fix:** Remove the relaxation. Pool records get key-share-grade storage and are cleared on epoch change.

- **[HIGH] [CONFIRMED FLAW] H-6. One corrupt member permanently disables every honest node, unblamed**
- **Location:** `node/src/party/party.rs:574`, `:630-640`; `node/src/net/mesh.rs:252`, `:984-1008`.
- **Claim vs. Reality:** THREATMODEL §2 says DoS guards "only drop/delay". The acceptor tracks at most 4096 session ids and never prunes; honest nodes echo junk slots to each other.
- **Technical Analysis / Attack Trace:** **ran**: `poc/node/harness`, `sid_cap_exhaustion_disables_node`: 4100 signed frames with distinct sids sent to one node; afterwards both honest nodes accept nothing. Rounds then time out with no blame. Without an attacker the cap is reached after a few hundred signatures (extrapolated from the sid count per presign+sign, not run).
- **Required Fix:** Prune acceptor and mesh state when a session retires. Admit only sids the local driver registered. Do not echo unknown sids.

### MEDIUM

- **[MEDIUM] [CONFIRMED FLAW] M-1. Triple re-sharing degree is unchecked; invalid signature with nobody blamed**
- **Location:** SPEC §7.2 T3, §10.1 F7 ("should be unreachable"), §9 S3; `src/protocol/triples.rs:276-296`, `:449-485`; `node/src/party/party.rs:1874-1903`, `:3288-3313`; `src/primitives/open.rs:42-81`.
- **Claim vs. Reality:** C1 claims any non-aborting execution outputs a valid signature. A dealer can commit a degree-`T` re-sharing: the DLEQ binds only the constant term and every share verifies. `A[γ]` gains a point, openings interpolate from `T` shares, and `z` is off by an adversary-known amount. Neither crate ECDSA-verifies before release, although S3 requires it.
- **Technical Analysis / Attack Trace:** **ran**: `poc/protocol/packed`, `highdeg`: presign `Ok`, `z_com` has 3 points at `T = 2`, sign `Ok`, k256 verification false. No key leak found.
- **Required Fix:** Require `points.len() == T` (`d+1` packed) on every re-sharing commitment and inside `open`/`combine`. Verify `(r, s)` under `X` before release.

- **[MEDIUM] [PROOF GAP] M-2. The bias lemma (C4 §4.2) does not match the protocol or the code**
- **Location:** PROOF §4.1, §4.2, §11.2; SPEC §4.3, §6.2, §11.5; `src/protocol/dkg.rs:204-206`; `node/src/party/pool.rs` `tick_tolerant`.
- **Claim vs. Reality:** §4.2 bounds rerolls by `f` because each abort costs a corrupt party. (i) §4.1 says a non-revealing dealer is excluded and the secret "computed from the remaining dealers"; under that rule a rushing adversary picks which of its dealers reveal after seeing honest reveals, giving `2^f` candidates, not `f+1`. (ii) In the code a withheld reveal yields `InvalidParams` with no blame. (iii) The pool loop burns the id and retries with the same committee, so rerolls of `R` are unbounded. (iv) "statistical distance at most `log₂(f+1)` bits" is not a well-formed statement.
- **Required Fix:** Fix one rule (abort and restart with fresh randomness), attribute missing reveals, make expulsion mandatory before retry, and restate the bound as a min-entropy loss with the multi-instance loss factor carried into §8.3.

- **[MEDIUM] [PROOF GAP] M-3. The L1/U3 simulator is not defined against a rushing adversary**
- **Location:** PROOF §6.2, §11.3 ("`S` lets `𝒜` move first"; "`S` simply does not accelerate honest messages").
- **Claim vs. Reality:** A rushing adversary waits for honest round messages before sending its own. A simulator that waits for adversarial reveals before producing honest reveals deadlocks. Separately, §6.1 says reading `A_i` from the query log yields every corrupted party's share; a commitment vector gives points, not scalars.
- **Required Fix:** Extract at the end of R1 by looking up each `h_i` in the RO log. Obtain scalars by interpolating the `≥ T` shares each corrupt dealer sends to honest parties. Handle the unqueried-hash case explicitly.

- **[MEDIUM] [CONFIRMED FLAW] M-4. Single-use is not enforced by the core API**
- **Location:** SPEC §8.6(1), (3), (4), §10.3(2); `src/protocol/sign.rs:55`; `src/runtime/sim.rs:402`; `src/runtime/store.rs:46-60`; `src/protocol/refresh.rs:20-23`.
- **Claim vs. Reality:** `sign_share` takes the record by reference; a fail-fast sign that aborts leaves it usable. `PresigStore` forgets consumed ids, records carry no key or epoch tag, and clearing on refresh is a comment.
- **Technical Analysis / Attack Trace:** **ran**: `poc/protocol`, T6 (abort on message A, retry on B, key recovered) and T5 (re-insert of a consumed id accepted).
- **Required Fix:** Consume by value, keep tombstones, tag records with key and epoch, have refresh invalidate.

- **[MEDIUM] [CONFIRMED FLAW] M-5. Simulator defects that produce nonce reuse or false blame**
- **Location:** `src/runtime/sim.rs:182`, `:233`, `:309-310`, `:596-610`.
- **Claim vs. Reality:** The `*_with_restart` wrappers clone the caller's RNGs and never advance them, so two calls give the same `R` under different ids (**ran**: T2, key recovered). `run_sign_ki` over a `T`-subset blames an honest party (**ran**: T3).
- **Required Fix:** Write RNG state back. Generate the KI triple over the signing quorum.

- **[MEDIUM] [CONFIRMED FLAW] M-6. The core `SigningTransport` blames unauthenticated senders and does not bind envelopes to slots**
- **Location:** `src/runtime/transport.rs:782-807`, `:240-256`, `:951-988`.
- **Claim vs. Reality:** An invalid signature blames the claimed `from`. Flipping `s` to `n−s` on an honest envelope decodes, fails verification, and blames the honest sender. The inner `sid/phase/round/from/to` are not checked against the slot. A validly signed wrong-variant payload panics the driver.
- **Technical Analysis / Attack Trace:** **ran**: `poc/core-primitives` (`high_s_signature`, `signing_transport_accepts_cross_session_cross_sender_replay`, `misfiled_envelope_frames_honest_party`, `drive_dkg_signed_panics_on_wrong_variant`). The node mesh drops bad signatures instead; this concerns the reference seam.
- **Required Fix:** Drop on bad signature, never blame. Check every envelope field against the queried slot. Return an abort instead of panicking.

- **[MEDIUM] [UNSTATED ASSUMPTION] M-7. Equivocation and crash-restart handling**
- **Location:** SPEC §4.7, §10.3; `node/src/party/party.rs:1458-1460`, `:3501-3515`; `node/src/party/pool.rs:157-162`, `:275-300`.
- **Claim vs. Reality:** An equivocating sender is "blamed" only in the archive; the round times out and the restart wrappers do not expel. A node killed mid-presign reruns the same `id` and `sid` with fresh randomness after restart, so an honest node signs two values for one slot and is recorded as an F8 equivocator. Both **traced**, not run.
- **Required Fix:** Convert agreed equivocation into `Error::Abort`. Durably reserve an id before starting its session.

- **[MEDIUM] [UNSTATED ASSUMPTION] M-8. HD tweaks are outside the theorem**
- **Location:** SPEC §9.4, §11.3(7); THREATMODEL §3.
- **Claim vs. Reality:** The documents acknowledge the Groth–Shoup cube-root attack gives insiders roughly 85-bit security with tweaks. The C5 statement does not cover tweaks at all, and `(M, τ)` agreement has the same defect as C-1. Key-independent mode widens the window further: the key is also chosen after `R` is known.
- **Required Fix:** Restrict the theorem to no tweaks, or restate it in the additive-derivation model with the pool bound as a parameter. Put the 85-bit figure in the headline security claim when tweaks are enabled.

- **[MEDIUM] [PROOF GAP] M-9. Lean artifacts: security steps are hypotheses, and one model contradicts the Rust**
- **Location:** `formal/OhmEcdsa/Triples.lean:125`, `Presign.lean:30,67`, `Dleq.lean`, `Secp256k1Verification.lean:76`; `proofs/sign-share/lean/SignShare/Assumptions/FunsExternal.lean:54-58,75`; `formal/README.md:32`; `docs/PROOF_STATUS.md` C1 row.
- **Claim vs. Reality:** "117 machine-checked theorems covering the complete C1 chain" and "no additional assumption". Static audit, build not run:
  - Product binding (`hbind`), Beaver relations and `r = F(k·G)` enter as hypotheses. `Dleq.lean` proves completeness only. So C1 for adversarial non-aborting runs is not machine-checked.
  - The extracted Rust is verified against a model where a point is its discrete log (`ProjectivePoint := ZMod q`). The curve results are not connected to any Rust function.
  - The `Scalar::random` model draws one `u64`. k256 draws 32 bytes with rejection sampling. The model's DLEQ nonce is below `2^64`.
  - The batch-weight model is linear in proof contents, under which batch soundness would be false.
  - `combine_robust`, the function the node's sign path calls, is not extracted.
  - No `sorry`, `native_decide` or active `axiom` found by grep.
- **Required Fix:** Prove DLEQ special soundness and an in-the-exponent interpolation lemma, compose them into C1, correct the RNG and weight models, and reword the prose.

- **[MEDIUM] [CONFIRMED FLAW] M-10. The design-around description of P2 is technically inaccurate**
- **Location:** SPEC §8 ("the inverse is generated directly (never computed by an inversion protocol)"), §12.2 E3 and E9; README "Motivation".
- **Claim vs. Reality:** P2 samples `[a], [u]`, opens `v = a·u`, and sets `[k] := v⁻¹·[a]`. Under the relabeling `(a, u, v) ↔ (a, k, w)` this is the same masked-inversion step as the claim's `[k⁻¹] = [a]·w⁻¹`, applied to `u` to obtain `k` instead of to `k` to obtain `k⁻¹`. The statement in E3 that "no product involving the nonce sharing is ever computed or opened" is not accurate: `v = a·k⁻¹` is opened.
- **Technical Analysis:** The remaining technical differences I can confirm from the spec are: `R` is computed from the derived sharing, not the randomly dealt one; there is no authenticator `W`; there are no zero-sharings; the product uses a Beaver triple. Whether those differences avoid the claim is a legal question I do not answer.
- **Required Fix:** Describe P2 accurately in §8, §12.2 and the README, and give counsel the relabeled mapping.

### LOW

- **[LOW] [PROOF GAP] L-1.** PROOF §3.1 corollary (i) says F2–F6 reject "with certainty". F3 is a Fiat–Shamir DLEQ with soundness error about `q_H/q`; the term is missing from §8.3.
- **[LOW] [CONFIRMED FLAW] L-2.** `policy.rs:32-35` directs sub-`2T−1` committees to `reshare`, but `Committee::new` rejects them (**ran**: T9). Reshare needs only `T` old dealers.
- **[LOW] [CONFIRMED FLAW] L-3.** Panics on adversarial input: duplicate senders in `combine`/`combine_robust` (**ran**: T4); `dkg.rs:204-211` on foreign map keys (**ran**); `dkg.rs:450` on defense length (**traced**).
- **[LOW] [CONFIRMED FLAW] L-4.** KeyGen never checks `X ≠ O`, which SPEC §6 R3 requires (`dkg.rs:239-243`, **traced**).
- **[LOW] [HARDENING] L-5.** `2*t − 1` in `Params::new`/`Committee::new` can overflow (`lib.rs:60`, `:96`).
- **[LOW] [HARDENING] L-6.** Derived `Debug` on secret-holding types (`ShamirPoly`, `DkgOutput`, `DkgP2P`); several secret temporaries are not zeroized.
- **[LOW] [HARDENING] L-7.** Hash inputs concatenate `tag ‖ sid` without length prefixes, and `sid` varies in length. Tags are prefix-free and no collision was found. The batch-weight hash omits `tag` and `B`.
- **[LOW] [HARDENING] L-8.** The DLEQ nonce comes only from the caller's RNG; hedge it with the witness and statement.
- **[LOW] [HARDENING] L-9.** Core session ids are caller strings, not `session_id(...)`; restart ids `first_id + attempt` can collide with the caller's next id.
- **[LOW] [HARDENING] L-10.** Sealed-record associated data binds the id but not the key `X` or node; `write_atomic` follows symlinks.
- **[INFO] [UNSTATED ASSUMPTION] I-1.** `sign_stored_scalar` accepts any scalar as `m`. Who may request a signature, and on what, is outside the protocol.
- **[INFO] [PROOF GAP] I-2.** PROOF §8.2 (re-randomization) was read for consistency only. It is already labeled a sketch resting on heuristic G1; I did not audit it hop by hop.

---

## 3. Assumption & Model Audit

| Topic | Claimed | Actually required |
|---|---|---|
| Hardness | ECDLP "as the sole hardness assumption" plus Groth–Shoup presignature-ECDSA | A new, unproven assumption: ECDSA unforgeability given `(R, k⁻¹·G, k⁻¹·X)` per presignature. DDH-type assumptions for any simulation or privacy claim. |
| Idealized model | ROM (C3, C4, L1); AGM+ROM (§8.3); EC-GGM+ROM (§13.4) | Undetermined. No valid reduction exists in any of the three. A direct EC-GGM argument with rational exponents is the plausible route. |
| Network, safety | "Safety does not depend on timing" | Synchrony with a known delay bound, because `n = 2T−1 ≤ 3f`. |
| Broadcast | Signed echo with `T−1` echoes gives consistency | Not consistent as implemented or as specified. |
| Message agreement | Environment is "globally consistent" (PROOF §10.3) | Honest parties must agree on `(M, τ, id, quorum)` before releasing shares. Must be a protocol step. |
| Presignature use | Single-use per party store | Single-use globally, bound to one message and one quorum. |
| Identifiable abort | No honest party is ever blamed (C3) | False under §6.1. Holds only if complaints carry signed evidence. |
| Bias | At most `log₂ T` bits per instance | Requires attribution of withheld reveals and mandatory expulsion; neither is implemented. |
| Packed mode | Privacy unchanged at `T−1` | Broken at zero corruptions. |
| KI pool | Records are not key-equivalent | They are, once any signature uses them. |
| HD tweaks | Deployment policy | About 85-bit against insiders, by the documents' own account; outside the theorem. |
| Corruption | Static | Static. Refresh implies a mobile adversary, which is not modeled. |
| Lean | Covers the complete C1 chain | Honest-case algebra in an exponent model; binding steps assumed. |

---

## 4. Blocking Questions for the Authors

1. Who chooses `(M, id)` in the intended deployment, and is that entity trusted? If not, which protocol step gives honest parties agreement before `s_j` is released?
2. Is the claimed network model synchronous? If yes, what is `Δ` and where does the acceptor wait for it? If no, how is consistent broadcast obtained at `n = 2T−1`?
3. In PROOF §13.2, the reduction samples `x*` and all nonces. What external challenge does the adversary's forgery solve?
4. Which precise statement in Groth–Shoup's paper covers an adversary that holds `k⁻¹·G` and `k⁻¹·X` before choosing `M`? Give the theorem and the oracle interface.
5. Will the ideal functionality be changed to leak `(k⁻¹·G, k⁻¹·X)` and the share points, or will `⟦u⟧`, `⟦z⟧`, `⟦x⟧` move to hiding commitments?
6. In §6.1, why is the dealer's signed P2P share not the evidence? Is there a reason the accuser is blamed instead of simply adopting the published share?
7. For packed mode: what argument was intended to show `v_b(X)` and `s_b(X)` are independent of other slots' secrets?
8. On a withheld reveal, is the rule exclude-and-continue (§4.1) or abort-and-restart (§4.2)? Which one does the bias bound assume?
9. Does a KI pool record need to survive a refresh? If so, how is the H-5 exposure bounded?
10. Does the Lean project build at the pinned toolchain, and does `Audit.lean` print only the standard axioms? I could not run it.
11. For counsel: under the relabeling in M-10, how do the authors map claim elements E3, E4 and E9?

---

## 5. Coverage

- **Audited in full:** SPEC §2–§12; PROOF §1–§7, §8.1, §8.3, §8.4, §10.2–§10.4, §11–§13; THREATMODEL; core crate `src/`.
- **Audited selectively:** `node/` (acceptor, mesh, wire, sign and complaint drivers, pool, persist, seal, TLS pinning); Lean statements.
- **Not audited:** PROOF §8.2 beyond a consistency read, §9, §10.5–§10.6; `demo-evm/`, `frontend/`, `fuzz/`, the runbook; `ceremony.rs` and the A4 rollback logic in detail; side channels; the Lean proofs themselves.
- **Reproduction:** each directory under `poc/` is a standalone cargo project with a path dependency on the cloned repo. `poc/protocol/ohm-copy` is a copy of `src/` with two audit-only changes (export of broadcast values in `presign_packed`; an environment-gated high-degree dealer in `triples.rs`).
