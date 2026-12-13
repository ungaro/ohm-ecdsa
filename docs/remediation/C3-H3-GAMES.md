# C-3/H-3 game sequence and query accounting — review draft

**Status:** cryptographic proof **draft for external review**, not an accepted
proof. It instantiates the construction in [`C3-H3.md`](./C3-H3.md), whose design
was judged conditionally sound with Z-1–Z-4 closed at the design level. External
review of `4ecd74d` found no flaw in the game order, distribution arguments, or
query accounting, but required DD-1–DD-4 to be closed; see the
[DD review](../reviews/2026-12-03-dd-review.md). Review of `894fca8` closed
DD-2–DD-4, confirmed DD-1's straight-line approach, and required EE-1/EE-2
corrections for challenge grinding and generic-model accounting; see the
[EE review](../reviews/2026-12-03-ee-review.md). Review of `7cd4276` closed
EE-1/EE-2 and reported no open finding against this draft, while emphasizing that
§6 and the G6 hop are arguments rather than a complete written proof; see the
[FF review](../reviews/2026-12-13-ff-review.md). No C2/C5, UC, production, or
legacy-protocol claim is made. The repository remains **UNSOUND**.

This document supersedes any proposed reuse of the withdrawn manuscript's old
§5/§8.3/§13 assembly. Those sections sampled the challenge key/nonces or asserted
that the Feldman auxiliary view was simulatable; neither step is reused here.

## 1. Draft theorem and exact model

Let `Π` be the minimal, base, non-packed Pedersen profile in `C3-H3.md`, composed
with the revision-8 C-1/H-1 rules. Consider a static Byzantine adversary `A`
controlling at most `f=T−1` of `n≥2T−1` parties. `A` is generic with respect to
the secp256k1 group. The Fiat–Shamir and parameter/hash-to-curve functions are
random oracles; the ECDSA message hash is **not** modeled as a random oracle.
Transport signatures are existentially unforgeable, the parameter hash is
collision-resistant, and the Pedersen/DLOG and Groth–Shoup hash assumptions below
hold.

Key generation has one fail-closed attempt per admitted ceremony. Presign retries
use fresh ids/sids and randomness. There are no tweaks, raw-hash signing requests,
KI/packed records, restart, refresh, or committee migration. The C-1/H-1 timing,
time-source, continuous-execution, session-admission, and no-running-snapshot
premises remain prerequisites; this draft neither proves nor weakens them.
CC-1 is part of that timing premise: a public defense reveals the complainant's
share. If an honest receiver's private input was delayed, the adversary can obtain
a `T`-th share and reconstruct that dealer's contribution; delaying every honest
dealer to that receiver exposes the joint `x`, `u`, or P4-mask `β′`. All simulation
and abort-distribution claims below are conditional on this not occurring.

A deployment must set a finite per-key cap `A_cap` on aborts after a presignature's
`R` has been revealed. Reaching the cap disables further presigning and signing
under that key; it does not reset the unused-presignature count. Without such a
cap, the theorem uses the worst case `U=N_ps`, not a constant-`U` assumption.

The forging event is existential: `A` outputs `(X*,M*,r*,s*)` such that `(r*,s*)`
is valid ECDSA for full message `M*` under an admitted key `X*`, and no signing
query for `M*` was made under that key. A different signature for an already
queried message is not a win; strong unforgeability is outside scope.

**Draft claim.** Subject to every game lemma below, `A`'s forging probability is
bounded by expression (11) in §8. This is a statement for review, not a claim that
external review has accepted it.

## 2. Query and advantage notation

All counts are global upper bounds across concurrent, interleaved, completed, and
aborted sessions unless explicitly restricted to the selected external ceremony.

| Symbol | Meaning |
|---|---|
| `q` | Prime order of the secp256k1 group |
| `Q_X` | Admitted ceremony positions, including failed ceremonies; `Q_X≥1` when a key exists |
| `Q_ID` | Distinct honest transport signing keys used across all admitted sessions |
| `Q_sig`, `Q_ver` | Honest transport signatures and signature-verification attempts available to the relevant EUF reductions |
| `Q_dom` | Parameter/session/committee hash evaluations made by the domain-collision reduction |
| `Q_B` | Commitment-evaluation positions at which an accepted alternative pair could cause `BadBind`, including every comparison against a canonical dealing polynomial and every adopted public-defense pair |
| `Q_Σ` | Distinct adversarial `OpenPower`/`Mul` proof instances accepted across all sessions |
| `Q_sim` | Honest `OpenPower`/`Mul` proofs replaced by response-first simulation |
| `Q_H` | Total Fiat–Shamir random-oracle queries, including cross-session, interleaved, and simulator queries; `Q_H≥1` when `Q_Σ>0` |
| `Q_G` | Generic-group oracle-query budget for `A` and the reduction across **all** ceremonies, including transport signing/verification; every scalar multiplication costs `O(log q)` queries, not one |
| `N_ps`, `N_s` | Presignature and signing queries made to the **selected external** Groth–Shoup game, including attempts returning `fail` |
| `N` | `N_ps+N_s+Q_G`, the external Theorem-3 query budget |
| `U` | Maximum number of unused presignatures outstanding in the selected external game; always `U≤N_ps` |

For other ceremonies the reduction chooses keys and nonces locally, so their
presignatures/signatures do not increment `N_ps`, `N_s`, or `U`. Their generic-
group operations still increment `Q_G`. Transport authentication has its own EUF
reduction, but that does not remove the transport algorithm's secp256k1 group
operations from `Q_G`.

Define the following maxima over the explicitly constructed reductions:

- `δ_EUF`: single-key transport-signature EUF advantage with the stated per-key
  `Q_sig/Q_ver` budgets. The multi-key authenticity loss is at most `Q_ID·δ_EUF`.
- `δ_dom`: parameter-hash collision advantage for a reduction making at most
  `Q_dom` evaluations. This covers a collision that makes two distinct canonical
  session/committee configurations share an authenticated domain.
- `δ_DL`: maximum DLOG success probability of the direct binding reduction and of
  the asymptotic forking fallback in Appendix A. Running times include protocol
  simulation; only the fallback has expected rewinding cost.

For the primary straight-line argument, use the conservative generic-group
collision/discrete-log bound

```text
δ_GG = min { 1, (Q_G+1)²/q }.                                       (1)
```

This deliberately keeps a square rather than optimizing constant factors. It is
an explicit EC-GGM bound to be checked line by line, not a standard-model DLOG
estimate. In particular, the direct binding reduction has `δ_DL≤δ_GG` in this
model. Also write

```text
Adv_GS(N,U) =
    CRadv[B_I,Hash]
  + (4+o(1))·N · RPRadv[B_IIa,Hash]
  + (4+o(1))·N · RRadv[B_IIb,Hash]
  + U·N · RPRadv[B_IIc,Hash]
  + ZPRadv[B_III,Hash]
  + O(N²/q),                                                       (2)
```

with the running-time overhead `O(UN)` stated by Groth–Shoup. The pinned theorem
source and exact quotation are in `C3-H3.md` §5.5.

## 3. Tracked state and publicly checkable events

The challenger records every public statement and the exact value/blind pair for
each corrupt dealer and honest receiver. "Receiver pair" means the originally
signed private-share pair when present, or the pair in an adopted public defense;
both sources populate the same tracked position. A replaced or additional pair is
also logged.

For each accepted corrupt dealing, choose the first `T` valid honest-receiver
positions in increasing party-id order as the canonical set. Their pairs determine
two candidate degree-`T−1` polynomials. Every further valid honest-receiver pair,
including one supplied by a defense, is compared with those polynomials. Agreement
across all receivers establishes one tracked pair per receiver; disagreement is
`BadBind` at that commitment evaluation. Thus, when `n>2T−1`, the argument does
not falsely assume that arbitrary `T`-subsets agree: any two inconsistent
`T`-subsets yield alternative accepted representations at some evaluation (and,
after Lagrange interpolation, at a coefficient). Linear operations and degree
reduction then determine all resulting corrupt-party pairs whenever `BadBind` has
not occurred. For an honest dealing, the challenger knows the real polynomials in
G0–G4; from G5 onward it instead uses the equivalent combined-polynomial
representation in §6.

No event below needs the external `x` or any external nonce `k`.

### 3.1 Authentication and domain events

- **`BadAuth`:** an honest party accepts a transport signature under an honest
  key on a canonical message that key did not sign. Replays of an actually signed
  message are not forgeries and retain their ordinary slot semantics.
- **`BadDomain`:** two distinct canonical parameter/session/committee structures
  collide in a way that lets a message authenticated for one domain be accepted in
  another.

### 3.2 `BadBind`, including wrong `Open` and signing pairs

At one committed evaluation `C`, suppose the tracked pair `(s,s′)` and an accepted
alternative `(t,t′)` both satisfy

```text
s·g+s′·h = C = t·g+t′·h.
```

If `t′≠s′`, subtraction yields

```text
log_g h = (s−t)/(t′−s′).                                          (3)
```

If `t′=s′`, non-identity `g` implies `t=s`, so there is no alternative pair. The
same argument covers an accepted wrong `Open` pair, a wrong signing pair, and two
accepted representations of any commitment coefficient or evaluation.

`BadBind` explicitly includes (a) disagreement between the canonical degree-`T−1`
dealing polynomials and any other accepted honest-receiver pair, wherever the
number of honest receivers exceeds `T`, and (b) any adopted public-defense pair
that differs from an already tracked pair for that receiver. Each such case is a
pair of accepted representations of the same public commitment evaluation. `Q_B`
counts one position for every such comparison, so the bound is linear in logged
receiver/defense positions rather than combinatorial in the number of `T`-subsets.

### 3.3 `BadPower`

A corrupt sender's `OpenPower` proof verifies, but its tracked pair `(s,s′)` does
not satisfy both equations

```text
EvalCom(C,j) = s·g+s′·h,       W_j = s·Q.                          (4)
```

Two accepting transcripts with the same announcements and distinct challenges
extract `(x,x′)` satisfying both equations. If `(x,x′)=(s,s′)`, the tracked pair
was not bad. Otherwise the first equation supplies two representations of
`EvalCom(C,j)`, and (3) extracts `log_g h`. The public base `Q` is non-identity:
it is `g` for keys and `v⁻¹g` with `v≠0` for nonces.

### 3.4 `BadMul`

A corrupt dealer's `Mul` proof verifies, but its tracked input and re-sharing pairs
do not satisfy the product relation. Two accepting transcripts extract `(b,b′,y)`
such that

```text
B_j = b·g+b′·h,       C_0 = b·A_j+y·h.                             (5)
```

Let the tracked pairs be `(b₀,b₀′)`, `(a,a′)`, and `(c,c′)`. If
`(b,b′)≠(b₀,b₀′)`, the first equation yields a DLOG relation. Otherwise substitute
`A_j=a·g+a′h` into the second:

```text
C_0 = (ab)·g + (a′b+y)·h.
```

Either `(c,c′)≠(ab,a′b+y)`, yielding a DLOG relation, or equality holds, proving
`c=ab` and contradicting `BadMul`. This is the required case split; Lean's
completeness/extraction algebra alone is not used as a computational soundness
argument. The two-transcript formulations in §§3.3–3.4 isolate that algebra only:
the main bound applies the same split to the straight-line witness from §4 and
does not rewind.

## 4. Straight-line extraction in the generic group model

The primary G2 argument uses no rewinding. The generic-group challenger records a
canonical representation of every group-element handle as a linear polynomial in
the initial group inputs. Following the pinned paper's Figure 3 and lazy-simulation
rule, an adversary may also submit an encoding never produced by the oracle: the
challenger assigns it a fresh random scalar known to the challenger and logs that
constant representation. Thus even fresh adversarial encodings have logged
representations. Before G4, the hash-to-curve output `h` is an independent initial
input and the reduction does not know `log_g h`.

The representation log covers adversarial and simulator operations in every
concurrent session, including transport signatures. `Q_G` is the resulting oracle-
query count, not merely a count of high-level operations: following the same paper,
each scalar multiplication is charged `O(log q)` group queries (a few hundred at
secp256k1), including multiplications performed by the simulator.

For an `OpenPower` proof, the representations of `A₁` and `A₂` expose the candidate
announcement coefficients `(r,r′)` and the coefficient of `Q` in `A₂`. For a `Mul`
proof, the representations of `T₁` and `T₂` expose `(r_b,r_b′)`, the coefficient of
`A_j` in `T₂`, and `r_y`. If these announcement coefficients have the required
form and the Fiat–Shamir challenge `c` is nonzero, the verifier's responses yield
witnesses directly:

```text
OpenPower:  s  = (z−r)/c,       s′  = (z′−r′)/c,
Mul:        b  = (z_b−r_b)/c,   b′  = (z_b′−r_b′)/c,
            y  = (z_y−r_y)/c.
```

If the two announcements do not use the same coefficient (`r` for `OpenPower`,
`r_b` for `Mul`), or contain unexpected components, an accepting proof instead
gives an alternative group representation or a nontrivial affine equation in the
fresh random challenge. The two verification equations give at most two accepting
challenges per false statement and query. The adversary may grind by querying the
same statement repeatedly, so the bound must use the **global** `Q_H`, not a
constant per accepted proof. Adding one zero-challenge failure allowance per
accepted proof gives

```text
δ_challenge = (2·Q_H + Q_Σ)/q.                                      (6)
```

Generic-handle collisions and the resulting discrete-log relations are global
events and are charged exactly once through `δ_GG`. The extracted pair is compared
with the tracked pair. If it differs, the case splits in §§3.2–3.4 yield two
representations and hence `log_g h`; if it agrees, the tracked statement was not
bad. This argument is straight-line: the adversary is run once, and `Q_H` enters
linearly rather than through a square-root forking loss. Across all accepted,
aborted, and interleaved proof sessions,

```text
Pr[BadPower ∨ BadMul] ≤ δ_GG + δ_challenge.                         (7)
```

Any `BadBind` likewise yields a DLOG relation in the same global generic game:

```text
Pr[BadBind] ≤ δ_GG.                                                 (8)
```

Consequently the primary soundness allowance is

```text
Δ_sound ≤ δ_GG + (2·Q_H + Q_Σ)/q.                                   (9)
```

All representation logs, position guesses, and acceptance checks use public
statements and logged honest-receiver/defense pairs. No external key or nonce is
needed. Appendix A retains the previous two-challenge forking calculation only as
an asymptotic fallback; it is not used in equation (11).

## 5. Game sequence

Write `ε_j` for the adversary's forging probability in game `Gj`, and `Δ_j` for an
upper bound on the absolute statistical/computational difference between the
adversary's view in `Gj−1` and `Gj`.

| Game | Change | Bound |
|---|---|---|
| G0 | Real multi-ceremony protocol | — |
| G1 | Abort on `BadAuth` or `BadDomain` | `Δ_1 ≤ Q_ID·δ_EUF+δ_dom` |
| G2 | Track dealings; abort on `BadBind`, `BadPower`, or `BadMul` | `Δ_2 ≤ δ_GG+(2·Q_H+Q_Σ)/q` |
| G3 | Response-first simulation of every honest `OpenPower`/`Mul` proof | `Δ_3 ≤ Q_sim·Q_H/q` |
| G4 | Program hash-to-curve as `h=ζg`, with known uniform nonzero `ζ` | `Δ_4=0` |
| G5 | Replace honest-dealing bookkeeping by combined-polynomial bookkeeping | `Δ_5=0` |
| G6 | Use external `X,R,s` for the designated ceremony; other ceremonies remain local | `Δ_6 = O((N_ps+N_s)/q)` |
| Reduction | Guess the forging ceremony and forward its forgery | `ε_6 ≤ Q_X·Adv_GS(N,U)` |

The following subsections prove the intended hops. In particular, all DLOG and
straight-line generic-group extraction arguments occur in G1/G2, **before** the
challenger knows `ζ`. Once G3 simulates honest proofs, the G2 consistency aborts
remain in force, so no simulation-soundness assumption is added. The ZK hop
accounts for any view change, including a change in the probability of those
aborts; no second soundness argument is needed after trapdoor programming.

### G0 → G1: authenticated domains

A `BadAuth` event under one of `Q_ID` honest keys is an EUF forgery after guessing
that key. Honest signing and verification work are bounded by `Q_sig/Q_ver`.
`BadDomain` is a direct parameter-hash collision after at most `Q_dom`
evaluations. G1's additional abort therefore changes the view with at most the
stated probability.

### G1 → G2: consistency aborts

G2 extracts every accepted corrupt dealing from its valid shares to honest
receivers, including adopted public-defense pairs, and tracks all derived corrupt
pairs. It aborts on the events in §3. Sections 3.2–3.4 show that each event either
cannot occur or yields the claimed DLOG extraction. Equations (7)–(9) supply the
concurrent bound through straight-line generic-group extraction. Aborting on these
events does not require knowledge of an external key or nonce.

A false complaint does not create another bad event: under revision 8, absent or
unusable evidence leads to a public defense and no accuser blame; signed evidence
of a bad original is exactly one of the tracked consistency failures. Honest
dealers therefore cannot be framed by a correct defense in this profile. When the
false accuser is corrupt, that defense reveals only a share the adversary already
holds. An honest accuser with a delayed input is different: the defense reveals a
new share. CC-1 excludes that case only through the stated offline timing
key-safety assumption, not through complaint cryptography.

### G2 → G3: response-first NIZK simulation

For `OpenPower`, choose uniform `(c,z,z′)`, compute

```text
A₁ = z·g+z′·h−c·EvalCom(C,j),
A₂ = z·Q−c·W_j,
```

and program the context-bound Fiat–Shamir query to `c`. For `Mul`, choose uniform
`(c,z_b,z_b′,z_y)` and compute

```text
T₁ = z_b·g+z_b′·h−c·B_j,
T₂ = z_b·A_j+z_y·h−c·C_0.
```

Verification equations (3)/(5) in `C3-H3.md` hold identically. Conditional on the
programmed input being fresh, the real and simulated transcripts are exactly
distributed.

At least one announcement is uniform over `q` possibilities: `A₂` is uniform for
`OpenPower` because `Q` is non-identity, and `T₁` is uniform for `Mul` because `g`
is non-identity. Thus a simulated proof's complete oracle input hits one of at
most `Q_H` existing inputs with probability at most `Q_H/q`. If it is fresh,
programming cannot conflict with an earlier answer. A union over `Q_sim` proofs
gives `Δ_3≤Q_sim·Q_H/q`. The hash-to-curve oracle is separate and is not counted
in this Fiat–Shamir collision term.

### G3 → G4: trapdoor CRS

G4 programs the single fixed hash-to-curve input before any protocol execution to
`h=ζg` for uniform `ζ∈F_q*`. In a prime-order group this is exactly uniform over
non-identity points, matching the real oracle's prescribed output distribution.
There is no prior inconsistent answer and no statistical error. No later game may
invoke a DLOG reduction that needs `ζ` to be unknown.

### G4 → G5: combined-polynomial bookkeeping

For every sharing write

```text
ω̄(X)=ω(X)+ζω′(X).
```

For an honest dealer, choose every corrupt receiver's `(ω(j),ω′(j))`
independently and uniformly. Choose the combined constant as follows:

- fresh random dealing: uniform in `F_q`;
- honest `Mul` re-sharing: uniform in `F_q`, because its fresh blind constant is
  uniform even though the value constant is the input product;
- linear combination: apply the same public linear operation to the input combined
  constants.

Interpolate the degree-`T−1` combined polynomial from its constant and the `T−1`
corrupt combined evaluations. Commitment coefficients are `ω̄_ℓ·g`. If fewer than
`T−1` parties are corrupt, pad the tracked receiver set with otherwise-honest
positions exactly as in the static-corruption Game-6 argument. This padding is
simulator-only bookkeeping: it neither reveals those extra shares to `A` nor
changes the honest parties' behavior. No adaptive corruption is supported.

For every accepted corrupt dealing, G5 retains the polynomials extracted in G2.
Consequently the simulator knows, for every accepted joint sharing, the complete
`ω̄`, every corrupt value/blind pair, and all public commitments, without generally
knowing `ω(0)` or `ω′(0)`. This is only a different representation of the G4
random variables, so `Δ_5=0`.

### G5 → G6: external key, presignatures, and signatures

G6 designates one ceremony position for externalization. The external Groth–Shoup
challenger alone supplies its nonzero key, each nonce, and each raw ECDSA signing
result. The simulator never receives `x`, `k`, `u=k⁻¹`, or `z=ux`. Other ceremony
positions are generated locally with the same distribution.

The following operations are sufficient.

1. **Generic scalar opening to public `y`.** Set
   `ω′(0)=ζ⁻¹(ω̄(0)−y)`, interpolate `ω` from `y` and the corrupt value shares,
   and interpolate `ω′` from that blind constant and the corrupt blind shares.
   The resulting honest pairs are exactly consistent with `ω̄`.
2. **`OpenPower(Q)` to public `W`.** Compute corrupt `W_j=ω(j)·Q` and interpolate
   honest `W_i` in the exponent from `W` and those points. NIZKs are already
   simulated by G3. No discrete log of `W` is needed.
3. **Key generation.** The real key is uniform conditioned on the `x=0` ceremony
   failure. With probability `1/q`, the simulator reproduces that zero-key ceremony
   locally with `OpenPower(g)` target `O`; otherwise it uses the external uniform
   nonzero `X=xg`. The combined polynomial hides which case applies, and the
   abort/non-abort joint distribution is unchanged.
4. **P2 masks and product.** Fresh triple values make `δ=u−α` and `ε=a−β` uniform
   and independent of the prior view. For two independent uniform real values
   `u,a`, the product has `Pr[v=0]=(2q−1)/q²` and
   `Pr[v=w]=(q−1)/q²` for every nonzero `w`. Sample `v` from exactly that law,
   rather than incorrectly treating zero and nonzero outcomes as uniform. If
   `v=0`, burn the id before any presignature query, exactly as in the real
   protocol. Conditional on `v≠0`, `v` is uniform over `F_q*`; use it in P3.
5. **Nonce opening.** Make one external presignature query and receive
   `R=kG` with nonzero `k`. Run `OpenPower(v⁻¹g)` on the `a` sharing to the
   prescribed `R`. This matches `a·v⁻¹g=kg` because the real relation is
   `a=vk`. No scalar `a`, `v·k`, or `k` is computed.
6. **P4 masks.** Fresh `α′,β′` make `δ′=u−α′` and `ε′=x−β′` uniform. Corrupt
   shares of each difference remain known from the tracked inputs. The joint
   independence argument is in §6.
7. **Signing.** Make one external full-message signing query for the consumed
   presignature and receive `(r,s_ext)`. The pinned Groth–Shoup signing oracle
   returns `(R,s,t)` with raw `s`, so set `s_raw=s_ext` for that source. If another
   external game returns a low-`s`-normalized scalar, recover the raw sign publicly:
   test `s_ext` and `−s_ext mod q` and select the unique
   nonzero candidate satisfying

   ```text
   s_raw⁻¹·(m·g + r·X) = R.
   ```

   The zero-`s` case is already the reduction failure below. This test uses only
   public `X,R,r,m`; no `x` or `k` is needed. Compute the public combined signing
   polynomial `s̄=m·ū+r·z̄` and the corrupt pairs `(s_j,t_j)` from tracked shares.
   Apply the generic opening rule to `s_raw`. Normalize to low-`s` only after
   interpolation in both real and simulated execution.

The external game's `r=0` presignature failure and `s=0` signing failure can make
the reduction stop where a real deployment would burn and continue with fresh
sessions. The `r=0` rate depends on the EC-GGM coordinate-conversion function,
and the `s=0` condition is `Hash(M)+r·x=0`; their total probability is
`O((N_ps+N_s)/q)`, which is the explicit `Δ_6` term. It can be absorbed into
`O(N²/q)` when `N≥1`, but is kept separate here so the accounting is visible.
Every other operation in the hop is distribution-preserving.

## 6. Joint OHM distribution checks

The individual mask arguments are not enough; the correlations are as follows.

### 6.1 Independence from corrupt shares

At most `T−1` corrupt receivers are fixed. For any honest random degree-`T−1`
dealing, its constant is independent of those receiver shares. At least one honest
dealer contributes to every joint random sharing, so the joint constant retains
this independence. All linear operations preserve the tracked corrupt shares.

Consequently the public masks and their corrupt-share vectors have the same joint
distribution in both worlds: before the mask is fixed, the fresh triple constant
is independent of the triple's corrupt shares and of the masked input sharing.
The same reasoning applies to the public product's corrupt shares.

### 6.2 Joint `(v,R)` distribution

For every real presign reaching P3, `v=au≠0`, hence `u≠0`, and

```text
k=v⁻¹a=u⁻¹,       R=k·g=u⁻¹·g.
```

Conditional on any fixed nonzero `u`, real `a` is uniform, so `v=au` is uniform
over `F_q*`. Thus `v` is independent of `u` and therefore of `R`. The joint law is
exactly

```text
v ←$ F_q*,    k ←$ F_q*,    R=k·g,    v independent of R,
```

which is what G6 samples using its local `v` and the external presignature. This
also proves independence from the corrupt `u/a` shares and previously opened
masks, since those do not fix the joint constants. No local knowledge of `u` is
needed to obtain this distribution.

### 6.3 P4 and public `X`

Although `x` is related to public `X=xg`, the fresh `β′` constant is independent
of `x`, public `X`, and all corrupt `β′` shares. Therefore `ε′=x−β′` is uniform
and independent of the previous view, including `X`. The same holds for
`δ′=u−α′`. After these openings, every corrupt `z` share is fixed by public linear
operations. The simulator knows the combined `z` polynomial and those corrupt
shares without knowing `z=ux`.

### 6.4 Signing and low-`s`

The real raw signing scalar is

```text
s=m·u+r·(ux)=u(m+rx)=k⁻¹(m+rx),
```

which is exactly the external raw ECDSA response for nonce `k`. Since
`s̄=m·ū+r·z̄` and all corrupt pairs are known, §5's generic opening determines all
honest pairs. Applying low-`s` normalization afterwards preserves the same final
signature distribution in both worlds.

## 7. Exact oracle-use and abort accounting

| Protocol event | External-game effect |
|---|---|
| Admitted keygen, including one that later aborts | Consumes one of `Q_X` positions; no presignature query |
| Presign abort before the nonce `OpenPower` | No presignature query; id remains burned |
| P2 completes with `v=0` | No presignature query; id remains burned |
| Nonce `OpenPower` starts | One `N_ps` query; returned `R` is revealed to the adversary |
| Presign abort after `R` is returned | That presignature remains unused and counts toward `U` |
| Valid certificate but local authorization/eligibility denies release | No signing query |
| Certified signing starts for an unused returned presignature | One `N_s` query for the full message and that exact presignature; remove it from the unused set |
| Signing aborts while collecting/combining shares, or final verification fails | The signing query remains consumed; no second query for that id |
| Zero `r` or zero `s` returned by the external game | Reduction failure counted in `Δ_6`; no retry in that external run |

Let `P_pool` bound ordinary returned-but-unused pool records and `A_post` count
post-P3 aborts under the selected key. Every such abort leaves its returned
presignature unused permanently, so

```text
U ≤ min { N_ps, P_pool + A_post }.
```

The adversary can enlarge `A_post`; it is not a deployment constant by default.
The per-key rule `A_post≤A_cap` in §1 therefore gives `U≤P_pool+A_cap`. Reaching
`A_cap` halts further use of that key. If no cap is enforced, substitute the valid
worst case `U=N_ps` everywhere in (11), including the `O(UN)` running-time term.

C-1/H-1 supplies the premises that two signing queries cannot consume one record,
that all honest releasers use one intent, and that disk-only/restored records are
ineligible. These are not reproved by the Pedersen simulator.

The final forgery is forwarded under the designated external `X` only if its full
message was not queried there. Low-`s` normalization does not turn a different
signature on an already queried message into an existential forgery.

## 8. Assembled candidate bound

Let

```text
Δ_auth  = Q_ID·δ_EUF + δ_dom,
Δ_sound = δ_GG + (2·Q_H+Q_Σ)/q,
Δ_zk    = Q_sim·Q_H/q,
Δ_fail  = O((N_ps+N_s)/q).                                            (10)
```

Then the draft claim is

```text
Adv_Π^forge[A]
  ≤ Δ_auth + Δ_sound + Δ_zk + Δ_fail
    + Q_X · (
        CRadv[B_I,Hash]
      + (4+o(1))·N · RPRadv[B_IIa,Hash]
      + (4+o(1))·N · RRadv[B_IIb,Hash]
      + U·N · RPRadv[B_IIc,Hash]
      + ZPRadv[B_III,Hash]
      + O(N²/q)
      ).                                                              (11)
```

Equivalently, the last line is `Q_X·Adv_GS(N,U)`. The `Q_X` loss applies only to
the external Groth–Shoup term; the earlier hybrid losses are already global over
all ceremonies. Theorem 3's `O(UN)` running-time overhead applies to its five
hash-reduction adversaries. The primary soundness extractor is straight-line and
has no expected rewinding cost. If the cap in §1 is absent, set `U=N_ps` here and
in that running-time term.

The hash-to-curve programming term is exactly zero under the stipulated uniform
non-identity random-oracle output and programming-at-start rule. A concrete
hash-to-curve implementation with a different output distribution requires a new
analysis rather than silently setting this term to zero.

The soundness term supports a non-vacuous EC-GGM calculation. For example, with
`q≈2²⁵⁶`, `Q_G=2⁸⁰`, `Q_H=2⁶⁰`, and `Q_Σ=2³⁰`, equations (1) and (9) give
`Δ_sound≈2⁻⁹⁶`. The previously quoted `2⁻⁶⁵` remains a valid but unnecessarily
loose upper bound. This is only the G2 soundness term, **not** a claimed security
level for the complete protocol: authentication, `Q_X`, the hash properties, and
the remaining Theorem-3 terms must be evaluated separately. The older forking
calculation is retained in Appendix A only as an asymptotic fallback and is not
part of (11).

## 9. Reviewer checklist

1. Does G2's state determine every `BadBind/BadPower/BadMul` predicate in every
   concurrent session without external scalars, including more than `T` honest
   receivers and every complaint/defense path?
2. Are the straight-line representation extraction, complete case splits in
   §§3.2–3.4, global `δ_GG`, and `(2·Q_H+Q_Σ)/q` challenge-grinding allowance exact?
3. Is the `Q_sim·Q_H/q` programming bound valid for every context-bound honest
   proof, including repeated statements and adversarial prequeries?
4. Does the removal of commit–reveal leave G5's rushing-corrupt-dealing extraction
   sufficient for every accepted joint sharing?
5. Are the joint `(v,R)`, P4, and signing distributions in §6 exact, including
   correlation with corrupt shares, all earlier aborts, and the public raw-`s`
   sign-recovery test?
6. Does the table in §7 count every presignature/signature query exactly once,
   preserve `U` for every post-P3 abort, and apply either `A_cap` or `U=N_ps`?
7. Does the `Q_X` guessing reduction handle failed ceremonies and adversarial
   choice of the target key without changing the view seen by `A`?
8. Are `Q_G`, `N`, and the `O(UN)` runtime accounting complete for group operations
   performed by the adversary, simulator, and transport signing/verification,
   including locally simulated ceremonies?
9. Is any additional failure event needed for session-domain collisions,
   low-`s`, zero values, transport authentication, or final ECDSA verification?

Until these questions are answered by external review, this document supplies a
reviewable game sequence, not a completed C2/C5 theorem or permission to implement
the Pedersen protocol in legacy paths.

## Appendix A. Two-challenge forking fallback (not used in the main bound)

For analyses that do not use generic-group representation logs, the earlier
forking route remains available as an asymptotic fallback. Define

```text
ForkBound(H,δ) = min { 1, H/(2q) + sqrt(H²/(4q²) + H·δ) }.         (F1)
```

For one bad proof event of probability `ε_i`, rerunning the same concurrent game
through its Fiat–Shamir query with a fresh challenge gives

```text
δ_DL ≥ ε_i·(ε_i/Q_H − 1/q),                                       (F2)
```

and therefore

```text
ε_i ≤ ForkBound(Q_H,δ_DL).                                        (F3)
```

A global union yields

```text
Pr[BadPower ∨ BadMul] ≤ Q_Σ·ForkBound(Q_H,δ_DL).                  (F4)
```

The extractor has the standard expected rewinding cost, and `Q_H` must include all
interleaved queries. This nonlinear term can be vacuous at realistic concrete
parameters; it is deliberately excluded from equations (9)–(11), which use only
straight-line EC-GGM extraction.
