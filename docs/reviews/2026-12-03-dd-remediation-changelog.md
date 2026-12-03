# Reviewer cover note — DD-1–DD-4 proof-draft revisions

**Reviewed baseline:** `4ecd74d`.
**Review record:** [`2026-12-03-dd-review.md`](./2026-12-03-dd-review.md).
**Revised object:** [`../remediation/C3-H3-GAMES.md`](../remediation/C3-H3-GAMES.md).
**Status:** proof draft awaiting line-by-line review; the repository remains
**UNSOUND**.

The external review confirmed CC-1 and found no flaw in the game order, joint
distribution arguments, or query accounting. It required four changes before the
draft could be called a proof:

1. **DD-1 — non-vacuous soundness.** G2 now uses straight-line extraction from
   generic-group representation logs. Announcement coefficients and responses
   yield the `OpenPower`/`Mul` witnesses in one run. The primary allowance is
   `Δ_sound = Q_B·δ_GG + Q_Σ·(δ_GG+3/q)`, with
   `δ_GG=min{1,(Q_G+1)²/q}`. The old forking algebra is retained only as an
   explicitly labeled asymptotic fallback and is not used in equation (11). The
   document illustrates `Q_G=2⁸⁰`, `Q_B=Q_Σ=2³⁰`: `Δ_sound≈2⁻⁶⁵`, solely as the
   G2 term, not as a complete-protocol security level.
2. **DD-2 — complete tracked state.** Each accepted corrupt dealing has a
   canonical first-`T` honest-receiver set. Every additional receiver pair must
   agree with its polynomials or trigger `BadBind`; adopted public-defense pairs
   populate the same tracked receiver positions. `Q_B` explicitly counts these
   comparisons without a combinatorial `T`-subset multiplier.
3. **DD-3 — raw signing scalar.** If the external oracle returns normalized `s`,
   the simulator publicly tests `±s` and selects the unique candidate satisfying
   `s_raw⁻¹(m·g+r·X)=R`. Only then does it reconstruct shares; low-`s`
   normalization remains after interpolation.
4. **DD-4 — adversary-controlled `U`.** The draft states `U≤N_ps` unconditionally
   and `U≤min{N_ps,P_pool+A_post}`. A deployment must cap post-P3 aborts per key
   at `A_cap` and halt that key at the cap, giving `U≤P_pool+A_cap`; without the
   cap, equation (11) and its `O(UN)` runtime use `U=N_ps`.

Transport signing and verification operations on secp256k1 are now explicitly
included in `Q_G`, separately from the transport EUF reduction. Simulator Fiat–
Shamir queries remain included in `Q_H`.

No Rust or Lean source changed. No C2/C5, UC, production, legacy-repair, or
accepted-unforgeability claim is made. The requested next review is a line-by-line
check of the revised tracked state, generic-group extraction lemmas and constants,
raw-`s` rule, and unused-presignature bound. Isolated Pedersen primitive work must
continue to follow the staged gates in `C3-H3.md` §7.4.

Validation: **255 local links across 50 Markdown documents** passed,
`git diff --check` passed, and direct evaluation of the illustrative expression
returned `log2(Δ_sound) = -65.000000`. No Rust or Lean suite was rerun because
this batch changes documentation only.
