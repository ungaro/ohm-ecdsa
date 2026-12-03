# Reviewer cover note — C-3/H-3 game sequence

**Published baseline:** `9c34f8f` (BB-1/H-2 evidence repair).
**New review object:** [`../remediation/C3-H3-GAMES.md`](../remediation/C3-H3-GAMES.md).
**Status:** proof draft for review; the repository remains **UNSOUND**.

The subsequent [`CC-1 review`](./2026-12-03-cc1-review.md) confirms the isolated
BB-1/H-2 repair and adds a standing assumption now imported into the proof draft:
a defense publicly reveals the complainant's share, so delayed honest private
input followed by adopt-and-continue can expose a dealer polynomial or joint
secret. Every simulation claim is conditional on the existing offline timing
key-safety bound. Defense-triggered presign abort is documented as optional
hardening, not silently substituted for the reviewed behavior.

The new document supplies the next object requested after Z-1–Z-4 were closed:

- a fixed EC-GGM+ROM/static-corruption/existential-forgery model, with the ECDSA
  message hash kept separate from the programmable random oracles;
- global query notation for `Q_X`, transport authentication, `Q_B`, `Q_Σ`,
  `Q_sim`, `Q_H`, `Q_G`, `N_ps`, `N_s`, `N`, and `U`;
- publicly checkable `BadAuth`, `BadDomain`, `BadBind`, `BadPower`, and `BadMul`
  events, including complete DLOG extraction case splits for power/product proofs;
- an explicit inverse two-challenge forking bound and a union over all concurrent
  and aborted proof sessions;
- G0–G6: authentication/domains, consistency aborts, response-first NIZK
  simulation, trapdoor CRS programming only after soundness, combined-polynomial
  bookkeeping, and external `X/R/s` simulation;
- joint P2/P3/P4/signing distribution arguments. In particular, the pre-P3 abort
  law is exact: independent uniform `u,a` give `Pr[v=0]=(2q−1)/q²` and each
  nonzero `v` has probability `(q−1)/q²`; conditional on reaching P3, `v` is
  uniform nonzero and independent of external `R`;
- an abort-by-abort oracle-use table, including unused presignatures after post-P3
  aborts and consumed queries after signing failures;
- a `Q_X` multi-ceremony guessing reduction and the assembled candidate advantage
  expression, with Groth–Shoup's `O(UN)` runtime term retained.

No Pedersen protocol code was added. No Lean theorem is claimed for computational
binding, NIZK soundness/ZK, the protocol simulator, or the reduction. The nine
questions in `C3-H3-GAMES.md` §9 are the requested review checklist.

Validation: **250 local links across 48 Markdown documents** passed, and the
product law was enumerated exhaustively at `q = 3, 5, 7, 11`. No Rust or Lean
source changed, so this documentation-only batch does not request a new
implementation or Lean-build claim.
