module

public import OhmEcdsa.Shamir

public section

/-!
# Beaver-triple degree reduction (SPEC §7.2)

Each party multiplies its two input shares and re-shares that local product.
The product shares lie on `alpha * beta`, whose degree is below the committee
size when both inputs have degree below `threshold` and `n ≥ 2·threshold−1`.
The Lagrange-weighted sum of the re-sharings is therefore a fresh low-degree
sharing of `alpha(0) * beta(0)`.

The per-dealer product bindings are explicit hypotheses. They are the algebraic
relation established by the protocol's DLEQ checks; this module proves
correctness, not the DLEQ proof system's computational security.
-/

namespace OhmEcdsa

open Polynomial

variable {F ι : Type*} [Field F] [DecidableEq ι]

/-- The Lagrange coefficient of dealer `j` for reconstruction at `x`. -/
noncomputable def lagrangeWeight (all : Finset ι) (v : ι → F) (j : ι) (x : F) : F :=
  (Lagrange.basis all v j).eval x

/-- Public Lagrange combination of re-sharings, reconstructing at `point`. -/
noncomputable def weightedReduction (all : Finset ι) (v : ι → F)
    (reshare : ι → F[X]) (point : F) : F[X] :=
  ∑ j ∈ all, lagrangeWeight all v j point • reshare j

/-- T3's public linear combination of all dealers' re-sharing polynomials. -/
noncomputable def degreeReduction (all : Finset ι) (v : ι → F)
    (reshare : ι → F[X]) : F[X] :=
  weightedReduction all v reshare 0

/-- A receiver's share of a weighted combination is the same weighted sum of
the shares it received from every dealer. -/
theorem weightedReduction_eval (all : Finset ι) (v : ι → F)
    (reshare : ι → F[X]) (point x : F) :
    (weightedReduction all v reshare point).eval x =
      ∑ j ∈ all, lagrangeWeight all v j point * (reshare j).eval x := by
  simp [weightedReduction, lagrangeWeight, eval_finsetSum, eval_smul, smul_eq_mul]

/-- Scalar multiplication and summation preserve the re-sharings' common
strict degree bound. -/
theorem weightedReduction_degree_lt (all : Finset ι) (v : ι → F)
    (reshare : ι → F[X]) (point : F) (threshold : ℕ)
    (hdegree : ∀ j ∈ all, (reshare j).degree < threshold) :
    (weightedReduction all v reshare point).degree < threshold := by
  refine (degree_sum_le _ _).trans_lt
    ((Finset.sup_lt_iff (WithBot.bot_lt_coe threshold)).2 ?_)
  intro j hj
  exact (degree_smul_le _ _).trans_lt (hdegree j hj)

/-- At its selected point, the weighted combination reconstructs the weighted
sum of the re-sharings' evaluations there. -/
theorem weightedReduction_eval_reconstruct (all : Finset ι) (v : ι → F)
    (reshare : ι → F[X]) (point : F) :
    (weightedReduction all v reshare point).eval point =
      reconstruct all v (fun j => (reshare j).eval point) point := by
  rw [weightedReduction_eval, reconstruct_eq_sum]
  simp [lagrangeWeight, mul_comm]

/-- A receiver's output share is the same Lagrange-weighted sum of the shares
it received from every dealer. -/
theorem degreeReduction_eval (all : Finset ι) (v : ι → F)
    (reshare : ι → F[X]) (x : F) :
    (degreeReduction all v reshare).eval x =
      ∑ j ∈ all, lagrangeWeight all v j 0 * (reshare j).eval x := by
  exact weightedReduction_eval all v reshare 0 x

/-- Scalar multiplication and summation preserve the re-sharings' common
strict degree bound. -/
theorem degreeReduction_degree_lt (all : Finset ι) (v : ι → F)
    (reshare : ι → F[X]) (threshold : ℕ)
    (hdegree : ∀ j ∈ all, (reshare j).degree < threshold) :
    (degreeReduction all v reshare).degree < threshold := by
  exact weightedReduction_degree_lt all v reshare 0 threshold hdegree

omit [DecidableEq ι] in
/-- The product of two degree-`(threshold−1)` sharings has enough committee
points for reconstruction: its degree is below `all.card` when
`all.card ≥ 2·threshold−1`. This includes zero polynomials. -/
theorem product_degree_lt_card {all : Finset ι} {threshold : ℕ}
    (alpha beta : F[X]) (hn : 2 * threshold - 1 ≤ all.card)
    (halpha : alpha.degree < threshold) (hbeta : beta.degree < threshold) :
    (alpha * beta).degree < all.card := by
  by_cases halpha0 : alpha = 0
  · simp [halpha0]
  by_cases hbeta0 : beta = 0
  · simp [hbeta0]
  rw [← natDegree_lt_iff_degree_lt (mul_ne_zero halpha0 hbeta0)]
  have halpha' : alpha.natDegree < threshold :=
    (natDegree_lt_iff_degree_lt halpha0).2 halpha
  have hbeta' : beta.natDegree < threshold :=
    (natDegree_lt_iff_degree_lt hbeta0).2 hbeta
  have hmul := natDegree_mul_le (p := alpha) (q := beta)
  omega

/-- T2's local products are exactly evaluations of the product polynomial. -/
theorem localProduct_eq_eval (alpha beta : F[X]) (point : F) :
    alpha.eval point * beta.eval point = (alpha * beta).eval point := by
  rw [eval_mul]

/-- The weighted re-sharings reconstruct the weighted sum of their committed
constants, by the definition of Lagrange interpolation. -/
theorem degreeReduction_eval_zero (all : Finset ι) (v : ι → F)
    (reshare : ι → F[X]) :
    (degreeReduction all v reshare).eval 0 =
      reconstruct all v (fun j => (reshare j).eval 0) 0 := by
  exact weightedReduction_eval_reconstruct all v reshare 0

/-- Full §7.2 correctness: valid product bindings make the output a fresh
low-degree sharing of the product of the two input secrets. -/
theorem triple_factory_correct {all : Finset ι} {v : ι → F} {threshold : ℕ}
    (alpha beta : F[X]) (reshare : ι → F[X])
    (hn : 2 * threshold - 1 ≤ all.card) (hvs : Set.InjOn v all)
    (halpha : alpha.degree < threshold) (hbeta : beta.degree < threshold)
    (hdegree : ∀ j ∈ all, (reshare j).degree < threshold)
    (hbind : ∀ j ∈ all,
      (reshare j).eval 0 = alpha.eval (v j) * beta.eval (v j)) :
    (degreeReduction all v reshare).degree < threshold ∧
      (degreeReduction all v reshare).eval 0 = alpha.eval 0 * beta.eval 0 := by
  constructor
  · exact degreeReduction_degree_lt all v reshare threshold hdegree
  · rw [degreeReduction_eval_zero]
    calc
      reconstruct all v (fun j => (reshare j).eval 0) 0 =
          reconstruct all v (fun j => (alpha * beta).eval (v j)) 0 := by
        apply reconstruct_congr
        intro j hj
        rw [hbind j hj, eval_mul]
      _ = (alpha * beta).eval 0 :=
        reconstruct_eq_eval (alpha * beta) 0 hvs
          (product_degree_lt_card alpha beta hn halpha hbeta)
      _ = alpha.eval 0 * beta.eval 0 := by rw [eval_mul]

end OhmEcdsa
