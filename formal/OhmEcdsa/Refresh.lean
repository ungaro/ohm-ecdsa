module

public import OhmEcdsa.Triples
public import OhmEcdsa.Feldman

public section

/-!
# Committee refresh and re-sharing (SPEC §13.4)

A proactive refresh adds zero-constant sharings, preserving the secret while
replacing every share. Committee re-sharing instead takes the old committee's
Lagrange-weighted sub-sharings; binding each dealer's constant to its old share
makes the new sharing reconstruct the same secret at zero.

These are correctness results. Complaint resolution, evidence, secure storage,
and the operational requirement to invalidate old presignatures are outside the
model.
-/

namespace OhmEcdsa

open Polynomial

variable {F ι : Type*} [Field F] [DecidableEq ι]

/-- The refreshed sharing: the old polynomial plus every zero-constant deal. -/
noncomputable def refreshPolynomial (key : F[X]) (zeroShares : ι → F[X])
    (all : Finset ι) : F[X] :=
  key + ∑ i ∈ all, zeroShares i

omit [DecidableEq ι] in
/-- The refreshed share is `xⱼ + Σᵢ zᵢ(j)`. -/
theorem refreshPolynomial_eval (key : F[X]) (zeroShares : ι → F[X])
    (all : Finset ι) (point : F) :
    (refreshPolynomial key zeroShares all).eval point =
      key.eval point + ∑ i ∈ all, (zeroShares i).eval point := by
  simp [refreshPolynomial, eval_finsetSum]

omit [DecidableEq ι] in
/-- Refresh preserves the common strict degree bound. -/
theorem refreshPolynomial_degree_lt (key : F[X]) (zeroShares : ι → F[X])
    (all : Finset ι) (threshold : ℕ) (hkey : key.degree < threshold)
    (hzero : ∀ i ∈ all, (zeroShares i).degree < threshold) :
    (refreshPolynomial key zeroShares all).degree < threshold := by
  refine (degree_add_le _ _).trans_lt (max_lt hkey ?_)
  exact (degree_sum_le _ _).trans_lt
    ((Finset.sup_lt_iff (WithBot.bot_lt_coe threshold)).2 hzero)

omit [DecidableEq ι] in
/-- Zero-constant refresh deals preserve the shared secret. -/
theorem refresh_preserves_secret (key : F[X]) (zeroShares : ι → F[X])
    (all : Finset ι) (hzero : ∀ i ∈ all, (zeroShares i).eval 0 = 0) :
    (refreshPolynomial key zeroShares all).eval 0 = key.eval 0 := by
  rw [refreshPolynomial_eval, Finset.sum_eq_zero hzero, add_zero]

variable {G : Type*} [AddCommGroup G] [Module F G]

omit [DecidableEq ι] in
/-- Refresh preserves the public commitment at zero, hence the joint key. -/
theorem refresh_preserves_commitment (g : G) (key : F[X])
    (zeroShares : ι → F[X]) (all : Finset ι)
    (hzero : ∀ i ∈ all, (zeroShares i).eval 0 = 0) :
    evalCommitment g (refreshPolynomial key zeroShares all) 0 =
      evalCommitment g key 0 := by
  rw [evalCommitment_eq_eval_smul, evalCommitment_eq_eval_smul,
    refresh_preserves_secret key zeroShares all hzero]

/-- Full old-to-new committee re-sharing correctness. Each old dealer's
constant is bound to its old share, so the new sharing has the requested
degree and reconstructs the original secret. -/
theorem reshare_correct {old : Finset ι} {v : ι → F} (key : F[X])
    (subshare : ι → F[X]) (newThreshold : ℕ) (hvs : Set.InjOn v old)
    (hkey : key.degree < old.card)
    (hdegree : ∀ j ∈ old, (subshare j).degree < newThreshold)
    (hbind : ∀ j ∈ old, (subshare j).eval 0 = key.eval (v j)) :
    (degreeReduction old v subshare).degree < newThreshold ∧
      (degreeReduction old v subshare).eval 0 = key.eval 0 := by
  constructor
  · exact degreeReduction_degree_lt old v subshare newThreshold hdegree
  · rw [degreeReduction_eval_zero]
    calc
      reconstruct old v (fun j => (subshare j).eval 0) 0 =
          reconstruct old v (fun j => key.eval (v j)) 0 :=
        reconstruct_congr hbind 0
      _ = key.eval 0 := reconstruct_eq_eval key 0 hvs hkey

/-- Re-sharing preserves the public commitment at zero, hence the joint key. -/
theorem reshare_preserves_commitment (g : G) {old : Finset ι} {v : ι → F}
    (key : F[X]) (subshare : ι → F[X]) (newThreshold : ℕ)
    (hvs : Set.InjOn v old) (hkey : key.degree < old.card)
    (hdegree : ∀ j ∈ old, (subshare j).degree < newThreshold)
    (hbind : ∀ j ∈ old, (subshare j).eval 0 = key.eval (v j)) :
    evalCommitment g (degreeReduction old v subshare) 0 =
      evalCommitment g key 0 := by
  rw [evalCommitment_eq_eval_smul, evalCommitment_eq_eval_smul,
    (reshare_correct key subshare newThreshold hvs hkey hdegree hbind).2]

end OhmEcdsa
