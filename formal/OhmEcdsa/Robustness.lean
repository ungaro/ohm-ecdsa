module

public import OhmEcdsa.Shamir

public section

/-!
# Robust reconstruction (SPEC §10.4, proof lemma C6)

After invalid shares are removed, the remaining honest-majority quorum still
has enough distinct points to reconstruct the committed low-degree polynomial.
This is the algebraic reconstruction part of C6; attribution and transport
evidence are outside this module.
-/

namespace OhmEcdsa

open Polynomial

/-- Honest majority leaves at least `threshold` survivors after `faults`
expulsions when `n ≥ 2·threshold − 1` and `faults ≤ threshold − 1`. -/
theorem honest_majority_survivors {n threshold faults : ℕ}
    (hn : 2 * threshold - 1 ≤ n) (hf : faults ≤ threshold - 1) :
    threshold ≤ n - faults := by
  omega

variable {F ι : Type*} [Field F] [DecidableEq ι]

/-- Reconstruction still succeeds after all corrupt parties are expelled. -/
theorem robust_reconstruct {all corrupt : Finset ι} {v : ι → F} {threshold : ℕ}
    (p : F[X]) (x : F) (hsub : corrupt ⊆ all)
    (hn : 2 * threshold - 1 ≤ all.card) (hf : corrupt.card ≤ threshold - 1)
    (hp : p.degree < threshold)
    (hvs : Set.InjOn v (↑(all \ corrupt) : Set ι)) :
    reconstruct (all \ corrupt) v (fun i => p.eval (v i)) x = p.eval x := by
  apply reconstruct_eq_eval p x hvs
  have hcard : threshold ≤ (all \ corrupt).card := by
    rw [Finset.card_sdiff_of_subset hsub]
    exact honest_majority_survivors hn hf
  exact lt_of_lt_of_le hp (WithBot.coe_le_coe.mpr hcard)

end OhmEcdsa
