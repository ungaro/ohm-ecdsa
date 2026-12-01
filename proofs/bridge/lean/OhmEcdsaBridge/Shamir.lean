module

public import OhmEcdsaBridge.Opening

public section

namespace OhmEcdsaBridge

open Polynomial
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open ohm_ecdsa

/-- Generic product skipping one absolute position. -/
def skipProduct (i k : Nat) (f : Std.Usize → k256.arithmetic.scalar.Scalar) :
    List Std.Usize → k256.arithmetic.scalar.Scalar
  | [] => 1
  | p :: ps => (if k = i then 1 else f p) * skipProduct i (k + 1) f ps

/-- Numerator products are generic skipped products. -/
theorem numeratorFrom_eq_skipProduct (i k : Nat) (x : k256.arithmetic.scalar.Scalar)
    (parties : List Std.Usize) :
    numeratorFrom i k x parties = skipProduct i k (fun p => x - partyScalar p) parties := by
  induction parties generalizing k with
  | nil => rfl
  | cons p ps ih => simp [numeratorFrom, skipProduct, ih]

/-- Denominator products are generic skipped products. -/
theorem denominatorFrom_eq_skipProduct (i k : Nat) (xi : k256.arithmetic.scalar.Scalar)
    (parties : List Std.Usize) :
    denominatorFrom i k xi parties = skipProduct i k (fun p => xi - partyScalar p) parties := by
  induction parties generalizing k with
  | nil => rfl
  | cons p ps ih => simp [denominatorFrom, skipProduct, ih]

/-- Adding the same offset to the current and skipped positions does not change
any skipped factor. -/
theorem skipProduct_shift (i k d : Nat) (f : Std.Usize → k256.arithmetic.scalar.Scalar)
    (parties : List Std.Usize) :
    skipProduct (i + d) (k + d) f parties = skipProduct i k f parties := by
  induction parties generalizing i k with
  | nil => rfl
  | cons p ps ih =>
    by_cases h : k = i
    · subst i
      simp only [skipProduct, ↓reduceIte]
      rw [show k + d + 1 = (k + 1) + d by omega]
      simpa using ih k (k + 1)
    · have h' : k + d ≠ i + d := by omega
      simp only [skipProduct, h, h', ↓reduceIte]
      congr 1
      rw [show k + d + 1 = (k + 1) + d by omega]
      exact ih i (k + 1)

/-- A skipped position before the current suffix is never encountered. -/
theorem skipProduct_of_lt {i k : Nat} (h : i < k)
    (f : Std.Usize → k256.arithmetic.scalar.Scalar) (parties : List Std.Usize) :
    skipProduct i k f parties = (parties.map f).prod := by
  induction parties generalizing k with
  | nil => rfl
  | cons p ps ih =>
    have hne : k ≠ i := by omega
    have hlt : i < k + 1 := by omega
    simp [skipProduct, hne, ih hlt]

/-- For distinct party IDs, a positional skipped product is exactly the product
over the list with the selected value erased. -/
theorem skipProduct_eq_erase (parties : List Std.Usize) (huniq : parties.Nodup)
    (i : Nat) (hi : i < parties.length) (f : Std.Usize → k256.arithmetic.scalar.Scalar) :
    skipProduct i 0 f parties = ((parties.erase parties[i]).map f).prod := by
  induction parties generalizing i with
  | nil => simp at hi
  | cons p ps ih =>
    have hp : p ∉ ps := (List.nodup_cons.mp huniq).1
    have hps : ps.Nodup := (List.nodup_cons.mp huniq).2
    cases i with
    | zero =>
      simp [skipProduct, skipProduct_of_lt (i := 0) (k := 1) (by omega)]
    | succ i =>
      have hi' : i < ps.length := by simpa using hi
      have hne : p ≠ ps[i] := by
        intro heq
        apply hp
        rw [heq]
        exact List.getElem_mem hi'
      simp only [skipProduct, List.getElem_cons_succ,
        List.erase_cons_tail (not_beq_of_ne hne), List.map_cons, List.prod_cons]
      rw [skipProduct_shift i 0 1 f ps]
      simp [ih hps i hi']

/-- Erasing a value from a nodup list commutes with finite-set conversion. -/
theorem toFinset_erase_of_nodup (parties : List Std.Usize) (huniq : parties.Nodup)
    (p : Std.Usize) :
    (parties.erase p).toFinset = parties.toFinset.erase p := by
  ext q
  simp [huniq.mem_erase_iff, and_comm]

/-- The extracted positional nested-product coefficient is exactly the main
finite-set Lagrange coefficient. -/
theorem lagrangeCoefficient_bridge (parties : List Std.Usize) (huniq : parties.Nodup)
    (i : Nat) (hi : i < parties.length) (x : k256.arithmetic.scalar.Scalar) :
    ohm_ecdsa.lagrangeCoefficient parties i x =
      OhmEcdsa.lagrangeCoefficient parties.toFinset partyScalar parties[i] x := by
  rw [ohm_ecdsa.lagrangeCoefficient, partyAt, List.getD_eq_getElem _ _ hi,
    numeratorFrom_eq_skipProduct, denominatorFrom_eq_skipProduct,
    skipProduct_eq_erase parties huniq i hi,
    skipProduct_eq_erase parties huniq i hi]
  unfold OhmEcdsa.lagrangeCoefficient
  rw [← toFinset_erase_of_nodup parties huniq parties[i],
    ← List.prod_toFinset _ (huniq.erase parties[i]),
    ← List.prod_toFinset _ (huniq.erase parties[i])]

/-- Positional coefficients from a suffix equal the corresponding absolute
list-indexed coefficients. -/
theorem coefficientsFrom_getElem (parties remaining : List Std.Usize) (k : Nat)
    (hdrop : remaining = parties.drop k) (i : Nat) (hi : i < remaining.length)
    (x : k256.arithmetic.scalar.Scalar) :
    (coefficientsFrom x parties k remaining)[i]'(by simpa only [coefficientsFrom_length] using hi) = ohm_ecdsa.lagrangeCoefficient parties (k + i) x := by
  induction remaining generalizing k i with
  | nil => simp at hi
  | cons p ps ih =>
    have hk : k < parties.length := by
      have h := congrArg List.length hdrop
      simp [List.length_drop] at h
      omega
    have hdecomp : parties[k] :: parties.drop (k + 1) = p :: ps :=
      (List.drop_eq_getElem_cons hk).symm.trans hdrop.symm
    injection hdecomp with hp hps
    cases i with
    | zero =>
      simp only [coefficientsFrom, List.getElem_cons_zero, Nat.add_zero]
      apply coefficient_eq_lagrangeCoefficient parties k p x
      unfold partyAt
      rw [List.getD_eq_getElem _ _ hk]
      exact hp
    | succ i =>
      have hi' : i < ps.length := by simpa using hi
      simp only [coefficientsFrom, List.getElem_cons_succ]
      rw [ih (k + 1) hps.symm i hi']
      rw [show k + (i + 1) = (k + 1) + i by omega]

/-- The full coefficient vector has the list-indexed coefficients. -/
theorem coefficientVector_getElem (parties : List Std.Usize) (i : Nat)
    (hi : i < parties.length) (x : k256.arithmetic.scalar.Scalar) :
    (coefficientVector x parties)[i]'(by simpa [coefficientVector_length] using hi) =
      ohm_ecdsa.lagrangeCoefficient parties i x := by
  simpa [coefficientVector] using coefficientsFrom_getElem parties parties 0 rfl i
    (by simpa using hi) x

/-- Every extracted coefficient is the corresponding main finite-set Lagrange
coefficient. -/
theorem coefficientVector_eq_map_main (parties : List Std.Usize) (huniq : parties.Nodup)
    (x : k256.arithmetic.scalar.Scalar) :
    coefficientVector x parties = parties.map (fun p =>
      OhmEcdsa.lagrangeCoefficient parties.toFinset partyScalar p x) := by
  apply List.ext_getElem
  · rw [coefficientVector_length, List.length_map]
  · intro i hi1 hi2
    have hi : i < parties.length := by simpa only [List.length_map] using hi2
    rw [coefficientVector_getElem parties i hi x, List.getElem_map]
    exact lagrangeCoefficient_bridge parties huniq i hi x

/-- Zip-weighted sums over two mapped lists are a single mapped list sum. -/
theorem zipWeightedSum_map (f g : Std.Usize → k256.arithmetic.scalar.Scalar)
    (parties : List Std.Usize) :
    zipWeightedSum (parties.map f) (parties.map g) =
      (parties.map (fun p => f p * g p)).sum := by
  induction parties with
  | nil => rfl
  | cons p ps ih => simp [zipWeightedSum, ih]

/-- Direct bridge from `interpolationSpec` to the explicit sum used by
`reconstruct_eq_explicit_sum`. -/
theorem interpolationSpec_eq_explicit_sum (parties : List Std.Usize) (huniq : parties.Nodup)
    (shares : Std.Usize → k256.arithmetic.scalar.Scalar) (x : k256.arithmetic.scalar.Scalar) :
    interpolationSpec x parties (parties.map shares) =
      ∑ p ∈ parties.toFinset, shares p *
        OhmEcdsa.lagrangeCoefficient parties.toFinset partyScalar p x := by
  rw [interpolationSpec, coefficientVector_eq_map_main parties huniq, zipWeightedSum_map]
  rw [← List.sum_toFinset (fun p =>
    OhmEcdsa.lagrangeCoefficient parties.toFinset partyScalar p x * shares p) huniq]
  apply Finset.sum_congr rfl
  intro p hp
  exact mul_comm _ _

/-- Direct bridge from extracted interpolation to main Lagrange reconstruction. -/
theorem interpolationSpec_eq_reconstruct (parties : List Std.Usize) (huniq : parties.Nodup)
    (shares : Std.Usize → k256.arithmetic.scalar.Scalar) (x : k256.arithmetic.scalar.Scalar) :
    interpolationSpec x parties (parties.map shares) =
      OhmEcdsa.reconstruct parties.toFinset partyScalar shares x := by
  rw [OhmEcdsa.reconstruct_eq_explicit_sum]
  exact interpolationSpec_eq_explicit_sum parties huniq shares x

#print axioms lagrangeCoefficient_bridge
#print axioms interpolationSpec_eq_explicit_sum
#print axioms interpolationSpec_eq_reconstruct

end OhmEcdsaBridge
