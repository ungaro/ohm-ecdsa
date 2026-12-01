module

public import OhmEcdsa.Open
public import SignShare.Verification.ProofObligations
public import Mathlib.Algebra.Polynomial.Eval.Defs

public section

/-!
# Direct bridges between extracted openings and the main formal model

A commitment coefficient list is identified with the polynomial whose
low-order coefficients are exactly that list. Accepted and rejected sender
sets use entry pairs as their index type; projecting their first components
gives the extracted party-id filters.
-/

namespace OhmEcdsaBridge

open Polynomial
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open ohm_ecdsa

/-- Polynomial with the supplied low-order coefficient list. -/
noncomputable def commitmentPoly : List k256.arithmetic.scalar.Scalar → k256.arithmetic.scalar.Scalar[X]
  | [] => 0
  | a :: restCoeffs => Polynomial.C a + Polynomial.X * commitmentPoly restCoeffs

/-- Horner evaluation with an externally supplied leading power. -/
theorem commitmentEvalFrom_eq_power_eval
    (x power : k256.arithmetic.scalar.Scalar)
    (coeffs : List k256.arithmetic.scalar.Scalar) :
    commitmentEvalFrom x power coeffs = power * (commitmentPoly coeffs).eval x := by
  induction coeffs generalizing power with
  | nil => simp [commitmentEvalFrom, commitmentPoly]
  | cons a rest ih =>
    rw [commitmentEvalFrom, ih (power * x)]
    simp [commitmentPoly, mul_add, mul_assoc, mul_comm, mul_left_comm]

/-- Commitment-list evaluation is exactly polynomial evaluation. -/
theorem commitmentEval_eq_poly_eval (com : primitives.vss.FeldmanCommitment)
    (j : Std.Usize) :
    commitmentEval com j = (commitmentPoly com.points.val).eval (partyScalar j) := by
  rw [commitmentEval, commitmentEvalFrom_eq_power_eval, one_mul, partyScalar]

/-- The main model's point-acceptance predicate is exactly the extracted
scalar validity predicate for the commitment polynomial. -/
theorem accepts_commitmentPoly (com : primitives.vss.FeldmanCommitment)
    (j : Std.Usize) (s : k256.arithmetic.scalar.Scalar) :
    OhmEcdsa.Accepts (1 : k256.arithmetic.scalar.Scalar) (commitmentPoly com.points.val) (partyScalar j) s ↔
      openingShareIsValid com (j, s) := by
  rw [OhmEcdsa.Accepts, OhmEcdsa.evalCommitment_eq_eval_smul]
  simp [openingShareIsValid, commitmentEval_eq_poly_eval, partyScalar]

/-- Entry pairs accepted by the extracted commitment check. -/
noncomputable def validOpeningEntries (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar)) :
    List (Std.Usize × k256.arithmetic.scalar.Scalar) := by
  classical
  exact entries.filter (openingShareIsValid com)

/-- Entry pairs rejected by the extracted commitment check. -/
noncomputable def invalidOpeningEntries (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar)) :
    List (Std.Usize × k256.arithmetic.scalar.Scalar) := by
  classical
  exact entries.filter (fun entry => !decide (openingShareIsValid com entry))

/-- Accepted entries project to the extracted valid-party list. -/
theorem validOpeningEntries_map_fst (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar)) :
    (validOpeningEntries com entries).map Prod.fst = openingValidPartiesFrom com entries := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
    by_cases h : openingShareIsValid com entry
    · simp [validOpeningEntries, openingValidPartiesFrom, h]
      simpa only [validOpeningEntries] using ih
    · simp [validOpeningEntries, openingValidPartiesFrom, h]
      simpa only [validOpeningEntries] using ih

/-- Rejected entries project to the extracted blame list. -/
theorem invalidOpeningEntries_map_fst (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar)) :
    (invalidOpeningEntries com entries).map Prod.fst = openingBlamedPartiesFrom com entries := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
    by_cases h : openingShareIsValid com entry
    · simp [invalidOpeningEntries, openingBlamedPartiesFrom, h]
      simpa only [invalidOpeningEntries] using ih
    · simp [invalidOpeningEntries, openingBlamedPartiesFrom, h]
      simpa only [invalidOpeningEntries] using ih

/-- Direct imported bridge to `acceptedSenders`. -/
theorem acceptedSenders_bridge (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar)) :
    OhmEcdsa.acceptedSenders (1 : k256.arithmetic.scalar.Scalar) (commitmentPoly com.points.val)
      (fun entry : Std.Usize × k256.arithmetic.scalar.Scalar => partyScalar entry.1)
      Prod.snd entries.toFinset = (validOpeningEntries com entries).toFinset := by
  ext entry
  rcases entry with ⟨j, s⟩
  rw [OhmEcdsa.mem_acceptedSenders]
  simp [validOpeningEntries, accepts_commitmentPoly]

/-- Direct imported bridge to `rejectedSenders`. -/
theorem rejectedSenders_bridge (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar)) :
    OhmEcdsa.rejectedSenders (1 : k256.arithmetic.scalar.Scalar) (commitmentPoly com.points.val)
      (fun entry : Std.Usize × k256.arithmetic.scalar.Scalar => partyScalar entry.1)
      Prod.snd entries.toFinset = (invalidOpeningEntries com entries).toFinset := by
  ext entry
  rcases entry with ⟨j, s⟩
  simp [OhmEcdsa.rejectedSenders, invalidOpeningEntries, accepts_commitmentPoly]

/-- Finite-set image commutes with list-to-finset conversion. -/
theorem image_fst_toFinset (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar)) :
    entries.toFinset.image Prod.fst = (entries.map Prod.fst).toFinset := by
  ext j
  simp

/-- The main accepted set projects exactly to the extracted valid-party set. -/
theorem acceptedSenders_image_bridge (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar)) :
    (OhmEcdsa.acceptedSenders (1 : k256.arithmetic.scalar.Scalar) (commitmentPoly com.points.val)
      (fun entry : Std.Usize × k256.arithmetic.scalar.Scalar => partyScalar entry.1)
      Prod.snd entries.toFinset).image Prod.fst =
        (openingValidPartiesFrom com entries).toFinset := by
  rw [acceptedSenders_bridge, image_fst_toFinset, validOpeningEntries_map_fst]

/-- The main rejected set projects exactly to the extracted blame set. -/
theorem rejectedSenders_image_bridge (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar)) :
    (OhmEcdsa.rejectedSenders (1 : k256.arithmetic.scalar.Scalar) (commitmentPoly com.points.val)
      (fun entry : Std.Usize × k256.arithmetic.scalar.Scalar => partyScalar entry.1)
      Prod.snd entries.toFinset).image Prod.fst =
        (openingBlamedPartiesFrom com entries).toFinset := by
  rw [rejectedSenders_bridge, image_fst_toFinset, invalidOpeningEntries_map_fst]

#print axioms acceptedSenders_bridge
#print axioms rejectedSenders_bridge
#print axioms acceptedSenders_image_bridge
#print axioms rejectedSenders_image_bridge

end OhmEcdsaBridge
