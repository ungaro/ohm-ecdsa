module

public import OhmEcdsaBridge.Presign
public import OhmEcdsa.Refresh
public import SignShare.Verification.Refresh

public section

namespace OhmEcdsaBridge

open Polynomial
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open ohm_ecdsa

/-- Extracted refresh-share addition is evaluation of the main refreshed
polynomial when the inputs are the old share and the sum of zero-constant
deals at that point. -/
theorem refreshed_share_main {ι : Type*} [DecidableEq ι]
    (key : k256.arithmetic.scalar.Scalar[X])
    (zeroShares : ι → k256.arithmetic.scalar.Scalar[X]) (all : Finset ι)
    (point oldShare zeroShare : k256.arithmetic.scalar.Scalar)
    (hold : oldShare = key.eval point)
    (hzero : zeroShare = ∑ i ∈ all, (zeroShares i).eval point) :
    protocol.refresh.refreshed_share oldShare zeroShare =
      ok ((OhmEcdsa.refreshPolynomial key zeroShares all).eval point) := by
  rw [refreshed_share_correct, hold, hzero, OhmEcdsa.refreshPolynomial_eval]

/-- On a distinct old-committee list, the extracted subshare sum is exactly
evaluation of the main degree-reduced re-sharing polynomial. -/
theorem reshare_share_main (ids : List Std.Usize) (huniq : ids.Nodup)
    (lambdas shares : Slice k256.arithmetic.scalar.Scalar)
    (reshare : Std.Usize → k256.arithmetic.scalar.Scalar[X])
    (x : k256.arithmetic.scalar.Scalar)
    (hlambdas : lambdas.val = ids.map (fun p =>
      OhmEcdsa.lagrangeWeight ids.toFinset partyScalar p 0))
    (hshares : shares.val = ids.map (fun p => (reshare p).eval x)) :
    protocol.refresh.reshare_share lambdas shares =
      ok ((OhmEcdsa.degreeReduction ids.toFinset partyScalar reshare).eval x) := by
  rw [reshare_share_correct, hlambdas, hshares, zipWeightedSum_map]
  rw [← List.sum_toFinset (fun p =>
    OhmEcdsa.lagrangeWeight ids.toFinset partyScalar p 0 * (reshare p).eval x) huniq]
  rw [OhmEcdsa.degreeReduction_eval]

/-- Extracted dealer binding is the main commitment-polynomial evaluation. -/
theorem reshare_commitment_valid_main (dealerConstant : k256.arithmetic.projective.ProjectivePoint)
    (x_com : primitives.vss.FeldmanCommitment) (dealer : Std.Usize) :
    protocol.refresh.reshare_commitment_valid dealerConstant x_com dealer =
      ok (decide (dealerConstant = (commitmentPoly x_com.points.val).eval (partyScalar dealer))) := by
  rw [reshare_commitment_valid_eq, commitmentEval_eq_poly_eval]

#print axioms refreshed_share_main
#print axioms reshare_share_main
#print axioms reshare_commitment_valid_main

end OhmEcdsaBridge
