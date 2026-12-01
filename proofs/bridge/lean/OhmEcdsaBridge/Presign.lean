module

public import OhmEcdsaBridge.Triples
public import OhmEcdsa.Presign
public import SignShare.Verification.Presign

public section

namespace OhmEcdsaBridge

open Polynomial
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open ohm_ecdsa

/-- Extracted Beaver consumption returns exactly the main `BeaverOpening`
result, hence the product of its two input secrets. -/
theorem beaver_opening_share_main (triple : protocol.triples.TripleShare)
    (opening : OhmEcdsa.BeaverOpening k256.arithmetic.scalar.Scalar)
    (hproduct : opening.product = triple.c)
    (hmaskLeft : opening.maskLeft = triple.a)
    (hmaskRight : opening.maskRight = triple.b) :
    protocol.presign.beaver_opening_share triple opening.delta opening.epsilon =
      ok (opening.right * opening.left) := by
  rw [beaver_opening_share_correct]
  have hspec : beaverOpeningShareSpec triple opening.delta opening.epsilon = opening.result := by
    simp [beaverOpeningShareSpec, OhmEcdsa.BeaverOpening.result_def,
      hproduct, hmaskLeft, hmaskRight]
  rw [hspec, opening.result_eq]

/-- The nonce-point check is evaluation of the main commitment polynomial. -/
theorem nonce_point_valid_main (r_j : k256.arithmetic.projective.ProjectivePoint)
    (k_com : primitives.vss.FeldmanCommitment) (j : Std.Usize) :
    protocol.presign.nonce_point_valid r_j k_com j =
      ok (decide (r_j = (commitmentPoly k_com.points.val).eval (partyScalar j))) := by
  rw [nonce_point_valid_eq, commitmentEval_eq_poly_eval]

#print axioms beaver_opening_share_main
#print axioms nonce_point_valid_main

end OhmEcdsaBridge
