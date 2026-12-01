module

public import OhmEcdsa.Dleq
public import OhmEcdsaBridge.Shamir

public section

namespace OhmEcdsaBridge

open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open ohm_ecdsa

/-- Extracted verification accepts exactly when the main formal DLEQ predicate
holds for the same challenge. -/
theorem verify_true_iff_main_accepts (sid tag : Slice Std.U8)
    (g1 x1 g2 x2 : k256.arithmetic.projective.ProjectivePoint)
    (proof : primitives.dleq.DleqProof) :
    primitives.dleq.verify sid tag g1 x1 g2 x2 proof = ok true ↔
      OhmEcdsa.DleqAccepts g1 x1 g2 x2 proof.t1 proof.t2
        (dleqChallengeModel sid tag g1 x1 g2 x2 proof.t1 proof.t2) proof.z := by
  rw [verify_eq]
  simp [dleqVerifySpec, OhmEcdsa.DleqAccepts, OhmEcdsa.DleqAcceptsLeft,
    OhmEcdsa.DleqAcceptsRight, smul_eq_mul, Bool.and_eq_true, decide_eq_true_eq]

/-- The main formal completeness theorem directly implies acceptance by the
extracted Rust verifier. -/
theorem verify_complete_via_main (sid tag : Slice Std.U8)
    (x w : k256.arithmetic.scalar.Scalar)
    (g1 g2 : k256.arithmetic.projective.ProjectivePoint) :
    let proof := dleqProofSpec sid tag x g1 g2 w
    primitives.dleq.verify sid tag g1 (x * g1) g2 (x * g2) proof = ok true := by
  rw [verify_true_iff_main_accepts]
  simpa [dleqProofSpec, OhmEcdsa.dleqResponse, smul_eq_mul] using
    (OhmEcdsa.dleq_complete g1 g2 w
      (dleqChallengeModel sid tag g1 (x * g1) g2 (x * g2) (w * g1) (w * g2)) x)

/-- Batch-pair validity is exactly the main two-sided DLEQ predicate. -/
theorem batchPairValid_iff_main_accepts (sid tag : Slice Std.U8)
    (statement : k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.projective.ProjectivePoint)
    (proof : primitives.dleq.DleqProof) :
    batchPairValid sid tag statement proof ↔
      (let (g1, x1, g2, x2) := statement
       OhmEcdsa.DleqAccepts g1 x1 g2 x2 proof.t1 proof.t2
         (dleqChallengeModel sid tag g1 x1 g2 x2 proof.t1 proof.t2) proof.z) := by
  rcases statement with ⟨g1, x1, g2, x2⟩
  simp [batchPairValid, OhmEcdsa.DleqAccepts, OhmEcdsa.DleqAcceptsLeft,
    OhmEcdsa.DleqAcceptsRight, smul_eq_mul]

/-- Main-model individual validity of every pair implies extracted aggregate
acceptance. This is the direct counterpart of `dleq_batch_complete`. -/
theorem verify_batch_complete_via_main (sid tag : Slice Std.U8) (prover : Std.Usize)
    (statements : Slice (k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint))
    (proofs : Slice primitives.dleq.DleqProof)
    (hlen : statements.val.length = proofs.val.length)
    (hcap : 3 * proofs.val.length ≤ Usize.max)
    (hall : ∀ pair ∈ statements.val.zip proofs.val,
      (let (g1, x1, g2, x2) := pair.1
       OhmEcdsa.DleqAccepts g1 x1 g2 x2 pair.2.t1 pair.2.t2
         (dleqChallengeModel sid tag g1 x1 g2 x2 pair.2.t1 pair.2.t2) pair.2.z)) :
    primitives.dleq.verify_batch sid tag prover statements proofs = ok true := by
  apply verify_batch_complete sid tag prover statements proofs hlen hcap
  unfold allBatchPairsValid
  intro pair hmem
  exact (batchPairValid_iff_main_accepts sid tag pair.1 pair.2).mpr (hall pair hmem)

#print axioms verify_true_iff_main_accepts
#print axioms verify_complete_via_main
#print axioms batchPairValid_iff_main_accepts
#print axioms verify_batch_complete_via_main

end OhmEcdsaBridge
