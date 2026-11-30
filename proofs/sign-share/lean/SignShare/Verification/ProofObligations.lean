module

public import SignShare.Extraction

public section

/-!
# Correctness of extracted `sign_share`

The primitive model identifies k256 scalars with `ZMod q` and their Rust
addition/multiplication with field-ring operations. Under that explicit external
boundary, the extracted Rust function computes exactly `m·u + r·z` and preserves
the party index. No claim about k256's internal implementation is made.
-/

namespace ohm_ecdsa

open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error

/-- Mathematical specification shared with the main Lean development's
`OhmEcdsa.signShare`. -/
def signShareSpec (m r u z : k256.arithmetic.scalar.Scalar) :
    k256.arithmetic.scalar.Scalar :=
  m * u + r * z

/-- The extracted Rust `sign_share` is exactly the mathematical signing-share
formula, with the input record's party index. -/
theorem sign_share_correct
    (presig : protocol.presign.Presignature) (m : k256.arithmetic.scalar.Scalar) :
    protocol.sign.sign_share presig m =
      (ok (protocol.sign.SignShare.mk presig.index
        (signShareSpec m presig.r presig.u_share presig.z_share)) :
          RustM protocol.sign.SignShare) := by
  simp [protocol.sign.sign_share, signShareSpec,
    k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulScalarScalar.mul,
    k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithAddScalarScalar.add]

#print axioms sign_share_correct

end ohm_ecdsa
