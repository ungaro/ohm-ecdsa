-- [ohm_ecdsa]: external types.
-- Seeded by hax from Extraction/TypesExternal_Template.lean: fill the holes.
-- hax never modifies this file; after re-extraction, compare it against the
-- regenerated template to see what changed.
module
public import Aeneas
public import CoreModels
public import Mathlib.Data.ZMod.Basic
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open Std.Do
set_option linter.dupNamespace false
set_option linter.hashCommand false
set_option linter.unusedVariables false
set_option linter.style.whitespace false
set_option linter.style.setOption false
set_option linter.style.longLine false
set_option linter.internalConstructors false

/- You can set the `maxHeartbeats` value with the `-max-heartbeats` CLI option -/
set_option maxHeartbeats 1000000

/- You can set the `maxRecDepth` value with the `-max-recdepth` CLI option -/
set_option maxRecDepth 2048

/-- secp256k1 scalar modulus used by the external-primitive model. -/
def k256.arithmetic.scalar.modulus : ℕ :=
  0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

/-- Mathematical model of `k256::Scalar`. This models the primitive contract;
it does not verify k256's implementation. -/
abbrev k256.arithmetic.scalar.Scalar := ZMod k256.arithmetic.scalar.modulus

/-- Inert representation for point fields unused by the `sign_share` theorem. -/
abbrev k256.arithmetic.projective.ProjectivePoint := Unit

/-- Inert representation for point fields unused by the `sign_share` theorem. -/
abbrev k256.arithmetic.affine.AffinePoint := Unit

