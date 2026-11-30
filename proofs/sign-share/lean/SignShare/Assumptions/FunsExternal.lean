-- [ohm_ecdsa]: external functions.
-- Seeded by hax from Extraction/FunsExternal_Template.lean: fill the holes.
-- hax never modifies this file; after re-extraction, compare it against the
-- regenerated template to see what changed.
module
public import Aeneas
public import CoreModels
public import SignShare.Extraction.Types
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
open ohm_ecdsa

/-- k256 scalar multiplication, modeled by multiplication in `ZMod q`. -/
def k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulScalarScalar.mul
    (x y : k256.arithmetic.scalar.Scalar) : RustM k256.arithmetic.scalar.Scalar :=
  ok (x * y)

/-- k256 scalar addition, modeled by addition in `ZMod q`. -/
def k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithAddScalarScalar.add
    (x y : k256.arithmetic.scalar.Scalar) : RustM k256.arithmetic.scalar.Scalar :=
  ok (x + y)

