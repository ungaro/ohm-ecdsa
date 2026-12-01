-- [ohm_ecdsa]: external functions.
-- Seeded by hax from Extraction/FunsExternal_Template.lean: fill the holes.
-- hax never modifies this file; after re-extraction, compare it against the
-- regenerated template to see what changed.
module
public import Aeneas
public import CoreModels
public import ShamirLagrange.Extraction.Types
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

/-- The multiplicative identity of a k256 scalar. -/
def k256.arithmetic.scalar.Scalar.ONE : RustM k256.arithmetic.scalar.Scalar :=
  ok 1

/-- The additive identity of a k256 scalar. -/
def k256.arithmetic.scalar.Scalar.ZERO : RustM k256.arithmetic.scalar.Scalar :=
  ok 0

/-- Lossless integer-to-scalar conversion. -/
def k256.arithmetic.scalar.Scalar.Insts.CoreConvertFromU64.from
    (x : Std.U64) : RustM k256.arithmetic.scalar.Scalar :=
  ok (x.val : k256.arithmetic.scalar.Scalar)

/-- k256 scalar subtraction in `ZMod q`. -/
def k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithSubScalarScalar.sub
    (x y : k256.arithmetic.scalar.Scalar) : RustM k256.arithmetic.scalar.Scalar :=
  ok (x - y)

/-- k256 scalar multiplication and assignment in `ZMod q`. -/
def k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulAssignScalar.mul_assign
    (x y : k256.arithmetic.scalar.Scalar) : RustM k256.arithmetic.scalar.Scalar :=
  ok (x * y)

/-- k256 scalar multiplication in `ZMod q`. -/
def k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulScalarScalar.mul
    (x y : k256.arithmetic.scalar.Scalar) : RustM k256.arithmetic.scalar.Scalar :=
  ok (x * y)

/-- k256 scalar addition and assignment in `ZMod q`. -/
def k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithAddAssignScalar.add_assign
    (x y : k256.arithmetic.scalar.Scalar) : RustM k256.arithmetic.scalar.Scalar :=
  ok (x + y)

/-- Mathematical inversion: zero has no inverse; every nonzero field element
returns its unique multiplicative inverse. -/
def k256.arithmetic.scalar.Scalar.invert (x : k256.arithmetic.scalar.Scalar) :
    RustM (subtle.core.option.Option.CtOption k256.arithmetic.scalar.Scalar) :=
  ok (if x = 0 then core.option.Option.None else core.option.Option.Some x⁻¹)

/-- Conversion out of `CtOption` exposes the mathematical option. -/
def subtle.core.option.Option.Insts.CoreConvertFromCtOption.from
    {T : Type _} (x : subtle.core.option.Option.CtOption T) :
    RustM (core.option.Option T) :=
  ok x

