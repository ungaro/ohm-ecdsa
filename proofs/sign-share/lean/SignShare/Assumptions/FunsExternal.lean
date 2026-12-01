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

/-- The additive identity of a k256 scalar. -/
def k256.arithmetic.scalar.Scalar.ZERO : RustM k256.arithmetic.scalar.Scalar := ok 0

/-- The multiplicative identity of a k256 scalar. -/
def k256.arithmetic.scalar.Scalar.ONE : RustM k256.arithmetic.scalar.Scalar := ok 1

/-- Lossless integer-to-scalar conversion. -/
def k256.arithmetic.scalar.Scalar.Insts.CoreConvertFromU64.from
    (x : Std.U64) : RustM k256.arithmetic.scalar.Scalar := ok (x.val : k256.arithmetic.scalar.Scalar)

/-- k256 scalar subtraction in `ZMod q`. -/
def k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithSubScalarScalar.sub
    (x y : k256.arithmetic.scalar.Scalar) : RustM k256.arithmetic.scalar.Scalar := ok (x - y)

/-- k256 scalar multiplication and assignment in `ZMod q`. -/
def k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulAssignScalar.mul_assign
    (x y : k256.arithmetic.scalar.Scalar) : RustM k256.arithmetic.scalar.Scalar := ok (x * y)

/-- k256 scalar multiplication by a shared scalar in `ZMod q`. -/
def k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulAssignShared0Scalar.mul_assign
    (x y : k256.arithmetic.scalar.Scalar) : RustM k256.arithmetic.scalar.Scalar := ok (x * y)

/-- k256 scalar addition and assignment in `ZMod q`. -/
def k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithAddAssignScalar.add_assign
    (x y : k256.arithmetic.scalar.Scalar) : RustM k256.arithmetic.scalar.Scalar := ok (x + y)

/-- Mathematical scalar equality. -/
def k256.arithmetic.scalar.Scalar.Insts.CoreCmpPartialEqScalar.eq
    (x y : k256.arithmetic.scalar.Scalar) : RustM Bool := ok (decide (x = y))

/-- Mathematical inversion: zero has no inverse; nonzero elements have their
unique field inverse. -/
def k256.arithmetic.scalar.Scalar.invert (x : k256.arithmetic.scalar.Scalar) :
    RustM (subtle.core.option.Option.CtOption k256.arithmetic.scalar.Scalar) :=
  ok (if x = 0 then core.option.Option.None else core.option.Option.Some x⁻¹)

/-- Conversion out of `CtOption` exposes the mathematical option. -/
def subtle.core.option.Option.Insts.CoreConvertFromCtOption.from
    {T : Type _} (x : subtle.core.option.Option.CtOption T) :
    RustM (core.option.Option T) := ok x

/-- Evaluate commitment coefficients from a supplied monomial power. -/
def ohm_ecdsa.commitmentEvalFrom (x power : k256.arithmetic.scalar.Scalar) :
    List k256.arithmetic.projective.ProjectivePoint → k256.arithmetic.projective.ProjectivePoint
  | [] => 0
  | p :: ps => power * p + ohm_ecdsa.commitmentEvalFrom x (power * x) ps

/-- Mathematical `EvalCom`: evaluate a commitment at a party identifier. -/
def ohm_ecdsa.commitmentEval (com : ohm_ecdsa.primitives.vss.FeldmanCommitment)
    (j : Std.Usize) : k256.arithmetic.projective.ProjectivePoint :=
  ohm_ecdsa.commitmentEvalFrom (j.val : k256.arithmetic.scalar.Scalar) 1 com.points.val

/-- Componentwise commitment addition with zero-padding of the shorter list. -/
def ohm_ecdsa.pointListAdd : List k256.arithmetic.projective.ProjectivePoint →
    List k256.arithmetic.projective.ProjectivePoint → List k256.arithmetic.projective.ProjectivePoint
  | [], ys => ys
  | xs, [] => xs
  | x :: xs, y :: ys => (x + y) :: ohm_ecdsa.pointListAdd xs ys

/-- Zero-padded addition cannot exceed both input allocation bounds. -/
theorem ohm_ecdsa.pointListAdd_length_le (xs ys : List k256.arithmetic.projective.ProjectivePoint)
    (bound : Nat) (hx : xs.length ≤ bound) (hy : ys.length ≤ bound) :
    (ohm_ecdsa.pointListAdd xs ys).length ≤ bound := by
  induction xs generalizing ys bound with
  | nil => simpa [ohm_ecdsa.pointListAdd] using hy
  | cons x xs ih =>
    cases ys with
    | nil => simpa [ohm_ecdsa.pointListAdd] using hx
    | cons y ys =>
      simp only [List.length_cons] at hx hy
      have h := ih ys (bound - 1) (by omega) (by omega)
      simp only [ohm_ecdsa.pointListAdd, List.length_cons]
      omega

/-- Identity point in the exponent-form model. -/
def k256.arithmetic.projective.ProjectivePoint.IDENTITY :
    RustM k256.arithmetic.projective.ProjectivePoint := ok 0

/-- Generator in the exponent-form model. -/
def k256.arithmetic.projective.ProjectivePoint.GENERATOR :
    RustM k256.arithmetic.projective.ProjectivePoint := ok 1

/-- Point-times-scalar multiplication in the exponent-form model. -/
def k256.arithmetic.projective.ProjectivePoint.Insts.CoreOpsArithMulScalarProjectivePoint.mul
    (p : k256.arithmetic.projective.ProjectivePoint) (c : k256.arithmetic.scalar.Scalar) :
    RustM k256.arithmetic.projective.ProjectivePoint := ok (c * p)

/-- Shared-point-times-scalar multiplication in the exponent-form model. -/
def k256.arithmetic.projective.ProjectivePoint.Insts.CoreOpsArithMulShared0ScalarProjectivePoint.mul
    (p : k256.arithmetic.projective.ProjectivePoint) (c : k256.arithmetic.scalar.Scalar) :
    RustM k256.arithmetic.projective.ProjectivePoint := ok (c * p)

/-- Point addition in the exponent-form model. -/
def k256.arithmetic.projective.ProjectivePoint.Insts.CoreOpsArithAddProjectivePointProjectivePoint.add
    (p q : k256.arithmetic.projective.ProjectivePoint) :
    RustM k256.arithmetic.projective.ProjectivePoint := ok (p + q)

/-- Point addition and assignment in the exponent-form model. -/
def k256.arithmetic.projective.ProjectivePoint.Insts.CoreOpsArithAddAssignProjectivePoint.add_assign
    (p q : k256.arithmetic.projective.ProjectivePoint) :
    RustM k256.arithmetic.projective.ProjectivePoint := ok (p + q)

/-- Mathematical point equality. -/
def k256.arithmetic.projective.ProjectivePoint.Insts.CoreCmpPartialEqProjectivePoint.eq
    (p q : k256.arithmetic.projective.ProjectivePoint) : RustM Bool := ok (decide (p = q))

/-- The global allocator clone operation is inert in the mathematical model. -/
def alloc.alloc.Global.Insts.CoreAllocAllocatorClone : core.clone.Clone alloc.alloc.Global := {
  clone := fun g => ok g
  clone_from := fun _ source => ok source
}

/-- Borrowed BTreeMap iteration uses the underlying ordered entry list. -/
def alloc.SharedABTreeMap.Insts.CoreIterTraitsCollectIntoIteratorPairSharedAKSharedAVIter.into_iter
    {K V A : Type _} (_allocatorClone : core.clone.Clone A)
    (self : alloc.collections.btree.map.BTreeMap K V A) :
    RustM (alloc.collections.btree.map.Iter K V) := ok self.entries

/-- One step of the BTreeMap entry-list iterator. -/
def alloc.collections.btree.map.Iter.Insts.CoreIterTraitsIteratorIteratorPairSharedAKSharedAV.next
    {K V : Type _} (iter : alloc.collections.btree.map.Iter K V) :
    RustM (core.option.Option (K × V) × alloc.collections.btree.map.Iter K V) :=
  core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next iter

/-- Conversion of the protocol's ASCII error-detail strings. -/
def alloc.string.String.Insts.CoreConvertFromShared0Str :
    core.convert.From alloc.string.String Str := {
  «from» := fun s => ok (String.ofList (s.val.map (fun b => Char.ofNat b.val)))
}

