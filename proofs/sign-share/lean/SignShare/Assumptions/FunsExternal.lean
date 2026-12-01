-- [ohm_ecdsa]: external functions.
-- Seeded by hax from Extraction/FunsExternal_Template.lean: fill the holes.
-- hax never modifies this file; after re-extraction, compare it against the
-- regenerated template to see what changed.
module
public import Aeneas
public import CoreModels
public import ShamirLagrange.Extraction
public import ShamirLagrange.Assumptions.FunsExternal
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

/-- k256 scalar addition, modeled by addition in `ZMod q`. -/
def k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithAddScalarScalar.add
    (x y : k256.arithmetic.scalar.Scalar) : RustM k256.arithmetic.scalar.Scalar :=
  ok (x + y)

/-- k256 scalar multiplication by a shared scalar in `ZMod q`. -/
def k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulAssignShared0Scalar.mul_assign
    (x y : k256.arithmetic.scalar.Scalar) : RustM k256.arithmetic.scalar.Scalar := ok (x * y)

/-- Mathematical scalar equality. -/
def k256.arithmetic.scalar.Scalar.Insts.CoreCmpPartialEqScalar.eq
    (x y : k256.arithmetic.scalar.Scalar) : RustM Bool := ok (decide (x = y))

/-- Multiplication by a shared scalar in `ZMod q`. -/
def k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulShared0ScalarScalar.mul
    (x y : k256.arithmetic.scalar.Scalar) : RustM k256.arithmetic.scalar.Scalar := ok (x * y)

/-- Borrowing an RNG mutably preserves its state-transition model. -/
def rand_core.MutAR.Insts.Rand_coreRngCore {T : Type _}
    (inst : rand_core.RngCore T) : rand_core.RngCore T := inst

/-- Random-scalar contract: consume the RNG's next machine word and advance its
state. Uniformity and cryptographic RNG quality are outside this model. -/
def k256.arithmetic.scalar.Scalar.Insts.FfField.random
    {T : Type _} (rngCore : rand_core.RngCore T) (rng : T) :
    RustM (k256.arithmetic.scalar.Scalar × T) := do
  let (w, rng1) ← rngCore.next_u64 rng
  ok ((w.val : k256.arithmetic.scalar.Scalar), rng1)

/-- Deterministic challenge model. This preserves the same challenge between
proving and verification but does not model SHA-256 or random-oracle security. -/
def ohm_ecdsa.dleqChallengeModel (sid tag : Slice Std.U8)
    (g1 x1 g2 x2 t1 t2 : k256.arithmetic.projective.ProjectivePoint) :
    k256.arithmetic.scalar.Scalar :=
  (sid.val.length + tag.val.length : k256.arithmetic.scalar.Scalar) + g1 + x1 + g2 + x2 + t1 + t2

/-- Opaque hash-to-scalar challenge contract. -/
def ohm_ecdsa.primitives.dleq.challenge (sid tag : Slice Std.U8)
    (g1 x1 g2 x2 t1 t2 : k256.arithmetic.projective.ProjectivePoint) :
    RustM k256.arithmetic.scalar.Scalar :=
  ok (ohm_ecdsa.dleqChallengeModel sid tag g1 x1 g2 x2 t1 t2)

/-- One deterministic batch-weight model. Hash binding and random-oracle
soundness remain outside the functional verification boundary. -/
def ohm_ecdsa.dleqBatchWeightModel (sid : Slice Std.U8) (prover : Std.Usize) (b : Nat)
    (statement : k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint)
    (proof : primitives.dleq.DleqProof) : k256.arithmetic.scalar.Scalar :=
  let (g1, x1, g2, x2) := statement
  (sid.val.length + prover.val + b : k256.arithmetic.scalar.Scalar) +
    g1 + x1 + g2 + x2 + proof.t1 + proof.t2 + proof.z

/-- Six weighted terms for one statement/proof pair. -/
def ohm_ecdsa.dleqBatchEntryModel (sid tag : Slice Std.U8) (prover : Std.Usize) (b : Nat)
    (statement : k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint)
    (proof : primitives.dleq.DleqProof) :=
  let (g1, x1, g2, x2) := statement
  let c := dleqChallengeModel sid tag g1 x1 g2 x2 proof.t1 proof.t2
  let rho := dleqBatchWeightModel sid prover b statement proof
  ((g1, rho * proof.z), (proof.t1, -rho), (x1, -rho * c),
    (g2, rho * proof.z), (proof.t2, -rho), (x2, -rho * c))

/-- First linear-combination vector from a batch suffix. -/
def ohm_ecdsa.dleqBatchEq1From (sid tag : Slice Std.U8) (prover : Std.Usize) (b : Nat) :
    List (k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.projective.ProjectivePoint) →
    List primitives.dleq.DleqProof →
    List (k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.scalar.Scalar)
  | [], _ => []
  | _, [] => []
  | statement :: statements, proof :: proofs =>
    let (a1, a2, a3, _, _, _) := dleqBatchEntryModel sid tag prover b statement proof
    a1 :: a2 :: a3 :: dleqBatchEq1From sid tag prover (b + 1) statements proofs

/-- Second linear-combination vector from a batch suffix. -/
def ohm_ecdsa.dleqBatchEq2From (sid tag : Slice Std.U8) (prover : Std.Usize) (b : Nat) :
    List (k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.projective.ProjectivePoint) →
    List primitives.dleq.DleqProof →
    List (k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.scalar.Scalar)
  | [], _ => []
  | _, [] => []
  | statement :: statements, proof :: proofs =>
    let (_, _, _, b1, b2, b3) := dleqBatchEntryModel sid tag prover b statement proof
    b1 :: b2 :: b3 :: dleqBatchEq2From sid tag prover (b + 1) statements proofs

theorem ohm_ecdsa.dleqBatchEq1From_length_le (sid tag : Slice Std.U8) (prover : Std.Usize)
    (b : Nat) (statements : List _) (proofs : List primitives.dleq.DleqProof) :
    (dleqBatchEq1From sid tag prover b statements proofs).length ≤ 3 * proofs.length := by
  induction statements generalizing b proofs with
  | nil => simp [dleqBatchEq1From]
  | cons statement statements ih =>
    cases proofs with
    | nil => simp [dleqBatchEq1From]
    | cons proof proofs =>
      simp only [dleqBatchEq1From, List.length_cons]
      have h := ih (b + 1) proofs
      omega

theorem ohm_ecdsa.dleqBatchEq2From_length_le (sid tag : Slice Std.U8) (prover : Std.Usize)
    (b : Nat) (statements : List _) (proofs : List primitives.dleq.DleqProof) :
    (dleqBatchEq2From sid tag prover b statements proofs).length ≤ 3 * proofs.length := by
  induction statements generalizing b proofs with
  | nil => simp [dleqBatchEq2From]
  | cons statement statements ih =>
    cases proofs with
    | nil => simp [dleqBatchEq2From]
    | cons proof proofs =>
      simp only [dleqBatchEq2From, List.length_cons]
      have h := ih (b + 1) proofs
      omega

/-- Opaque batch-loop contract, including the allocation-overflow failure case. -/
def ohm_ecdsa.primitives.dleq.batch_equations (sid tag : Slice Std.U8) (prover : Std.Usize)
    (statements : Slice (k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint)) (proofs : Slice primitives.dleq.DleqProof) :
    RustM ((alloc.vec.Vec (k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.scalar.Scalar)) × (alloc.vec.Vec
      (k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.scalar.Scalar))) :=
  if h : 3 * proofs.val.length ≤ Usize.max then
    ok (Slice.from (dleqBatchEq1From sid tag prover 0 statements.val proofs.val)
      ((dleqBatchEq1From_length_le sid tag prover 0 statements.val proofs.val).trans h),
      Slice.from (dleqBatchEq2From sid tag prover 0 statements.val proofs.val)
      ((dleqBatchEq2From_length_le sid tag prover 0 statements.val proofs.val).trans h))
  else fail Error.panic

/-- Mathematical sum computed by `lincomb_ext`. -/
def ohm_ecdsa.lincombSum : List (k256.arithmetic.projective.ProjectivePoint ×
    k256.arithmetic.scalar.Scalar) → k256.arithmetic.projective.ProjectivePoint
  | [] => 0
  | (p, c) :: rest => c * p + ohm_ecdsa.lincombSum rest

/-- Linear-combination external primitive. -/
def k256.arithmetic.projective.ProjectivePoint.Insts.Elliptic_curveOpsLinearCombinationExtSlicePairProjectivePointScalarAffinePointScalarGenericArrayU8UIntUIntUIntUIntUIntUIntUTermB1B0B0B0B0B0GenericArrayImplEvenU8GenericArrayImplEvenU8GenericArrayImplEvenU8GenericArrayImplEvenU8GenericArrayImplEvenU8GenericArrayImplOddU8ArrayU80.lincomb_ext
    (terms : Slice (k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.scalar.Scalar)) :
    RustM k256.arithmetic.projective.ProjectivePoint := ok (ohm_ecdsa.lincombSum terms.val)

/-- Default point is the identity. -/
def k256.arithmetic.projective.ProjectivePoint.Insts.CoreDefaultDefault.default :
    RustM k256.arithmetic.projective.ProjectivePoint := ok 0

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

/-- Point cloning is inert in the exponent-form model. -/
def k256.arithmetic.projective.ProjectivePoint.Insts.CoreCloneClone :
    core.clone.Clone k256.arithmetic.projective.ProjectivePoint := {
  clone := fun p => ok p
  clone_from := fun _ source => ok source
}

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
