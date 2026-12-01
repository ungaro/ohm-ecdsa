module

public import SignShare.Extraction
public import ShamirLagrange.Verification.ProofObligations
public import Mathlib.Tactic.LinearCombination

public section

/-!
# Correctness of extracted VSS, opening, and signing functions

The Shamir development is imported from its single shared package. The results
below cover extracted Feldman operations, verified openings, signature shares,
and verified signature combination.
-/

namespace ohm_ecdsa

open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open Classical

set_option allowUnsafeReducibility true in
attribute [local reducible] core.slice.iter.Iter rust_primitives.sequence.Seq Aeneas.Std.RustM Aeneas.Std.RustM.vis

/-- Mathematical DLEQ proof generated from nonce `w`. -/
@[expose] def dleqProofSpec (sid tag : Slice Std.U8) (x : k256.arithmetic.scalar.Scalar)
    (g1 g2 : k256.arithmetic.projective.ProjectivePoint)
    (w : k256.arithmetic.scalar.Scalar) : primitives.dleq.DleqProof :=
  let x1 := x * g1
  let x2 := x * g2
  let t1 := w * g1
  let t2 := w * g2
  let c := dleqChallengeModel sid tag g1 x1 g2 x2 t1 t2
  { t1, t2, z := w + c * x }

/-- Extracted DLEQ proving returns the honest statements and proof and advances
the RNG exactly once. -/
theorem prove_correct {T : Type _} (rngCore : rand_core.RngCore T)
    (sid tag : Slice Std.U8) (x : k256.arithmetic.scalar.Scalar)
    (g1 g2 : k256.arithmetic.projective.ProjectivePoint) (rng : T)
    (w : Std.U64) (rng1 : T) (hrandom : rngCore.next_u64 rng = ok (w, rng1)) :
    primitives.dleq.prove rngCore sid tag x g1 g2 rng =
      ok ((x * g1, x * g2, dleqProofSpec sid tag x g1 g2
        (w.val : k256.arithmetic.scalar.Scalar)), rng1) := by
  simp [primitives.dleq.prove, dleqProofSpec,
    k256.arithmetic.scalar.Scalar.Insts.FfField.random,
    rand_core.MutAR.Insts.Rand_coreRngCore, hrandom,
    k256.arithmetic.projective.ProjectivePoint.Insts.CoreOpsArithMulShared0ScalarProjectivePoint.mul,
    k256.arithmetic.projective.ProjectivePoint.Insts.CoreOpsArithMulScalarProjectivePoint.mul,
    primitives.dleq.challenge,
    k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulShared0ScalarScalar.mul,
    k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithAddScalarScalar.add,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- Boolean specification of extracted DLEQ verification. -/
@[expose] def dleqVerifySpec (sid tag : Slice Std.U8)
    (g1 x1 g2 x2 : k256.arithmetic.projective.ProjectivePoint)
    (proof : primitives.dleq.DleqProof) : Bool :=
  let c := dleqChallengeModel sid tag g1 x1 g2 x2 proof.t1 proof.t2
  decide (proof.z * g1 = proof.t1 + c * x1) &&
    decide (proof.z * g2 = proof.t2 + c * x2)

/-- Extracted DLEQ verification is exactly the two Chaum–Pedersen equations. -/
theorem verify_eq (sid tag : Slice Std.U8)
    (g1 x1 g2 x2 : k256.arithmetic.projective.ProjectivePoint)
    (proof : primitives.dleq.DleqProof) :
    primitives.dleq.verify sid tag g1 x1 g2 x2 proof = ok (dleqVerifySpec sid tag g1 x1 g2 x2 proof) := by
  simp [primitives.dleq.verify, dleqVerifySpec, primitives.dleq.challenge,
    k256.arithmetic.projective.ProjectivePoint.Insts.CoreOpsArithMulScalarProjectivePoint.mul,
    k256.arithmetic.projective.ProjectivePoint.Insts.CoreOpsArithAddProjectivePointProjectivePoint.add,
    k256.arithmetic.projective.ProjectivePoint.Insts.CoreCmpPartialEqProjectivePoint.eq,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
  by_cases h1 : proof.z * g1 = proof.t1 + dleqChallengeModel sid tag g1 x1 g2 x2 proof.t1 proof.t2 * x1 <;>
    by_cases h2 : proof.z * g2 = proof.t2 + dleqChallengeModel sid tag g1 x1 g2 x2 proof.t1 proof.t2 * x2 <;>
    simp [h1, h2]

/-- Honest extracted proving produces a proof accepted by extracted verification. -/
theorem prove_verify_complete
    (sid tag : Slice Std.U8) (x : k256.arithmetic.scalar.Scalar)
    (g1 g2 : k256.arithmetic.projective.ProjectivePoint) (w : Std.U64) :
    primitives.dleq.verify sid tag g1 (x * g1) g2 (x * g2)
      (dleqProofSpec sid tag x g1 g2 (w.val : k256.arithmetic.scalar.Scalar)) = ok true := by
  simp [verify_eq, dleqVerifySpec, dleqProofSpec]
  congr 1
  simp only [Bool.and_eq_true, decide_eq_true_eq]
  constructor <;> ring

/-- A statement/proof pair passes both individual DLEQ equations. -/
@[expose] def batchPairValid (sid tag : Slice Std.U8)
    (statement : k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.projective.ProjectivePoint)
    (proof : primitives.dleq.DleqProof) : Prop :=
  let (g1, x1, g2, x2) := statement
  let c := dleqChallengeModel sid tag g1 x1 g2 x2 proof.t1 proof.t2
  proof.z * g1 = proof.t1 + c * x1 ∧ proof.z * g2 = proof.t2 + c * x2

/-- Every pair in a batch is individually valid. -/
@[expose] def allBatchPairsValid (sid tag : Slice Std.U8)
    (statements : List (k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint))
    (proofs : List primitives.dleq.DleqProof) : Prop :=
  ∀ pair ∈ statements.zip proofs, batchPairValid sid tag pair.1 pair.2

/-- Batch verification rejects unequal input lengths before hashing. -/
theorem verify_batch_length_mismatch (sid tag : Slice Std.U8) (prover : Std.Usize)
    (statements : Slice (k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint))
    (proofs : Slice primitives.dleq.DleqProof)
    (hlen : statements.val.length ≠ proofs.val.length) :
    primitives.dleq.verify_batch sid tag prover statements proofs = ok false := by
  simp [primitives.dleq.verify_batch, core.slice.Slice.len,
    rust_primitives.slice.slice_length, hlen,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- The first aggregate residual vanishes for an all-valid suffix. -/
theorem dleqBatchEq1From_lincomb_eq_zero (sid tag : Slice Std.U8) (prover : Std.Usize)
    (b : Nat) (statements : List _) (proofs : List primitives.dleq.DleqProof)
    (hall : allBatchPairsValid sid tag statements proofs) :
    lincombSum (dleqBatchEq1From sid tag prover b statements proofs) = 0 := by
  induction statements generalizing b proofs with
  | nil => simp [dleqBatchEq1From, lincombSum]
  | cons statement statements ih =>
    cases proofs with
    | nil => simp [dleqBatchEq1From, lincombSum]
    | cons proof proofs =>
      have hhead : batchPairValid sid tag statement proof := hall (statement, proof) (by simp)
      have htail : allBatchPairsValid sid tag statements proofs := by
        intro pair hmem
        apply hall
        simp [hmem]
      have hzero := ih (b + 1) proofs htail
      simp only [dleqBatchEq1From, lincombSum]
      rw [hzero]
      dsimp [dleqBatchEntryModel]
      rcases hhead with ⟨h1, h2⟩
      linear_combination (dleqBatchWeightModel sid prover b statement proof) * h1

/-- The second aggregate residual vanishes for an all-valid suffix. -/
theorem dleqBatchEq2From_lincomb_eq_zero (sid tag : Slice Std.U8) (prover : Std.Usize)
    (b : Nat) (statements : List _) (proofs : List primitives.dleq.DleqProof)
    (hall : allBatchPairsValid sid tag statements proofs) :
    lincombSum (dleqBatchEq2From sid tag prover b statements proofs) = 0 := by
  induction statements generalizing b proofs with
  | nil => simp [dleqBatchEq2From, lincombSum]
  | cons statement statements ih =>
    cases proofs with
    | nil => simp [dleqBatchEq2From, lincombSum]
    | cons proof proofs =>
      have hhead : batchPairValid sid tag statement proof := hall (statement, proof) (by simp)
      have htail : allBatchPairsValid sid tag statements proofs := by
        intro pair hmem
        apply hall
        simp [hmem]
      have hzero := ih (b + 1) proofs htail
      simp only [dleqBatchEq2From, lincombSum]
      rw [hzero]
      dsimp [dleqBatchEntryModel]
      rcases hhead with ⟨h1, h2⟩
      linear_combination (dleqBatchWeightModel sid prover b statement proof) * h2

/-- The external linear-combination primitive computes the mathematical sum. -/
theorem lincomb_ext_spec
    (terms : Slice (k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.scalar.Scalar)) :
    k256.arithmetic.projective.ProjectivePoint.Insts.Elliptic_curveOpsLinearCombinationExtSlicePairProjectivePointScalarAffinePointScalarGenericArrayU8UIntUIntUIntUIntUIntUIntUTermB1B0B0B0B0B0GenericArrayImplEvenU8GenericArrayImplEvenU8GenericArrayImplEvenU8GenericArrayImplEvenU8GenericArrayImplEvenU8GenericArrayImplOddU8ArrayU80.lincomb_ext
      terms = ok (lincombSum terms.val) := rfl

/-- An all-valid batch passes aggregate verification. -/
theorem verify_batch_complete (sid tag : Slice Std.U8) (prover : Std.Usize)
    (statements : Slice (k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint))
    (proofs : Slice primitives.dleq.DleqProof)
    (hlen : statements.val.length = proofs.val.length)
    (hcap : 3 * proofs.val.length ≤ Usize.max)
    (hall : allBatchPairsValid sid tag statements.val proofs.val) :
    primitives.dleq.verify_batch sid tag prover statements proofs = ok true := by
  have hzero1 := dleqBatchEq1From_lincomb_eq_zero sid tag prover 0 statements.val proofs.val hall
  have hzero2 := dleqBatchEq2From_lincomb_eq_zero sid tag prover 0 statements.val proofs.val hall
  with_unfolding_all simp [primitives.dleq.verify_batch,
    core.slice.Slice.len, rust_primitives.slice.slice_length, hlen,
    primitives.dleq.batch_equations, hcap,
    alloc.vec.Vec.Insts.CoreOpsIndexIndex.index,
    alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref, alloc.vec.Vec.as_slice,
    rust_primitives.sequence.seq_to_slice, core.Slice.Insts.CoreOpsIndexIndex.index,
    core.ops.range.RangeFull.Insts.CoreSliceIndexSliceIndexSliceSlice.get,
    lincomb_ext_spec, k256.arithmetic.projective.ProjectivePoint.Insts.CoreDefaultDefault.default,
    k256.arithmetic.projective.ProjectivePoint.Insts.CoreCmpPartialEqProjectivePoint.eq,
    hzero1, hzero2, Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- If aggregate verification rejects, an individual invalid pair exists; the
per-proof fallback therefore has a concrete failing proof to attribute. -/
theorem verify_batch_false_has_invalid (sid tag : Slice Std.U8) (prover : Std.Usize)
    (statements : Slice (k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.projective.ProjectivePoint ×
      k256.arithmetic.projective.ProjectivePoint))
    (proofs : Slice primitives.dleq.DleqProof)
    (hlen : statements.val.length = proofs.val.length)
    (hcap : 3 * proofs.val.length ≤ Usize.max)
    (hbatch : primitives.dleq.verify_batch sid tag prover statements proofs = ok false) :
    ∃ pair ∈ statements.val.zip proofs.val, ¬batchPairValid sid tag pair.1 pair.2 := by
  by_contra hnone
  have hall : allBatchPairsValid sid tag statements.val proofs.val := by
    intro pair hmem
    by_contra hinvalid
    exact hnone ⟨pair, hmem, hinvalid⟩
  have htrue := verify_batch_complete sid tag prover statements proofs hlen hcap hall
  rw [htrue] at hbatch
  have h := RustM.ok_injective hbatch
  contradiction

/-- Mathematical commitment scaling used by `combine_at`. -/
def scaleCommitmentSpec (com : primitives.vss.FeldmanCommitment)
    (c : k256.arithmetic.scalar.Scalar) : primitives.vss.FeldmanCommitment :=
  { points := Slice.from (com.points.val.map (fun p => c * p)) (by simp) }

/-- Mathematical mixed-length commitment addition used by `combine_at`. -/
def addCommitmentsSpec (a b : primitives.vss.FeldmanCommitment) :
    primitives.vss.FeldmanCommitment :=
  { points := (Slice.from (pointListAdd a.points.val b.points.val)
    (pointListAdd_length_le _ _ _ a.points.property b.points.property)) }

/-- The signing commitment `m·A[u] + r·A[z]`. -/
def signCommitmentSpec (presig : protocol.presign.Presignature)
    (m : k256.arithmetic.scalar.Scalar) : primitives.vss.FeldmanCommitment :=
  addCommitmentsSpec (scaleCommitmentSpec presig.u_com m) (scaleCommitmentSpec presig.z_com presig.r)

/-- Invariant for commitment evaluation: the accumulator plus the remaining
polynomial contribution is the original target. -/
def evalLoopInvariant (target : k256.arithmetic.projective.ProjectivePoint)
    (x : k256.arithmetic.scalar.Scalar)
    (state : (core.slice.iter.Iter k256.arithmetic.projective.ProjectivePoint) ×
      k256.arithmetic.projective.ProjectivePoint × k256.arithmetic.scalar.Scalar) : Prop :=
  state.2.1 + commitmentEvalFrom x state.2.2 state.1.val = target

/-- The extracted evaluation loop adds exactly the remaining `EvalCom`
contribution to its accumulator. -/
theorem eval_at_point_loop_spec
    (iter : core.slice.iter.Iter k256.arithmetic.projective.ProjectivePoint)
    (x : k256.arithmetic.scalar.Scalar) (acc : k256.arithmetic.projective.ProjectivePoint)
    (power : k256.arithmetic.scalar.Scalar) :
    primitives.vss.FeldmanCommitment.eval_at_point_loop iter x acc power ⦃ result =>
      result = acc + commitmentEvalFrom x power iter.val ⦄ := by
  unfold primitives.vss.FeldmanCommitment.eval_at_point_loop
  refine loop.spec_decr_nat (fun s => s.1.val.length)
    (evalLoopInvariant (acc + commitmentEvalFrom x power iter.val) x)
    (fun result => result = acc + commitmentEvalFrom x power iter.val)
    (fun state => primitives.vss.FeldmanCommitment.eval_at_point_loop.body x state.1
      state.2.1 state.2.2)
    (iter, acc, power) ?_ (by simp [evalLoopInvariant])
  intro state hstate
  rcases state with ⟨remaining, a, p⟩
  simp only [core.slice.iter.Iter, rust_primitives.sequence.Seq] at *
  cases hlist : remaining.val with
  | nil =>
    have hlen : Slice.len remaining = 0#usize := by
      apply UScalar.eq_of_val_eq
      simp [hlist]
    have hbody : primitives.vss.FeldmanCommitment.eval_at_point_loop.body x remaining a p =
        ok (done a) := by
      simp [primitives.vss.FeldmanCommitment.eval_at_point_loop.body,
        core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
        rust_primitives.sequence.seq_len, hlen]
    rw [hbody]
    simpa [evalLoopInvariant, commitmentEvalFrom, hlist] using hstate
  | cons point ps =>
    have hlen : Slice.len remaining ≠ 0#usize := by
      intro hzero
      have hv := congrArg UScalar.val hzero
      simp [hlist] at hv
    have hps : ps.length ≤ Usize.max := by
      have h := remaining.property
      simp [hlist] at h
      omega
    let tail : Slice k256.arithmetic.projective.ProjectivePoint := Slice.from ps hps
    have hbody : primitives.vss.FeldmanCommitment.eval_at_point_loop.body x remaining a p =
        ok (cont (tail, a + p * point, p * x)) := by
      with_unfolding_all simp [primitives.vss.FeldmanCommitment.eval_at_point_loop.body,
        core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
        rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
        k256.arithmetic.projective.ProjectivePoint.Insts.CoreOpsArithMulScalarProjectivePoint.mul,
        k256.arithmetic.projective.ProjectivePoint.Insts.CoreOpsArithAddAssignProjectivePoint.add_assign,
        k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulAssignShared0Scalar.mul_assign,
        hlist, hlen, tail, Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
    rw [hbody]
    simp_all [evalLoopInvariant, commitmentEvalFrom, tail, add_assoc]

/-- Extracted `eval_at_point` computes explicit polynomial evaluation. -/
theorem eval_at_point_correct (self : primitives.vss.FeldmanCommitment)
    (x : k256.arithmetic.scalar.Scalar) :
    primitives.vss.FeldmanCommitment.eval_at_point self x =
      ok (commitmentEvalFrom x 1 self.points.val) := by
  have hspec := eval_at_point_loop_spec self.points x 0 1
  obtain ⟨result, hloop, hresult⟩ :=
    Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen hspec)
  have hresult' : result = commitmentEvalFrom x 1 self.points.val := by simpa using hresult
  subst result
  simp [primitives.vss.FeldmanCommitment.eval_at_point,
    k256.arithmetic.projective.ProjectivePoint.IDENTITY, k256.arithmetic.scalar.Scalar.ONE,
    alloc.SharedAVec.Insts.CoreIterTraitsCollectIntoIteratorSharedATIter.into_iter,
    alloc.vec.Vec.as_slice, rust_primitives.sequence.seq_to_slice,
    core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice, hloop,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- Extracted `eval_at` evaluates at the party's scalar identifier. -/
theorem eval_at_correct (self : primitives.vss.FeldmanCommitment) (j : Std.Usize) :
    primitives.vss.FeldmanCommitment.eval_at self j = ok (commitmentEval self j) := by
  with_unfolding_all simp [primitives.vss.FeldmanCommitment.eval_at,
    k256.arithmetic.scalar.Scalar.Insts.CoreConvertFromU64.from,
    eval_at_point_correct, commitmentEval, Aeneas.Std.lift,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- Extracted share verification is exactly exponent equality against `EvalCom`. -/
theorem verify_share_correct (self : primitives.vss.FeldmanCommitment) (j : Std.Usize)
    (share : k256.arithmetic.scalar.Scalar) :
    primitives.vss.FeldmanCommitment.verify_share self j share =
      ok (decide (share = commitmentEval self j)) := by
  simp [primitives.vss.FeldmanCommitment.verify_share,
    k256.arithmetic.projective.ProjectivePoint.GENERATOR,
    k256.arithmetic.projective.ProjectivePoint.Insts.CoreOpsArithMulShared0ScalarProjectivePoint.mul,
    eval_at_correct, k256.arithmetic.projective.ProjectivePoint.Insts.CoreCmpPartialEqProjectivePoint.eq,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- Invariant for commitment scaling. -/
def scaleLoopInvariant (c : k256.arithmetic.scalar.Scalar)
    (target : List k256.arithmetic.projective.ProjectivePoint)
    (state : (core.slice.iter.Iter k256.arithmetic.projective.ProjectivePoint) ×
      alloc.vec.Vec k256.arithmetic.projective.ProjectivePoint) : Prop :=
  state.2.val.length + state.1.val.length ≤ Usize.max ∧
  state.2.val ++ state.1.val.map (fun p => c * p) = target

/-- The extracted scale loop maps scalar multiplication over all remaining
coefficients and appends them to the output. -/
theorem scale_loop_spec
    (iter : core.slice.iter.Iter k256.arithmetic.projective.ProjectivePoint)
    (c : k256.arithmetic.scalar.Scalar) (out : alloc.vec.Vec k256.arithmetic.projective.ProjectivePoint)
    (hbound : out.val.length + iter.val.length ≤ Usize.max) :
    primitives.vss.FeldmanCommitment.scale_loop iter c out ⦃ result =>
      result.val = out.val ++ iter.val.map (fun p => c * p) ⦄ := by
  unfold primitives.vss.FeldmanCommitment.scale_loop
  refine loop.spec_decr_nat (fun s => s.1.val.length)
    (scaleLoopInvariant c (out.val ++ iter.val.map (fun p => c * p)))
    (fun result => result.val = out.val ++ iter.val.map (fun p => c * p))
    (fun state => primitives.vss.FeldmanCommitment.scale_loop.body c state.1 state.2)
    (iter, out) ?_ ⟨hbound, rfl⟩
  intro state hstate
  rcases state with ⟨remaining, outputs⟩
  simp only [core.slice.iter.Iter, rust_primitives.sequence.Seq] at *
  simp only [scaleLoopInvariant] at hstate
  rcases hstate with ⟨hbound, htarget⟩
  cases hlist : remaining.val with
  | nil =>
    have hlen : Slice.len remaining = 0#usize := by
      apply UScalar.eq_of_val_eq
      simp [hlist]
    have hbody : primitives.vss.FeldmanCommitment.scale_loop.body c remaining outputs =
        ok (done outputs) := by
      simp [primitives.vss.FeldmanCommitment.scale_loop.body,
        core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
        rust_primitives.sequence.seq_len, hlen]
    rw [hbody]
    simpa [hlist] using htarget
  | cons p ps =>
    have hlen : Slice.len remaining ≠ 0#usize := by
      intro hzero
      have hv := congrArg UScalar.val hzero
      simp [hlist] at hv
    have hps : ps.length ≤ Usize.max := by
      have h := remaining.property
      simp [hlist] at h
      omega
    let tail : Slice k256.arithmetic.projective.ProjectivePoint := Slice.from ps hps
    have houtLen : outputs.val.length < Usize.max := by
      simp [hlist] at hbound
      omega
    have hextended : (outputs.val ++ [c * p]).length ≤ Usize.max := by
      simp [hlist] at hbound
      simp only [List.length_append, List.length_cons, List.length_nil]
      omega
    let outputs1 : alloc.vec.Vec k256.arithmetic.projective.ProjectivePoint :=
      Slice.from (outputs.val ++ [c * p]) hextended
    have hpush : alloc.vec.Vec.push outputs (c * p) = ok outputs1 := by
      with_unfolding_all simp [alloc.vec.Vec.push, rust_primitives.sequence.seq_push,
        houtLen, outputs1]
    have hbody : primitives.vss.FeldmanCommitment.scale_loop.body c remaining outputs =
        ok (cont (tail, outputs1)) := by
      with_unfolding_all simp [primitives.vss.FeldmanCommitment.scale_loop.body,
        core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
        rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
        k256.arithmetic.projective.ProjectivePoint.Insts.CoreOpsArithMulShared0ScalarProjectivePoint.mul,
        hlist, hlen, tail, hpush, Aeneas.Std.bind, RustM.ok,
        Aeneas.Data.Coinductive.itree_ret_bind]
    rw [hbody]
    simp_all [scaleLoopInvariant, tail, outputs1, List.append_assoc] ; omega

/-- Extracted commitment scaling is exactly coefficientwise scalar multiplication. -/
theorem scale_correct (self : primitives.vss.FeldmanCommitment)
    (c : k256.arithmetic.scalar.Scalar) :
    primitives.vss.FeldmanCommitment.scale self c = ok (scaleCommitmentSpec self c) := by
  have hspec := scale_loop_spec self.points c (Slice.new _) (by simp)
  obtain ⟨result, hloop, hresult⟩ :=
    Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen hspec)
  have hpoints : result = (scaleCommitmentSpec self c).points := by
    apply Slice.ext
    simpa [scaleCommitmentSpec] using hresult
  have htop : primitives.vss.FeldmanCommitment.scale self c = ok { points := result } := by
    simp [primitives.vss.FeldmanCommitment.scale,
      alloc.vec.Vec.len, rust_primitives.sequence.seq_len,
      alloc.vec.Vec.with_capacity, alloc.vec.Vec.new, rust_primitives.sequence.seq_empty,
      alloc.SharedAVec.Insts.CoreIterTraitsCollectIntoIteratorSharedATIter.into_iter,
      alloc.vec.Vec.as_slice, rust_primitives.sequence.seq_to_slice,
      core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice, hloop,
      Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
  rw [htop]
  cases hpoints
  rfl

/-- In-range slice lookup returns the corresponding list element. -/
theorem slice_get_usize_some {T : Type _} (s : Slice T) (i : Std.Usize)
    (h : i.val < s.val.length) :
    core.slice.Slice.get (core.Usize.Insts.CoreSliceIndexSliceIndexSliceT T) s i =
      ok (core.option.Option.Some s.val[i.val]) := by
  with_unfolding_all simp [core.slice.Slice.get, core.Usize.Insts.CoreSliceIndexSliceIndexSliceT.get,
    rust_primitives.slice.slice_length, rust_primitives.slice.slice_index, Slice.index_usize,
    h, getElem?_pos, Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- Out-of-range slice lookup returns none. -/
theorem slice_get_usize_none {T : Type _} (s : Slice T) (i : Std.Usize)
    (h : ¬i.val < s.val.length) :
    core.slice.Slice.get (core.Usize.Insts.CoreSliceIndexSliceIndexSliceT T) s i =
      ok core.option.Option.None := by
  with_unfolding_all simp [core.slice.Slice.get, core.Usize.Insts.CoreSliceIndexSliceIndexSliceT.get,
    rust_primitives.slice.slice_length, h, Aeneas.Std.bind, RustM.ok,
    Aeneas.Data.Coinductive.itree_ret_bind]

/-- Invariant for zero-padded commitment addition. -/
def addLoopInvariant (short : alloc.vec.Vec k256.arithmetic.projective.ProjectivePoint)
    (target : List k256.arithmetic.projective.ProjectivePoint)
    (state : (core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter
      k256.arithmetic.projective.ProjectivePoint)) ×
      alloc.vec.Vec k256.arithmetic.projective.ProjectivePoint) : Prop :=
  (short.val.drop state.1.count.val).length ≤ state.1.iter.val.length ∧
  state.1.count.val + state.1.iter.val.length ≤ Usize.max ∧
  state.2.val.length + state.1.iter.val.length ≤ Usize.max ∧
  state.2.val ++ pointListAdd state.1.iter.val (short.val.drop state.1.count.val) = target

/-- The extracted addition loop appends the zero-padded sum of the remaining
long vector and the aligned suffix of the short vector. -/
theorem add_loop_spec
    (iter : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter
      k256.arithmetic.projective.ProjectivePoint))
    (short out : alloc.vec.Vec k256.arithmetic.projective.ProjectivePoint)
    (halign : (short.val.drop iter.count.val).length ≤ iter.iter.val.length)
    (hcount : iter.count.val + iter.iter.val.length ≤ Usize.max)
    (hout : out.val.length + iter.iter.val.length ≤ Usize.max) :
    primitives.vss.FeldmanCommitment.add_loop iter short out ⦃ result =>
      result.val = out.val ++ pointListAdd iter.iter.val (short.val.drop iter.count.val) ⦄ := by
  unfold primitives.vss.FeldmanCommitment.add_loop
  refine loop.spec_decr_nat (fun s => s.1.iter.val.length)
    (addLoopInvariant short (out.val ++ pointListAdd iter.iter.val (short.val.drop iter.count.val)))
    (fun result => result.val = out.val ++ pointListAdd iter.iter.val (short.val.drop iter.count.val))
    (fun state => primitives.vss.FeldmanCommitment.add_loop.body short state.1 state.2)
    (iter, out) ?_ ⟨halign, hcount, hout, rfl⟩
  intro state hstate
  rcases state with ⟨⟨remaining, count⟩, outputs⟩
  simp only [core.slice.iter.Iter, rust_primitives.sequence.Seq] at *
  simp only [addLoopInvariant] at hstate
  rcases hstate with ⟨halign, hcountBound, houtBound, htarget⟩
  cases hlist : remaining.val with
  | nil =>
    have hlen : Slice.len remaining = 0#usize := by
      apply UScalar.eq_of_val_eq
      simp [hlist]
    have hbody : primitives.vss.FeldmanCommitment.add_loop.body short
        { iter := remaining, count := count } outputs = ok (done outputs) := by
      simp [primitives.vss.FeldmanCommitment.add_loop.body,
        core.iter.adapters.enumerate.Enumerate.Insts.CoreIterTraitsIteratorIteratorPairUsizeClause0_Item.next,
        core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
        rust_primitives.sequence.seq_len, hlen]
    rw [hbody]
    have hshortNil : short.val.drop count.val = [] := by
      have hzero : (short.val.drop count.val).length ≤ 0 := by
        simpa [hlist] using halign
      have hlen0 : (short.val.drop count.val).length = 0 := by omega
      exact List.length_eq_zero_iff.mp hlen0
    simpa [pointListAdd, hlist, hshortNil] using htarget
  | cons p ps =>
    have hlen : Slice.len remaining ≠ 0#usize := by
      intro hzero
      have hv := congrArg UScalar.val hzero
      simp [hlist] at hv
    have hps : ps.length ≤ Usize.max := by
      have h := remaining.property
      simp [hlist] at h
      omega
    let tail : Slice k256.arithmetic.projective.ProjectivePoint := Slice.from ps hps
    have hcount : count.val + 1 < 2 ^ UScalarTy.Usize.numBits := by
      simp [hlist] at hcountBound
      scalar_tac
    have haddSpec := Usize.add_bv_spec (x := count) (y := 1#usize) (by scalar_tac)
    obtain ⟨count1, hadd, hcount1⟩ :=
      Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen haddSpec)
    have hcount1val : count1.val = count.val + 1 := by simpa using hcount1.1
    have houtLen : outputs.val.length < Usize.max := by
      simp [hlist] at houtBound
      omega
    cases hshort : short.val.drop count.val with
    | cons q qs =>
      have hcountLt : count.val < short.val.length := by
        have h := congrArg List.length hshort
        simp [List.length_drop] at h
        omega
      have hdecomp : short.val[count.val] :: short.val.drop (count.val + 1) = q :: qs :=
        List.cons_getElem_drop_succ.trans hshort
      injection hdecomp with hq hqs
      have hget : core.slice.Slice.get
          (core.Usize.Insts.CoreSliceIndexSliceIndexSliceT k256.arithmetic.projective.ProjectivePoint)
          short count = ok (core.option.Option.Some q) := by
        simpa [hq] using slice_get_usize_some short count hcountLt
      have hextended : (outputs.val ++ [p + q]).length ≤ Usize.max := by
        simp [hlist] at houtBound
        simp only [List.length_append, List.length_cons, List.length_nil]
        omega
      let outputs1 : alloc.vec.Vec k256.arithmetic.projective.ProjectivePoint :=
        Slice.from (outputs.val ++ [p + q]) hextended
      have hpush : alloc.vec.Vec.push outputs (p + q) = ok outputs1 := by
        with_unfolding_all simp [alloc.vec.Vec.push, rust_primitives.sequence.seq_push,
          houtLen, outputs1]
      have hbody : primitives.vss.FeldmanCommitment.add_loop.body short
          { iter := remaining, count := count } outputs =
          ok (cont ({ iter := tail, count := count1 }, outputs1)) := by
        with_unfolding_all simp [primitives.vss.FeldmanCommitment.add_loop.body,
          core.iter.adapters.enumerate.Enumerate.Insts.CoreIterTraitsIteratorIteratorPairUsizeClause0_Item.next,
          core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
          rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
          alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref, alloc.vec.Vec.as_slice,
          rust_primitives.sequence.seq_to_slice, hget,
          k256.arithmetic.projective.ProjectivePoint.Insts.CoreOpsArithAddProjectivePointProjectivePoint.add,
          hadd, hlist, tail, hpush, Aeneas.Std.bind, RustM.ok,
          Aeneas.Data.Coinductive.itree_ret_bind]
      rw [hbody]
      simp only [WP.spec_ok]
      simp only [addLoopInvariant]
      rw [hcount1val]
      rw [hqs]
      simp_all [pointListAdd, tail, outputs1,
        List.append_assoc, List.length_append, List.length_cons, List.length_nil] ; omega
    | nil =>
      have hcountGe : ¬count.val < short.val.length := by
        have h := congrArg List.length hshort
        simp [List.length_drop] at h
        omega
      have hget : core.slice.Slice.get
          (core.Usize.Insts.CoreSliceIndexSliceIndexSliceT k256.arithmetic.projective.ProjectivePoint)
          short count = ok core.option.Option.None :=
        slice_get_usize_none short count hcountGe
      have hdropTail : short.val.drop (count.val + 1) = [] := by
        apply List.drop_eq_nil_of_le
        omega
      have hextended : (outputs.val ++ [p]).length ≤ Usize.max := by
        simp [hlist] at houtBound
        simp only [List.length_append, List.length_cons, List.length_nil]
        omega
      let outputs1 : alloc.vec.Vec k256.arithmetic.projective.ProjectivePoint :=
        Slice.from (outputs.val ++ [p]) hextended
      have hpush : alloc.vec.Vec.push outputs p = ok outputs1 := by
        with_unfolding_all simp [alloc.vec.Vec.push, rust_primitives.sequence.seq_push,
          houtLen, outputs1]
      have hbody : primitives.vss.FeldmanCommitment.add_loop.body short
          { iter := remaining, count := count } outputs =
          ok (cont ({ iter := tail, count := count1 }, outputs1)) := by
        with_unfolding_all simp [primitives.vss.FeldmanCommitment.add_loop.body,
          core.iter.adapters.enumerate.Enumerate.Insts.CoreIterTraitsIteratorIteratorPairUsizeClause0_Item.next,
          core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
          rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
          alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref, alloc.vec.Vec.as_slice,
          rust_primitives.sequence.seq_to_slice, hget, hadd, hlist, tail, hpush,
          Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
      rw [hbody]
      simp only [WP.spec_ok]
      simp only [addLoopInvariant]
      rw [hcount1val]
      rw [hdropTail]
      clear hadd hcount1 haddSpec hcount1val
      have haddNil : pointListAdd ps [] = ps := by cases ps <;> rfl
      simp_all [pointListAdd, tail, outputs1,
        List.append_assoc, List.length_append, List.length_cons, List.length_nil]
      omega

/-- Zero-padded list addition is commutative. -/
theorem pointListAdd_comm (xs ys : List k256.arithmetic.projective.ProjectivePoint) :
    pointListAdd xs ys = pointListAdd ys xs := by
  induction xs generalizing ys with
  | nil => cases ys <;> simp [pointListAdd]
  | cons x xs ih =>
    cases ys with
    | nil => simp [pointListAdd]
    | cons y ys => simp [pointListAdd, ih, add_comm]

/-- Extracted commitment addition is exactly mixed-length zero-padded addition. -/
theorem add_correct (self rhs : primitives.vss.FeldmanCommitment) :
    primitives.vss.FeldmanCommitment.add self rhs = ok (addCommitmentsSpec self rhs) := by
  by_cases hlen : rhs.points.val.length ≤ self.points.val.length
  · have hspec := add_loop_spec
      ({ iter := self.points, count := 0#usize } :
        core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter
          k256.arithmetic.projective.ProjectivePoint)) rhs.points (Slice.new _)
      (by simpa using hlen) (by simp) (by simp)
    obtain ⟨result, hloop, hresult⟩ :=
      Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen hspec)
    have hpoints : result = (addCommitmentsSpec self rhs).points := by
      apply Slice.ext
      simpa [addCommitmentsSpec] using hresult
    have htop : primitives.vss.FeldmanCommitment.add self rhs = ok { points := result } := by
      simp [primitives.vss.FeldmanCommitment.add,
        alloc.vec.Vec.len, rust_primitives.sequence.seq_len, hlen,
        alloc.vec.Vec.with_capacity, alloc.vec.Vec.new, rust_primitives.sequence.seq_empty,
        alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref, alloc.vec.Vec.as_slice,
        rust_primitives.sequence.seq_to_slice,
        core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice,
        core.iter.traits.iterator.Iterator.enumerate.default,
        core.iter.adapters.enumerate.Enumerate.new, hloop,
        Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
    rw [htop]
    cases hpoints
    rfl
  · have hlen' : self.points.val.length ≤ rhs.points.val.length := by omega
    have hspec := add_loop_spec
      ({ iter := rhs.points, count := 0#usize } :
        core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter
          k256.arithmetic.projective.ProjectivePoint)) self.points (Slice.new _)
      (by simpa using hlen') (by simp) (by simp)
    obtain ⟨result, hloop, hresult⟩ :=
      Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen hspec)
    have hpoints : result = (addCommitmentsSpec self rhs).points := by
      apply Slice.ext
      simpa [addCommitmentsSpec, pointListAdd_comm] using hresult
    have htop : primitives.vss.FeldmanCommitment.add self rhs = ok { points := result } := by
      simp [primitives.vss.FeldmanCommitment.add,
        alloc.vec.Vec.len, rust_primitives.sequence.seq_len, hlen,
        alloc.vec.Vec.with_capacity, alloc.vec.Vec.new, rust_primitives.sequence.seq_empty,
        alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref, alloc.vec.Vec.as_slice,
        rust_primitives.sequence.seq_to_slice,
        core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice,
        core.iter.traits.iterator.Iterator.enumerate.default,
        core.iter.adapters.enumerate.Enumerate.new, hloop,
        Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
    rw [htop]
    cases hpoints
    rfl

/-- Extracted vector truncation returns the mathematical list prefix. -/
theorem vec_truncate_spec {T : Type _} (v : alloc.vec.Vec T) (n : Std.Usize) :
    alloc.vec.Vec.truncate v n = ok (Slice.from (v.val.take n.val) (by
      have h := v.property
      simp only [List.length_take]
      omega)) := by
  by_cases h : n.val < v.val.length
  · have hn : n.val ≤ v.val.length := Nat.le_of_lt h
    with_unfolding_all simp [alloc.vec.Vec.truncate, rust_primitives.sequence.seq_len,
      rust_primitives.sequence.seq_drain, h, hn]
  · have hn : v.val.length ≤ n.val := by omega
    with_unfolding_all simp [alloc.vec.Vec.truncate, rust_primitives.sequence.seq_len,
      h, List.take_of_length_le hn]

/-- An opening entry passes the commitment check. -/
@[expose] def openingShareIsValid (com : primitives.vss.FeldmanCommitment)
    (entry : Std.Usize × k256.arithmetic.scalar.Scalar) : Prop :=
  entry.2 = commitmentEval com entry.1

/-- Valid opening parties in BTreeMap iteration order. -/
@[expose] noncomputable def openingValidPartiesFrom (com : primitives.vss.FeldmanCommitment) :
    List (Std.Usize × k256.arithmetic.scalar.Scalar) → List Std.Usize
  | [] => []
  | entry :: entries => if openingShareIsValid com entry then
      entry.1 :: openingValidPartiesFrom com entries else openingValidPartiesFrom com entries

/-- Valid opening scalar shares in BTreeMap iteration order. -/
@[expose] noncomputable def openingValidScalarsFrom (com : primitives.vss.FeldmanCommitment) :
    List (Std.Usize × k256.arithmetic.scalar.Scalar) → List k256.arithmetic.scalar.Scalar
  | [] => []
  | entry :: entries => if openingShareIsValid com entry then
      entry.2 :: openingValidScalarsFrom com entries else openingValidScalarsFrom com entries

/-- Invalid opening parties in BTreeMap iteration order. -/
@[expose] noncomputable def openingBlamedPartiesFrom (com : primitives.vss.FeldmanCommitment) :
    List (Std.Usize × k256.arithmetic.scalar.Scalar) → List Std.Usize
  | [] => []
  | entry :: entries => if openingShareIsValid com entry then openingBlamedPartiesFrom com entries
    else entry.1 :: openingBlamedPartiesFrom com entries

/-- Invariant for opening-entry filtering. -/
def openLoopInvariant (com : primitives.vss.FeldmanCommitment)
    (targetParties : List Std.Usize)
    (targetScalars : List k256.arithmetic.scalar.Scalar) (targetBlamed : List Std.Usize)
    (state : (alloc.collections.btree.map.Iter Std.Usize k256.arithmetic.scalar.Scalar) ×
      (alloc.vec.Vec Std.Usize) × (alloc.vec.Vec k256.arithmetic.scalar.Scalar) ×
      (alloc.vec.Vec Std.Usize)) : Prop :=
  state.2.1.val.length + state.1.val.length ≤ Usize.max ∧
  state.2.2.1.val.length + state.1.val.length ≤ Usize.max ∧
  state.2.2.2.val.length + state.1.val.length ≤ Usize.max ∧
  state.2.1.val ++ openingValidPartiesFrom com state.1.val = targetParties ∧
  state.2.2.1.val ++ openingValidScalarsFrom com state.1.val = targetScalars ∧
  state.2.2.2.val ++ openingBlamedPartiesFrom com state.1.val = targetBlamed

/-- Extracted `open_at` filtering computes exactly valid parties, valid
scalars, and blamed parties in map iteration order. -/
theorem open_at_loop_spec
    (iter : alloc.collections.btree.map.Iter Std.Usize k256.arithmetic.scalar.Scalar)
    (com : primitives.vss.FeldmanCommitment)
    (validParties : alloc.vec.Vec Std.Usize)
    (validShares : alloc.vec.Vec k256.arithmetic.scalar.Scalar)
    (blamed : alloc.vec.Vec Std.Usize)
    (hp : validParties.val.length + iter.val.length ≤ Usize.max)
    (hs : validShares.val.length + iter.val.length ≤ Usize.max)
    (hb : blamed.val.length + iter.val.length ≤ Usize.max) :
    primitives.open.open_at_loop iter com validParties validShares blamed ⦃ result =>
      result.1.val = validParties.val ++ openingValidPartiesFrom com iter.val ∧
      result.2.1.val = validShares.val ++ openingValidScalarsFrom com iter.val ∧
      result.2.2.val = blamed.val ++ openingBlamedPartiesFrom com iter.val ⦄ := by
  unfold primitives.open.open_at_loop
  refine loop.spec_decr_nat (fun s => s.1.val.length)
    (openLoopInvariant com (validParties.val ++ openingValidPartiesFrom com iter.val)
      (validShares.val ++ openingValidScalarsFrom com iter.val)
      (blamed.val ++ openingBlamedPartiesFrom com iter.val))
    (fun result => result.1.val = validParties.val ++ openingValidPartiesFrom com iter.val ∧
      result.2.1.val = validShares.val ++ openingValidScalarsFrom com iter.val ∧
      result.2.2.val = blamed.val ++ openingBlamedPartiesFrom com iter.val)
    (fun state => primitives.open.open_at_loop.body com state.1 state.2.1 state.2.2.1 state.2.2.2)
    (iter, validParties, validShares, blamed) ?_ ⟨hp, hs, hb, rfl, rfl, rfl⟩
  intro state hstate
  rcases state with ⟨remaining, vp, vs, b⟩
  simp only [alloc.collections.btree.map.Iter, core.slice.iter.Iter,
    rust_primitives.sequence.Seq] at *
  simp only [openLoopInvariant] at hstate
  rcases hstate with ⟨hvpBound, hvsBound, hbBound, hvpTarget, hvsTarget, hbTarget⟩
  cases hlist : remaining.val with
  | nil =>
    have hlen : Slice.len remaining = 0#usize := by
      apply UScalar.eq_of_val_eq
      simp [hlist]
    have hbody : primitives.open.open_at_loop.body com remaining vp vs b =
        ok (done (vp, vs, b)) := by
      simp [primitives.open.open_at_loop.body,
        alloc.collections.btree.map.Iter.Insts.CoreIterTraitsIteratorIteratorPairSharedAKSharedAV.next,
        core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
        rust_primitives.sequence.seq_len, hlen]
    rw [hbody]
    simp_all [openingValidPartiesFrom, openingValidScalarsFrom, openingBlamedPartiesFrom]
  | cons entry entries =>
    rcases entry with ⟨j, s⟩
    have hlen : Slice.len remaining ≠ 0#usize := by
      intro hzero
      have hv := congrArg UScalar.val hzero
      simp [hlist] at hv
    have hentries : entries.length ≤ Usize.max := by
      have h := remaining.property
      simp [hlist] at h
      omega
    let tail : alloc.collections.btree.map.Iter Std.Usize k256.arithmetic.scalar.Scalar :=
      Slice.from entries hentries
    by_cases hvalid : openingShareIsValid com (j, s)
    · have hvalid' : s = commitmentEval com j := hvalid
      have hverify : primitives.vss.FeldmanCommitment.verify_share com j s = ok true := by
        simp [verify_share_correct, hvalid']
      have hvpLen : vp.val.length < Usize.max := by
        have h := hvpBound
        simp [hlist] at h
        omega
      have hvsLen : vs.val.length < Usize.max := by
        have h := hvsBound
        simp [hlist] at h
        omega
      have hvpExt : (vp.val ++ [j]).length ≤ Usize.max := by
        have h := hvpBound
        simp [hlist] at h
        simp only [List.length_append, List.length_cons, List.length_nil]
        omega
      have hvsExt : (vs.val ++ [s]).length ≤ Usize.max := by
        have h := hvsBound
        simp [hlist] at h
        simp only [List.length_append, List.length_cons, List.length_nil]
        omega
      let vp1 : alloc.vec.Vec Std.Usize := Slice.from (vp.val ++ [j]) hvpExt
      let vs1 : alloc.vec.Vec k256.arithmetic.scalar.Scalar :=
        Slice.from (vs.val ++ [s]) hvsExt
      have hpushP : alloc.vec.Vec.push vp j = ok vp1 := by
        with_unfolding_all simp [alloc.vec.Vec.push, rust_primitives.sequence.seq_push,
          hvpLen, vp1]
      have hpushS : alloc.vec.Vec.push vs s = ok vs1 := by
        with_unfolding_all simp [alloc.vec.Vec.push, rust_primitives.sequence.seq_push,
          hvsLen, vs1]
      have hbody : primitives.open.open_at_loop.body com remaining vp vs b =
          ok (cont (tail, vp1, vs1, b)) := by
        with_unfolding_all simp [primitives.open.open_at_loop.body,
          alloc.collections.btree.map.Iter.Insts.CoreIterTraitsIteratorIteratorPairSharedAKSharedAV.next,
          core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
          rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
          hverify, hlist, tail, hpushP, hpushS, Aeneas.Std.bind, RustM.ok,
          Aeneas.Data.Coinductive.itree_ret_bind]
      rw [hbody]
      simp_all [openLoopInvariant, openingValidPartiesFrom, openingValidScalarsFrom,
        openingBlamedPartiesFrom, tail, vp1, vs1, List.append_assoc] ; omega
    · have hvalid' : s ≠ commitmentEval com j := hvalid
      have hverify : primitives.vss.FeldmanCommitment.verify_share com j s = ok false := by
        simp [verify_share_correct, hvalid']
      have hbLen : b.val.length < Usize.max := by
        have h := hbBound
        simp [hlist] at h
        omega
      have hbExt : (b.val ++ [j]).length ≤ Usize.max := by
        have h := hbBound
        simp [hlist] at h
        simp only [List.length_append, List.length_cons, List.length_nil]
        omega
      let b1 : alloc.vec.Vec Std.Usize := Slice.from (b.val ++ [j]) hbExt
      have hpushB : alloc.vec.Vec.push b j = ok b1 := by
        with_unfolding_all simp [alloc.vec.Vec.push, rust_primitives.sequence.seq_push,
          hbLen, b1]
      have hbody : primitives.open.open_at_loop.body com remaining vp vs b =
          ok (cont (tail, vp, vs, b1)) := by
        with_unfolding_all simp [primitives.open.open_at_loop.body,
          alloc.collections.btree.map.Iter.Insts.CoreIterTraitsIteratorIteratorPairSharedAKSharedAV.next,
          core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
          rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
          hverify, hlist, tail, hpushB, Aeneas.Std.bind, RustM.ok,
          Aeneas.Data.Coinductive.itree_ret_bind]
      rw [hbody]
      simp_all [openLoopInvariant, openingValidPartiesFrom, openingValidScalarsFrom,
        openingBlamedPartiesFrom, tail, b1, List.append_assoc] ; omega

/-- The robust and fail-fast extracted filtering loops are definitionally equal. -/
theorem open_robust_loop_eq_open_at_loop :
    primitives.open.open_robust_loop = primitives.open.open_at_loop := rfl

/-- Robust opening has the same exact filtering specification. -/
theorem open_robust_loop_spec
    (iter : alloc.collections.btree.map.Iter Std.Usize k256.arithmetic.scalar.Scalar)
    (com : primitives.vss.FeldmanCommitment)
    (validParties : alloc.vec.Vec Std.Usize)
    (validShares : alloc.vec.Vec k256.arithmetic.scalar.Scalar)
    (blamed : alloc.vec.Vec Std.Usize)
    (hp : validParties.val.length + iter.val.length ≤ Usize.max)
    (hs : validShares.val.length + iter.val.length ≤ Usize.max)
    (hb : blamed.val.length + iter.val.length ≤ Usize.max) :
    primitives.open.open_robust_loop iter com validParties validShares blamed ⦃ result =>
      result.1.val = validParties.val ++ openingValidPartiesFrom com iter.val ∧
      result.2.1.val = validShares.val ++ openingValidScalarsFrom com iter.val ∧
      result.2.2.val = blamed.val ++ openingBlamedPartiesFrom com iter.val ⦄ := by
  rw [open_robust_loop_eq_open_at_loop]
  exact open_at_loop_spec iter com validParties validShares blamed hp hs hb

/-- Every opening entry is commitment-valid. -/
def allOpeningSharesValid (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar)) : Prop :=
  ∀ entry, entry ∈ entries → openingShareIsValid com entry

/-- All-valid openings blame nobody. -/
theorem openingBlamed_eq_nil_of_all_valid (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar))
    (h : allOpeningSharesValid com entries) : openingBlamedPartiesFrom com entries = [] := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
    have he : openingShareIsValid com entry := h entry (by simp)
    have hrest : allOpeningSharesValid com rest := by
      intro x hx
      apply h
      simp [hx]
    simp [openingBlamedPartiesFrom, he, ih hrest]

/-- All-valid openings retain every party in iteration order. -/
theorem openingValidParties_eq_map_of_all_valid (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar))
    (h : allOpeningSharesValid com entries) :
    openingValidPartiesFrom com entries = entries.map Prod.fst := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
    have he : openingShareIsValid com entry := h entry (by simp)
    have hrest : allOpeningSharesValid com rest := by
      intro x hx
      apply h
      simp [hx]
    simp [openingValidPartiesFrom, he, ih hrest]

/-- All-valid openings retain every scalar in iteration order. -/
theorem openingValidScalars_eq_map_of_all_valid (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar))
    (h : allOpeningSharesValid com entries) :
    openingValidScalarsFrom com entries = entries.map Prod.snd := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
    have he : openingShareIsValid com entry := h entry (by simp)
    have hrest : allOpeningSharesValid com rest := by
      intro x hx
      apply h
      simp [hx]
    simp [openingValidScalarsFrom, he, ih hrest]

/-- Valid party and scalar filters always have equal lengths. -/
theorem openingValid_lengths (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar)) :
    (openingValidPartiesFrom com entries).length = (openingValidScalarsFrom com entries).length := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
    by_cases h : openingShareIsValid com entry
    · simp [openingValidPartiesFrom, openingValidScalarsFrom, h, ih]
    · simp [openingValidPartiesFrom, openingValidScalarsFrom, h, ih]

/-- An invalid opening entry makes the blame list nonempty. -/
theorem openingBlamed_ne_nil_of_invalid (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar))
    (h : ∃ entry ∈ entries, ¬openingShareIsValid com entry) :
    openingBlamedPartiesFrom com entries ≠ [] := by
  induction entries with
  | nil => rcases h with ⟨entry, hmem, hbad⟩; simp at hmem
  | cons entry rest ih =>
    by_cases hvalid : openingShareIsValid com entry
    · have htail : ∃ x ∈ rest, ¬openingShareIsValid com x := by
        rcases h with ⟨bad, hmem, hbad⟩
        rcases List.mem_cons.mp hmem with heq | hmem'
        · subst entry
          contradiction
        · exact ⟨bad, hmem', hbad⟩
      simp [openingBlamedPartiesFrom, hvalid, ih htail]
    · simp [openingBlamedPartiesFrom, hvalid]

/-- Top-level exact output of fail-fast opening filtering. -/
theorem open_at_filter_top (com : primitives.vss.FeldmanCommitment)
    (shares : alloc.collections.btree.map.BTreeMap Std.Usize k256.arithmetic.scalar.Scalar alloc.alloc.Global) :
    ∃ (vp : alloc.vec.Vec Std.Usize) (vs : alloc.vec.Vec k256.arithmetic.scalar.Scalar)
      (b : alloc.vec.Vec Std.Usize),
      primitives.open.open_at_loop shares.entries com (Slice.new Std.Usize)
        (Slice.new k256.arithmetic.scalar.Scalar) (Slice.new Std.Usize) = ok (vp, vs, b) ∧
      vp.val = openingValidPartiesFrom com shares.entries.val ∧
      vs.val = openingValidScalarsFrom com shares.entries.val ∧
      b.val = openingBlamedPartiesFrom com shares.entries.val := by
  have hspec := open_at_loop_spec shares.entries com (Slice.new Std.Usize)
    (Slice.new k256.arithmetic.scalar.Scalar) (Slice.new Std.Usize)
    (by simp) (by simp) (by simp)
  obtain ⟨result, hloop, hresult⟩ :=
    Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen hspec)
  rcases result with ⟨vp, vs, b⟩
  refine ⟨vp, vs, b, hloop, ?_⟩
  simpa using hresult

/-- Fail-fast opening returns an identifiable abort naming exactly the invalid
entries in map iteration order. -/
theorem open_at_aborts_of_invalid
    (point : k256.arithmetic.scalar.Scalar) (t : Std.Usize)
    (com : primitives.vss.FeldmanCommitment)
    (shares : alloc.collections.btree.map.BTreeMap Std.Usize k256.arithmetic.scalar.Scalar alloc.alloc.Global)
    (phase : error.Phase)
    (hinvalid : ∃ entry ∈ shares.entries.val, ¬openingShareIsValid com entry) :
    ∃ (blamedVec : alloc.vec.Vec Std.Usize) (detail : alloc.string.String),
      primitives.open.open_at point t com shares phase =
        ok (core.result.Result.Err (error.Error.Abort
          { phase, blamed := blamedVec, detail := detail })) ∧
      blamedVec.val = openingBlamedPartiesFrom com shares.entries.val := by
  obtain ⟨vp, vs, b, hloop, hvp, hvs, hb⟩ := open_at_filter_top com shares
  have hbne : b.val ≠ [] := by
    rw [hb]
    exact openingBlamed_ne_nil_of_invalid com shares.entries.val hinvalid
  let detail : alloc.string.String := String.ofList
    ((toStr "share failed commitment check during opening").val.map (fun byte => Char.ofNat byte.val))
  have hstring : core.convert.Into.Blanket.into alloc.string.String.Insts.CoreConvertFromShared0Str
      (toStr "share failed commitment check during opening") = ok detail := by
    simp [core.convert.Into.Blanket.into, alloc.string.String.Insts.CoreConvertFromShared0Str,
      detail, RustM.ok]
  refine ⟨b, detail, ?_, hb⟩
  simp [primitives.open.open_at,
    alloc.vec.Vec.new, rust_primitives.sequence.seq_empty,
    alloc.SharedABTreeMap.Insts.CoreIterTraitsCollectIntoIteratorPairSharedAKSharedAVIter.into_iter,
    hloop, alloc.vec.Vec.is_empty, rust_primitives.sequence.seq_len, hbne, hstring,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- All-valid opening with too few entries reports `NotEnoughShares`. -/
theorem open_at_not_enough
    (point : k256.arithmetic.scalar.Scalar) (t : Std.Usize)
    (com : primitives.vss.FeldmanCommitment)
    (shares : alloc.collections.btree.map.BTreeMap Std.Usize k256.arithmetic.scalar.Scalar alloc.alloc.Global)
    (phase : error.Phase) (hall : allOpeningSharesValid com shares.entries.val)
    (hlen : shares.entries.val.length < t.val) :
    primitives.open.open_at point t com shares phase =
      ok (core.result.Result.Err (error.Error.NotEnoughShares (Slice.len shares.entries) t)) := by
  obtain ⟨vp, vs, b, hloop, hvp, hvs, hb⟩ := open_at_filter_top com shares
  have hb0 : b.val = [] := by
    rw [hb]
    exact openingBlamed_eq_nil_of_all_valid com shares.entries.val hall
  have hvpMap : vp.val = shares.entries.val.map Prod.fst :=
    hvp.trans (openingValidParties_eq_map_of_all_valid com shares.entries.val hall)
  have hbLen : Slice.len b = 0#usize := by
    apply UScalar.eq_of_val_eq
    simp [hb0]
  have hvpLenEq : Slice.len vp = Slice.len shares.entries := by
    apply UScalar.eq_of_val_eq
    simp [hvpMap]
  simp [primitives.open.open_at,
    alloc.vec.Vec.new, rust_primitives.sequence.seq_empty,
    alloc.SharedABTreeMap.Insts.CoreIterTraitsCollectIntoIteratorPairSharedAKSharedAVIter.into_iter,
    hloop, alloc.vec.Vec.is_empty, alloc.vec.Vec.len, rust_primitives.sequence.seq_len,
    hvpMap, hbLen, hlen, hvpLenEq,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- Successful fail-fast opening returns the weighted interpolation of the
first `t` valid entries. -/
theorem open_at_success
    (point : k256.arithmetic.scalar.Scalar) (t : Std.Usize)
    (com : primitives.vss.FeldmanCommitment)
    (shares : alloc.collections.btree.map.BTreeMap Std.Usize k256.arithmetic.scalar.Scalar alloc.alloc.Global)
    (phase : error.Phase) (hall : allOpeningSharesValid com shares.entries.val)
    (hquorum : t.val ≤ shares.entries.val.length)
    (huniq : (List.take t.val (shares.entries.val.map Prod.fst)).Nodup) :
    primitives.open.open_at point t com shares phase =
      ok (core.result.Result.Ok (interpolationSpec point
        (List.take t.val (shares.entries.val.map Prod.fst))
        (List.take t.val (shares.entries.val.map Prod.snd)))) := by
  obtain ⟨vp, vs, b, hloop, hvp, hvs, hb⟩ := open_at_filter_top com shares
  have hb0 : b.val = [] := by
    rw [hb]
    exact openingBlamed_eq_nil_of_all_valid com shares.entries.val hall
  have hvpMap : vp.val = shares.entries.val.map Prod.fst :=
    hvp.trans (openingValidParties_eq_map_of_all_valid com shares.entries.val hall)
  have hvsMap : vs.val = shares.entries.val.map Prod.snd :=
    hvs.trans (openingValidScalars_eq_map_of_all_valid com shares.entries.val hall)
  have hbLen : Slice.len b = 0#usize := by
    apply UScalar.eq_of_val_eq
    simp [hb0]
  have hnotlt : ¬shares.entries.val.length < t.val := by omega
  let vp2 : alloc.vec.Vec Std.Usize := Slice.from (vp.val.take t.val) (by
    have h := vp.property
    simp only [List.length_take]
    omega)
  let vs2 : alloc.vec.Vec k256.arithmetic.scalar.Scalar := Slice.from (vs.val.take t.val) (by
    have h := vs.property
    simp only [List.length_take]
    omega)
  have htruncP : alloc.vec.Vec.truncate vp t = ok vp2 := by
    simpa [vp2] using vec_truncate_spec vp t
  have htruncS : alloc.vec.Vec.truncate vs t = ok vs2 := by
    simpa [vs2] using vec_truncate_spec vs t
  have hlen : vp2.val.length = vs2.val.length := by
    simp [vp2, vs2, hvpMap, hvsMap]
  have huniq' : vp2.val.Nodup := by
    simpa [vp2, hvpMap] using huniq
  have hinterp : primitives.shamir.interpolate_at point vp2 vs2 =
      ok (interpolationSpec point (List.take t.val (shares.entries.val.map Prod.fst))
        (List.take t.val (shares.entries.val.map Prod.snd))) := by
    simpa [vp2, vs2, hvpMap, hvsMap] using interpolate_at_correct point vp2 vs2 hlen huniq'
  have hinterp0 : primitives.shamir.interpolate_at_zero vp2 vs2 =
      ok (interpolationSpec 0 (List.take t.val (shares.entries.val.map Prod.fst))
        (List.take t.val (shares.entries.val.map Prod.snd))) := by
    simpa [vp2, vs2, hvpMap, hvsMap] using interpolate_at_zero_correct vp2 vs2 hlen huniq'
  by_cases hp : point = 0
  · subst point
    have heq : k256.arithmetic.scalar.Scalar.Insts.CoreCmpPartialEqScalar.eq 0 0 = ok true := by
      simp [k256.arithmetic.scalar.Scalar.Insts.CoreCmpPartialEqScalar.eq]
    simp [primitives.open.open_at,
      alloc.vec.Vec.new, rust_primitives.sequence.seq_empty,
      alloc.SharedABTreeMap.Insts.CoreIterTraitsCollectIntoIteratorPairSharedAKSharedAVIter.into_iter,
      hloop, alloc.vec.Vec.is_empty, alloc.vec.Vec.len, rust_primitives.sequence.seq_len,
      hbLen, hvpMap, hnotlt, htruncP, htruncS, k256.arithmetic.scalar.Scalar.ZERO, heq,
      alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref, alloc.vec.Vec.as_slice,
      rust_primitives.sequence.seq_to_slice, hinterp0,
      Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
  · have heq : k256.arithmetic.scalar.Scalar.Insts.CoreCmpPartialEqScalar.eq point 0 = ok false := by
      simp [k256.arithmetic.scalar.Scalar.Insts.CoreCmpPartialEqScalar.eq, hp]
    simp [primitives.open.open_at,
      alloc.vec.Vec.new, rust_primitives.sequence.seq_empty,
      alloc.SharedABTreeMap.Insts.CoreIterTraitsCollectIntoIteratorPairSharedAKSharedAVIter.into_iter,
      hloop, alloc.vec.Vec.is_empty, alloc.vec.Vec.len, rust_primitives.sequence.seq_len,
      hbLen, hvpMap, hnotlt, htruncP, htruncS, k256.arithmetic.scalar.Scalar.ZERO, heq,
      alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref, alloc.vec.Vec.as_slice,
      rust_primitives.sequence.seq_to_slice, hinterp,
      Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- `open` is `open_at` at scalar zero. -/
theorem open_eq (t : Std.Usize) (com : primitives.vss.FeldmanCommitment)
    (shares : alloc.collections.btree.map.BTreeMap Std.Usize k256.arithmetic.scalar.Scalar alloc.alloc.Global)
    (phase : error.Phase) :
    primitives.open.open t com shares phase = primitives.open.open_at 0 t com shares phase := by
  simp [primitives.open.open, k256.arithmetic.scalar.Scalar.ZERO,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- Successful public `open::open` refinement. -/
theorem open_success (t : Std.Usize) (com : primitives.vss.FeldmanCommitment)
    (shares : alloc.collections.btree.map.BTreeMap Std.Usize k256.arithmetic.scalar.Scalar alloc.alloc.Global)
    (phase : error.Phase) (hall : allOpeningSharesValid com shares.entries.val)
    (hquorum : t.val ≤ shares.entries.val.length)
    (huniq : (List.take t.val (shares.entries.val.map Prod.fst)).Nodup) :
    primitives.open.open t com shares phase =
      ok (core.result.Result.Ok (interpolationSpec 0
        (List.take t.val (shares.entries.val.map Prod.fst))
        (List.take t.val (shares.entries.val.map Prod.snd)))) := by
  rw [open_eq]
  exact open_at_success 0 t com shares phase hall hquorum huniq

/-- Public `open::open` blames exactly the invalid entries. -/
theorem open_aborts_of_invalid (t : Std.Usize) (com : primitives.vss.FeldmanCommitment)
    (shares : alloc.collections.btree.map.BTreeMap Std.Usize k256.arithmetic.scalar.Scalar alloc.alloc.Global)
    (phase : error.Phase)
    (hinvalid : ∃ entry ∈ shares.entries.val, ¬openingShareIsValid com entry) :
    ∃ (blamedVec : alloc.vec.Vec Std.Usize) (detail : alloc.string.String),
      primitives.open.open t com shares phase =
        ok (core.result.Result.Err (error.Error.Abort
          { phase, blamed := blamedVec, detail := detail })) ∧
      blamedVec.val = openingBlamedPartiesFrom com shares.entries.val := by
  rw [open_eq]
  exact open_at_aborts_of_invalid 0 t com shares phase hinvalid

/-- Public `open::open` reports insufficient all-valid entries. -/
theorem open_not_enough (t : Std.Usize) (com : primitives.vss.FeldmanCommitment)
    (shares : alloc.collections.btree.map.BTreeMap Std.Usize k256.arithmetic.scalar.Scalar alloc.alloc.Global)
    (phase : error.Phase) (hall : allOpeningSharesValid com shares.entries.val)
    (hlen : shares.entries.val.length < t.val) :
    primitives.open.open t com shares phase =
      ok (core.result.Result.Err (error.Error.NotEnoughShares (Slice.len shares.entries) t)) := by
  rw [open_eq]
  exact open_at_not_enough 0 t com shares phase hall hlen

/-- Robust opening filters invalid entries, returns their senders as blame, and
still interpolates the first `t` valid entries. -/
theorem open_robust_success (t : Std.Usize) (com : primitives.vss.FeldmanCommitment)
    (shares : alloc.collections.btree.map.BTreeMap Std.Usize k256.arithmetic.scalar.Scalar alloc.alloc.Global)
    (phase : error.Phase)
    (hquorum : t.val ≤ (openingValidPartiesFrom com shares.entries.val).length)
    (huniq : (List.take t.val (openingValidPartiesFrom com shares.entries.val)).Nodup) :
    ∃ blamedVec : alloc.vec.Vec Std.Usize,
      primitives.open.open_robust t com shares phase =
        ok (core.result.Result.Ok (interpolationSpec 0
          (List.take t.val (openingValidPartiesFrom com shares.entries.val))
          (List.take t.val (openingValidScalarsFrom com shares.entries.val)), blamedVec)) ∧
      blamedVec.val = openingBlamedPartiesFrom com shares.entries.val := by
  obtain ⟨vp, vs, b, hloop0, hvp, hvs, hb⟩ := open_at_filter_top com shares
  have hloop : primitives.open.open_robust_loop shares.entries com (Slice.new Std.Usize)
      (Slice.new k256.arithmetic.scalar.Scalar) (Slice.new Std.Usize) = ok (vp, vs, b) := by
    rw [open_robust_loop_eq_open_at_loop]
    exact hloop0
  have hnotlt : ¬(openingValidPartiesFrom com shares.entries.val).length < t.val := by omega
  let vp2 : alloc.vec.Vec Std.Usize := Slice.from (vp.val.take t.val) (by
    have h := vp.property
    simp only [List.length_take]
    omega)
  let vs2 : alloc.vec.Vec k256.arithmetic.scalar.Scalar := Slice.from (vs.val.take t.val) (by
    have h := vs.property
    simp only [List.length_take]
    omega)
  have htruncP : alloc.vec.Vec.truncate vp t = ok vp2 := by
    simpa [vp2] using vec_truncate_spec vp t
  have htruncS : alloc.vec.Vec.truncate vs t = ok vs2 := by
    simpa [vs2] using vec_truncate_spec vs t
  have hlen : vp2.val.length = vs2.val.length := by
    simp [vp2, vs2, hvp, hvs, openingValid_lengths]
  have huniq' : vp2.val.Nodup := by
    simpa [vp2, hvp] using huniq
  have hinterp : primitives.shamir.interpolate_at_zero vp2 vs2 =
      ok (interpolationSpec 0 (List.take t.val (openingValidPartiesFrom com shares.entries.val))
        (List.take t.val (openingValidScalarsFrom com shares.entries.val))) := by
    simpa [vp2, vs2, hvp, hvs] using interpolate_at_zero_correct vp2 vs2 hlen huniq'
  refine ⟨b, ?_, hb⟩
  simp [primitives.open.open_robust,
    alloc.vec.Vec.new, rust_primitives.sequence.seq_empty,
    alloc.SharedABTreeMap.Insts.CoreIterTraitsCollectIntoIteratorPairSharedAKSharedAVIter.into_iter,
    hloop, alloc.vec.Vec.len, rust_primitives.sequence.seq_len, hvp, hnotlt, htruncP, htruncS,
    alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref, alloc.vec.Vec.as_slice,
    rust_primitives.sequence.seq_to_slice, hinterp,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- Robust opening reports the exact valid count when fewer than `t` valid
entries remain after filtering. -/
theorem open_robust_not_enough (t : Std.Usize) (com : primitives.vss.FeldmanCommitment)
    (shares : alloc.collections.btree.map.BTreeMap Std.Usize k256.arithmetic.scalar.Scalar alloc.alloc.Global)
    (phase : error.Phase)
    (hlen : (openingValidPartiesFrom com shares.entries.val).length < t.val) :
    ∃ got : Std.Usize,
      primitives.open.open_robust t com shares phase =
        ok (core.result.Result.Err (error.Error.NotEnoughShares got t)) ∧
      got.val = (openingValidPartiesFrom com shares.entries.val).length := by
  obtain ⟨vp, vs, b, hloop0, hvp, hvs, hb⟩ := open_at_filter_top com shares
  have hloop : primitives.open.open_robust_loop shares.entries com (Slice.new Std.Usize)
      (Slice.new k256.arithmetic.scalar.Scalar) (Slice.new Std.Usize) = ok (vp, vs, b) := by
    rw [open_robust_loop_eq_open_at_loop]
    exact hloop0
  refine ⟨Slice.len vp, ?_, ?_⟩
  · simp [primitives.open.open_robust,
      alloc.vec.Vec.new, rust_primitives.sequence.seq_empty,
      alloc.SharedABTreeMap.Insts.CoreIterTraitsCollectIntoIteratorPairSharedAKSharedAVIter.into_iter,
      hloop, alloc.vec.Vec.len, rust_primitives.sequence.seq_len, hvp, hlen,
      Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
  · simp [hvp]

/-- Membership in the extracted valid-party list is exactly membership in the
entry list with the scalar fixed by the commitment. This is the list-level
counterpart of `acceptedSenders` in the main formal development. -/
theorem mem_openingValidPartiesFrom (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar)) (j : Std.Usize) :
    j ∈ openingValidPartiesFrom com entries ↔
      ∃ s, (j, s) ∈ entries ∧ s = commitmentEval com j := by
  induction entries with
  | nil => simp [openingValidPartiesFrom]
  | cons entry rest ih =>
    rcases entry with ⟨a, s⟩
    by_cases h : s = commitmentEval com a
    · simp [openingValidPartiesFrom, openingShareIsValid, h, ih] ; aesop
    · simp [openingValidPartiesFrom, openingShareIsValid, h, ih] ; aesop

/-- Membership in the extracted blame list is exactly an entry whose scalar is
not the commitment-fixed evaluation. This is the list-level counterpart of
`rejectedSenders`. -/
theorem mem_openingBlamedPartiesFrom (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar)) (j : Std.Usize) :
    j ∈ openingBlamedPartiesFrom com entries ↔
      ∃ s, (j, s) ∈ entries ∧ s ≠ commitmentEval com j := by
  induction entries with
  | nil => simp [openingBlamedPartiesFrom]
  | cons entry rest ih =>
    rcases entry with ⟨a, s⟩
    by_cases h : s = commitmentEval com a
    · simp [openingBlamedPartiesFrom, openingShareIsValid, h, ih] ; aesop
    · simp [openingBlamedPartiesFrom, openingShareIsValid, h, ih] ; aesop

/-- Every key represented in the entry list is classified as valid or blamed. -/
theorem opening_valid_or_blamed (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar)) (j : Std.Usize) :
    j ∈ openingValidPartiesFrom com entries ∨ j ∈ openingBlamedPartiesFrom com entries ↔
      ∃ s, (j, s) ∈ entries := by
  constructor
  · intro h
    rcases h with h | h
    · rcases (mem_openingValidPartiesFrom com entries j).mp h with ⟨s, hmem, hs⟩
      exact ⟨s, hmem⟩
    · rcases (mem_openingBlamedPartiesFrom com entries j).mp h with ⟨s, hmem, hs⟩
      exact ⟨s, hmem⟩
  · rintro ⟨s, hmem⟩
    by_cases h : s = commitmentEval com j
    · exact Or.inl ((mem_openingValidPartiesFrom com entries j).mpr ⟨s, hmem, h⟩)
    · exact Or.inr ((mem_openingBlamedPartiesFrom com entries j).mpr ⟨s, hmem, h⟩)

/-- Unique map keys determine a unique supplied scalar per party. -/
theorem opening_entry_scalar_unique
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar))
    (hkeys : (entries.map Prod.fst).Nodup) {j : Std.Usize}
    {s1 s2 : k256.arithmetic.scalar.Scalar}
    (h1 : (j, s1) ∈ entries) (h2 : (j, s2) ∈ entries) : s1 = s2 := by
  obtain ⟨i, hi, hieq⟩ := List.mem_iff_getElem.mp h1
  obtain ⟨k, hk, hkeq⟩ := List.mem_iff_getElem.mp h2
  have hmap : (entries.map Prod.fst)[i]'(by simpa using hi) =
      (entries.map Prod.fst)[k]'(by simpa using hk) := by
    simp only [List.getElem_map]
    rw [hieq, hkeq]
  have hik : i = k := hkeys.getElem_inj_iff.mp hmap
  subst k
  rw [hieq] at hkeq
  injection hkeq

/-- Under BTreeMap key uniqueness, accepted and rejected senders are disjoint,
matching `acceptedSenders` and `rejectedSenders` in the formal model. -/
theorem opening_valid_blamed_disjoint_of_nodup
    (com : primitives.vss.FeldmanCommitment)
    (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar))
    (hkeys : (entries.map Prod.fst).Nodup) :
    List.Disjoint (openingValidPartiesFrom com entries) (openingBlamedPartiesFrom com entries) := by
  intro j hv hb
  rcases (mem_openingValidPartiesFrom com entries j).mp hv with ⟨sv, hentryv, hval⟩
  rcases (mem_openingBlamedPartiesFrom com entries j).mp hb with ⟨sb, hentryb, hneq⟩
  have heq : sv = sb := opening_entry_scalar_unique entries hkeys hentryv hentryb
  subst sb
  exact hneq hval

/-- A share passes the mathematical Feldman point check. -/
def shareIsValid (scom : primitives.vss.FeldmanCommitment)
    (sh : protocol.sign.SignShare) : Prop :=
  sh.s = commitmentEval scom sh.from

/-- Parties whose shares pass verification, in input order. -/
noncomputable def validPartiesFrom (scom : primitives.vss.FeldmanCommitment) :
    List protocol.sign.SignShare → List Std.Usize
  | [] => []
  | sh :: ss => if shareIsValid scom sh then sh.from :: validPartiesFrom scom ss
    else validPartiesFrom scom ss

/-- Scalar values whose shares pass verification, in input order. -/
noncomputable def validScalarsFrom (scom : primitives.vss.FeldmanCommitment) :
    List protocol.sign.SignShare → List k256.arithmetic.scalar.Scalar
  | [] => []
  | sh :: ss => if shareIsValid scom sh then sh.s :: validScalarsFrom scom ss
    else validScalarsFrom scom ss

/-- Parties whose shares fail verification, in input order. -/
noncomputable def blamedPartiesFrom (scom : primitives.vss.FeldmanCommitment) :
    List protocol.sign.SignShare → List Std.Usize
  | [] => []
  | sh :: ss => if shareIsValid scom sh then blamedPartiesFrom scom ss
    else sh.from :: blamedPartiesFrom scom ss

/-- Invariant for verified-share filtering: outputs equal the processed prefix
plus the corresponding filter of the remaining suffix. -/
def combineLoopInvariant (scom : primitives.vss.FeldmanCommitment)
    (targetParties : List Std.Usize)
    (targetScalars : List k256.arithmetic.scalar.Scalar)
    (targetBlamed : List Std.Usize)
    (state : (core.slice.iter.Iter protocol.sign.SignShare) ×
      (alloc.vec.Vec Std.Usize) × (alloc.vec.Vec k256.arithmetic.scalar.Scalar) ×
      (alloc.vec.Vec Std.Usize)) : Prop :=
  state.2.1.val.length + state.1.val.length ≤ Usize.max ∧
  state.2.2.1.val.length + state.1.val.length ≤ Usize.max ∧
  state.2.2.2.val.length + state.1.val.length ≤ Usize.max ∧
  state.2.1.val ++ validPartiesFrom scom state.1.val = targetParties ∧
  state.2.2.1.val ++ validScalarsFrom scom state.1.val = targetScalars ∧
  state.2.2.2.val ++ blamedPartiesFrom scom state.1.val = targetBlamed

/-- Extracted share filtering computes exactly the valid parties, valid scalar
shares, and blamed parties. -/
theorem combine_verified_loop_spec
    (iter : core.slice.iter.Iter protocol.sign.SignShare)
    (scom : primitives.vss.FeldmanCommitment)
    (validParties : alloc.vec.Vec Std.Usize)
    (validShares : alloc.vec.Vec k256.arithmetic.scalar.Scalar)
    (blamed : alloc.vec.Vec Std.Usize)
    (hp : validParties.val.length + iter.val.length ≤ Usize.max)
    (hs : validShares.val.length + iter.val.length ≤ Usize.max)
    (hb : blamed.val.length + iter.val.length ≤ Usize.max) :
    protocol.sign.combine_verified_loop iter scom validParties validShares blamed ⦃ result =>
      result.1.val = validParties.val ++ validPartiesFrom scom iter.val ∧
      result.2.1.val = validShares.val ++ validScalarsFrom scom iter.val ∧
      result.2.2.val = blamed.val ++ blamedPartiesFrom scom iter.val ⦄ := by
  unfold protocol.sign.combine_verified_loop
  refine loop.spec_decr_nat (fun s => s.1.val.length)
    (combineLoopInvariant scom
      (validParties.val ++ validPartiesFrom scom iter.val)
      (validShares.val ++ validScalarsFrom scom iter.val)
      (blamed.val ++ blamedPartiesFrom scom iter.val))
    (fun result => result.1.val = validParties.val ++ validPartiesFrom scom iter.val ∧
      result.2.1.val = validShares.val ++ validScalarsFrom scom iter.val ∧
      result.2.2.val = blamed.val ++ blamedPartiesFrom scom iter.val)
    (fun state => protocol.sign.combine_verified_loop.body scom state.1
      state.2.1 state.2.2.1 state.2.2.2)
    (iter, validParties, validShares, blamed) ?_
    ⟨hp, hs, hb, rfl, rfl, rfl⟩
  intro state hstate
  rcases state with ⟨remaining, vp, vs, b⟩
  simp only [core.slice.iter.Iter, rust_primitives.sequence.Seq] at *
  simp only [combineLoopInvariant] at hstate
  rcases hstate with ⟨hvpBound, hvsBound, hbBound, hvpTarget, hvsTarget, hbTarget⟩
  cases hlist : remaining.val with
  | nil =>
    have hlen : Slice.len remaining = 0#usize := by
      apply UScalar.eq_of_val_eq
      simp [hlist]
    have hbody : protocol.sign.combine_verified_loop.body scom remaining vp vs b =
        ok (done (vp, vs, b)) := by
      simp [protocol.sign.combine_verified_loop.body,
        core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
        rust_primitives.sequence.seq_len, hlen]
    rw [hbody]
    simp_all [validPartiesFrom, validScalarsFrom, blamedPartiesFrom]
  | cons sh ss =>
    have hlen : Slice.len remaining ≠ 0#usize := by
      intro hzero
      have hv := congrArg UScalar.val hzero
      simp [hlist] at hv
    have hss : ss.length ≤ Usize.max := by
      have h := remaining.property
      simp [hlist] at h
      omega
    let tail : Slice protocol.sign.SignShare := Slice.from ss hss
    by_cases hvalid : shareIsValid scom sh
    · have hvalid' : sh.s = commitmentEval scom sh.from := hvalid
      have hverify : primitives.vss.FeldmanCommitment.verify_share scom sh.from sh.s = ok true := by
        simp [verify_share_correct, hvalid']
      have hvpLen : vp.val.length < Usize.max := by
        have h := hvpBound
        simp [hlist] at h
        omega
      have hvsLen : vs.val.length < Usize.max := by
        have h := hvsBound
        simp [hlist] at h
        omega
      have hvpExt : (vp.val ++ [sh.from]).length ≤ Usize.max := by
        have h := hvpBound
        simp [hlist] at h
        simp only [List.length_append, List.length_cons, List.length_nil]
        omega
      have hvsExt : (vs.val ++ [sh.s]).length ≤ Usize.max := by
        have h := hvsBound
        simp [hlist] at h
        simp only [List.length_append, List.length_cons, List.length_nil]
        omega
      let vp1 : alloc.vec.Vec Std.Usize := Slice.from (vp.val ++ [sh.from]) hvpExt
      let vs1 : alloc.vec.Vec k256.arithmetic.scalar.Scalar :=
        Slice.from (vs.val ++ [sh.s]) hvsExt
      have hpushP : alloc.vec.Vec.push vp sh.from = ok vp1 := by
        with_unfolding_all simp [alloc.vec.Vec.push, rust_primitives.sequence.seq_push,
          hvpLen, vp1]
      have hpushS : alloc.vec.Vec.push vs sh.s = ok vs1 := by
        with_unfolding_all simp [alloc.vec.Vec.push, rust_primitives.sequence.seq_push,
          hvsLen, vs1]
      have hbody : protocol.sign.combine_verified_loop.body scom remaining vp vs b =
          ok (cont (tail, vp1, vs1, b)) := by
        with_unfolding_all simp [protocol.sign.combine_verified_loop.body,
          core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
          rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
          hverify, hlist, tail, hpushP, hpushS, Aeneas.Std.bind, RustM.ok,
          Aeneas.Data.Coinductive.itree_ret_bind]
      rw [hbody]
      simp_all [combineLoopInvariant, validPartiesFrom, validScalarsFrom,
        blamedPartiesFrom, tail, vp1, vs1, List.append_assoc] ; omega
    · have hvalid' : sh.s ≠ commitmentEval scom sh.from := hvalid
      have hverify : primitives.vss.FeldmanCommitment.verify_share scom sh.from sh.s = ok false := by
        simp [verify_share_correct, hvalid']
      have hbLen : b.val.length < Usize.max := by
        have h := hbBound
        simp [hlist] at h
        omega
      have hbExt : (b.val ++ [sh.from]).length ≤ Usize.max := by
        have h := hbBound
        simp [hlist] at h
        simp only [List.length_append, List.length_cons, List.length_nil]
        omega
      let b1 : alloc.vec.Vec Std.Usize := Slice.from (b.val ++ [sh.from]) hbExt
      have hpushB : alloc.vec.Vec.push b sh.from = ok b1 := by
        with_unfolding_all simp [alloc.vec.Vec.push, rust_primitives.sequence.seq_push,
          hbLen, b1]
      have hbody : protocol.sign.combine_verified_loop.body scom remaining vp vs b =
          ok (cont (tail, vp, vs, b1)) := by
        with_unfolding_all simp [protocol.sign.combine_verified_loop.body,
          core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
          rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
          hverify, hlist, tail, hpushB, Aeneas.Std.bind, RustM.ok,
          Aeneas.Data.Coinductive.itree_ret_bind]
      rw [hbody]
      simp_all [combineLoopInvariant, validPartiesFrom, validScalarsFrom,
        blamedPartiesFrom, tail, b1, List.append_assoc] ; omega

/-- Every input share passes the commitment check. -/
def allSharesValid (scom : primitives.vss.FeldmanCommitment)
    (shares : List protocol.sign.SignShare) : Prop :=
  ∀ sh, sh ∈ shares → shareIsValid scom sh

/-- With all shares valid, no party is blamed. -/
theorem blamedPartiesFrom_eq_nil_of_all_valid (scom : primitives.vss.FeldmanCommitment)
    (shares : List protocol.sign.SignShare) (h : allSharesValid scom shares) :
    blamedPartiesFrom scom shares = [] := by
  induction shares with
  | nil => rfl
  | cons sh ss ih =>
    have hsh : shareIsValid scom sh := h sh (by simp)
    have htail : allSharesValid scom ss := by
      intro x hx
      apply h
      simp [hx]
    simp [blamedPartiesFrom, hsh, ih htail]

/-- With all shares valid, every party is retained in order. -/
theorem validPartiesFrom_eq_map_of_all_valid (scom : primitives.vss.FeldmanCommitment)
    (shares : List protocol.sign.SignShare) (h : allSharesValid scom shares) :
    validPartiesFrom scom shares = shares.map protocol.sign.SignShare.from := by
  induction shares with
  | nil => rfl
  | cons sh ss ih =>
    have hsh : shareIsValid scom sh := h sh (by simp)
    have htail : allSharesValid scom ss := by
      intro x hx
      apply h
      simp [hx]
    simp [validPartiesFrom, hsh, ih htail]

/-- With all shares valid, every scalar is retained in order. -/
theorem validScalarsFrom_eq_map_of_all_valid (scom : primitives.vss.FeldmanCommitment)
    (shares : List protocol.sign.SignShare) (h : allSharesValid scom shares) :
    validScalarsFrom scom shares = shares.map protocol.sign.SignShare.s := by
  induction shares with
  | nil => rfl
  | cons sh ss ih =>
    have hsh : shareIsValid scom sh := h sh (by simp)
    have htail : allSharesValid scom ss := by
      intro x hx
      apply h
      simp [hx]
    simp [validScalarsFrom, hsh, ih htail]

/-- The blame list is never longer than its input. -/
theorem blamedPartiesFrom_length_le (scom : primitives.vss.FeldmanCommitment)
    (shares : List protocol.sign.SignShare) :
    (blamedPartiesFrom scom shares).length ≤ shares.length := by
  induction shares with
  | nil => simp [blamedPartiesFrom]
  | cons sh ss ih =>
    by_cases h : shareIsValid scom sh
    · simp [blamedPartiesFrom, h]
      omega
    · simp [blamedPartiesFrom, h]
      omega

/-- Top-level specification of the extracted filtering loop. -/
theorem combine_verified_filter_top (scom : primitives.vss.FeldmanCommitment)
    (shares : Slice protocol.sign.SignShare) :
    ∃ (vp : alloc.vec.Vec Std.Usize) (vs : alloc.vec.Vec k256.arithmetic.scalar.Scalar)
      (b : alloc.vec.Vec Std.Usize),
      protocol.sign.combine_verified_loop shares scom (Slice.new Std.Usize)
        (Slice.new k256.arithmetic.scalar.Scalar) (Slice.new Std.Usize) = ok (vp, vs, b) ∧
      vp.val = validPartiesFrom scom shares.val ∧
      vs.val = validScalarsFrom scom shares.val ∧
      b.val = blamedPartiesFrom scom shares.val := by
  have hspec := combine_verified_loop_spec shares scom (Slice.new Std.Usize)
    (Slice.new k256.arithmetic.scalar.Scalar) (Slice.new Std.Usize)
    (by simp) (by simp) (by simp)
  obtain ⟨result, hloop, hresult⟩ :=
    Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen hspec)
  rcases result with ⟨vp, vs, b⟩
  refine ⟨vp, vs, b, hloop, ?_⟩
  simpa using hresult

/-- An invalid input share makes the blame list nonempty. -/
theorem blamedPartiesFrom_ne_nil_of_invalid (scom : primitives.vss.FeldmanCommitment)
    (shares : List protocol.sign.SignShare)
    (h : ∃ sh ∈ shares, ¬shareIsValid scom sh) :
    blamedPartiesFrom scom shares ≠ [] := by
  induction shares with
  | nil =>
    rcases h with ⟨bad, hmem, hbad⟩
    simp at hmem
  | cons sh ss ih =>
    by_cases hvalid : shareIsValid scom sh
    · have htail : ∃ x ∈ ss, ¬shareIsValid scom x := by
        rcases h with ⟨bad, hmem, hbad⟩
        rcases List.mem_cons.mp hmem with heq | hmem'
        · subst sh
          contradiction
        · exact ⟨bad, hmem', hbad⟩
      simp [blamedPartiesFrom, hvalid, ih htail]
    · simp [blamedPartiesFrom, hvalid]

/-- Any invalid share makes extracted `combine_verified` return an
identifiable abort whose blame list is exactly the invalid parties. -/
theorem combine_verified_aborts_of_invalid
    (quorum : Std.Usize) (point r : k256.arithmetic.scalar.Scalar)
    (scom : primitives.vss.FeldmanCommitment) (shares : Slice protocol.sign.SignShare)
    (hinvalid : ∃ sh ∈ shares.val, ¬shareIsValid scom sh) :
    ∃ (blamedVec : alloc.vec.Vec Std.Usize) (detail : alloc.string.String),
      protocol.sign.combine_verified quorum point r scom shares =
        ok (core.result.Result.Err (error.Error.Abort
          { phase := error.Phase.Sign, blamed := blamedVec, detail := detail })) ∧
      blamedVec.val = blamedPartiesFrom scom shares.val := by
  obtain ⟨vp, vs, b, hloop, hvp, hvs, hb⟩ := combine_verified_filter_top scom shares
  have hbne : b.val ≠ [] := by
    rw [hb]
    exact blamedPartiesFrom_ne_nil_of_invalid scom shares.val hinvalid
  let detail : alloc.string.String := String.ofList
    ((toStr "signature share failed commitment check").val.map (fun byte => Char.ofNat byte.val))
  have hstring : core.convert.Into.Blanket.into alloc.string.String.Insts.CoreConvertFromShared0Str
      (toStr "signature share failed commitment check") = ok detail := by
    simp [core.convert.Into.Blanket.into, alloc.string.String.Insts.CoreConvertFromShared0Str,
      detail, RustM.ok]
  refine ⟨b, detail, ?_, hb⟩
  simp [protocol.sign.combine_verified,
    alloc.vec.Vec.new, rust_primitives.sequence.seq_empty,
    core.SharedASlice.Insts.CoreIterTraitsCollectIntoIteratorSharedATIter.into_iter,
    core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice, hloop,
    alloc.vec.Vec.is_empty, rust_primitives.sequence.seq_len, hbne, hstring,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- With all shares valid but fewer than the quorum, extracted
`combine_verified` reports `NotEnoughShares`. -/
theorem combine_verified_not_enough
    (quorum : Std.Usize) (point r : k256.arithmetic.scalar.Scalar)
    (scom : primitives.vss.FeldmanCommitment) (shares : Slice protocol.sign.SignShare)
    (hall : allSharesValid scom shares.val) (hlen : shares.val.length < quorum.val) :
    protocol.sign.combine_verified quorum point r scom shares =
      ok (core.result.Result.Err (error.Error.NotEnoughShares (Slice.len shares) quorum)) := by
  obtain ⟨vp, vs, b, hloop, hvp, hvs, hb⟩ := combine_verified_filter_top scom shares
  have hb0 : b.val = [] := by
    rw [hb]
    exact blamedPartiesFrom_eq_nil_of_all_valid scom shares.val hall
  have hvpMap : vp.val = shares.val.map protocol.sign.SignShare.from :=
    hvp.trans (validPartiesFrom_eq_map_of_all_valid scom shares.val hall)
  have hlt : Slice.len vp < quorum := by
    show (Slice.len vp).val < quorum.val
    simpa [hvpMap] using hlen
  have hbLen : Slice.len b = 0#usize := by
    apply UScalar.eq_of_val_eq
    simp [hb0]
  have hvpLenEq : Slice.len vp = Slice.len shares := by
    apply UScalar.eq_of_val_eq
    simp [hvpMap]
  simp [protocol.sign.combine_verified,
    alloc.vec.Vec.new, rust_primitives.sequence.seq_empty,
    core.SharedASlice.Insts.CoreIterTraitsCollectIntoIteratorSharedATIter.into_iter,
    core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice, hloop,
    alloc.vec.Vec.is_empty, alloc.vec.Vec.len, rust_primitives.sequence.seq_len,
    hvpMap, hbLen, hlen, hvpLenEq, Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- With all shares valid, enough parties, and distinct selected party IDs,
extracted `combine_verified` interpolates exactly the specified weighted sum. -/
theorem combine_verified_success
    (quorum : Std.Usize) (point r : k256.arithmetic.scalar.Scalar)
    (scom : primitives.vss.FeldmanCommitment) (shares : Slice protocol.sign.SignShare)
    (hall : allSharesValid scom shares.val) (hquorum : quorum.val ≤ shares.val.length)
    (huniq : (List.take quorum.val
      (shares.val.map protocol.sign.SignShare.from)).Nodup) :
    protocol.sign.combine_verified quorum point r scom shares =
      ok (core.result.Result.Ok (r, interpolationSpec point
        (List.take quorum.val (shares.val.map protocol.sign.SignShare.from))
        (List.take quorum.val (shares.val.map protocol.sign.SignShare.s)))) := by
  obtain ⟨vp, vs, b, hloop, hvp, hvs, hb⟩ := combine_verified_filter_top scom shares
  have hb0 : b.val = [] := by
    rw [hb]
    exact blamedPartiesFrom_eq_nil_of_all_valid scom shares.val hall
  have hvpMap : vp.val = shares.val.map protocol.sign.SignShare.from :=
    hvp.trans (validPartiesFrom_eq_map_of_all_valid scom shares.val hall)
  have hvsMap : vs.val = shares.val.map protocol.sign.SignShare.s :=
    hvs.trans (validScalarsFrom_eq_map_of_all_valid scom shares.val hall)
  have hbLen : Slice.len b = 0#usize := by
    apply UScalar.eq_of_val_eq
    simp [hb0]
  have hnotlt : ¬shares.val.length < quorum.val := by omega
  let vp2 : alloc.vec.Vec Std.Usize := Slice.from (vp.val.take quorum.val) (by
    have h := vp.property
    simp only [List.length_take]
    omega)
  let vs2 : alloc.vec.Vec k256.arithmetic.scalar.Scalar :=
    Slice.from (vs.val.take quorum.val) (by
      have h := vs.property
      simp only [List.length_take]
      omega)
  have htruncP : alloc.vec.Vec.truncate vp quorum = ok vp2 := by
    simpa [vp2] using vec_truncate_spec vp quorum
  have htruncS : alloc.vec.Vec.truncate vs quorum = ok vs2 := by
    simpa [vs2] using vec_truncate_spec vs quorum
  have hlen : vp2.val.length = vs2.val.length := by
    simp [vp2, vs2, hvpMap, hvsMap]
  have huniq' : vp2.val.Nodup := by
    simpa [vp2, hvpMap] using huniq
  have hinterp : primitives.shamir.interpolate_at point vp2 vs2 =
      ok (interpolationSpec point
        (List.take quorum.val (shares.val.map protocol.sign.SignShare.from))
        (List.take quorum.val (shares.val.map protocol.sign.SignShare.s))) := by
    simpa [vp2, vs2, hvpMap, hvsMap] using interpolate_at_correct point vp2 vs2 hlen huniq'
  have hinterp0 : primitives.shamir.interpolate_at_zero vp2 vs2 =
      ok (interpolationSpec 0
        (List.take quorum.val (shares.val.map protocol.sign.SignShare.from))
        (List.take quorum.val (shares.val.map protocol.sign.SignShare.s))) := by
    simpa [vp2, vs2, hvpMap, hvsMap] using interpolate_at_zero_correct vp2 vs2 hlen huniq'
  by_cases hp : point = 0
  · subst point
    have heq : k256.arithmetic.scalar.Scalar.Insts.CoreCmpPartialEqScalar.eq 0 0 = ok true := by
      simp [k256.arithmetic.scalar.Scalar.Insts.CoreCmpPartialEqScalar.eq]
    simp [protocol.sign.combine_verified,
      alloc.vec.Vec.new, rust_primitives.sequence.seq_empty,
      core.SharedASlice.Insts.CoreIterTraitsCollectIntoIteratorSharedATIter.into_iter,
      core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice, hloop,
      alloc.vec.Vec.is_empty, alloc.vec.Vec.len, rust_primitives.sequence.seq_len,
      hbLen, hvpMap, hnotlt, htruncP, htruncS,
      k256.arithmetic.scalar.Scalar.ZERO, heq,
      alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref, alloc.vec.Vec.as_slice,
      rust_primitives.sequence.seq_to_slice, hinterp0,
      Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
  · have heq : k256.arithmetic.scalar.Scalar.Insts.CoreCmpPartialEqScalar.eq point 0 = ok false := by
      simp [k256.arithmetic.scalar.Scalar.Insts.CoreCmpPartialEqScalar.eq, hp]
    simp [protocol.sign.combine_verified,
      alloc.vec.Vec.new, rust_primitives.sequence.seq_empty,
      core.SharedASlice.Insts.CoreIterTraitsCollectIntoIteratorSharedATIter.into_iter,
      core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice, hloop,
      alloc.vec.Vec.is_empty, alloc.vec.Vec.len, rust_primitives.sequence.seq_len,
      hbLen, hvpMap, hnotlt, htruncP, htruncS,
      k256.arithmetic.scalar.Scalar.ZERO, heq,
      alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref, alloc.vec.Vec.as_slice,
      rust_primitives.sequence.seq_to_slice, hinterp,
      Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- Extracted `combine_at` reduces to verified combination under the explicit
signing commitment. -/
theorem combine_at_eq (quorum : Std.Usize) (point : k256.arithmetic.scalar.Scalar)
    (presig : protocol.presign.Presignature) (m : k256.arithmetic.scalar.Scalar)
    (shares : Slice protocol.sign.SignShare) :
    protocol.sign.combine_at quorum point presig m shares =
      protocol.sign.combine_verified quorum point presig.r (signCommitmentSpec presig m) shares := by
  simp [protocol.sign.combine_at, signCommitmentSpec, scale_correct, add_correct,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- Extracted `combine` is zero-point verified combination with threshold
`params.t`. -/
theorem combine_eq (params : Params) (presig : protocol.presign.Presignature)
    (m : k256.arithmetic.scalar.Scalar) (shares : Slice protocol.sign.SignShare) :
    protocol.sign.combine params presig m shares =
      protocol.sign.combine_verified params.t 0 presig.r (signCommitmentSpec presig m) shares := by
  simp [protocol.sign.combine, k256.arithmetic.scalar.Scalar.ZERO, combine_at_eq,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- Successful top-level `sign::combine` refinement. -/
theorem combine_success (params : Params) (presig : protocol.presign.Presignature)
    (m : k256.arithmetic.scalar.Scalar) (shares : Slice protocol.sign.SignShare)
    (hall : allSharesValid (signCommitmentSpec presig m) shares.val)
    (hquorum : params.t.val ≤ shares.val.length)
    (huniq : (List.take params.t.val
      (shares.val.map protocol.sign.SignShare.from)).Nodup) :
    protocol.sign.combine params presig m shares =
      ok (core.result.Result.Ok (presig.r, interpolationSpec 0
        (List.take params.t.val (shares.val.map protocol.sign.SignShare.from))
        (List.take params.t.val (shares.val.map protocol.sign.SignShare.s)))) := by
  rw [combine_eq]
  exact combine_verified_success params.t 0 presig.r (signCommitmentSpec presig m) shares
    hall hquorum huniq

/-- Top-level `sign::combine` names exactly the invalid parties. -/
theorem combine_aborts_of_invalid
    (params : Params) (presig : protocol.presign.Presignature)
    (m : k256.arithmetic.scalar.Scalar) (shares : Slice protocol.sign.SignShare)
    (hinvalid : ∃ sh ∈ shares.val, ¬shareIsValid (signCommitmentSpec presig m) sh) :
    ∃ (blamedVec : alloc.vec.Vec Std.Usize) (detail : alloc.string.String),
      protocol.sign.combine params presig m shares =
        ok (core.result.Result.Err (error.Error.Abort
          { phase := error.Phase.Sign, blamed := blamedVec, detail := detail })) ∧
      blamedVec.val = blamedPartiesFrom (signCommitmentSpec presig m) shares.val := by
  rw [combine_eq]
  exact combine_verified_aborts_of_invalid params.t 0 presig.r (signCommitmentSpec presig m) shares hinvalid

/-- Top-level `sign::combine` reports an insufficient all-valid quorum. -/
theorem combine_not_enough
    (params : Params) (presig : protocol.presign.Presignature)
    (m : k256.arithmetic.scalar.Scalar) (shares : Slice protocol.sign.SignShare)
    (hall : allSharesValid (signCommitmentSpec presig m) shares.val)
    (hlen : shares.val.length < params.t.val) :
    protocol.sign.combine params presig m shares =
      ok (core.result.Result.Err (error.Error.NotEnoughShares (Slice.len shares) params.t)) := by
  rw [combine_eq]
  exact combine_verified_not_enough params.t 0 presig.r (signCommitmentSpec presig m) shares hall hlen

/-- Mathematical specification shared with the main Lean development's
`OhmEcdsa.signShare`. -/
def signShareSpec (m r u z : k256.arithmetic.scalar.Scalar) :
    k256.arithmetic.scalar.Scalar := m * u + r * z

/-- Extracted `sign_share` computes the mathematical signing-share formula. -/
theorem sign_share_correct
    (presig : protocol.presign.Presignature) (m : k256.arithmetic.scalar.Scalar) :
    protocol.sign.sign_share presig m =
      (ok (protocol.sign.SignShare.mk presig.index
        (signShareSpec m presig.r presig.u_share presig.z_share)) :
          RustM protocol.sign.SignShare) := by
  simp [protocol.sign.sign_share, signShareSpec,
    k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulScalarScalar.mul,
    k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithAddScalarScalar.add]

#print axioms prove_correct
#print axioms verify_eq
#print axioms prove_verify_complete
#print axioms verify_batch_length_mismatch
#print axioms verify_batch_complete
#print axioms verify_batch_false_has_invalid
#print axioms open_at_loop_spec
#print axioms open_at_aborts_of_invalid
#print axioms open_at_not_enough
#print axioms open_at_success
#print axioms open_success
#print axioms open_aborts_of_invalid
#print axioms open_not_enough
#print axioms open_robust_loop_spec
#print axioms open_robust_success
#print axioms open_robust_not_enough
#print axioms mem_openingValidPartiesFrom
#print axioms mem_openingBlamedPartiesFrom
#print axioms opening_valid_or_blamed
#print axioms opening_valid_blamed_disjoint_of_nodup
#print axioms eval_at_point_loop_spec
#print axioms eval_at_point_correct
#print axioms eval_at_correct
#print axioms verify_share_correct
#print axioms scale_loop_spec
#print axioms scale_correct
#print axioms add_loop_spec
#print axioms add_correct
#print axioms lagrange_coeffs_at_correct
#print axioms outer_body_zero_denominator_panics
#print axioms lagrange_coeffs_at_panics_of_not_nodup
#print axioms interpolation_loop_spec
#print axioms interpolate_at_correct
#print axioms interpolate_at_panics_of_length_ne
#print axioms interpolate_at_zero_correct
#print axioms sign_share_correct
#print axioms combine_verified_loop_spec
#print axioms combine_verified_aborts_of_invalid
#print axioms combine_verified_not_enough
#print axioms combine_verified_success
#print axioms combine_success
#print axioms combine_aborts_of_invalid
#print axioms combine_not_enough

end ohm_ecdsa
