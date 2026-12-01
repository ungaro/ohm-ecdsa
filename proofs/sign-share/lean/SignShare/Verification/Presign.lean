module

public import SignShare.Verification.ProofObligations

public section

namespace ohm_ecdsa

open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open Classical

set_option allowUnsafeReducibility true in
attribute [local reducible] core.slice.iter.Iter rust_primitives.sequence.Seq Aeneas.Std.RustM Aeneas.Std.RustM.vis

/-- Points produced by constant-term addition from the remaining input. -/
@[expose] def addConstPointsFrom (c : k256.arithmetic.scalar.Scalar) (first : Bool) :
    List k256.arithmetic.projective.ProjectivePoint → List k256.arithmetic.projective.ProjectivePoint
  | [] => []
  | p :: ps =>
    if first then (p + c) :: addConstPointsFrom c false ps
    else p :: addConstPointsFrom c false ps

/-- Constant-term addition preserves the coefficient-list length. -/
theorem addConstPointsFrom_length (c : k256.arithmetic.scalar.Scalar) (first : Bool)
    (points : List k256.arithmetic.projective.ProjectivePoint) :
    (addConstPointsFrom c first points).length = points.length := by
  induction points generalizing first with
  | nil => rfl
  | cons p ps ih => cases first <;> simp [addConstPointsFrom, ih]

/-- Mathematical commitment with its constant coefficient shifted by `c`. -/
@[expose] def addConstCommitmentSpec (com : primitives.vss.FeldmanCommitment)
    (c : k256.arithmetic.scalar.Scalar) : primitives.vss.FeldmanCommitment :=
  { points := Slice.from (addConstPointsFrom c true com.points.val) (by
      rw [addConstPointsFrom_length]
      exact com.points.property) }

/-- Invariant for constant-term commitment addition. -/
def addConstLoopInvariant (c : k256.arithmetic.scalar.Scalar)
    (target : List k256.arithmetic.projective.ProjectivePoint)
    (state : core.slice.iter.Iter k256.arithmetic.projective.ProjectivePoint ×
      alloc.vec.Vec k256.arithmetic.projective.ProjectivePoint × Bool) : Prop :=
  state.2.1.val.length + state.1.val.length ≤ Usize.max ∧
  state.2.1.val ++ addConstPointsFrom c state.2.2 state.1.val = target

/-- Extracted constant-term addition appends exactly the specified coefficients. -/
theorem add_const_loop_spec (iter : core.slice.iter.Iter k256.arithmetic.projective.ProjectivePoint)
    (c : k256.arithmetic.scalar.Scalar) (out : alloc.vec.Vec k256.arithmetic.projective.ProjectivePoint)
    (first : Bool) (hbound : out.val.length + iter.val.length ≤ Usize.max) :
    primitives.vss.FeldmanCommitment.add_const_loop iter c out first ⦃ result =>
      result.val = out.val ++ addConstPointsFrom c first iter.val ⦄ := by
  unfold primitives.vss.FeldmanCommitment.add_const_loop
  refine loop.spec_decr_nat (fun s => s.1.val.length)
    (addConstLoopInvariant c (out.val ++ addConstPointsFrom c first iter.val))
    (fun result => result.val = out.val ++ addConstPointsFrom c first iter.val)
    (fun state => primitives.vss.FeldmanCommitment.add_const_loop.body c state.1 state.2.1 state.2.2)
    (iter, out, first) ?_ ⟨hbound, rfl⟩
  intro state hstate
  rcases state with ⟨remaining, outputs, isFirst⟩
  simp only [core.slice.iter.Iter, rust_primitives.sequence.Seq] at *
  rcases hstate with ⟨hbound, htarget⟩
  cases hlist : remaining.val with
  | nil =>
    have hlen : Slice.len remaining = 0#usize := by
      apply UScalar.eq_of_val_eq
      simp [hlist]
    have hbody : primitives.vss.FeldmanCommitment.add_const_loop.body c remaining outputs isFirst =
        ok (done outputs) := by
      simp [primitives.vss.FeldmanCommitment.add_const_loop.body,
        core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
        rust_primitives.sequence.seq_len, hlen]
    rw [hbody]
    simpa [addConstLoopInvariant, addConstPointsFrom, hlist] using htarget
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
    cases isFirst with
    | false =>
      have hextended : (outputs.val ++ [p]).length ≤ Usize.max := by
        simp [hlist] at hbound
        simp only [List.length_append, List.length_cons, List.length_nil]
        omega
      let outputs1 : alloc.vec.Vec k256.arithmetic.projective.ProjectivePoint :=
        Slice.from (outputs.val ++ [p]) hextended
      have hpush : alloc.vec.Vec.push outputs p = ok outputs1 := by
        with_unfolding_all simp [alloc.vec.Vec.push, rust_primitives.sequence.seq_push,
          houtLen, outputs1]
      have hbody : primitives.vss.FeldmanCommitment.add_const_loop.body c remaining outputs false =
          ok (cont (tail, outputs1, false)) := by
        with_unfolding_all simp [primitives.vss.FeldmanCommitment.add_const_loop.body,
          core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
          rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
          hlist, hlen, tail, hpush, Aeneas.Std.bind, RustM.ok,
          Aeneas.Data.Coinductive.itree_ret_bind]
      rw [hbody]
      simp_all [addConstLoopInvariant, addConstPointsFrom, tail, outputs1, List.append_assoc]
      omega
    | true =>
      have hextended : (outputs.val ++ [p + c]).length ≤ Usize.max := by
        simp [hlist] at hbound
        simp only [List.length_append, List.length_cons, List.length_nil]
        omega
      let outputs1 : alloc.vec.Vec k256.arithmetic.projective.ProjectivePoint :=
        Slice.from (outputs.val ++ [p + c]) hextended
      have hpush : alloc.vec.Vec.push outputs (p + c) = ok outputs1 := by
        with_unfolding_all simp [alloc.vec.Vec.push, rust_primitives.sequence.seq_push,
          houtLen, outputs1]
      have hbody : primitives.vss.FeldmanCommitment.add_const_loop.body c remaining outputs true =
          ok (cont (tail, outputs1, false)) := by
        with_unfolding_all simp [primitives.vss.FeldmanCommitment.add_const_loop.body,
          core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
          rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
          k256.arithmetic.projective.ProjectivePoint.GENERATOR,
          k256.arithmetic.projective.ProjectivePoint.Insts.CoreOpsArithMulShared0ScalarProjectivePoint.mul,
          k256.arithmetic.projective.ProjectivePoint.Insts.CoreOpsArithAddProjectivePointProjectivePoint.add,
          hlist, hlen, tail, hpush, Aeneas.Std.bind, RustM.ok,
          Aeneas.Data.Coinductive.itree_ret_bind]
      rw [hbody]
      simp_all [addConstLoopInvariant, addConstPointsFrom, tail, outputs1, List.append_assoc]
      omega

/-- Extracted `add_const` is exactly constant-coefficient addition. -/
theorem add_const_correct (com : primitives.vss.FeldmanCommitment)
    (c : k256.arithmetic.scalar.Scalar) :
    primitives.vss.FeldmanCommitment.add_const com c = ok (addConstCommitmentSpec com c) := by
  have hspec := add_const_loop_spec com.points c (Slice.new _) true (by simp)
  obtain ⟨result, hloop, hresult⟩ :=
    Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen hspec)
  have hpoints : result = (addConstCommitmentSpec com c).points := by
    apply Slice.ext
    simpa [addConstCommitmentSpec] using hresult
  have htop : primitives.vss.FeldmanCommitment.add_const com c = ok { points := result } := by
    with_unfolding_all simp [primitives.vss.FeldmanCommitment.add_const,
      alloc.vec.Vec.with_capacity, alloc.vec.Vec.new, rust_primitives.sequence.seq_empty,
      alloc.vec.Vec.len, rust_primitives.sequence.seq_len,
      alloc.SharedAVec.Insts.CoreIterTraitsCollectIntoIteratorSharedATIter.into_iter,
      alloc.vec.Vec.as_slice, rust_primitives.sequence.seq_to_slice,
      core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice,
      hloop, Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
  rw [htop, hpoints]

/-- Scalar Beaver-opening formula. -/
@[expose] def beaverOpeningShareSpec (triple : protocol.triples.TripleShare)
    (delta epsilon : k256.arithmetic.scalar.Scalar) : k256.arithmetic.scalar.Scalar :=
  triple.c + delta * triple.b + epsilon * triple.a + delta * epsilon

/-- Extracted Beaver share generation computes the specified scalar formula. -/
theorem beaver_opening_share_correct (triple : protocol.triples.TripleShare)
    (delta epsilon : k256.arithmetic.scalar.Scalar) :
    protocol.presign.beaver_opening_share triple delta epsilon =
      ok (beaverOpeningShareSpec triple delta epsilon) := by
  simp [protocol.presign.beaver_opening_share, beaverOpeningShareSpec,
    k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulScalarScalar.mul,
    k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithAddScalarScalar.add,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- Commitment counterpart of the Beaver-opening formula. -/
@[expose] def beaverOpeningCommitmentSpec (publicCom : protocol.triples.TriplePublic)
    (delta epsilon : k256.arithmetic.scalar.Scalar) : primitives.vss.FeldmanCommitment :=
  addConstCommitmentSpec
    (addCommitmentsSpec
      (addCommitmentsSpec publicCom.cc (scaleCommitmentSpec publicCom.cb delta))
      (scaleCommitmentSpec publicCom.ca epsilon)) (delta * epsilon)

/-- Extracted Beaver commitment generation computes the specified homomorphic
combination. -/
theorem beaver_opening_commitment_correct (publicCom : protocol.triples.TriplePublic)
    (delta epsilon : k256.arithmetic.scalar.Scalar) :
    protocol.presign.beaver_opening_commitment publicCom delta epsilon =
      ok (beaverOpeningCommitmentSpec publicCom delta epsilon) := by
  simp [protocol.presign.beaver_opening_commitment, beaverOpeningCommitmentSpec,
    scale_correct, add_correct, add_const_correct,
    k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulScalarScalar.mul,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- Extracted nonce-point verification is exactly public commitment equality. -/
theorem nonce_point_valid_eq (r_j : k256.arithmetic.projective.ProjectivePoint)
    (k_com : primitives.vss.FeldmanCommitment) (j : Std.Usize) :
    protocol.presign.nonce_point_valid r_j k_com j = ok (decide (r_j = commitmentEval k_com j)) := by
  simp [protocol.presign.nonce_point_valid, eval_at_correct,
    k256.arithmetic.projective.ProjectivePoint.Insts.CoreCmpPartialEqProjectivePoint.eq,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

#print axioms add_const_loop_spec
#print axioms add_const_correct
#print axioms beaver_opening_share_correct
#print axioms beaver_opening_commitment_correct
#print axioms nonce_point_valid_eq

end ohm_ecdsa
