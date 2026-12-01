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

/-- Extracted refresh computes `x'_j = x_j + z_j`. -/
theorem refreshed_share_correct (oldShare zeroShare : k256.arithmetic.scalar.Scalar) :
    protocol.refresh.refreshed_share oldShare zeroShare = ok (oldShare + zeroShare) := by
  simp [protocol.refresh.refreshed_share,
    k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithAddScalarScalar.add]

/-- Extracted refresh dealing check accepts exactly the identity constant. -/
theorem refresh_zero_constant_valid_eq (constant : k256.arithmetic.projective.ProjectivePoint) :
    protocol.refresh.refresh_zero_constant_valid constant = ok (decide (constant = 0)) := by
  simp [protocol.refresh.refresh_zero_constant_valid,
    k256.arithmetic.projective.ProjectivePoint.IDENTITY,
    k256.arithmetic.projective.ProjectivePoint.Insts.CoreCmpPartialEqProjectivePoint.eq,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- Extracted re-sharing binding checks the dealer constant against `EvalCom`. -/
theorem reshare_commitment_valid_eq (dealerConstant : k256.arithmetic.projective.ProjectivePoint)
    (x_com : primitives.vss.FeldmanCommitment) (dealer : Std.Usize) :
    protocol.refresh.reshare_commitment_valid dealerConstant x_com dealer =
      ok (decide (dealerConstant = commitmentEval x_com dealer)) := by
  simp [protocol.refresh.reshare_commitment_valid, eval_at_correct,
    k256.arithmetic.projective.ProjectivePoint.Insts.CoreCmpPartialEqProjectivePoint.eq,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- Invariant for old-committee weighted subshare recombination. -/
def reshareLoopInvariant (target : k256.arithmetic.scalar.Scalar)
    (state : (core.iter.adapters.zip.Zip (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar) (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar)) × k256.arithmetic.scalar.Scalar) : Prop :=
  state.2 + zipWeightedSum state.1.it1.val state.1.it2.val = target

/-- Extracted committee re-sharing computes the explicit weighted subshare sum. -/
theorem reshare_share_loop_spec
    (iter : core.iter.adapters.zip.Zip (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar) (core.slice.iter.Iter k256.arithmetic.scalar.Scalar))
    (acc : k256.arithmetic.scalar.Scalar) :
    protocol.refresh.reshare_share_loop iter acc ⦃ result =>
      result = acc + zipWeightedSum iter.it1.val iter.it2.val ⦄ := by
  unfold protocol.refresh.reshare_share_loop
  refine loop.spec_decr_nat (fun s => s.1.it1.val.length)
    (reshareLoopInvariant (acc + zipWeightedSum iter.it1.val iter.it2.val))
    (fun result => result = acc + zipWeightedSum iter.it1.val iter.it2.val)
    (fun state => protocol.refresh.reshare_share_loop.body state.1 state.2)
    (iter, acc) ?_ (by simp [reshareLoopInvariant])
  intro state hstate
  rcases state with ⟨z, a⟩
  simp only [core.slice.iter.Iter, rust_primitives.sequence.Seq] at *
  cases ha : z.it1.val with
  | nil =>
    have hlen : Slice.len z.it1 = 0#usize := by
      apply UScalar.eq_of_val_eq
      simp [ha]
    have hbody : protocol.refresh.reshare_share_loop.body z a = ok (done a) := by
      simp [protocol.refresh.reshare_share_loop.body,
        core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next,
        core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
        rust_primitives.sequence.seq_len, hlen]
    rw [hbody]
    simpa [reshareLoopInvariant, zipWeightedSum, ha] using hstate
  | cons l ls =>
    have hlen1 : Slice.len z.it1 ≠ 0#usize := by
      intro hzero
      have hv := congrArg UScalar.val hzero
      simp [ha] at hv
    have hls : ls.length ≤ Usize.max := by
      have h := z.it1.property
      simp [ha] at h
      omega
    let tail1 : Slice k256.arithmetic.scalar.Scalar := Slice.from ls hls
    cases hb : z.it2.val with
    | nil =>
      have hlen2 : Slice.len z.it2 = 0#usize := by
        apply UScalar.eq_of_val_eq
        simp [hb]
      have hbody : protocol.refresh.reshare_share_loop.body z a = ok (done a) := by
        with_unfolding_all simp [protocol.refresh.reshare_share_loop.body,
          core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next,
          core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
          rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
          hlen1, hlen2, ha, hb, Aeneas.Std.bind, RustM.ok,
          Aeneas.Data.Coinductive.itree_ret_bind]
      rw [hbody]
      simpa [reshareLoopInvariant, zipWeightedSum, ha, hb] using hstate
    | cons s ss =>
      have hlen2 : Slice.len z.it2 ≠ 0#usize := by
        intro hzero
        have hv := congrArg UScalar.val hzero
        simp [hb] at hv
      have hss : ss.length ≤ Usize.max := by
        have h := z.it2.property
        simp [hb] at h
        omega
      let tail2 : Slice k256.arithmetic.scalar.Scalar := Slice.from ss hss
      have hbody : protocol.refresh.reshare_share_loop.body z a =
          ok (cont ({ it1 := tail1, it2 := tail2 }, a + l * s)) := by
        with_unfolding_all simp [protocol.refresh.reshare_share_loop.body,
          core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next,
          core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
          rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
          k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulScalarScalar.mul,
          k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithAddAssignScalar.add_assign,
          hlen1, hlen2, ha, hb, tail1, tail2, Aeneas.Std.bind, RustM.ok,
          Aeneas.Data.Coinductive.itree_ret_bind]
      rw [hbody]
      simp_all [reshareLoopInvariant, zipWeightedSum, tail1, tail2, add_assoc]

/-- Top-level extracted re-sharing share is exactly `Σ_j λ_j·p_j(m)`. -/
theorem reshare_share_correct (lambdas shares : Slice k256.arithmetic.scalar.Scalar) :
    protocol.refresh.reshare_share lambdas shares =
      ok (zipWeightedSum lambdas.val shares.val) := by
  let initIter : core.iter.adapters.zip.Zip (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar) (core.slice.iter.Iter k256.arithmetic.scalar.Scalar) :=
    { it1 := lambdas, it2 := shares }
  have hspec := reshare_share_loop_spec initIter 0
  obtain ⟨result, hloop, hresult⟩ :=
    Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen hspec)
  have hresult' : result = zipWeightedSum lambdas.val shares.val := by
    simpa [initIter] using hresult
  subst result
  with_unfolding_all simp [protocol.refresh.reshare_share, initIter,
    k256.arithmetic.scalar.Scalar.ZERO,
    core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice,
    core.iter.traits.iterator.Iterator.zip.default, core.iter.adapters.zip.Zip.new,
    core.iter.traits.collect.IntoIterator.Blanket.into_iter,
    hloop, Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

#print axioms refreshed_share_correct
#print axioms refresh_zero_constant_valid_eq
#print axioms reshare_commitment_valid_eq
#print axioms reshare_share_loop_spec
#print axioms reshare_share_correct

end ohm_ecdsa
