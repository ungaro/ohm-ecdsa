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

/-- Mathematical T3 output share for one receiver, with Rust zip's
shortest-input behavior. Bounds in the refinement theorem make `getD` exact. -/
@[expose] def weightedColumnSum (receiver : Nat) :
    List k256.arithmetic.scalar.Scalar → List (alloc.vec.Vec k256.arithmetic.scalar.Scalar) →
      k256.arithmetic.scalar.Scalar
  | [], _ => 0
  | _ :: _, [] => 0
  | lambda :: lambdas, dealer :: dealers =>
    lambda * dealer.val.getD receiver 0 + weightedColumnSum receiver lambdas dealers

/-- Invariant for weighted recombination. -/
def recombinationLoopInvariant (receiver : Std.Usize) (target : k256.arithmetic.scalar.Scalar)
    (state : (core.iter.adapters.zip.Zip (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar) (core.slice.iter.Iter
      (alloc.vec.Vec k256.arithmetic.scalar.Scalar))) × k256.arithmetic.scalar.Scalar) : Prop :=
  (∀ dealer ∈ state.1.it2.val, receiver.val < dealer.val.length) ∧
  state.2 + weightedColumnSum receiver.val state.1.it1.val state.1.it2.val = target

/-- Extracted T3 recombination computes exactly the weighted dealer-share sum. -/
theorem recombine_share_loop_spec
    (iter : core.iter.adapters.zip.Zip (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar) (core.slice.iter.Iter
      (alloc.vec.Vec k256.arithmetic.scalar.Scalar)))
    (receiver : Std.Usize) (acc : k256.arithmetic.scalar.Scalar)
    (hbound : ∀ dealer ∈ iter.it2.val, receiver.val < dealer.val.length) :
    protocol.triples.recombine_share_loop iter receiver acc ⦃ result =>
      result = acc + weightedColumnSum receiver.val iter.it1.val iter.it2.val ⦄ := by
  unfold protocol.triples.recombine_share_loop
  refine loop.spec_decr_nat (fun s => s.1.it1.val.length)
    (recombinationLoopInvariant receiver (acc + weightedColumnSum receiver.val iter.it1.val iter.it2.val))
    (fun result => result = acc + weightedColumnSum receiver.val iter.it1.val iter.it2.val)
    (fun state => protocol.triples.recombine_share_loop.body receiver state.1 state.2)
    (iter, acc) ?_ ⟨hbound, by simp⟩
  intro state hstate
  rcases state with ⟨z, a⟩
  simp only [core.slice.iter.Iter, rust_primitives.sequence.Seq] at *
  rcases hstate with ⟨hbounds, htarget⟩
  cases ha : z.it1.val with
  | nil =>
    have hlen : Slice.len z.it1 = 0#usize := by
      apply UScalar.eq_of_val_eq
      simp [ha]
    have hbody : protocol.triples.recombine_share_loop.body receiver z a = ok (done a) := by
      simp [protocol.triples.recombine_share_loop.body,
        core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next,
        core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
        rust_primitives.sequence.seq_len, hlen]
    rw [hbody]
    simpa [recombinationLoopInvariant, weightedColumnSum, ha] using htarget
  | cons lambda lambdas =>
    have hlen1 : Slice.len z.it1 ≠ 0#usize := by
      intro hzero
      have hv := congrArg UScalar.val hzero
      simp [ha] at hv
    have hls : lambdas.length ≤ Usize.max := by
      have h := z.it1.property
      simp [ha] at h
      omega
    let tail1 : Slice k256.arithmetic.scalar.Scalar := Slice.from lambdas hls
    cases hb : z.it2.val with
    | nil =>
      have hlen2 : Slice.len z.it2 = 0#usize := by
        apply UScalar.eq_of_val_eq
        simp [hb]
      have hbody : protocol.triples.recombine_share_loop.body receiver z a = ok (done a) := by
        with_unfolding_all simp [protocol.triples.recombine_share_loop.body,
          core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next,
          core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
          rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
          hlen1, hlen2, ha, hb, Aeneas.Std.bind, RustM.ok,
          Aeneas.Data.Coinductive.itree_ret_bind]
      rw [hbody]
      simpa [recombinationLoopInvariant, weightedColumnSum, ha, hb] using htarget
    | cons dealer dealers =>
      have hlen2 : Slice.len z.it2 ≠ 0#usize := by
        intro hzero
        have hv := congrArg UScalar.val hzero
        simp [hb] at hv
      have hss : dealers.length ≤ Usize.max := by
        have h := z.it2.property
        simp [hb] at h
        omega
      let tail2 : Slice (alloc.vec.Vec k256.arithmetic.scalar.Scalar) := Slice.from dealers hss
      have hrecv : receiver.val < dealer.val.length := hbounds dealer (by simp [hb])
      have hget : core.Usize.Insts.CoreSliceIndexSliceIndexSliceT.get receiver dealer =
          ok (core.option.Option.Some dealer.val[receiver.val]) := by
        with_unfolding_all simp [core.Usize.Insts.CoreSliceIndexSliceIndexSliceT.get,
          rust_primitives.slice.slice_length, rust_primitives.slice.slice_index,
          Slice.index_usize, hrecv]
      have hbody : protocol.triples.recombine_share_loop.body receiver z a =
          ok (cont ({ it1 := tail1, it2 := tail2 }, a + lambda * dealer.val[receiver.val])) := by
        with_unfolding_all simp [protocol.triples.recombine_share_loop.body,
          core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next,
          core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
          rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
          alloc.vec.Vec.Insts.CoreOpsIndexIndex.index,
          core.Slice.Insts.CoreOpsIndexIndex.index,
          alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref, alloc.vec.Vec.as_slice,
          rust_primitives.sequence.seq_to_slice,
          k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulScalarScalar.mul,
          k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithAddAssignScalar.add_assign,
          hget, hlen1, hlen2, ha, hb, tail1, tail2, Aeneas.Std.bind, RustM.ok,
          Aeneas.Data.Coinductive.itree_ret_bind]
      rw [hbody]
      have htail : ∀ d ∈ dealers, receiver.val < d.val.length := by
        intro d hd
        exact hbounds d (by simp [hb, hd])
      simp_all [recombinationLoopInvariant, weightedColumnSum, tail1, tail2, add_assoc]

/-- Top-level extracted recombination equals the explicit weighted sum. -/
theorem recombine_share_correct (lambdas : Slice k256.arithmetic.scalar.Scalar)
    (reshares : Slice (alloc.vec.Vec k256.arithmetic.scalar.Scalar)) (receiver : Std.Usize)
    (hbound : ∀ dealer ∈ reshares.val, receiver.val < dealer.val.length) :
    protocol.triples.recombine_share lambdas reshares receiver =
      ok (weightedColumnSum receiver.val lambdas.val reshares.val) := by
  let initIter : core.iter.adapters.zip.Zip (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar) (core.slice.iter.Iter
      (alloc.vec.Vec k256.arithmetic.scalar.Scalar)) := { it1 := lambdas, it2 := reshares }
  have hspec := recombine_share_loop_spec initIter receiver 0 (by simpa [initIter] using hbound)
  obtain ⟨result, hloop, hresult⟩ :=
    Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen hspec)
  have hresult' : result = weightedColumnSum receiver.val lambdas.val reshares.val := by
    simpa [initIter] using hresult
  subst result
  with_unfolding_all simp [protocol.triples.recombine_share, initIter,
    k256.arithmetic.scalar.Scalar.ZERO,
    core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice,
    core.iter.traits.iterator.Iterator.zip.default, core.iter.adapters.zip.Zip.new,
    core.iter.traits.collect.IntoIterator.Blanket.into_iter,
    hloop, Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- Batched weighted sum, selecting a triple before the receiver share. -/
@[expose] def weightedBatchColumnSum (batch receiver : Nat) :
    List k256.arithmetic.scalar.Scalar →
      List (alloc.vec.Vec (alloc.vec.Vec k256.arithmetic.scalar.Scalar)) →
      k256.arithmetic.scalar.Scalar
  | [], _ => 0
  | _ :: _, [] => 0
  | lambda :: lambdas, dealer :: dealers =>
    lambda * (dealer.val.getD batch (Slice.new _)).val.getD receiver 0 +
      weightedBatchColumnSum batch receiver lambdas dealers

/-- Invariant for batched weighted recombination. -/
def batchRecombinationLoopInvariant (batch receiver : Std.Usize)
    (target : k256.arithmetic.scalar.Scalar)
    (state : (core.iter.adapters.zip.Zip (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar) (core.slice.iter.Iter
      (alloc.vec.Vec (alloc.vec.Vec k256.arithmetic.scalar.Scalar)))) ×
      k256.arithmetic.scalar.Scalar) : Prop :=
  (∀ dealer ∈ state.1.it2.val, batch.val < dealer.val.length ∧
    receiver.val < (dealer.val.getD batch.val (Slice.new _)).val.length) ∧
  state.2 + weightedBatchColumnSum batch.val receiver.val state.1.it1.val state.1.it2.val = target

/-- Extracted batched T3 recombination computes exactly the selected weighted
column sum. -/
theorem recombine_batch_share_loop_spec
    (iter : core.iter.adapters.zip.Zip (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar) (core.slice.iter.Iter
      (alloc.vec.Vec (alloc.vec.Vec k256.arithmetic.scalar.Scalar))))
    (batch receiver : Std.Usize) (acc : k256.arithmetic.scalar.Scalar)
    (hbound : ∀ dealer ∈ iter.it2.val, batch.val < dealer.val.length ∧
      receiver.val < (dealer.val.getD batch.val (Slice.new _)).val.length) :
    protocol.triples.recombine_batch_share_loop iter batch receiver acc ⦃ result =>
      result = acc + weightedBatchColumnSum batch.val receiver.val iter.it1.val iter.it2.val ⦄ := by
  unfold protocol.triples.recombine_batch_share_loop
  refine loop.spec_decr_nat (fun s => s.1.it1.val.length)
    (batchRecombinationLoopInvariant batch receiver
      (acc + weightedBatchColumnSum batch.val receiver.val iter.it1.val iter.it2.val))
    (fun result => result = acc + weightedBatchColumnSum batch.val receiver.val iter.it1.val iter.it2.val)
    (fun state => protocol.triples.recombine_batch_share_loop.body batch receiver state.1 state.2)
    (iter, acc) ?_ ⟨hbound, by simp⟩
  intro state hstate
  rcases state with ⟨z, a⟩
  simp only [core.slice.iter.Iter, rust_primitives.sequence.Seq] at *
  rcases hstate with ⟨hbounds, htarget⟩
  cases ha : z.it1.val with
  | nil =>
    have hlen : Slice.len z.it1 = 0#usize := by
      apply UScalar.eq_of_val_eq
      simp [ha]
    have hbody : protocol.triples.recombine_batch_share_loop.body batch receiver z a = ok (done a) := by
      simp [protocol.triples.recombine_batch_share_loop.body,
        core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next,
        core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
        rust_primitives.sequence.seq_len, hlen]
    rw [hbody]
    simpa [batchRecombinationLoopInvariant, weightedBatchColumnSum, ha] using htarget
  | cons lambda lambdas =>
    have hlen1 : Slice.len z.it1 ≠ 0#usize := by
      intro hzero
      have hv := congrArg UScalar.val hzero
      simp [ha] at hv
    have hls : lambdas.length ≤ Usize.max := by
      have h := z.it1.property
      simp [ha] at h
      omega
    let tail1 : Slice k256.arithmetic.scalar.Scalar := Slice.from lambdas hls
    cases hb : z.it2.val with
    | nil =>
      have hlen2 : Slice.len z.it2 = 0#usize := by
        apply UScalar.eq_of_val_eq
        simp [hb]
      have hbody : protocol.triples.recombine_batch_share_loop.body batch receiver z a = ok (done a) := by
        with_unfolding_all simp [protocol.triples.recombine_batch_share_loop.body,
          core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next,
          core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
          rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
          hlen1, hlen2, ha, hb, Aeneas.Std.bind, RustM.ok,
          Aeneas.Data.Coinductive.itree_ret_bind]
      rw [hbody]
      simpa [batchRecombinationLoopInvariant, weightedBatchColumnSum, ha, hb] using htarget
    | cons dealer dealers =>
      have hlen2 : Slice.len z.it2 ≠ 0#usize := by
        intro hzero
        have hv := congrArg UScalar.val hzero
        simp [hb] at hv
      have hss : dealers.length ≤ Usize.max := by
        have h := z.it2.property
        simp [hb] at h
        omega
      let tail2 : Slice (alloc.vec.Vec (alloc.vec.Vec k256.arithmetic.scalar.Scalar)) :=
        Slice.from dealers hss
      rcases hbounds dealer (by simp [hb]) with ⟨hbatch, hrecvDefault⟩
      have hselected : dealer.val.getD batch.val (Slice.new _) = dealer.val[batch.val] :=
        List.getD_eq_getElem _ _ hbatch
      have hrecv : receiver.val < dealer.val[batch.val].val.length := by
        rw [← hselected]
        exact hrecvDefault
      have hgetBatch : core.Usize.Insts.CoreSliceIndexSliceIndexSliceT.get batch dealer =
          ok (core.option.Option.Some dealer.val[batch.val]) := by
        with_unfolding_all simp [core.Usize.Insts.CoreSliceIndexSliceIndexSliceT.get,
          rust_primitives.slice.slice_length, rust_primitives.slice.slice_index,
          Slice.index_usize, hbatch]
      have hgetReceiver : core.Usize.Insts.CoreSliceIndexSliceIndexSliceT.get receiver
          dealer.val[batch.val] = ok (core.option.Option.Some dealer.val[batch.val].val[receiver.val]) := by
        with_unfolding_all simp [core.Usize.Insts.CoreSliceIndexSliceIndexSliceT.get,
          rust_primitives.slice.slice_length, rust_primitives.slice.slice_index,
          Slice.index_usize, hrecv]
      have hbody : protocol.triples.recombine_batch_share_loop.body batch receiver z a =
          ok (cont ({ it1 := tail1, it2 := tail2 },
            a + lambda * dealer.val[batch.val].val[receiver.val])) := by
        with_unfolding_all simp [protocol.triples.recombine_batch_share_loop.body,
          core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next,
          core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
          rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
          alloc.vec.Vec.Insts.CoreOpsIndexIndex.index, core.Slice.Insts.CoreOpsIndexIndex.index,
          alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref, alloc.vec.Vec.as_slice,
          rust_primitives.sequence.seq_to_slice,
          k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulScalarScalar.mul,
          k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithAddAssignScalar.add_assign,
          hgetBatch, hgetReceiver, hlen1, hlen2, ha, hb, tail1, tail2,
          Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
      rw [hbody]
      have htail : ∀ d ∈ dealers, batch.val < d.val.length ∧
          receiver.val < (d.val.getD batch.val (Slice.new _)).val.length := by
        intro d hd
        exact hbounds d (by simp [hb, hd])
      simp_all [batchRecombinationLoopInvariant, weightedBatchColumnSum, tail1, tail2, add_assoc]

/-- Top-level extracted batched recombination equals the explicit weighted sum. -/
theorem recombine_batch_share_correct (lambdas : Slice k256.arithmetic.scalar.Scalar)
    (reshares : Slice (alloc.vec.Vec (alloc.vec.Vec k256.arithmetic.scalar.Scalar)))
    (batch receiver : Std.Usize)
    (hbound : ∀ dealer ∈ reshares.val, batch.val < dealer.val.length ∧
      receiver.val < (dealer.val.getD batch.val (Slice.new _)).val.length) :
    protocol.triples.recombine_batch_share lambdas reshares batch receiver =
      ok (weightedBatchColumnSum batch.val receiver.val lambdas.val reshares.val) := by
  let initIter : core.iter.adapters.zip.Zip (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar) (core.slice.iter.Iter
      (alloc.vec.Vec (alloc.vec.Vec k256.arithmetic.scalar.Scalar))) :=
    { it1 := lambdas, it2 := reshares }
  have hspec := recombine_batch_share_loop_spec initIter batch receiver 0
    (by simpa [initIter] using hbound)
  obtain ⟨result, hloop, hresult⟩ :=
    Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen hspec)
  have hresult' : result = weightedBatchColumnSum batch.val receiver.val lambdas.val reshares.val := by
    simpa [initIter] using hresult
  subst result
  with_unfolding_all simp [protocol.triples.recombine_batch_share, initIter,
    k256.arithmetic.scalar.Scalar.ZERO,
    core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice,
    core.iter.traits.iterator.Iterator.zip.default, core.iter.adapters.zip.Zip.new,
    core.iter.traits.collect.IntoIterator.Blanket.into_iter,
    hloop, Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

#print axioms recombine_batch_share_loop_spec
#print axioms recombine_batch_share_correct
#print axioms recombine_share_loop_spec
#print axioms recombine_share_correct

end ohm_ecdsa
