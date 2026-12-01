module

public import SignShare.Verification.ProofObligations

public section

/-!
# Refinement of the Beaver-triple T3 kernel

The full commit–reveal/RNG orchestration contains early returns inside loops,
which the pinned Aeneas backend does not translate. This module verifies the
pure product-proof, re-share filtering, batch-fallback, and recombination
functions used by that orchestration. Dealing and network behavior remain
outside this extraction boundary.
-/

namespace ohm_ecdsa

open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open Classical

set_option allowUnsafeReducibility true in
attribute [local reducible] core.slice.iter.Iter rust_primitives.sequence.Seq Aeneas.Std.RustM Aeneas.Std.RustM.vis

/-- Boolean specification of T3's two commitment bindings and DLEQ check. -/
@[expose] def tripleProductSpec (sid tag : Slice Std.U8)
    (base_a base_b committed_product x1 x2 : k256.arithmetic.projective.ProjectivePoint)
    (proof : primitives.dleq.DleqProof) : Bool :=
  decide (x1 = base_a) && decide (x2 = committed_product) &&
    dleqVerifySpec sid tag 1 x1 base_b x2 proof

/-- Extracted T3 product verification computes exactly its public bindings and
individual Chaum–Pedersen verification. -/
theorem product_proof_valid_eq (sid tag : Slice Std.U8)
    (base_a base_b committed_product x1 x2 : k256.arithmetic.projective.ProjectivePoint)
    (proof : primitives.dleq.DleqProof) (htag : tags.TRIPLE_PRODUCT = ok tag) :
    protocol.triples.product_proof_valid sid base_a base_b committed_product x1 x2 proof =
      ok (tripleProductSpec sid tag base_a base_b committed_product x1 x2 proof) := by
  simp [protocol.triples.product_proof_valid, tripleProductSpec, verify_eq, htag,
    k256.arithmetic.projective.ProjectivePoint.GENERATOR,
    k256.arithmetic.projective.ProjectivePoint.Insts.CoreCmpPartialEqProjectivePoint.eq,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
  by_cases h1 : x1 = base_a <;> by_cases h2 : x2 = committed_product <;>
    simp [h1, h2]

/-- Aggregate rejection selects exactly the individual T3 product check. -/
theorem batch_product_proof_valid_of_aggregate_false (sid : Slice Std.U8)
    (base_a base_b committed_product x1 x2 : k256.arithmetic.projective.ProjectivePoint)
    (proof : primitives.dleq.DleqProof) :
    protocol.triples.batch_product_proof_valid false sid base_a base_b committed_product
      x1 x2 proof =
      protocol.triples.product_proof_valid sid base_a base_b committed_product x1 x2 proof := by
  simp [protocol.triples.batch_product_proof_valid]

/-- The aggregate fast path retains both public commitment bindings. -/
theorem batch_product_proof_valid_of_aggregate_true (sid : Slice Std.U8)
    (base_a base_b committed_product x1 x2 : k256.arithmetic.projective.ProjectivePoint)
    (proof : primitives.dleq.DleqProof) :
    protocol.triples.batch_product_proof_valid true sid base_a base_b committed_product
      x1 x2 proof = ok (decide (x1 = base_a) && decide (x2 = committed_product)) := by
  simp [protocol.triples.batch_product_proof_valid,
    k256.arithmetic.projective.ProjectivePoint.Insts.CoreCmpPartialEqProjectivePoint.eq,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
  by_cases h1 : x1 = base_a <;> by_cases h2 : x2 = committed_product <;>
    simp [h1, h2]

/-- Mathematical value of an extracted optional party position. -/
@[expose] def optionUsizeVal : core.option.Option Std.Usize → Option Nat
  | core.option.Option.None => none
  | core.option.Option.Some v => some v.val

/-- First zero-based invalid position in an entry list. -/
@[expose] noncomputable def firstInvalidPositionFrom (com : primitives.vss.FeldmanCommitment)
    (offset : Nat) : List (Std.Usize × k256.arithmetic.scalar.Scalar) → Option Nat
  | [] => none
  | entry :: entries =>
    if openingShareIsValid com entry then
      firstInvalidPositionFrom com (offset + 1) entries
    else some offset

/-- Extend an already-found fault with the first fault in the remaining list. -/
@[expose] noncomputable def extendFirstInvalid (com : primitives.vss.FeldmanCommitment)
    (offset : Nat) (entries : List (Std.Usize × k256.arithmetic.scalar.Scalar))
    (current : core.option.Option Std.Usize) : Option Nat :=
  match current with
  | core.option.Option.Some v => some v.val
  | core.option.Option.None => firstInvalidPositionFrom com offset entries

/-- Loop invariant for the common fail-fast/robust re-share classifier. -/
def classifyLoopInvariant (com : primitives.vss.FeldmanCommitment) (ids : Slice Std.Usize)
    (targetParties : List Std.Usize) (targetScalars : List k256.arithmetic.scalar.Scalar)
    (targetVictims : List Std.Usize) (targetFirst : Option Nat)
    (state : (core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar)) × alloc.vec.Vec Std.Usize ×
      alloc.vec.Vec k256.arithmetic.scalar.Scalar × alloc.vec.Vec Std.Usize ×
      core.option.Option Std.Usize) : Prop :=
  let entries := (ids.val.drop state.1.count.val).zip state.1.iter.val
  state.1.count.val + state.1.iter.val.length ≤ ids.val.length ∧
  state.1.count.val + state.1.iter.val.length ≤ Usize.max ∧
  state.2.1.val.length + state.1.iter.val.length ≤ Usize.max ∧
  state.2.2.1.val.length + state.1.iter.val.length ≤ Usize.max ∧
  state.2.2.2.1.val.length + state.1.iter.val.length ≤ Usize.max ∧
  state.2.1.val ++ openingValidPartiesFrom com entries = targetParties ∧
  state.2.2.1.val ++ openingValidScalarsFrom com entries = targetScalars ∧
  state.2.2.2.1.val ++ openingBlamedPartiesFrom com entries = targetVictims ∧
  extendFirstInvalid com state.1.count.val entries state.2.2.2.2 = targetFirst

/-- The extracted scan returns exactly the valid parties, valid scalars, blamed
parties, and first invalid position in receiver order. -/
theorem classify_reshares_loop_spec
    (iter : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar))
    (com : primitives.vss.FeldmanCommitment) (ids : Slice Std.Usize)
    (validParties : alloc.vec.Vec Std.Usize)
    (validShares : alloc.vec.Vec k256.arithmetic.scalar.Scalar)
    (victims : alloc.vec.Vec Std.Usize) (firstInvalid : core.option.Option Std.Usize)
    (hids : iter.count.val + iter.iter.val.length ≤ ids.val.length)
    (hcount : iter.count.val + iter.iter.val.length ≤ Usize.max)
    (hp : validParties.val.length + iter.iter.val.length ≤ Usize.max)
    (hs : validShares.val.length + iter.iter.val.length ≤ Usize.max)
    (hb : victims.val.length + iter.iter.val.length ≤ Usize.max) :
    protocol.triples.classify_reshares_loop iter com ids validParties validShares victims
      firstInvalid ⦃ result =>
      result.1.val = validParties.val ++ openingValidPartiesFrom com
        ((ids.val.drop iter.count.val).zip iter.iter.val) ∧
      result.2.1.val = validShares.val ++ openingValidScalarsFrom com
        ((ids.val.drop iter.count.val).zip iter.iter.val) ∧
      result.2.2.1.val = victims.val ++ openingBlamedPartiesFrom com
        ((ids.val.drop iter.count.val).zip iter.iter.val) ∧
      optionUsizeVal result.2.2.2 = extendFirstInvalid com iter.count.val
        ((ids.val.drop iter.count.val).zip iter.iter.val) firstInvalid ⦄ := by
  unfold protocol.triples.classify_reshares_loop
  refine loop.spec_decr_nat (fun s => s.1.iter.val.length)
    (classifyLoopInvariant com ids
      (validParties.val ++ openingValidPartiesFrom com ((ids.val.drop iter.count.val).zip iter.iter.val))
      (validShares.val ++ openingValidScalarsFrom com ((ids.val.drop iter.count.val).zip iter.iter.val))
      (victims.val ++ openingBlamedPartiesFrom com ((ids.val.drop iter.count.val).zip iter.iter.val))
      (extendFirstInvalid com iter.count.val ((ids.val.drop iter.count.val).zip iter.iter.val) firstInvalid))
    (fun result =>
      result.1.val = validParties.val ++ openingValidPartiesFrom com
        ((ids.val.drop iter.count.val).zip iter.iter.val) ∧
      result.2.1.val = validShares.val ++ openingValidScalarsFrom com
        ((ids.val.drop iter.count.val).zip iter.iter.val) ∧
      result.2.2.1.val = victims.val ++ openingBlamedPartiesFrom com
        ((ids.val.drop iter.count.val).zip iter.iter.val) ∧
      optionUsizeVal result.2.2.2 = extendFirstInvalid com iter.count.val
        ((ids.val.drop iter.count.val).zip iter.iter.val) firstInvalid)
    (fun state => protocol.triples.classify_reshares_loop.body com ids state.1 state.2.1
      state.2.2.1 state.2.2.2.1 state.2.2.2.2)
    (iter, validParties, validShares, victims, firstInvalid) ?_
      ⟨hids, hcount, hp, hs, hb, rfl, rfl, rfl, rfl⟩
  intro state hstate
  rcases state with ⟨⟨remaining, count⟩, vp, vs, blamed, first⟩
  simp only [core.slice.iter.Iter, rust_primitives.sequence.Seq] at *
  simp only [classifyLoopInvariant] at hstate
  rcases hstate with ⟨hidsBound, hcountBound, hpBound, hsBound, hbBound,
    hpt, hst, hbt, hft⟩
  cases hlist : remaining.val with
  | nil =>
    have hlen : Slice.len remaining = 0#usize := by
      apply UScalar.eq_of_val_eq
      simp [hlist]
    have hbody : protocol.triples.classify_reshares_loop.body com ids
        { iter := remaining, count := count } vp vs blamed first =
        ok (done (vp, vs, blamed, first)) := by
      simp [protocol.triples.classify_reshares_loop.body,
        core.iter.adapters.enumerate.Enumerate.Insts.CoreIterTraitsIteratorIteratorPairUsizeClause0_Item.next,
        core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
        rust_primitives.sequence.seq_len, hlen]
    rw [hbody]
    cases first <;>
      simp_all [openingValidPartiesFrom, openingValidScalarsFrom, openingBlamedPartiesFrom,
        extendFirstInvalid, firstInvalidPositionFrom, optionUsizeVal]
  | cons share shares =>
    have hlen : Slice.len remaining ≠ 0#usize := by
      intro hzero
      have hv := congrArg UScalar.val hzero
      simp [hlist] at hv
    have hps : shares.length ≤ Usize.max := by
      have h := remaining.property
      simp [hlist] at h
      omega
    let tail : Slice k256.arithmetic.scalar.Scalar := Slice.from shares hps
    have hcountLt : count.val + 1 < 2 ^ UScalarTy.Usize.numBits := by
      simp [hlist] at hcountBound
      scalar_tac
    have haddSpec := Usize.add_bv_spec (x := count) (y := 1#usize) (by scalar_tac)
    obtain ⟨count1, hadd, hcount1⟩ :=
      Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen haddSpec)
    have hcount1val : count1.val = count.val + 1 := by simpa using hcount1.1
    cases hidrop : ids.val.drop count.val with
    | nil =>
      have hpos : 0 < (ids.val.drop count.val).length := by
        simp only [List.length_drop]
        simp [hlist] at hidsBound
        omega
      have hzero : (ids.val.drop count.val).length = 0 := by rw [hidrop]; rfl
      omega
    | cons party parties =>
      have hcountIds : count.val < ids.val.length := by
        have h := congrArg List.length hidrop
        simp [List.length_drop] at h
        omega
      have hdecomp : ids.val[count.val] :: ids.val.drop (count.val + 1) = party :: parties :=
        List.cons_getElem_drop_succ.trans hidrop
      injection hdecomp with hparty hparties
      have hindex : Slice.index_usize ids count = ok party := by
        simp [Slice.index_usize, hcountIds, hparty]
      by_cases hvalid : share = commitmentEval com party
      · have hverify : primitives.vss.FeldmanCommitment.verify_share com party share = ok true := by
          simp [verify_share_correct, hvalid]
        have hpLen : vp.val.length < Usize.max := by simp [hlist] at hpBound; omega
        have hsLen : vs.val.length < Usize.max := by simp [hlist] at hsBound; omega
        have hpExtended : (vp.val ++ [party]).length ≤ Usize.max := by
          simp [hlist] at hpBound
          simp only [List.length_append, List.length_cons, List.length_nil]
          omega
        have hsExtended : (vs.val ++ [share]).length ≤ Usize.max := by
          simp [hlist] at hsBound
          simp only [List.length_append, List.length_cons, List.length_nil]
          omega
        let vp1 : alloc.vec.Vec Std.Usize := Slice.from (vp.val ++ [party]) hpExtended
        let vs1 : alloc.vec.Vec k256.arithmetic.scalar.Scalar :=
          Slice.from (vs.val ++ [share]) hsExtended
        have hpushP : alloc.vec.Vec.push vp party = ok vp1 := by
          with_unfolding_all simp [alloc.vec.Vec.push, rust_primitives.sequence.seq_push,
            hpLen, vp1]
        have hpushS : alloc.vec.Vec.push vs share = ok vs1 := by
          with_unfolding_all simp [alloc.vec.Vec.push, rust_primitives.sequence.seq_push,
            hsLen, vs1]
        have hbody : protocol.triples.classify_reshares_loop.body com ids
            { iter := remaining, count := count } vp vs blamed first =
            ok (cont ({ iter := tail, count := count1 }, vp1, vs1, blamed, first)) := by
          with_unfolding_all simp [protocol.triples.classify_reshares_loop.body,
            core.iter.adapters.enumerate.Enumerate.Insts.CoreIterTraitsIteratorIteratorPairUsizeClause0_Item.next,
            core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
            rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
            hindex, hverify, hadd, hlist, tail, hpushP, hpushS,
            Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
        rw [hbody]
        simp only [WP.spec_ok, classifyLoopInvariant]
        rw [hcount1val, hparties]
        cases first <;>
          simp_all [openingValidPartiesFrom, openingValidScalarsFrom, openingBlamedPartiesFrom,
            openingShareIsValid, extendFirstInvalid, firstInvalidPositionFrom, tail, vp1, vs1,
            List.append_assoc, List.length_append, List.length_cons, List.length_nil] <;> omega
      · have hvalid' : share ≠ commitmentEval com party := hvalid
        have hverify : primitives.vss.FeldmanCommitment.verify_share com party share = ok false := by
          simp [verify_share_correct, hvalid']
        have hbLen : blamed.val.length < Usize.max := by simp [hlist] at hbBound; omega
        have hbExtended : (blamed.val ++ [party]).length ≤ Usize.max := by
          simp [hlist] at hbBound
          simp only [List.length_append, List.length_cons, List.length_nil]
          omega
        let blamed1 : alloc.vec.Vec Std.Usize := Slice.from (blamed.val ++ [party]) hbExtended
        have hpushB : alloc.vec.Vec.push blamed party = ok blamed1 := by
          with_unfolding_all simp [alloc.vec.Vec.push, rust_primitives.sequence.seq_push,
            hbLen, blamed1]
        cases first with
        | none =>
          have hbody : protocol.triples.classify_reshares_loop.body com ids
              { iter := remaining, count := count } vp vs blamed core.option.Option.None =
              ok (cont ({ iter := tail, count := count1 }, vp, vs, blamed1,
                core.option.Option.Some count)) := by
            with_unfolding_all simp [protocol.triples.classify_reshares_loop.body,
              core.iter.adapters.enumerate.Enumerate.Insts.CoreIterTraitsIteratorIteratorPairUsizeClause0_Item.next,
              core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
              rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
              hindex, hverify, hadd, hlist, tail, hpushB, core.option.Option.is_none, core.option.Option.is_some,
              Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
          rw [hbody]
          simp only [WP.spec_ok, classifyLoopInvariant]
          rw [hcount1val, hparties]
          simp_all [openingValidPartiesFrom, openingValidScalarsFrom, openingBlamedPartiesFrom,
            openingShareIsValid, extendFirstInvalid, firstInvalidPositionFrom, tail, blamed1,
            List.append_assoc, List.length_append, List.length_cons, List.length_nil] ; omega
        | some previous =>
          have hbody : protocol.triples.classify_reshares_loop.body com ids
              { iter := remaining, count := count } vp vs blamed (core.option.Option.Some previous) =
              ok (cont ({ iter := tail, count := count1 }, vp, vs, blamed1,
                core.option.Option.Some previous)) := by
            with_unfolding_all simp [protocol.triples.classify_reshares_loop.body,
              core.iter.adapters.enumerate.Enumerate.Insts.CoreIterTraitsIteratorIteratorPairUsizeClause0_Item.next,
              core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
              rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
              hindex, hverify, hadd, hlist, tail, hpushB, core.option.Option.is_none, core.option.Option.is_some,
              Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
          rw [hbody]
          simp only [WP.spec_ok, classifyLoopInvariant]
          rw [hcount1val, hparties]
          simp_all [openingValidPartiesFrom, openingValidScalarsFrom, openingBlamedPartiesFrom,
            openingShareIsValid, extendFirstInvalid, tail, blamed1,
            List.append_assoc, List.length_append, List.length_cons, List.length_nil] ; omega

/-- Top-level refinement of the common re-share classifier. -/
theorem classify_reshares_correct (com : primitives.vss.FeldmanCommitment)
    (ids : Slice Std.Usize) (shares : Slice k256.arithmetic.scalar.Scalar)
    (hlen : shares.val.length ≤ ids.val.length) :
    ∃ (vp : alloc.vec.Vec Std.Usize) (vs : alloc.vec.Vec k256.arithmetic.scalar.Scalar)
      (victims : alloc.vec.Vec Std.Usize) (first : core.option.Option Std.Usize),
      protocol.triples.classify_reshares com ids shares = ok (vp, vs, victims, first) ∧
      vp.val = openingValidPartiesFrom com (ids.val.zip shares.val) ∧
      vs.val = openingValidScalarsFrom com (ids.val.zip shares.val) ∧
      victims.val = openingBlamedPartiesFrom com (ids.val.zip shares.val) ∧
      optionUsizeVal first = firstInvalidPositionFrom com 0 (ids.val.zip shares.val) := by
  let initIter : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar) := { iter := shares, count := 0#usize }
  have hspec := classify_reshares_loop_spec initIter com ids (Slice.new Std.Usize)
    (Slice.new k256.arithmetic.scalar.Scalar) (Slice.new Std.Usize) core.option.Option.None
    (by simpa [initIter] using hlen) (by simp [initIter]) (by simp) (by simp) (by simp)
  obtain ⟨result, hloop, hresult⟩ :=
    Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen hspec)
  rcases result with ⟨vp, vs, victims, first⟩
  rcases hresult with ⟨hp, hs, hb, hf⟩
  refine ⟨vp, vs, victims, first, ?_, ?_, ?_, ?_, ?_⟩
  · with_unfolding_all simp [protocol.triples.classify_reshares, initIter,
      alloc.vec.Vec.new, rust_primitives.sequence.seq_empty,
      core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice,
      core.iter.traits.iterator.Iterator.enumerate.default,
      core.iter.adapters.enumerate.Enumerate.new, hloop,
      Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
  · simpa [initIter, extendFirstInvalid, firstInvalidPositionFrom, optionUsizeVal] using hp
  · simpa [initIter, extendFirstInvalid, firstInvalidPositionFrom, optionUsizeVal] using hs
  · simpa [initIter, extendFirstInvalid, firstInvalidPositionFrom, optionUsizeVal] using hb
  · simpa [initIter, extendFirstInvalid, firstInvalidPositionFrom, optionUsizeVal] using hf

#print axioms classify_reshares_loop_spec
#print axioms classify_reshares_correct
#print axioms product_proof_valid_eq
#print axioms batch_product_proof_valid_of_aggregate_false
#print axioms batch_product_proof_valid_of_aggregate_true

end ohm_ecdsa
