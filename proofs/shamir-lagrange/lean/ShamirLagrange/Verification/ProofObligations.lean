module

public import ShamirLagrange.Extraction
public import Mathlib.Algebra.BigOperators.Ring.List
public import Mathlib.Data.List.GetD
public import Mathlib.Data.List.Nodup

public section

/-!
# Correctness of extracted `lagrange_coeffs_at`

The external primitive model identifies k256 scalars with the secp256k1 scalar
field. The theorems below relate the two extracted Rust loops to explicit
finite products. Party positions, rather than party identifiers, are the loop
indices; distinct identifiers make every non-skipped denominator factor
nonzero.
-/

namespace ohm_ecdsa

open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error

set_option allowUnsafeReducibility true in
attribute [local reducible] core.slice.iter.Iter rust_primitives.sequence.Seq Aeneas.Std.RustM Aeneas.Std.RustM.vis

/-- Mathematical conversion of a machine-sized party identifier to a scalar. -/
@[expose] def partyScalar (p : Std.Usize) : k256.arithmetic.scalar.Scalar :=
  (p.val : k256.arithmetic.scalar.Scalar)

/-- Numerator product over positions `k, k+1, ...`, skipping position `i`. -/
@[expose] def numeratorFrom (i k : Nat) (x : k256.arithmetic.scalar.Scalar) :
    List Std.Usize → k256.arithmetic.scalar.Scalar
  | [] => 1
  | p :: ps => (if k = i then 1 else x - partyScalar p) * numeratorFrom i (k + 1) x ps

/-- Denominator product over positions `k, k+1, ...`, skipping position `i`. -/
@[expose] def denominatorFrom (i k : Nat) (xi : k256.arithmetic.scalar.Scalar) :
    List Std.Usize → k256.arithmetic.scalar.Scalar
  | [] => 1
  | p :: ps => (if k = i then 1 else xi - partyScalar p) * denominatorFrom i (k + 1) xi ps

/-- The party identifier at a position, with an irrelevant out-of-range default. -/
@[expose] def partyAt (parties : List Std.Usize) (i : Nat) : Std.Usize :=
  parties.getD i 0#usize

/-- The explicit nested-product coefficient implemented by the Rust loops. -/
@[expose] def lagrangeCoefficient (parties : List Std.Usize) (i : Nat)
    (x : k256.arithmetic.scalar.Scalar) : k256.arithmetic.scalar.Scalar :=
  numeratorFrom i 0 x parties * (denominatorFrom i 0 (partyScalar (partyAt parties i)) parties)⁻¹

/-- Output coefficients from absolute outer position `k`, retaining the full
party list for every inner product. -/
@[expose] def coefficientsFrom (x : k256.arithmetic.scalar.Scalar)
    (parties : List Std.Usize) (k : Nat) : List Std.Usize → List k256.arithmetic.scalar.Scalar
  | [] => []
  | p :: ps =>
      (numeratorFrom k 0 x parties *
        (denominatorFrom k 0 (partyScalar p) parties)⁻¹) ::
      coefficientsFrom x parties (k + 1) ps

/-- All coefficients in their original order. -/
@[expose] def coefficientVector (x : k256.arithmetic.scalar.Scalar) (parties : List Std.Usize) :
    List k256.arithmetic.scalar.Scalar :=
  coefficientsFrom x parties 0 parties

/-- Zero-extending a `Usize` party identifier to `u64` preserves its value. -/
theorem usize_to_u64_val (p : Std.Usize) : (UScalar.cast .U64 p).val = p.val := by
  apply UScalar.cast_val_mod_pow_greater_numBits_eq
  simp only [UScalarTy.numBits]
  cases System.Platform.numBits_eq <;> simp_all

/-- `Usize` values embed injectively in the much larger secp256k1 scalar field. -/
theorem partyScalar_injective : Function.Injective partyScalar := by
  intro a b hab
  apply UScalar.eq_of_val_eq
  have ha : a.val < k256.arithmetic.scalar.modulus := by
    have h := a.hSize
    simp only [UScalar.size, UScalarTy.Usize_numBits_eq] at h
    cases System.Platform.numBits_eq <;> rename_i hbits <;> rw [hbits] at h <;>
      norm_num [k256.arithmetic.scalar.modulus] at h ⊢ <;> omega
  have hb : b.val < k256.arithmetic.scalar.modulus := by
    have h := b.hSize
    simp only [UScalar.size, UScalarTy.Usize_numBits_eq] at h
    cases System.Platform.numBits_eq <;> rename_i hbits <;> rw [hbits] at h <;>
      norm_num [k256.arithmetic.scalar.modulus] at h ⊢ <;> omega
  have hval := congrArg ZMod.val hab
  simpa [partyScalar, ZMod.val_natCast, Nat.mod_eq_of_lt ha, Nat.mod_eq_of_lt hb] using hval

/-- A product denominator is nonzero when every non-skipped party differs from
the selected party. -/
theorem denominatorFrom_ne_zero (i k : Nat) (xi : k256.arithmetic.scalar.Scalar)
    (parties : List Std.Usize)
    (h : ∀ (n : Nat) (hn : n < parties.length), k + n ≠ i →
      xi ≠ partyScalar parties[n]) :
    denominatorFrom i k xi parties ≠ 0 := by
  induction parties generalizing k with
  | nil => simp [denominatorFrom]
  | cons p ps ih =>
    simp only [denominatorFrom]
    apply mul_ne_zero
    · by_cases hki : k = i
      · simp [hki]
      · simp only [hki, ↓reduceIte]
        apply sub_ne_zero.mpr
        apply h 0 (by simp)
        simpa using hki
    · apply ih (k + 1)
      intro n hn hne
      apply h (n + 1) (by simp; omega)
      simpa [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using hne

/-- Distinct party identifiers and an in-range selected position guarantee a
nonzero denominator. -/
theorem denominator_ne_zero_of_nodup (parties : List Std.Usize) (i : Nat)
    (hi : i < parties.length) (huniq : parties.Nodup) :
    denominatorFrom i 0 (partyScalar (partyAt parties i)) parties ≠ 0 := by
  apply denominatorFrom_ne_zero
  intro n hn hne
  simp only [partyAt, List.getD_eq_getElem _ _ hi]
  intro heq
  have hp : parties[i] = parties[n] := partyScalar_injective heq
  have hin : i = n := huniq.getElem_inj_iff.mp hp
  exact hne (by omega)

/-- Invariant for the extracted inner loop: current accumulators times the
remaining products equal the original target products. -/
def innerLoopInvariant (i : Nat) (x xi targetNum targetDen : k256.arithmetic.scalar.Scalar)
    (state : (core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter Std.Usize)) ×
      k256.arithmetic.scalar.Scalar × k256.arithmetic.scalar.Scalar) : Prop :=
  state.1.count.val + state.1.iter.val.length ≤ Usize.max ∧
  state.2.1 * numeratorFrom i state.1.count.val x state.1.iter.val = targetNum ∧
  state.2.2 * denominatorFrom i state.1.count.val xi state.1.iter.val = targetDen

/-- The extracted inner Rust loop multiplies its accumulators by exactly the
remaining numerator and denominator products. -/
theorem inner_loop_spec
    (iter : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter Std.Usize))
    (x : k256.arithmetic.scalar.Scalar) (i : Std.Usize)
    (xi num den : k256.arithmetic.scalar.Scalar)
    (hbound : iter.count.val + iter.iter.val.length ≤ Usize.max) :
    primitives.shamir.lagrange_coeffs_at_loop0_loop0 iter x i xi num den ⦃ r =>
      r.1 = num * numeratorFrom i.val iter.count.val x iter.iter.val ∧
      r.2 = den * denominatorFrom i.val iter.count.val xi iter.iter.val ⦄ := by
  unfold primitives.shamir.lagrange_coeffs_at_loop0_loop0
  refine loop.spec_decr_nat (fun s => s.1.iter.val.length)
    (innerLoopInvariant i.val x xi
      (num * numeratorFrom i.val iter.count.val x iter.iter.val)
      (den * denominatorFrom i.val iter.count.val xi iter.iter.val))
    (fun r => r.1 = num * numeratorFrom i.val iter.count.val x iter.iter.val ∧
      r.2 = den * denominatorFrom i.val iter.count.val xi iter.iter.val)
    (fun state =>
      primitives.shamir.lagrange_coeffs_at_loop0_loop0.body x i xi state.1 state.2.1 state.2.2)
    (iter, num, den) ?_ ?_
  · intro state hstate
    rcases state with ⟨⟨remaining, count⟩, n, d⟩
    simp only [core.slice.iter.Iter, rust_primitives.sequence.Seq] at *
    cases hlist : remaining.val with
    | nil =>
      have hlen : Slice.len remaining = 0#usize := by
        apply UScalar.eq_of_val_eq
        simp [hlist]
      simp [innerLoopInvariant, numeratorFrom, denominatorFrom, hlist] at hstate
      simp [primitives.shamir.lagrange_coeffs_at_loop0_loop0.body,
        core.iter.adapters.enumerate.Enumerate.Insts.CoreIterTraitsIteratorIteratorPairUsizeClause0_Item.next,
        core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
        rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove, hlen]
      exact ⟨hstate.2.1, hstate.2.2⟩
    | cons p ps =>
      have hlen : Slice.len remaining ≠ 0#usize := by
        intro hzero
        have hv := congrArg UScalar.val hzero
        simp [hlist] at hv
      have hcount : count.val + 1 < 2 ^ UScalarTy.Usize.numBits := by
        simp [innerLoopInvariant, hlist] at hstate
        scalar_tac
      have haddSpec := Usize.add_bv_spec (x := count) (y := 1#usize) (by scalar_tac)
      obtain ⟨count1, hadd, hcount1⟩ :=
        Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen haddSpec)
      have hps : ps.length ≤ Usize.max := by
        have h := remaining.property
        simp [hlist] at h
        omega
      let tail : Slice Std.Usize := Slice.from ps hps
      have hcount1val : count1.val = count.val + 1 := by simpa using hcount1.1
      by_cases hki : count = i
      · have hkiVal : count.val = i.val := congrArg UScalar.val hki
        have haddI : i + 1#usize = ok count1 := by simpa [hki] using hadd
        have hbody :
            primitives.shamir.lagrange_coeffs_at_loop0_loop0.body x i xi
              { iter := remaining, count := count } n d =
            ok (cont ({ iter := tail, count := count1 }, n, d)) := by
          with_unfolding_all simp [primitives.shamir.lagrange_coeffs_at_loop0_loop0.body,
            core.iter.adapters.enumerate.Enumerate.Insts.CoreIterTraitsIteratorIteratorPairUsizeClause0_Item.next,
            core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
            rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
            haddI, hlen, hlist, hki, tail, Aeneas.Std.bind, RustM.ok,
            Aeneas.Data.Coinductive.itree_ret_bind]
        rw [hbody]
        simp only [WP.spec_ok]
        simp_all [innerLoopInvariant, numeratorFrom, denominatorFrom, tail] ; omega
      · have hkiVal : count.val ≠ i.val := fun h => hki (UScalar.eq_of_val_eq h)
        have hbody :
            primitives.shamir.lagrange_coeffs_at_loop0_loop0.body x i xi
              { iter := remaining, count := count } n d =
            ok (cont ({ iter := tail, count := count1 },
              n * (x - partyScalar p), d * (xi - partyScalar p))) := by
          with_unfolding_all simp [primitives.shamir.lagrange_coeffs_at_loop0_loop0.body,
            core.iter.adapters.enumerate.Enumerate.Insts.CoreIterTraitsIteratorIteratorPairUsizeClause0_Item.next,
            core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
            rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
            k256.arithmetic.scalar.Scalar.Insts.CoreConvertFromU64.from,
            k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithSubScalarScalar.sub,
            k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulAssignScalar.mul_assign,
            hadd, hlen, hlist, hki, tail,
            Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
          with_unfolding_all simp [Aeneas.Std.lift, RustM.ok, partyScalar,
            Aeneas.Data.Coinductive.itree_ret_bind]
        rw [hbody]
        simp only [WP.spec_ok]
        simp_all [innerLoopInvariant, numeratorFrom, denominatorFrom, tail, mul_assoc] ; omega
  · exact ⟨hbound, rfl, rfl⟩

/-- Length of the recursive coefficient-output specification. -/
theorem coefficientsFrom_length (x : k256.arithmetic.scalar.Scalar)
    (parties remaining : List Std.Usize) (k : Nat) :
    (coefficientsFrom x parties k remaining).length = remaining.length := by
  induction remaining generalizing k with
  | nil => rfl
  | cons p ps ih => simp [coefficientsFrom, ih]

/-- Invariant for the outer loop: the iterator is the indicated suffix of the
full party list, and already-produced outputs plus remaining coefficients equal
the original target. -/
def outerLoopInvariant (x : k256.arithmetic.scalar.Scalar) (parties : Slice Std.Usize)
    (target : List k256.arithmetic.scalar.Scalar)
    (state : (core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter Std.Usize)) ×
      alloc.vec.Vec k256.arithmetic.scalar.Scalar) : Prop :=
  state.1.count.val ≤ parties.val.length ∧
  state.1.iter.val = parties.val.drop state.1.count.val ∧
  state.2.val.length = state.1.count.val ∧
  state.2.val ++ coefficientsFrom x parties.val state.1.count.val state.1.iter.val = target

/-- The extracted outer loop produces exactly the recursive coefficient vector,
provided all full-list denominators are nonzero. -/
theorem outer_loop_spec
    (iter : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter Std.Usize))
    (x : k256.arithmetic.scalar.Scalar) (parties : Slice Std.Usize)
    (out : alloc.vec.Vec k256.arithmetic.scalar.Scalar) (huniq : parties.val.Nodup)
    (hinit : outerLoopInvariant x parties (coefficientVector x parties.val) (iter, out)) :
    primitives.shamir.lagrange_coeffs_at_loop0 iter x parties out ⦃ result =>
      result.val = coefficientVector x parties.val ⦄ := by
  unfold primitives.shamir.lagrange_coeffs_at_loop0
  refine loop.spec_decr_nat (fun s => s.1.iter.val.length)
    (outerLoopInvariant x parties (coefficientVector x parties.val))
    (fun result => result.val = coefficientVector x parties.val)
    (fun state => primitives.shamir.lagrange_coeffs_at_loop0.body x parties state.1 state.2)
    (iter, out) ?_ hinit
  intro state hstate
  rcases state with ⟨⟨remaining, count⟩, outputs⟩
  cases hlist : remaining.val with
  | nil =>
    have hlen : Slice.len remaining = 0#usize := by
      apply UScalar.eq_of_val_eq
      simp [hlist]
    have hbody : primitives.shamir.lagrange_coeffs_at_loop0.body x parties
        { iter := remaining, count := count } outputs = ok (done outputs) := by
      simp [primitives.shamir.lagrange_coeffs_at_loop0.body,
        core.iter.adapters.enumerate.Enumerate.Insts.CoreIterTraitsIteratorIteratorPairUsizeClause0_Item.next,
        core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
        rust_primitives.sequence.seq_len, hlen]
    rw [hbody]
    simp_all [outerLoopInvariant, coefficientsFrom]
  | cons p ps =>
    have hdropCons : parties.val.drop count.val = p :: ps :=
      hstate.2.1.symm.trans hlist
    have hlen : count.val < parties.val.length := by
      have hlength := congrArg List.length hdropCons
      simp [List.length_drop] at hlength
      omega
    have hp : partyAt parties.val count.val = p := by
      have hhead := congrArg (fun l => l.head?) hdropCons
      simp only [List.head?_cons] at hhead
      rw [partyAt, List.getD_eq_getElem _ _ hlen]
      have hget : (parties.val.drop count.val)[0]'(by simp [hdropCons]) = p := by
        simp [hdropCons]
      simpa using hget
    have hden : denominatorFrom count.val 0 (partyScalar p) parties.val ≠ 0 := by
      rw [← hp]
      exact denominator_ne_zero_of_nodup parties.val count.val hlen huniq
    have hcount : count.val + 1 < 2 ^ UScalarTy.Usize.numBits := by
      have h := parties.property
      scalar_tac
    have haddSpec := Usize.add_bv_spec (x := count) (y := 1#usize) (by scalar_tac)
    obtain ⟨count1, hadd, hcount1⟩ :=
      Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen haddSpec)
    have hcount1val : count1.val = count.val + 1 := by simpa using hcount1.1
    have hps : ps.length ≤ Usize.max := by
      have h := remaining.property
      simp [hlist] at h
      omega
    let tail : Slice Std.Usize := Slice.from ps hps
    let innerIter : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter Std.Usize) :=
      { iter := parties, count := 0#usize }
    have hinnerSpec := inner_loop_spec innerIter x count (partyScalar p) 1 1 (by
      simp [innerIter])
    obtain ⟨pair, hinner, hpair⟩ :=
      Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen hinnerSpec)
    rcases pair with ⟨num, den⟩
    rcases hpair with ⟨hnum, hden'⟩
    simp only [one_mul] at hnum hden'
    subst num
    subst den
    let coefficient : k256.arithmetic.scalar.Scalar :=
      numeratorFrom count.val 0 x parties.val *
        (denominatorFrom count.val 0 (partyScalar p) parties.val)⁻¹
    have houtBound : outputs.val.length < Usize.max := by
      have h := parties.property
      have ho : outputs.val.length = count.val := hstate.2.2.1
      omega
    have hextended : (outputs.val ++ [coefficient]).length ≤ Usize.max := by
      simp only [List.length_append, List.length_cons, List.length_nil]
      omega
    let outputs1 : alloc.vec.Vec k256.arithmetic.scalar.Scalar :=
      Slice.from (outputs.val ++ [coefficient]) hextended
    have hpush : alloc.vec.Vec.push outputs coefficient = ok outputs1 := by
      with_unfolding_all simp [alloc.vec.Vec.push, rust_primitives.sequence.seq_push,
        houtBound, outputs1]
    have houtputs1 : outputs1.val = outputs.val ++ [coefficient] := by
      simp [outputs1]
    have hdropTail : parties.val.drop (count.val + 1) = ps := by
      calc
        parties.val.drop (count.val + 1) = (parties.val.drop count.val).drop 1 := by
          rw [List.drop_drop]
        _ = ps := by simp [hdropCons]
    have hinner' : primitives.shamir.lagrange_coeffs_at_loop0_loop0
        { iter := parties, count := 0#usize } x count (partyScalar p) 1 1 =
        ok (numeratorFrom count.val 0 x parties.val,
          denominatorFrom count.val 0 (partyScalar p) parties.val) := by
      simpa [innerIter] using hinner
    have hbody : primitives.shamir.lagrange_coeffs_at_loop0.body x parties
        { iter := remaining, count := count } outputs =
        ok (cont ({ iter := tail, count := count1 }, outputs1)) := by
      have hfrom : k256.arithmetic.scalar.Scalar.Insts.CoreConvertFromU64.from
          (UScalar.cast .U64 p) = ok (partyScalar p) := by
        simp [k256.arithmetic.scalar.Scalar.Insts.CoreConvertFromU64.from,
          partyScalar]
      with_unfolding_all simp [primitives.shamir.lagrange_coeffs_at_loop0.body,
        core.iter.adapters.enumerate.Enumerate.Insts.CoreIterTraitsIteratorIteratorPairUsizeClause0_Item.next,
        core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
        rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
        core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice,
        core.iter.traits.iterator.Iterator.enumerate.default,
        core.iter.adapters.enumerate.Enumerate.new,
        k256.arithmetic.scalar.Scalar.ONE, k256.arithmetic.scalar.Scalar.invert,
        subtle.core.option.Option.Insts.CoreConvertFromCtOption.from,
        core.option.Option.expect,
        k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulScalarScalar.mul,
        hadd, hlist, tail, Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
      with_unfolding_all simp [Aeneas.Std.lift, RustM.ok, hfrom, hinner', hden, hpush,
        coefficient, Aeneas.Data.Coinductive.itree_ret_bind]
    rw [hbody]
    simp only [WP.spec_ok]
    simp_all [outerLoopInvariant, coefficientsFrom, coefficientVector, tail,
      coefficient, List.append_assoc]

/-- The formula accumulated for one outer party is exactly the named explicit
Lagrange coefficient when `p` is that party's identifier. -/
theorem coefficient_eq_lagrangeCoefficient (parties : List Std.Usize) (i : Nat)
    (p : Std.Usize) (x : k256.arithmetic.scalar.Scalar) (hp : partyAt parties i = p) :
    numeratorFrom i 0 x parties * (denominatorFrom i 0 (partyScalar p) parties)⁻¹ =
      lagrangeCoefficient parties i x := by
  simp [lagrangeCoefficient, hp]

/-- Length bound for the specified output vector. -/
theorem coefficientVector_length (x : k256.arithmetic.scalar.Scalar) (parties : List Std.Usize) :
    (coefficientVector x parties).length = parties.length := by
  exact coefficientsFrom_length x parties parties 0

/-- Top-level refinement of the extracted Rust function. For distinct party
identifiers it terminates and returns exactly the specified coefficient vector. -/
theorem lagrange_coeffs_at_correct (x : k256.arithmetic.scalar.Scalar)
    (parties : Slice Std.Usize) (huniq : parties.val.Nodup) :
    primitives.shamir.lagrange_coeffs_at x parties =
      ok (Slice.from (coefficientVector x parties.val)
        (by rw [coefficientVector_length]; exact parties.property)) := by
  let initIter : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter Std.Usize) :=
    { iter := parties, count := 0#usize }
  let initOut : alloc.vec.Vec k256.arithmetic.scalar.Scalar :=
    Slice.new k256.arithmetic.scalar.Scalar
  have hinit : outerLoopInvariant x parties (coefficientVector x parties.val)
      (initIter, initOut) := by
    simp [outerLoopInvariant, initIter, initOut, coefficientVector]
  have hspec := outer_loop_spec initIter x parties initOut huniq hinit
  obtain ⟨result, hloop, hresult⟩ :=
    Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen hspec)
  have htop : primitives.shamir.lagrange_coeffs_at x parties = ok result := by
    with_unfolding_all simp [primitives.shamir.lagrange_coeffs_at,
      core.slice.Slice.len, rust_primitives.slice.slice_length,
      alloc.vec.Vec.with_capacity, alloc.vec.Vec.new, rust_primitives.sequence.seq_empty,
      core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice,
      core.iter.traits.iterator.Iterator.enumerate.default,
      core.iter.adapters.enumerate.Enumerate.new, hloop, initIter, initOut,
      Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
  rw [htop]
  congr 1
  apply Slice.ext
  simpa using hresult

/-- Failure path: if an inner product has zero denominator, the extracted outer
body fails with Rust's panic error rather than returning a coefficient. -/
theorem outer_body_zero_denominator_panics
    (x : k256.arithmetic.scalar.Scalar) (parties remaining : Slice Std.Usize)
    (count : Std.Usize) (outputs : alloc.vec.Vec k256.arithmetic.scalar.Scalar)
    (p : Std.Usize) (ps : List Std.Usize) (num : k256.arithmetic.scalar.Scalar)
    (hlist : remaining.val = p :: ps)
    (hcount : count.val + 1 < 2 ^ UScalarTy.Usize.numBits)
    (hinner : primitives.shamir.lagrange_coeffs_at_loop0_loop0
      { iter := parties, count := 0#usize } x count (partyScalar p) 1 1 = ok (num, 0)) :
    primitives.shamir.lagrange_coeffs_at_loop0.body x parties
      { iter := remaining, count := count } outputs = fail Error.panic := by
  have haddSpec := Usize.add_bv_spec (x := count) (y := 1#usize) (by scalar_tac)
  obtain ⟨count1, hadd, _⟩ :=
    Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen haddSpec)
  have hfrom : k256.arithmetic.scalar.Scalar.Insts.CoreConvertFromU64.from
      (UScalar.cast .U64 p) = ok (partyScalar p) := by
    simp [k256.arithmetic.scalar.Scalar.Insts.CoreConvertFromU64.from,
      partyScalar]
  with_unfolding_all simp [primitives.shamir.lagrange_coeffs_at_loop0.body,
    core.iter.adapters.enumerate.Enumerate.Insts.CoreIterTraitsIteratorIteratorPairUsizeClause0_Item.next,
    core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
    rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
    core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice,
    core.iter.traits.iterator.Iterator.enumerate.default,
    core.iter.adapters.enumerate.Enumerate.new,
    k256.arithmetic.scalar.Scalar.ONE, k256.arithmetic.scalar.Scalar.invert,
    subtle.core.option.Option.Insts.CoreConvertFromCtOption.from,
    core.option.Option.expect, hadd, hlist,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
  with_unfolding_all simp [Aeneas.Std.lift, RustM.ok, hfrom, hinner,
    core.panicking.internal.panic, RustM.fail, Aeneas.Data.Coinductive.itree_ret_bind]
  congr 1
  funext o
  exact o.elim

/-- A finite sequence of decreasing continuation steps followed by a panic
propagates that panic through an extracted Aeneas loop. -/
theorem loop_panics_of_decreasing
    {α β : Type _} (measure : α → Nat) (inv : α → Prop)
    (body : α → RustM (ControlFlow α β)) (state : α)
    (hbody : ∀ s, inv s →
      body s = fail Error.panic ∨
      ∃ s', body s = ok (cont s') ∧ inv s' ∧ measure s' < measure s)
    (hinv : inv state) :
    loop body state = fail Error.panic := by
  induction hmeasure : measure state using Nat.strong_induction_on generalizing state with
  | h n ih =>
    unfold loop
    rcases hbody state hinv with hfail | ⟨next, hnext, hnextinv, hdecr⟩
    · rw [hfail]
      simp [Aeneas.Std.bind, RustM.fail]
      congr 1
      funext o
      exact o.elim
    · rw [hnext]
      simp only [Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
      exact ih (measure next) (by omega) next hnextinv rfl

/-- Position `i` holds a party identifier that also occurs at another position. -/
def repeatedPartyAt (parties : List Std.Usize) (i : Nat) : Prop :=
  ∃ j : Nat, ∃ (_ : j < parties.length), ∃ (_ : i < parties.length),
    i ≠ j ∧ parties[i] = parties[j]

/-- A repeated party at a non-skipped position makes the denominator product
zero, even if earlier factors in that product are nonzero. -/
theorem denominatorFrom_eq_zero_of_repeated
    (i k n : Nat) (xi : k256.arithmetic.scalar.Scalar)
    (parties : List Std.Usize) (hn : n < parties.length)
    (hne : k + n ≠ i) (heq : xi = partyScalar parties[n]) :
    denominatorFrom i k xi parties = 0 := by
  induction parties generalizing k n with
  | nil => simp at hn
  | cons p ps ih =>
    cases n with
    | zero =>
      have hki : k ≠ i := by simpa using hne
      simp [denominatorFrom, hki, heq]
    | succ n =>
      have hn' : n < ps.length := by simpa using hn
      have hne' : k + 1 + n ≠ i := by
        intro heq'
        apply hne
        omega
      have heq' : xi = partyScalar ps[n] := by simpa using heq
      simp [denominatorFrom, ih (k + 1) n hn' hne' heq']

/-- The full denominator for a repeated selected party is zero. -/
theorem denominator_eq_zero_of_repeatedPartyAt
    (parties : List Std.Usize) (i : Nat) (p : Std.Usize)
    (hp : partyAt parties i = p) (hrep : repeatedPartyAt parties i) :
    denominatorFrom i 0 (partyScalar p) parties = 0 := by
  rcases hrep with ⟨j, hj, hi, hij, heq⟩
  apply denominatorFrom_eq_zero_of_repeated i 0 j (partyScalar p) parties hj (by omega)
  have hpi : parties[i] = p := by
    unfold partyAt at hp
    rw [List.getD_eq_getElem _ _ hi] at hp
    exact hp
  rw [hpi] at heq
  exact congrArg partyScalar heq

/-- State needed to advance the extracted outer loop to a repeated party. No
uniqueness assumption is made about the prefix that has already been visited. -/
def outerPanicInvariant (parties : List Std.Usize)
    (state : (core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter Std.Usize)) ×
      alloc.vec.Vec k256.arithmetic.scalar.Scalar) : Prop :=
  state.1.count.val ≤ parties.length ∧
  state.1.iter.val = parties.drop state.1.count.val ∧
  state.2.val.length = state.1.count.val ∧
  ∃ i, state.1.count.val ≤ i ∧ repeatedPartyAt parties i

/-- The extracted outer loop panics whenever a repeated party occurs at the
current position or later. Earlier distinct parties are processed normally. -/
theorem outer_loop_panics_of_repeated
    (iter : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter Std.Usize))
    (x : k256.arithmetic.scalar.Scalar) (parties : Slice Std.Usize)
    (out : alloc.vec.Vec k256.arithmetic.scalar.Scalar)
    (hstate : outerPanicInvariant parties.val (iter, out)) :
    primitives.shamir.lagrange_coeffs_at_loop0 iter x parties out = fail Error.panic := by
  unfold primitives.shamir.lagrange_coeffs_at_loop0
  refine loop_panics_of_decreasing (fun s => s.1.iter.val.length)
    (outerPanicInvariant parties.val)
    (fun state => primitives.shamir.lagrange_coeffs_at_loop0.body x parties state.1 state.2)
    (iter, out) ?_ hstate
  intro state hstate
  rcases state with ⟨⟨remaining, count⟩, outputs⟩
  simp only [outerPanicInvariant] at hstate
  rcases hstate with ⟨hcountle, hiter, houtlen, bad, hbadge, hbad⟩
  cases hlist : remaining.val with
  | nil =>
    have hdropNil : parties.val.drop count.val = [] := hiter.symm.trans hlist
    have hcountlen : count.val = parties.val.length := by
      have hlength := congrArg List.length hdropNil
      simp [List.length_drop] at hlength
      omega
    rcases hbad with ⟨j, hj, hi, hij, heq⟩
    omega
  | cons p ps =>
    have hdropCons : parties.val.drop count.val = p :: ps := hiter.symm.trans hlist
    have hlen : count.val < parties.val.length := by
      have hlength := congrArg List.length hdropCons
      simp [List.length_drop] at hlength
      omega
    have hp : partyAt parties.val count.val = p := by
      have hhead := congrArg (fun l => l.head?) hdropCons
      simp only [List.head?_cons] at hhead
      rw [partyAt, List.getD_eq_getElem _ _ hlen]
      have hget : (parties.val.drop count.val)[0]'(by simp [hdropCons]) = p := by
        simp [hdropCons]
      simpa using hget
    have hcount : count.val + 1 < 2 ^ UScalarTy.Usize.numBits := by
      have h := parties.property
      scalar_tac
    by_cases hcurrent : repeatedPartyAt parties.val count.val
    · have hden0 : denominatorFrom count.val 0 (partyScalar p) parties.val = 0 :=
        denominator_eq_zero_of_repeatedPartyAt parties.val count.val p hp hcurrent
      have hinnerSpec := inner_loop_spec
        ({ iter := parties, count := 0#usize } :
          core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter Std.Usize))
        x count (partyScalar p) 1 1 (by simp)
      obtain ⟨pair, hinner, hpair⟩ :=
        Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen hinnerSpec)
      rcases pair with ⟨num, den⟩
      rcases hpair with ⟨hnum, hden⟩
      simp only [one_mul] at hnum hden
      have hden' : den = 0 := hden.trans hden0
      have hinner' : primitives.shamir.lagrange_coeffs_at_loop0_loop0
          { iter := parties, count := 0#usize } x count (partyScalar p) 1 1 = ok (num, 0) := by
        simpa [hden'] using hinner
      exact Or.inl (outer_body_zero_denominator_panics x parties remaining count outputs p ps num
        hlist hcount hinner')
    · have hden : denominatorFrom count.val 0 (partyScalar p) parties.val ≠ 0 := by
        apply denominatorFrom_ne_zero
        intro n hn hne heq
        apply hcurrent
        refine ⟨n, hn, hlen, by omega, ?_⟩
        have hpi : parties.val[count.val] = p := by
          unfold partyAt at hp
          rw [List.getD_eq_getElem _ _ hlen] at hp
          exact hp
        exact hpi.trans (partyScalar_injective heq)
      have hbadnext : count.val + 1 ≤ bad := by
        have hne : bad ≠ count.val := by
          intro heq
          subst bad
          exact hcurrent hbad
        omega
      have haddSpec := Usize.add_bv_spec (x := count) (y := 1#usize) (by scalar_tac)
      obtain ⟨count1, hadd, hcount1⟩ :=
        Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen haddSpec)
      have hcount1val : count1.val = count.val + 1 := by simpa using hcount1.1
      have hps : ps.length ≤ Usize.max := by
        have h := remaining.property
        simp [hlist] at h
        omega
      let tail : Slice Std.Usize := Slice.from ps hps
      have hinnerSpec := inner_loop_spec
        ({ iter := parties, count := 0#usize } :
          core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter Std.Usize))
        x count (partyScalar p) 1 1 (by simp)
      obtain ⟨pair, hinner, hpair⟩ :=
        Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen hinnerSpec)
      rcases pair with ⟨num, den⟩
      rcases hpair with ⟨hnum, hden'⟩
      simp only [one_mul] at hnum hden'
      subst num
      subst den
      let coefficient : k256.arithmetic.scalar.Scalar :=
        numeratorFrom count.val 0 x parties.val *
          (denominatorFrom count.val 0 (partyScalar p) parties.val)⁻¹
      have houtBound : outputs.val.length < Usize.max := by
        have h := parties.property
        omega
      have hextended : (outputs.val ++ [coefficient]).length ≤ Usize.max := by
        simp only [List.length_append, List.length_cons, List.length_nil]
        omega
      let outputs1 : alloc.vec.Vec k256.arithmetic.scalar.Scalar :=
        Slice.from (outputs.val ++ [coefficient]) hextended
      have hpush : alloc.vec.Vec.push outputs coefficient = ok outputs1 := by
        with_unfolding_all simp [alloc.vec.Vec.push, rust_primitives.sequence.seq_push,
          houtBound, outputs1]
      have houtputs1 : outputs1.val = outputs.val ++ [coefficient] := by
        simp [outputs1]
      have hdropTail : parties.val.drop (count.val + 1) = ps := by
        calc
          parties.val.drop (count.val + 1) = (parties.val.drop count.val).drop 1 := by
            rw [List.drop_drop]
          _ = ps := by simp [hdropCons]
      have hinner' : primitives.shamir.lagrange_coeffs_at_loop0_loop0
          { iter := parties, count := 0#usize } x count (partyScalar p) 1 1 =
          ok (numeratorFrom count.val 0 x parties.val,
            denominatorFrom count.val 0 (partyScalar p) parties.val) := by
        simpa using hinner
      have hbody : primitives.shamir.lagrange_coeffs_at_loop0.body x parties
          { iter := remaining, count := count } outputs =
          ok (cont ({ iter := tail, count := count1 }, outputs1)) := by
        have hfrom : k256.arithmetic.scalar.Scalar.Insts.CoreConvertFromU64.from
            (UScalar.cast .U64 p) = ok (partyScalar p) := by
          simp [k256.arithmetic.scalar.Scalar.Insts.CoreConvertFromU64.from,
            partyScalar]
        with_unfolding_all simp [primitives.shamir.lagrange_coeffs_at_loop0.body,
          core.iter.adapters.enumerate.Enumerate.Insts.CoreIterTraitsIteratorIteratorPairUsizeClause0_Item.next,
          core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
          rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
          core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice,
          core.iter.traits.iterator.Iterator.enumerate.default,
          core.iter.adapters.enumerate.Enumerate.new,
          k256.arithmetic.scalar.Scalar.ONE, k256.arithmetic.scalar.Scalar.invert,
          subtle.core.option.Option.Insts.CoreConvertFromCtOption.from,
          core.option.Option.expect,
          k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulScalarScalar.mul,
          hadd, hlist, tail, Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
        with_unfolding_all simp [Aeneas.Std.lift, RustM.ok, hfrom, hinner', hden, hpush,
          coefficient, Aeneas.Data.Coinductive.itree_ret_bind]
      refine Or.inr ⟨({ iter := tail, count := count1 }, outputs1), hbody, ?_, ?_⟩
      · simp only [outerPanicInvariant]
        refine ⟨?_, ?_, ?_, bad, ?_, hbad⟩
        · omega
        · simpa [hcount1val, tail] using hdropTail.symm
        · simp [houtputs1, houtlen, hcount1val]
        · omega
      · simp [tail]

/-- A non-nodup list has a position whose party identifier occurs elsewhere. -/
theorem exists_repeatedPartyAt_of_not_nodup (parties : List Std.Usize)
    (huniq : ¬parties.Nodup) : ∃ i, repeatedPartyAt parties i := by
  rw [List.nodup_iff_injective_getElem] at huniq
  unfold Function.Injective at huniq
  push Not at huniq
  rcases huniq with ⟨i, j, heq, hij⟩
  refine ⟨i.val, j.val, j.isLt, i.isLt, ?_, heq⟩
  intro heqij
  exact hij (Fin.ext heqij)

/-- Top-level partial correctness on the failure side: every duplicate-party
input reaches a zero denominator and returns Rust's panic error. -/
theorem lagrange_coeffs_at_panics_of_not_nodup
    (x : k256.arithmetic.scalar.Scalar) (parties : Slice Std.Usize)
    (huniq : ¬parties.val.Nodup) :
    primitives.shamir.lagrange_coeffs_at x parties = fail Error.panic := by
  obtain ⟨bad, hbad⟩ := exists_repeatedPartyAt_of_not_nodup parties.val huniq
  let initIter : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter Std.Usize) :=
    { iter := parties, count := 0#usize }
  let initOut : alloc.vec.Vec k256.arithmetic.scalar.Scalar :=
    Slice.new k256.arithmetic.scalar.Scalar
  have hstate : outerPanicInvariant parties.val (initIter, initOut) := by
    refine ⟨?_, ?_, ?_, bad, ?_, hbad⟩
    · simp [initIter]
    · simp [initIter]
    · simp [initIter, initOut]
    · simp [initIter]
  have hloop := outer_loop_panics_of_repeated initIter x parties initOut hstate
  with_unfolding_all simp [primitives.shamir.lagrange_coeffs_at,
    core.slice.Slice.len, rust_primitives.slice.slice_length,
    alloc.vec.Vec.with_capacity, alloc.vec.Vec.new, rust_primitives.sequence.seq_empty,
    core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice,
    core.iter.traits.iterator.Iterator.enumerate.default,
    core.iter.adapters.enumerate.Enumerate.new, hloop, initIter, initOut,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

/-- Weighted sum over the zipped coefficient and share lists. -/
@[expose] def zipWeightedSum : List k256.arithmetic.scalar.Scalar →
    List k256.arithmetic.scalar.Scalar → k256.arithmetic.scalar.Scalar
  | [], _ => 0
  | _ :: _, [] => 0
  | l :: ls, s :: ss => l * s + zipWeightedSum ls ss

/-- Invariant for interpolation: the current accumulator plus the remaining
weighted sum is the original target. -/
def interpolationLoopInvariant (target : k256.arithmetic.scalar.Scalar)
    (state : (core.iter.adapters.zip.Zip (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar) (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar)) × k256.arithmetic.scalar.Scalar) : Prop :=
  state.2 + zipWeightedSum state.1.it1.val state.1.it2.val = target

/-- The extracted zip loop adds exactly the remaining coefficient/share
products to its accumulator. Unequal lengths follow Rust zip's shortest-input
termination rule. -/
theorem interpolation_loop_spec
    (iter : core.iter.adapters.zip.Zip (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar) (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar)) (acc : k256.arithmetic.scalar.Scalar) :
    primitives.shamir.interpolate_at_loop iter acc ⦃ result =>
      result = acc + zipWeightedSum iter.it1.val iter.it2.val ⦄ := by
  unfold primitives.shamir.interpolate_at_loop
  refine loop.spec_decr_nat (fun s => s.1.it1.val.length)
    (interpolationLoopInvariant (acc + zipWeightedSum iter.it1.val iter.it2.val))
    (fun result => result = acc + zipWeightedSum iter.it1.val iter.it2.val)
    (fun state => primitives.shamir.interpolate_at_loop.body state.1 state.2)
    (iter, acc) ?_ (by simp [interpolationLoopInvariant])
  intro state hstate
  rcases state with ⟨z, a⟩
  simp only [core.slice.iter.Iter, rust_primitives.sequence.Seq] at *
  cases ha : z.it1.val with
  | nil =>
    have hlen : Slice.len z.it1 = 0#usize := by
      apply UScalar.eq_of_val_eq
      simp [ha]
    have hbody : primitives.shamir.interpolate_at_loop.body z a = ok (done a) := by
      simp [primitives.shamir.interpolate_at_loop.body,
        core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next,
        core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
        rust_primitives.sequence.seq_len, hlen]
    rw [hbody]
    simpa [interpolationLoopInvariant, zipWeightedSum, ha] using hstate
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
      have hbody : primitives.shamir.interpolate_at_loop.body z a = ok (done a) := by
        with_unfolding_all simp [primitives.shamir.interpolate_at_loop.body,
          core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next,
          core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
          rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
          hlen1, hlen2, ha, hb, Aeneas.Std.bind, RustM.ok,
          Aeneas.Data.Coinductive.itree_ret_bind]
      rw [hbody]
      simpa [interpolationLoopInvariant, zipWeightedSum, ha, hb] using hstate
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
      have hbody : primitives.shamir.interpolate_at_loop.body z a =
          ok (cont ({ it1 := tail1, it2 := tail2 }, a + l * s)) := by
        with_unfolding_all simp [primitives.shamir.interpolate_at_loop.body,
          core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next,
          core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.next,
          rust_primitives.sequence.seq_len, rust_primitives.sequence.seq_remove,
          k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithMulScalarScalar.mul,
          k256.arithmetic.scalar.Scalar.Insts.CoreOpsArithAddAssignScalar.add_assign,
          hlen1, hlen2, ha, hb, tail1, tail2, Aeneas.Std.bind, RustM.ok,
          Aeneas.Data.Coinductive.itree_ret_bind]
      rw [hbody]
      simp_all [interpolationLoopInvariant, zipWeightedSum, tail1, tail2, add_assoc]

/-- Mathematical specification of interpolation at `x`. -/
@[expose] def interpolationSpec (x : k256.arithmetic.scalar.Scalar)
    (parties : List Std.Usize) (shares : List k256.arithmetic.scalar.Scalar) :
    k256.arithmetic.scalar.Scalar :=
  zipWeightedSum (coefficientVector x parties) shares

/-- For distinct parties and equally long party/share slices, extracted
`interpolate_at` returns the explicit weighted sum. -/
theorem interpolate_at_correct (x : k256.arithmetic.scalar.Scalar)
    (parties : Slice Std.Usize) (shares : Slice k256.arithmetic.scalar.Scalar)
    (hlen : parties.val.length = shares.val.length) (huniq : parties.val.Nodup) :
    primitives.shamir.interpolate_at x parties shares =
      ok (interpolationSpec x parties.val shares.val) := by
  have hlenEq : Slice.len parties = Slice.len shares := by
    apply UScalar.eq_of_val_eq
    simpa using hlen
  let lambdas : alloc.vec.Vec k256.arithmetic.scalar.Scalar :=
    Slice.from (coefficientVector x parties.val)
      (by rw [coefficientVector_length]; exact parties.property)
  have hlambdas : primitives.shamir.lagrange_coeffs_at x parties = ok lambdas := by
    simpa [lambdas] using lagrange_coeffs_at_correct x parties huniq
  let initIter : core.iter.adapters.zip.Zip (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar) (core.slice.iter.Iter
      k256.arithmetic.scalar.Scalar) := { it1 := lambdas, it2 := shares }
  have hspec := interpolation_loop_spec initIter 0
  obtain ⟨result, hloop, hresult⟩ :=
    Aeneas.Std.triple_iff_exists_ok.mp (Aeneas.Std.WP.spec_to_mvcgen hspec)
  have hresult' : result = interpolationSpec x parties.val shares.val := by
    simpa [initIter, lambdas, interpolationSpec] using hresult
  subst result
  with_unfolding_all simp [primitives.shamir.interpolate_at,
    core.slice.Slice.len, rust_primitives.slice.slice_length, hlenEq, hlambdas,
    k256.arithmetic.scalar.Scalar.ZERO,
    alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref, alloc.vec.Vec.as_slice,
    rust_primitives.sequence.seq_to_slice,
    core.slice.Slice.iter, rust_primitives.sequence.seq_from_slice,
    core.iter.traits.iterator.Iterator.zip.default,
    core.iter.adapters.zip.Zip.new,
    core.iter.traits.collect.IntoIterator.Blanket.into_iter,
    hloop, initIter, Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]
  simp [lambdas, interpolationSpec]

/-- The extracted length assertion fails before coefficient generation when the
party and share slices have different lengths. -/
theorem interpolate_at_panics_of_length_ne
    (x : k256.arithmetic.scalar.Scalar) (parties : Slice Std.Usize)
    (shares : Slice k256.arithmetic.scalar.Scalar)
    (hlen : parties.val.length ≠ shares.val.length) :
    primitives.shamir.interpolate_at x parties shares = fail Error.panic := by
  have hlenNe : Slice.len parties ≠ Slice.len shares := by
    intro heq
    apply hlen
    have hv := congrArg UScalar.val heq
    simpa using hv
  with_unfolding_all simp [primitives.shamir.interpolate_at,
    core.slice.Slice.len, rust_primitives.slice.slice_length, hlenNe, massert,
    Aeneas.Std.bind, RustM.ok, RustM.fail, Aeneas.Data.Coinductive.itree_ret_bind]
  congr 1
  funext o
  exact o.elim

/-- The zero-point wrapper is exactly interpolation at scalar zero. -/
theorem interpolate_at_zero_correct
    (parties : Slice Std.Usize) (shares : Slice k256.arithmetic.scalar.Scalar)
    (hlen : parties.val.length = shares.val.length) (huniq : parties.val.Nodup) :
    primitives.shamir.interpolate_at_zero parties shares =
      ok (interpolationSpec 0 parties.val shares.val) := by
  with_unfolding_all simp [primitives.shamir.interpolate_at_zero,
    k256.arithmetic.scalar.Scalar.ZERO,
    interpolate_at_correct 0 parties shares hlen huniq,
    Aeneas.Std.bind, RustM.ok, Aeneas.Data.Coinductive.itree_ret_bind]

#print axioms lagrange_coeffs_at_correct
#print axioms outer_body_zero_denominator_panics
#print axioms lagrange_coeffs_at_panics_of_not_nodup
#print axioms interpolation_loop_spec
#print axioms interpolate_at_correct
#print axioms interpolate_at_panics_of_length_ne
#print axioms interpolate_at_zero_correct

end ohm_ecdsa
