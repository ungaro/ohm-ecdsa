module

public import SignShare.Extraction
public import Mathlib.Algebra.BigOperators.Ring.List
public import Mathlib.Data.List.GetD
public import Mathlib.Data.List.Nodup

public section

/-!
# Correctness of extracted signing and Shamir functions

The external primitive model identifies k256 scalars with the secp256k1 scalar
field and points with exponents in that field. The theorems below relate the
extracted Rust loops to explicit finite products, weighted sums, share
verification, identifiable abort, and signature interpolation.
-/

namespace ohm_ecdsa

open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open Classical

set_option allowUnsafeReducibility true in
attribute [local reducible] core.slice.iter.Iter rust_primitives.sequence.Seq Aeneas.Std.RustM Aeneas.Std.RustM.vis

/-- Mathematical conversion of a machine-sized party identifier to a scalar. -/
def partyScalar (p : Std.Usize) : k256.arithmetic.scalar.Scalar :=
  (p.val : k256.arithmetic.scalar.Scalar)

/-- Numerator product over positions `k, k+1, ...`, skipping position `i`. -/
def numeratorFrom (i k : Nat) (x : k256.arithmetic.scalar.Scalar) :
    List Std.Usize → k256.arithmetic.scalar.Scalar
  | [] => 1
  | p :: ps => (if k = i then 1 else x - partyScalar p) * numeratorFrom i (k + 1) x ps

/-- Denominator product over positions `k, k+1, ...`, skipping position `i`. -/
def denominatorFrom (i k : Nat) (xi : k256.arithmetic.scalar.Scalar) :
    List Std.Usize → k256.arithmetic.scalar.Scalar
  | [] => 1
  | p :: ps => (if k = i then 1 else xi - partyScalar p) * denominatorFrom i (k + 1) xi ps

/-- The party identifier at a position, with an irrelevant out-of-range default. -/
def partyAt (parties : List Std.Usize) (i : Nat) : Std.Usize :=
  parties.getD i 0#usize

/-- The explicit nested-product coefficient implemented by the Rust loops. -/
def lagrangeCoefficient (parties : List Std.Usize) (i : Nat)
    (x : k256.arithmetic.scalar.Scalar) : k256.arithmetic.scalar.Scalar :=
  numeratorFrom i 0 x parties * (denominatorFrom i 0 (partyScalar (partyAt parties i)) parties)⁻¹

/-- Output coefficients from absolute outer position `k`, retaining the full
party list for every inner product. -/
def coefficientsFrom (x : k256.arithmetic.scalar.Scalar)
    (parties : List Std.Usize) (k : Nat) : List Std.Usize → List k256.arithmetic.scalar.Scalar
  | [] => []
  | p :: ps =>
      (numeratorFrom k 0 x parties *
        (denominatorFrom k 0 (partyScalar p) parties)⁻¹) ::
      coefficientsFrom x parties (k + 1) ps

/-- All coefficients in their original order. -/
def coefficientVector (x : k256.arithmetic.scalar.Scalar) (parties : List Std.Usize) :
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
def zipWeightedSum : List k256.arithmetic.scalar.Scalar →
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
def interpolationSpec (x : k256.arithmetic.scalar.Scalar)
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
def openingShareIsValid (com : primitives.vss.FeldmanCommitment)
    (entry : Std.Usize × k256.arithmetic.scalar.Scalar) : Prop :=
  entry.2 = commitmentEval com entry.1

/-- Valid opening parties in BTreeMap iteration order. -/
noncomputable def openingValidPartiesFrom (com : primitives.vss.FeldmanCommitment) :
    List (Std.Usize × k256.arithmetic.scalar.Scalar) → List Std.Usize
  | [] => []
  | entry :: entries => if openingShareIsValid com entry then
      entry.1 :: openingValidPartiesFrom com entries else openingValidPartiesFrom com entries

/-- Valid opening scalar shares in BTreeMap iteration order. -/
noncomputable def openingValidScalarsFrom (com : primitives.vss.FeldmanCommitment) :
    List (Std.Usize × k256.arithmetic.scalar.Scalar) → List k256.arithmetic.scalar.Scalar
  | [] => []
  | entry :: entries => if openingShareIsValid com entry then
      entry.2 :: openingValidScalarsFrom com entries else openingValidScalarsFrom com entries

/-- Invalid opening parties in BTreeMap iteration order. -/
noncomputable def openingBlamedPartiesFrom (com : primitives.vss.FeldmanCommitment) :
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
