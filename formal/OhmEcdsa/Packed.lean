module

public import OhmEcdsa.Triples
public import OhmEcdsa.Sign

public section

/-!
# Packed sharing and slot-point signing (SPEC §7.4)

A constant-pack polynomial is `value + V·r`, where `V` vanishes at every slot.
Packed triples use the same weighted degree reduction as the base factory, but
interpolate the degree-`d = T+B−2` product at a slot point. The strict sharing
bound is therefore `d+1 = T+B−1`, and `n ≥ 2T+2B−3` supplies enough product
points. Online signing uses that same quorum at the record's slot point.

Slot/party separation and slot distinctness are explicit deployment side
conditions; the algebraic statements take the selected point and injective
party-node map as inputs. Privacy of the constant-pack masking is not claimed.
-/

namespace OhmEcdsa

open Polynomial

variable {F ι : Type*} [Field F] [DecidableEq ι]

/-- Packed slot point `e_b = −b`. -/
def slotPoint (b : ℕ) : F := -(b : F)

/-- Slot zero is the ordinary secret point. -/
theorem slotPoint_zero : (slotPoint (F := F) 0) = 0 := by
  simp [slotPoint]

/-- The polynomial vanishing at every point of `slots`. -/
noncomputable def slotVanishing (slots : Finset F) : F[X] :=
  ∏ point ∈ slots, (X - C point)

/-- The slot-vanishing polynomial is zero at every selected slot. -/
theorem slotVanishing_eval (slots : Finset F) {point : F} (hp : point ∈ slots) :
    (slotVanishing slots).eval point = 0 := by
  classical
  rw [slotVanishing, eval_prod]
  exact Finset.prod_eq_zero hp (by simp)

/-- Constant-pack construction `q = value + V·r`. -/
noncomputable def constantPack (value : F) (vanishing randomizer : F[X]) : F[X] :=
  C value + vanishing * randomizer

/-- If `V` vanishes at a slot, the packed value there is exactly `value`. -/
theorem constantPack_eval (value : F) (vanishing randomizer : F[X]) (point : F)
    (hvanish : vanishing.eval point = 0) :
    (constantPack value vanishing randomizer).eval point = value := by
  simp [constantPack, hvanish]

/-- Product bound used by constant packing: a degree-at-most-`slots` vanishing
factor and a randomizer below degree `threshold−1` give degree below
`slots + (threshold−1)`. Zero polynomials are included. -/
theorem product_degree_lt_packed {slots threshold : ℕ} (vanishing randomizer : F[X])
    (hv : vanishing.degree < (slots + 1 : ℕ)) (hr : randomizer.degree < (threshold - 1 : ℕ)) :
    (vanishing * randomizer).degree < (slots + (threshold - 1) : ℕ) := by
  by_cases hv0 : vanishing = 0
  · simp [hv0]
  by_cases hr0 : randomizer = 0
  · simp [hr0]
  rw [← natDegree_lt_iff_degree_lt (mul_ne_zero hv0 hr0)]
  have hv' : vanishing.natDegree < slots + 1 :=
    (natDegree_lt_iff_degree_lt hv0).2 hv
  have hr' : randomizer.natDegree < threshold - 1 :=
    (natDegree_lt_iff_degree_lt hr0).2 hr
  have hmul := natDegree_mul_le (p := vanishing) (q := randomizer)
  omega

/-- Constant packing has degree at most `d = T+B−2`, stated as the strict
bound `degree < T+B−1`. -/
theorem constantPack_degree_lt {slots threshold : ℕ} (value : F)
    (vanishing randomizer : F[X]) (ht : 1 ≤ threshold) (hs : 1 ≤ slots)
    (hv : vanishing.degree < (slots + 1 : ℕ)) (hr : randomizer.degree < (threshold - 1 : ℕ)) :
    (constantPack value vanishing randomizer).degree < (threshold + slots - 1 : ℕ) := by
  have hconst : (C value).degree < (threshold + slots - 1 : ℕ) := by
    refine degree_C_le.trans_lt ?_
    have hpos : 0 < threshold + slots - 1 := by omega
    exact_mod_cast hpos
  have hproduct := product_degree_lt_packed vanishing randomizer hv hr
  have hbound : slots + (threshold - 1) = threshold + slots - 1 := by omega
  rw [← hbound] at hconst ⊢
  exact (degree_add_le _ _).trans_lt (max_lt hconst hproduct)

/-- Packed PT3 correctness at one slot. With `d+1 = T+B−1`, the FY committee
bound lets all local products reconstruct `α_slot·β_slot`; slot-constant
re-sharing bindings supply those products to the weighted combination. -/
theorem packed_triple_slot_correct {all : Finset ι} {v : ι → F}
    {threshold slots : ℕ} (alpha beta : F[X]) (reshare : ι → F[X]) (point : F)
    (hn : 2 * (threshold + slots - 1) - 1 ≤ all.card) (hvs : Set.InjOn v all)
    (halpha : alpha.degree < (threshold + slots - 1 : ℕ))
    (hbeta : beta.degree < (threshold + slots - 1 : ℕ))
    (hdegree : ∀ j ∈ all, (reshare j).degree < (threshold + slots - 1 : ℕ))
    (hbind : ∀ j ∈ all,
      (reshare j).eval point = alpha.eval (v j) * beta.eval (v j)) :
    (weightedReduction all v reshare point).degree < (threshold + slots - 1 : ℕ) ∧
      (weightedReduction all v reshare point).eval point =
        alpha.eval point * beta.eval point := by
  constructor
  · exact weightedReduction_degree_lt all v reshare point _ hdegree
  · rw [weightedReduction_eval_reconstruct]
    calc
      reconstruct all v (fun j => (reshare j).eval point) point =
          reconstruct all v (fun j => (alpha * beta).eval (v j)) point := by
        apply reconstruct_congr
        intro j hj
        rw [hbind j hj, eval_mul]
      _ = (alpha * beta).eval point :=
        reconstruct_eq_eval (alpha * beta) point hvs
          (product_degree_lt_card alpha beta hn halpha hbeta)
      _ = alpha.eval point * beta.eval point := by rw [eval_mul]

/-- Packed online signing at a slot uses quorum `T+B−1` and yields the ECDSA
scalar from that slot's `u = k⁻¹` and `z = k⁻¹x` values. -/
theorem packed_sign_correct {s : Finset ι} {v : ι → F}
    {threshold slots : ℕ} (uPoly zPoly : F[X]) (m r k x point : F)
    (hvs : Set.InjOn v s) (hu : uPoly.degree < (threshold + slots - 1 : ℕ))
    (hz : zPoly.degree < (threshold + slots - 1 : ℕ))
    (hcard : s.card = threshold + slots - 1)
    (hu0 : uPoly.eval point = k⁻¹) (hz0 : zPoly.eval point = k⁻¹ * x) :
    reconstruct s v
        (fun i => signShare m r (uPoly.eval (v i)) (zPoly.eval (v i))) point =
      k⁻¹ * (m + r * x) := by
  have hu' : uPoly.degree < s.card := hcard ▸ hu
  have hz' : zPoly.degree < s.card := hcard ▸ hz
  rw [reconstruct_signShares_at uPoly zPoly m r point hvs hu' hz', hu0, hz0]
  ring

end OhmEcdsa
