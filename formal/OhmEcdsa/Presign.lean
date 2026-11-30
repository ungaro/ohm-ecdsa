module

public import OhmEcdsa.Sign

public section

/-!
# Presignature correctness (SPEC §8, C1 invariants I1–I4)

A `BeaverOpening` packages the public relations established by one verified
Beaver consumption. The proof fields are algebraic hypotheses supplied by the
surrounding protocol, not cryptographic assumptions.
-/

namespace OhmEcdsa

open Polynomial

variable {F : Type*} [Field F]

/-- The scalar relations behind `γ + δβ + εα + δε = right·left`. -/
structure BeaverOpening (F : Type*) [Field F] where
  left : F
  right : F
  maskLeft : F
  maskRight : F
  product : F
  delta : F
  epsilon : F
  product_correct : product = maskLeft * maskRight
  delta_correct : delta = left - maskLeft
  epsilon_correct : epsilon = right - maskRight

/-- The value opened after one Beaver multiplication. -/
def BeaverOpening.result (o : BeaverOpening F) : F :=
  o.product + o.delta * o.maskRight + o.epsilon * o.maskLeft + o.delta * o.epsilon

/-- Unfolding equation for the Beaver result, exposed for downstream modules. -/
theorem BeaverOpening.result_def (o : BeaverOpening F) :
    o.result = o.product + o.delta * o.maskRight + o.epsilon * o.maskLeft +
      o.delta * o.epsilon := by
  simp [BeaverOpening.result]

/-- I1/I3: the Beaver opening is the product of its two input sharings. -/
theorem BeaverOpening.result_eq (o : BeaverOpening F) :
    o.result = o.right * o.left := by
  rw [BeaverOpening.result, o.product_correct, o.delta_correct, o.epsilon_correct]
  ring

/-- I2: `k = (a·u)⁻¹·a = u⁻¹` when the opened product is nonzero. -/
theorem nonce_eq_inverse {v a u k : F} (hv : v ≠ 0) (hvu : v = a * u)
    (hk : k = v⁻¹ * a) : k = u⁻¹ := by
  have ha : a ≠ 0 := by
    intro ha
    apply hv
    rw [hvu, ha, zero_mul]
  subst k
  rw [hvu, mul_inv]
  calc
    a⁻¹ * u⁻¹ * a = u⁻¹ * (a⁻¹ * a) := by ring
    _ = u⁻¹ := by rw [inv_mul_cancel₀ ha, mul_one]

variable {ι : Type*} [DecidableEq ι]

/-- Complete C1 composition: two correct Beaver openings establish the nonce
inverse and key binding, and interpolating the online shares yields ECDSA. -/
theorem c1_correctness {s : Finset ι} {v : ι → F} (uPoly zPoly : F[X])
    (p2 p4 : BeaverOpening F) (k m r x : F) (hvs : Set.InjOn v s)
    (hu : uPoly.degree < s.card) (hz : zPoly.degree < s.card)
    (hu0 : p2.left = uPoly.eval 0) (hleft : p4.left = p2.left)
    (hx : p4.right = x) (hv : p2.result ≠ 0)
    (hk : k = p2.result⁻¹ * p2.right) (hz0 : zPoly.eval 0 = p4.result) :
    reconstruct s v
        (fun i => signShare m r (uPoly.eval (v i)) (zPoly.eval (v i))) 0 =
      k⁻¹ * (m + r * x) := by
  have hku : k = p2.left⁻¹ :=
    nonce_eq_inverse hv p2.result_eq hk
  have hu0' : uPoly.eval 0 = k⁻¹ := by
    rw [← hu0, hku, inv_inv]
  have hz0' : zPoly.eval 0 = k⁻¹ * x := by
    rw [hz0, p4.result_eq, hx, hleft, hku, inv_inv, mul_comm]
  exact reconstruct_signShares uPoly zPoly m r k x hvs hu hz hu0' hz0'

end OhmEcdsa
