module

public import OhmEcdsa.Presign

public section

/-!
# Key-independent online key binding (SPEC §8.7)

A key-free pool record supplies the `u = k⁻¹` sharing. At signing time, a fresh
Beaver triple and the opened masks construct the `z = u·x` sharing locally.
This module proves that online construction and its composition with signing;
it does not model key-free pool storage or the security of the DLEQ proofs.
-/

namespace OhmEcdsa

open Polynomial

variable {F : Type*} [Field F]

namespace BeaverOpening

/-- The sharing produced by one Beaver multiplication, with the public constant
`delta·epsilon` added to every party's share. -/
noncomputable def sharing (o : BeaverOpening F) (maskLeftPoly maskRightPoly
    productPoly : F[X]) : F[X] :=
  productPoly + o.delta • maskRightPoly + o.epsilon • maskLeftPoly +
    C (o.delta * o.epsilon)

/-- The per-party KI `z`-share equation from SPEC §8.7 R2. -/
theorem sharing_eval (o : BeaverOpening F) (maskLeftPoly maskRightPoly
    productPoly : F[X]) (point : F) :
    (o.sharing maskLeftPoly maskRightPoly productPoly).eval point =
      productPoly.eval point + o.delta * maskRightPoly.eval point +
        o.epsilon * maskLeftPoly.eval point + o.delta * o.epsilon := by
  simp [sharing, eval_smul, smul_eq_mul]

/-- The online Beaver sharing retains the common strict degree bound. -/
theorem sharing_degree_lt (o : BeaverOpening F) (maskLeftPoly maskRightPoly
    productPoly : F[X]) (bound : ℕ) (hbound : 0 < bound)
    (hleft : maskLeftPoly.degree < bound) (hright : maskRightPoly.degree < bound)
    (hproduct : productPoly.degree < bound) :
    (o.sharing maskLeftPoly maskRightPoly productPoly).degree < bound := by
  have hd : (o.delta • maskRightPoly).degree < bound :=
    (degree_smul_le _ _).trans_lt hright
  have he : (o.epsilon • maskLeftPoly).degree < bound :=
    (degree_smul_le _ _).trans_lt hleft
  have hc : (C (o.delta * o.epsilon)).degree < (bound : WithBot ℕ) :=
    degree_C_le.trans_lt (WithBot.coe_lt_coe.mpr hbound)
  exact (degree_add_le _ _).trans_lt (max_lt
    ((degree_add_le _ _).trans_lt (max_lt
      ((degree_add_le _ _).trans_lt (max_lt hproduct hd)) he)) hc)

/-- Correct triple commitments and openings make the constructed polynomial a
sharing of the Beaver result. -/
theorem sharing_eval_zero (o : BeaverOpening F) (maskLeftPoly maskRightPoly
    productPoly : F[X])
    (hleft : maskLeftPoly.eval 0 = o.maskLeft)
    (hright : maskRightPoly.eval 0 = o.maskRight)
    (hproduct : productPoly.eval 0 = o.product) :
    (o.sharing maskLeftPoly maskRightPoly productPoly).eval 0 = o.result := by
  simpa [sharing, hleft, hright, hproduct, eval_smul, smul_eq_mul] using
    o.result_def.symm

end BeaverOpening

variable {ι : Type*} [DecidableEq ι]

/-- Full KI online correctness: the key-free `u` record and its nonce-opening
session are composed with the online P4 Beaver construction, producing the
ECDSA scalar for the key supplied at signing time. -/
theorem ki_sign_correct {s : Finset ι} {v : ι → F}
    (uPoly maskLeftPoly maskRightPoly productPoly : F[X])
    (p2 p4 : BeaverOpening F) (k m r x : F) (hcard : 0 < s.card)
    (hvs : Set.InjOn v s) (hu : uPoly.degree < s.card)
    (hleftDegree : maskLeftPoly.degree < s.card)
    (hrightDegree : maskRightPoly.degree < s.card)
    (hproductDegree : productPoly.degree < s.card)
    (hmaskLeft : maskLeftPoly.eval 0 = p4.maskLeft)
    (hmaskRight : maskRightPoly.eval 0 = p4.maskRight)
    (hproduct : productPoly.eval 0 = p4.product)
    (hu0 : p2.left = uPoly.eval 0) (hleft : p4.left = p2.left)
    (hx : p4.right = x) (hv : p2.result ≠ 0)
    (hk : k = p2.result⁻¹ * p2.right) :
    reconstruct s v
        (fun i => signShare m r (uPoly.eval (v i))
          ((p4.sharing maskLeftPoly maskRightPoly productPoly).eval (v i))) 0 =
      k⁻¹ * (m + r * x) := by
  apply c1_correctness uPoly (p4.sharing maskLeftPoly maskRightPoly productPoly)
    p2 p4 k m r x hvs hu
  · exact p4.sharing_degree_lt maskLeftPoly maskRightPoly productPoly s.card hcard
      hleftDegree hrightDegree hproductDegree
  · exact hu0
  · exact hleft
  · exact hx
  · exact hv
  · exact hk
  · exact p4.sharing_eval_zero maskLeftPoly maskRightPoly productPoly
      hmaskLeft hmaskRight hproduct

end OhmEcdsa
