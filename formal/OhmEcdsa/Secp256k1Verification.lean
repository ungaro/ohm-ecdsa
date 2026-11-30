module

public import OhmEcdsa.Secp256k1Subgroup
public import OhmEcdsa.LowS

public section

/-!
# End-to-end ECDSA verification on explicit secp256k1 points

The verification predicate checks nonzero public key and signature scalars,
reconstructs the nonce point inside the explicit base-point subgroup, and
compares its actual affine x-coordinate conversion with `r`. Correct signatures
verify, including after low-`s` normalization. A threshold wrapper composes
online-share reconstruction directly with this explicit verification statement.

This is correctness, not unforgeability. It does not prove whole-curve
cofactor one, discrete-log hardness, or equivalence with the Rust verifier.
-/

namespace OhmEcdsa

open Polynomial

/-- ECDSA conversion applied to an explicit base-point-subgroup point. -/
def secp256k1SubgroupConversion (P : Secp256k1Subgroup) : Option Secp256k1Scalar :=
  secp256k1Conversion P.1

/-- Negating a subgroup point does not change its ECDSA conversion. -/
theorem secp256k1SubgroupConversion_neg (P : Secp256k1Subgroup) :
    secp256k1SubgroupConversion (-P) = secp256k1SubgroupConversion P := by
  exact secp256k1Conversion_neg P.1

/-- Actual ECDSA verification over explicit secp256k1 subgroup points. The
converted x-coordinate of `(m/s)•G + (r/s)•X` must equal `r`. -/
def secp256k1EcdsaVerify (X : Secp256k1Subgroup)
    (m r s : Secp256k1Scalar) : Prop :=
  X ≠ 0 ∧ r ≠ 0 ∧ s ≠ 0 ∧
    secp256k1SubgroupConversion
      ((m / s) • secp256k1SubgroupGenerator + (r / s) • X) = some r

/-- A correctly generated ECDSA signature passes explicit curve-coordinate
verification under its actual public key. -/
theorem secp256k1EcdsaVerify_of_signature {k m r x s : Secp256k1Scalar}
    (hk : k ≠ 0) (hx : x ≠ 0) (hr : r ≠ 0) (hs : s ≠ 0)
    (hrpoint : secp256k1SubgroupConversion (k • secp256k1SubgroupGenerator) = some r)
    (hsig : s = k⁻¹ * (m + r * x)) :
    secp256k1EcdsaVerify (x • secp256k1SubgroupGenerator) m r s := by
  have hX : x • secp256k1SubgroupGenerator ≠ 0 := by
    intro h
    rcases smul_eq_zero.mp h with hx' | hG
    · exact hx hx'
    · exact secp256k1SubgroupGenerator_ne_zero hG
  refine ⟨hX, hr, hs, ?_⟩
  rw [ecdsa_verification_point secp256k1SubgroupGenerator hk hs hsig]
  exact hrpoint

/-- Low-`s` normalization preserves actual explicit ECDSA verification. -/
theorem secp256k1EcdsaVerify_lowS {k m r x s : Secp256k1Scalar}
    (hk : k ≠ 0) (hx : x ≠ 0) (hr : r ≠ 0) (hs : s ≠ 0)
    (hrpoint : secp256k1SubgroupConversion (k • secp256k1SubgroupGenerator) = some r)
    (hsig : s = k⁻¹ * (m + r * x)) :
    secp256k1EcdsaVerify (x • secp256k1SubgroupGenerator) m r (lowS s) := by
  rcases lowS_eq_self_or_neg s with hlow | hlow
  · rw [hlow]
    exact secp256k1EcdsaVerify_of_signature hk hx hr hs hrpoint hsig
  · rw [hlow]
    apply secp256k1EcdsaVerify_of_signature (k := -k) (s := -s)
      (neg_ne_zero.mpr hk) hx hr (neg_ne_zero.mpr hs)
    · rw [neg_smul, secp256k1SubgroupConversion_neg]
      exact hrpoint
    · simp [hsig]

/-- Threshold online-share reconstruction composes with actual explicit ECDSA
verification, including the real nonce x-coordinate conversion. -/
theorem secp256k1ThresholdEcdsaVerify {ι : Type*} [DecidableEq ι]
    {nodes : Finset ι} {v : ι → Secp256k1Scalar}
    (uPoly zPoly : Secp256k1Scalar[X]) {k m r x s : Secp256k1Scalar}
    (hvs : Set.InjOn v nodes) (hu : uPoly.degree < nodes.card)
    (hz : zPoly.degree < nodes.card) (hu0 : uPoly.eval 0 = k⁻¹)
    (hz0 : zPoly.eval 0 = k⁻¹ * x)
    (hsdef : s = reconstruct nodes v
      (fun i => signShare m r (uPoly.eval (v i)) (zPoly.eval (v i))) 0)
    (hk : k ≠ 0) (hx : x ≠ 0) (hr : r ≠ 0) (hs : s ≠ 0)
    (hrpoint : secp256k1SubgroupConversion (k • secp256k1SubgroupGenerator) = some r) :
    secp256k1EcdsaVerify (x • secp256k1SubgroupGenerator) m r s := by
  apply secp256k1EcdsaVerify_of_signature hk hx hr hs hrpoint
  rw [hsdef, reconstruct_signShares uPoly zPoly m r k x hvs hu hz hu0 hz0]

end OhmEcdsa
