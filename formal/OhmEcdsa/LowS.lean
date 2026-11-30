module

public import OhmEcdsa.Secp256k1Curve
public import OhmEcdsa.Sign

public section

/-!
# Low-`s` normalization and ECDSA malleability algebra

`lowS` selects the representative whose canonical integer value is at most
`⌊q/2⌋`, choosing between `s` and `-s`. Negating the signature scalar corresponds
to negating the nonce in the standard verification equation; on the explicit
curve, nonce negation preserves the converted x-coordinate.

This proves canonicalization and verification algebra, not any additional
security property of ECDSA.
-/

namespace OhmEcdsa

/-- Canonical low-`s` representative over secp256k1's scalar field. -/
def lowS (s : Secp256k1Scalar) : Secp256k1Scalar :=
  if s.val ≤ secp256k1Order / 2 then s else -s

/-- Normalization chooses either the original scalar or its negation. -/
theorem lowS_eq_self_or_neg (s : Secp256k1Scalar) : lowS s = s ∨ lowS s = -s := by
  by_cases h : s.val ≤ secp256k1Order / 2 <;> simp [lowS, h]

/-- The selected representative is at most `⌊q/2⌋`. -/
theorem lowS_val_le (s : Secp256k1Scalar) :
    (lowS s).val ≤ secp256k1Order / 2 := by
  by_cases h : s.val ≤ secp256k1Order / 2
  · simp [lowS, h]
  · have hs0 : s ≠ 0 := by
      intro hs
      subst s
      simp at h
    have hsval0 : s.val ≠ 0 := (ZMod.val_ne_zero s).mpr hs0
    have hslt : s.val < secp256k1Order := ZMod.val_lt s
    have hq0 : 0 < secp256k1Order := secp256k1Order_prime.pos
    have hsub : secp256k1Order - s.val < secp256k1Order := by omega
    rw [lowS, ite_eq_right h, ZMod.neg_val', Nat.mod_eq_of_lt hsub]
    omega

/-- Low-`s` normalization is idempotent. -/
theorem lowS_idempotent (s : Secp256k1Scalar) : lowS (lowS s) = lowS s := by
  let t := lowS s
  have ht : t.val ≤ secp256k1Order / 2 := lowS_val_le s
  change lowS t = t
  rw [lowS, ite_eq_left ht]

/-- Zero already has canonical low form. -/
theorem lowS_zero : lowS 0 = 0 := by
  simp [lowS]

variable {F : Type*} [Field F]

/-- Negating a valid ECDSA signature scalar negates the nonce recovered by the
scalar verification equation. -/
theorem ecdsa_verification_scalar_neg {k m r x s : F} (hk : k ≠ 0) (hs : s ≠ 0)
    (hsig : s = k⁻¹ * (m + r * x)) : m / (-s) + r / (-s) * x = -k := by
  apply ecdsa_verification_scalar (neg_ne_zero.mpr hk) (neg_ne_zero.mpr hs)
  rw [hsig]
  simp

variable {G : Type*} [AddCommGroup G] [Module F G]

/-- Point form of ECDSA verification under signature/nonce negation. -/
theorem ecdsa_verification_point_neg (g : G) {k m r x s : F}
    (hk : k ≠ 0) (hs : s ≠ 0) (hsig : s = k⁻¹ * (m + r * x)) :
    (m / (-s)) • g + (r / (-s)) • (x • g) = (-k) • g := by
  rw [smul_smul, ← add_smul, ecdsa_verification_scalar_neg hk hs hsig]

end OhmEcdsa
