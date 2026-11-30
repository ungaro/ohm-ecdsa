module

public import OhmEcdsa.Shamir
public import OhmEcdsa.Feldman

public section

/-!
# Online signing and ECDSA verification algebra (SPEC §9, invariant I4)

The signing theorem reconstructs `s = k⁻¹ · (m + r·x)` from the local shares
`s_j = m·u_j + r·z_j`, where `u` and `z` are low-degree sharings of `k⁻¹` and
`k⁻¹x`. The verification theorem proves the standard ECDSA point identity.
The conversion `r = F(k•G)` and low-`s` normalization are handled separately in
`Secp256k1Curve.lean`, `LowS.lean`, and `Secp256k1Verification.lean`.
-/

namespace OhmEcdsa

open Polynomial

variable {F : Type*} [Field F]

/-- One party's online signature share (SPEC §9 S1). -/
def signShare (m r u z : F) : F := m * u + r * z

variable {ι : Type*} [DecidableEq ι]

/-- Threshold reconstruction of the online shares yields the ECDSA equation. -/
theorem reconstruct_signShares {s : Finset ι} {v : ι → F} (uPoly zPoly : F[X])
    (m r k x : F) (hvs : Set.InjOn v s)
    (hu : uPoly.degree < s.card) (hz : zPoly.degree < s.card)
    (hu0 : uPoly.eval 0 = k⁻¹) (hz0 : zPoly.eval 0 = k⁻¹ * x) :
    reconstruct s v
        (fun i => signShare m r (uPoly.eval (v i)) (zPoly.eval (v i))) 0 =
      k⁻¹ * (m + r * x) := by
  simp only [signShare]
  rw [reconstruct_add, reconstruct_smul, reconstruct_smul,
    reconstruct_eq_eval uPoly 0 hvs hu, reconstruct_eq_eval zPoly 0 hvs hz, hu0, hz0]
  ring

/-- Arbitrary-point form of online-share reconstruction, used by packed slots. -/
theorem reconstruct_signShares_at {s : Finset ι} {v : ι → F}
    (uPoly zPoly : F[X]) (m r point : F) (hvs : Set.InjOn v s)
    (hu : uPoly.degree < s.card) (hz : zPoly.degree < s.card) :
    reconstruct s v
        (fun i => signShare m r (uPoly.eval (v i)) (zPoly.eval (v i))) point =
      m * uPoly.eval point + r * zPoly.eval point := by
  simp only [signShare]
  rw [reconstruct_add, reconstruct_smul, reconstruct_smul,
    reconstruct_eq_eval uPoly point hvs hu, reconstruct_eq_eval zPoly point hvs hz]

/-- Scalar form of the ECDSA verification identity. -/
theorem ecdsa_verification_scalar {k m r x s : F} (hk : k ≠ 0) (hs : s ≠ 0)
    (hsig : s = k⁻¹ * (m + r * x)) : m / s + r / s * x = k := by
  have hks : k * s = m + r * x := by
    rw [hsig, ← mul_assoc, mul_inv_cancel₀ hk, one_mul]
  calc
    m / s + r / s * x = (m + r * x) / s := by ring
    _ = (k * s) / s := by rw [hks]
    _ = k := by field_simp [hs]

variable {G : Type*} [AddCommGroup G] [Module F G]

/-- ECDSA verification reconstructs the nonce point from the signature and
public key, represented in an arbitrary scalar module. -/
theorem ecdsa_verification_point (g : G) {k m r x s : F} (hk : k ≠ 0) (hs : s ≠ 0)
    (hsig : s = k⁻¹ * (m + r * x)) :
    (m / s) • g + (r / s) • (x • g) = k • g := by
  rw [smul_smul, ← add_smul, ecdsa_verification_scalar hk hs hsig]

/-- The local share equation is exactly the corresponding public linear
combination of the `u` and `z` commitment points. -/
theorem signShare_smul (g : G) (m r u z : F) :
    signShare m r u z • g = m • (u • g) + r • (z • g) := by
  simp [signShare, add_smul, smul_smul]

/-- The correctly computed signature share verifies against
`A[s] = m·A[u] + r·A[z]`. -/
theorem accepts_signShare (g : G) (uPoly zPoly : F[X]) (m r point : F) :
    Accepts g (m • uPoly + r • zPoly) point
      (signShare m r (uPoly.eval point) (zPoly.eval point)) := by
  simpa [signShare] using
    (accepts_eval g (m • uPoly + r • zPoly) point)

/-- Exactly the correctly computed signature share passes the combined
commitment check in a prime-order group. -/
theorem accepts_signShare_iff [NoZeroSMulDivisors F G] (g : G) (hg : g ≠ 0)
    (uPoly zPoly : F[X]) (m r point share : F) :
    Accepts g (m • uPoly + r • zPoly) point share ↔
      share = signShare m r (uPoly.eval point) (zPoly.eval point) := by
  rw [accepts_iff g hg]
  simp [signShare]

end OhmEcdsa
