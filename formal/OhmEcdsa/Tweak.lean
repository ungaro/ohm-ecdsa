module

public import OhmEcdsa.Sign

public section

/-!
# Additive key derivation (SPEC §9.4)

For a public tweak `τ`, the child key is `x + τ`. A presignature's `z` sharing
is updated locally from `z = k⁻¹x` to `z + τu = k⁻¹(x + τ)`, using the existing
`u = k⁻¹` sharing. The online signing equation is unchanged.

This proves algebraic correctness only. The GS21 AKD security bound, the G1
re-randomization heuristic, and tweak/presignature pool policy are outside this
model.
-/

namespace OhmEcdsa

open Polynomial

variable {F : Type*} [Field F]

/-- Local additive-tweak update of a presignature's `z` sharing. -/
noncomputable def tweakedZ (zPoly uPoly : F[X]) (tau : F) : F[X] :=
  zPoly + tau • uPoly

/-- The local update is `zⱼ′ = zⱼ + τuⱼ`. -/
theorem tweakedZ_eval (zPoly uPoly : F[X]) (tau point : F) :
    (tweakedZ zPoly uPoly tau).eval point =
      zPoly.eval point + tau * uPoly.eval point := by
  simp [tweakedZ, eval_smul, smul_eq_mul]

/-- The tweaked sharing preserves the original degree bound. -/
theorem tweakedZ_degree_lt (zPoly uPoly : F[X]) (tau : F) (bound : ℕ)
    (hz : zPoly.degree < bound) (hu : uPoly.degree < bound) :
    (tweakedZ zPoly uPoly tau).degree < bound := by
  exact (degree_add_le _ _).trans_lt
    (max_lt hz ((degree_smul_le _ _).trans_lt hu))

/-- The update rebinds `z = k⁻¹x` to the child key `x + τ`. -/
theorem tweakedZ_eval_zero (zPoly uPoly : F[X]) (tau k x : F)
    (hu : uPoly.eval 0 = k⁻¹) (hz : zPoly.eval 0 = k⁻¹ * x) :
    (tweakedZ zPoly uPoly tau).eval 0 = k⁻¹ * (x + tau) := by
  rw [tweakedZ_eval, hu, hz]
  ring

variable {ι : Type*} [DecidableEq ι]

/-- Online signing after an additive tweak produces an ECDSA signature scalar
for the child key `x + τ`. -/
theorem additive_tweak_sign_correct {s : Finset ι} {v : ι → F}
    (uPoly zPoly : F[X]) (m r k x tau : F) (hvs : Set.InjOn v s)
    (hu : uPoly.degree < s.card) (hz : zPoly.degree < s.card)
    (hu0 : uPoly.eval 0 = k⁻¹) (hz0 : zPoly.eval 0 = k⁻¹ * x) :
    reconstruct s v
        (fun i => signShare m r (uPoly.eval (v i))
          ((tweakedZ zPoly uPoly tau).eval (v i))) 0 =
      k⁻¹ * (m + r * (x + tau)) := by
  exact reconstruct_signShares uPoly (tweakedZ zPoly uPoly tau) m r k (x + tau)
    hvs hu (tweakedZ_degree_lt zPoly uPoly tau s.card hz hu) hu0
    (tweakedZ_eval_zero zPoly uPoly tau k x hu0 hz0)

end OhmEcdsa
