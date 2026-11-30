module

public import Mathlib.LinearAlgebra.Lagrange

public section

/-!
# Shamir sharing and Lagrange reconstruction (SPEC §4.1)

The scalar field is abstract. `v` maps party identifiers to distinct field
points; point zero is not privileged by the theorem, so the same result covers
ordinary reconstruction at zero and packed-slot reconstruction.
-/

namespace OhmEcdsa

open Polynomial

variable {F ι : Type*} [Field F] [DecidableEq ι]

/-- Reconstruct the value at `x` by Lagrange interpolation over `s`. -/
noncomputable def reconstruct (s : Finset ι) (v : ι → F) (shares : ι → F) (x : F) : F :=
  (Lagrange.interpolate s v shares).eval x

/-- Explicit Lagrange-coefficient form of reconstruction. -/
theorem reconstruct_eq_sum (s : Finset ι) (v : ι → F) (shares : ι → F) (x : F) :
    reconstruct s v shares x =
      ∑ i ∈ s, shares i * (Lagrange.basis s v i).eval x := by
  simp [reconstruct, Lagrange.interpolate_apply, eval_finsetSum]

/-- The interpolation of a low-degree polynomial reproduces it everywhere. -/
theorem reconstruct_eq_eval {s : Finset ι} {v : ι → F} (p : F[X]) (x : F)
    (hvs : Set.InjOn v s) (hp : p.degree < s.card) :
    reconstruct s v (fun i => p.eval (v i)) x = p.eval x := by
  rw [reconstruct, ← Lagrange.eq_interpolate hvs hp]

/-- Reconstruction depends only on the shares at the selected nodes. -/
theorem reconstruct_congr {s : Finset ι} {v : ι → F} {f g : ι → F}
    (h : ∀ i ∈ s, f i = g i) (x : F) :
    reconstruct s v f x = reconstruct s v g x := by
  simp only [reconstruct]
  rw [Lagrange.interpolate_eq_of_values_eq_on _ _ h]

/-- Two low-degree polynomials agreeing on distinct nodes are identical. -/
theorem eq_of_degree_lt_of_eval_eq_on {s : Finset ι} {v : ι → F} {p q : F[X]}
    (hvs : Set.InjOn v s) (hp : p.degree < s.card) (hq : q.degree < s.card)
    (h : ∀ i ∈ s, p.eval (v i) = q.eval (v i)) : p = q := by
  calc
    p = Lagrange.interpolate s v (fun i => p.eval (v i)) := Lagrange.eq_interpolate hvs hp
    _ = Lagrange.interpolate s v (fun i => q.eval (v i)) :=
      Lagrange.interpolate_eq_of_values_eq_on _ _ h
    _ = q := (Lagrange.eq_interpolate hvs hq).symm

/-- Reconstruction commutes with addition of share functions. -/
theorem reconstruct_add (s : Finset ι) (v : ι → F) (f g : ι → F) (x : F) :
    reconstruct s v (fun i => f i + g i) x =
      reconstruct s v f x + reconstruct s v g x := by
  simp only [reconstruct, ← Pi.add_apply, map_add, eval_add]

/-- Reconstruction commutes with scalar multiplication of shares. -/
theorem reconstruct_smul (s : Finset ι) (v : ι → F) (c : F) (f : ι → F) (x : F) :
    reconstruct s v (fun i => c * f i) x = c * reconstruct s v f x := by
  change (Lagrange.interpolate s v (c • f)).eval x =
    c • (Lagrange.interpolate s v f).eval x
  rw [map_smul, eval_smul]

end OhmEcdsa
