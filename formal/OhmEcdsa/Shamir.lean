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

/-- Explicit coefficient computed by the Rust nested-product implementation:
`∏_{j≠i}(x-v_j) / ∏_{j≠i}(v_i-v_j)`. -/
@[expose] def lagrangeCoefficient (s : Finset ι) (v : ι → F) (i : ι) (x : F) : F :=
  (∏ j ∈ s.erase i, (x - v j)) * (∏ j ∈ s.erase i, (v i - v j))⁻¹

/-- The explicit nested-product coefficient is exactly the Lagrange basis
polynomial evaluated at `x`. This is the specification bridge for Rust's
`lagrange_coeffs_at`. -/
theorem eval_basis_eq_lagrangeCoefficient (s : Finset ι) (v : ι → F) (i : ι) (x : F) :
    (Lagrange.basis s v i).eval x = lagrangeCoefficient s v i x := by
  simp [lagrangeCoefficient, Lagrange.basis, Lagrange.basisDivisor,
    Finset.prod_mul_distrib, ← map_prod, ← Finset.prod_inv_distrib, eval_prod, mul_comm]

/-- Reconstruction in the explicit coefficient form implemented in Rust. -/
theorem reconstruct_eq_explicit_sum (s : Finset ι) (v : ι → F) (shares : ι → F) (x : F) :
    reconstruct s v shares x = ∑ i ∈ s, shares i * lagrangeCoefficient s v i x := by
  simp [reconstruct_eq_sum, eval_basis_eq_lagrangeCoefficient]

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
