module

public import OhmEcdsa.Secp256k1
public import OhmEcdsa.Secp256k1FieldPrimality
public import Mathlib.AlgebraicGeometry.EllipticCurve.Affine.Point

public section

/-!
# Explicit secp256k1 affine points and ECDSA conversion

This module uses Mathlib's actual affine Weierstrass points over
`ZMod p`, where `p` is the proved-prime secp256k1 base-field modulus. It proves
nonsingularity, the standard base-point equation, and the x-coordinate behavior
under negation.

The final ECDSA conversion is `x.val mod q`. The unreduced x-coordinate determines
a point up to sign; after reduction modulo `q`, the same exact two-to-one claim
is deliberately **not** made. No base-point order, cofactor, discrete-log
hardness, or uniformity statement is proved here.
-/

namespace OhmEcdsa

/-- secp256k1's base field. -/
abbrev Secp256k1Field := ZMod secp256k1FieldOrder

instance : Fact (Nat.Prime secp256k1FieldOrder) := ⟨secp256k1FieldOrder_prime⟩

/-- The short Weierstrass curve `y² = x³ + 7` over secp256k1's base field. -/
@[expose] def secp256k1Curve : WeierstrassCurve.Affine Secp256k1Field where
  a₁ := 0
  a₂ := 0
  a₃ := 0
  a₄ := 0
  a₆ := 7

instance : secp256k1Curve.IsElliptic := by
  rw [WeierstrassCurve.isElliptic_iff, isUnit_iff_ne_zero]
  norm_num [secp256k1Curve, WeierstrassCurve.Δ, WeierstrassCurve.b₂,
    WeierstrassCurve.b₄, WeierstrassCurve.b₆, WeierstrassCurve.b₈]
  decide

/-- Standard base-point x-coordinate. -/
@[expose] def secp256k1GeneratorX : Secp256k1Field :=
  0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798

/-- Standard base-point y-coordinate. -/
@[expose] def secp256k1GeneratorY : Secp256k1Field :=
  0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

/-- The standard base point satisfies `y² = x³ + 7`. -/
theorem secp256k1Generator_equation :
    secp256k1Curve.Equation secp256k1GeneratorX secp256k1GeneratorY := by
  rw [WeierstrassCurve.Affine.equation_iff]
  norm_num [secp256k1Curve, secp256k1GeneratorX, secp256k1GeneratorY]
  decide

/-- The standard base point as an explicit affine curve point. -/
@[expose] def secp256k1BasePoint : secp256k1Curve.Point :=
  .mk secp256k1Generator_equation

/-- The canonical integer representative of an affine x-coordinate; infinity
has no x-coordinate. -/
def secp256k1XCoordinate : secp256k1Curve.Point → Option ℕ
  | .zero => none
  | .some x _y _h => some x.val

/-- ECDSA's conversion function: canonical x-coordinate representative reduced
modulo the proved-prime subgroup order. -/
def secp256k1Conversion (P : secp256k1Curve.Point) : Option Secp256k1Scalar :=
  (secp256k1XCoordinate P).map fun x => (x : Secp256k1Scalar)

/-- Infinity has no ECDSA conversion value. -/
theorem secp256k1Conversion_zero :
    secp256k1Conversion (0 : secp256k1Curve.Point) = none := by
  simp [secp256k1Conversion, secp256k1XCoordinate]

/-- Negation preserves the affine x-coordinate. -/
theorem secp256k1XCoordinate_neg (P : secp256k1Curve.Point) :
    secp256k1XCoordinate (-P) = secp256k1XCoordinate P := by
  cases P <;> simp [secp256k1XCoordinate,
    ← WeierstrassCurve.Affine.Point.zero_def]

/-- ECDSA conversion is invariant under nonce-point negation. -/
theorem secp256k1Conversion_neg (P : secp256k1Curve.Point) :
    secp256k1Conversion (-P) = secp256k1Conversion P := by
  simp [secp256k1Conversion, secp256k1XCoordinate_neg]

/-- Before reduction modulo `q`, equal x-coordinates characterize equality up
to sign, including the separate infinity case. -/
theorem secp256k1XCoordinate_eq_iff (P Q : secp256k1Curve.Point) :
    secp256k1XCoordinate P = secp256k1XCoordinate Q ↔ P = Q ∨ P = -Q := by
  cases P with
  | zero => cases Q <;> simp [secp256k1XCoordinate,
      ← WeierstrassCurve.Affine.Point.zero_def]
  | some x y h =>
    cases Q with
    | zero => simp [secp256k1XCoordinate, ← WeierstrassCurve.Affine.Point.zero_def]
    | some x' y' h' =>
      simp only [secp256k1XCoordinate, Option.some.injEq]
      rw [(ZMod.val_injective secp256k1FieldOrder).eq_iff]
      exact WeierstrassCurve.Affine.Point.X_eq_iff

/-- The explicit base point is not the point at infinity. -/
theorem secp256k1BasePoint_ne_zero : secp256k1BasePoint ≠ 0 := by
  exact WeierstrassCurve.Affine.Point.some_ne_zero _

/-- The explicit base point has the standard x-coordinate. -/
theorem secp256k1BasePoint_x :
    secp256k1XCoordinate secp256k1BasePoint = some secp256k1GeneratorX.val := by
  simp [secp256k1XCoordinate, secp256k1BasePoint, WeierstrassCurve.Affine.Point.mk]

end OhmEcdsa
