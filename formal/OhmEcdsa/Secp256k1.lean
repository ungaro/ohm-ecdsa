module

public import OhmEcdsa.Feldman
public import OhmEcdsa.Secp256k1Primality

public section

/-!
# secp256k1 scalar field and prime-order cyclic-group model

The scalar field is `ZMod q`, where `q` is the secp256k1 group order. For the
Feldman consistency theorem we use the additive group `ZMod q` with generator
`1` as a concrete representative of the unique order-`q` cyclic group. This
models group *algebra*, not elliptic-curve coordinates or discrete-log
hardness: representing points by exponents must never be used for a hardness
or privacy proof.
-/

namespace OhmEcdsa

open Polynomial

/-- The secp256k1 subgroup order is prime by the Lucas certificate in
`Secp256k1Primality.lean`. -/
abbrev secp256k1Order_prime : Nat.Prime secp256k1Order :=
  secp256k1Prime_fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141

instance : Fact (Nat.Prime secp256k1Order) := ⟨secp256k1Order_prime⟩

/-- secp256k1 scalars. -/
abbrev Secp256k1Scalar := ZMod secp256k1Order

/-- Exponent representative of the prime-order secp256k1 cyclic group. -/
abbrev Secp256k1Point := Secp256k1Scalar

/-- The multiplicative identity represents the base point in exponent form. -/
def secp256k1Generator : Secp256k1Point := 1

theorem secp256k1Generator_ne_zero : secp256k1Generator ≠ 0 := one_ne_zero

/-- Feldman share checking specialized to secp256k1's scalar field and cyclic
group. This is an algebraic consistency result, not a discrete-log proof. -/
theorem secp256k1_accepts_iff (p : Secp256k1Scalar[X])
    (x share : Secp256k1Scalar) :
    Accepts (F := Secp256k1Scalar) (G := Secp256k1Point)
      secp256k1Generator p x share ↔ share = p.eval x := by
  exact accepts_iff secp256k1Generator secp256k1Generator_ne_zero p x share

end OhmEcdsa
