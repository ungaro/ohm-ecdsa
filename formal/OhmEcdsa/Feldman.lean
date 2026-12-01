module

public import Mathlib

public section

/-!
# Feldman commitments and verified shares (SPEC §4.2)

`G` is an additive group with an action of the scalar field `F`. The generator
is represented by `g : G`. For secp256k1, the required `NoZeroSMulDivisors`
hypothesis follows from the prime-order group structure; it is kept explicit
here rather than silently treating an arbitrary module as a cryptographic
group.
-/

namespace OhmEcdsa

open Polynomial

variable {F G : Type*} [Field F] [AddCommGroup G] [Module F G]

/-- The coefficient commitment `A_e = a_e • g`. -/
def commit (g : G) (p : F[X]) : ℕ → G := fun e => p.coeff e • g

/-- Public commitment evaluation `Σ_e x^e • A_e` over nonzero coefficients. -/
noncomputable def evalCommitment (g : G) (p : F[X]) (x : F) : G :=
  p.sum fun e _a => x ^ e • commit g p e

/-- Evaluating a Feldman commitment commits to the polynomial evaluation. -/
theorem evalCommitment_eq_eval_smul (g : G) (p : F[X]) (x : F) :
    evalCommitment g p x = p.eval x • g := by
  simp [evalCommitment, commit, Polynomial.eval_eq_sum, Polynomial.sum,
    Finset.sum_smul, smul_smul, mul_comm]

/-- The point-equality predicate used to verify an opened share. -/
@[expose] def Accepts (g : G) (p : F[X]) (x : F) (share : F) : Prop :=
  share • g = evalCommitment g p x

/-- Every correctly computed share passes the Feldman point check. -/
theorem accepts_eval (g : G) (p : F[X]) (x : F) :
    Accepts g p x (p.eval x) := by
  simp [Accepts, evalCommitment_eq_eval_smul]

/-- Over a prime-order group, exactly the correct scalar share is accepted. -/
theorem accepts_iff [NoZeroSMulDivisors F G] (g : G) (hg : g ≠ 0) (p : F[X])
    (x : F) (share : F) : Accepts g p x share ↔ share = p.eval x := by
  rw [Accepts, evalCommitment_eq_eval_smul]
  constructor
  · intro h
    have hz : (share - p.eval x) • g = 0 := by
      rw [sub_smul, h, sub_self]
    rcases smul_eq_zero.mp hz with hs | hg'
    · exact sub_eq_zero.mp hs
    · exact (hg hg').elim
  · rintro rfl
    rfl

/-- Feldman commitment evaluation is additive in the committed polynomial. -/
theorem evalCommitment_add (g : G) (p q : F[X]) (x : F) :
    evalCommitment g (p + q) x = evalCommitment g p x + evalCommitment g q x := by
  simp [evalCommitment_eq_eval_smul, add_smul]

end OhmEcdsa
