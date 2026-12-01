module

public import Mathlib

public section

/-!
# Chaum–Pedersen DLEQ verification algebra (SPEC §4.4, §7.3)

For witness `x`, the prover uses nonce `w`, response `z = w + c·x`, and
statements `x1 = x•g1`, `x2 = x•g2`. Both verification equations follow by
linearity. The aggregate fast path is likewise complete for every choice of
public combination weights.

Fiat–Shamir challenge derivation, proof-of-knowledge extraction, zero knowledge,
and the probability that an invalid batch passes are deliberately not modeled.
-/

namespace OhmEcdsa

variable {F G : Type*} [Field F] [AddCommGroup G] [Module F G]

/-- Chaum–Pedersen response `z = w + c·x`. -/
@[expose] def dleqResponse (w c x : F) : F := w + c * x

/-- First verification equation, `z•g1 = t1 + c•x1`. -/
@[expose] def DleqAcceptsLeft (g1 x1 t1 : G) (c z : F) : Prop :=
  z • g1 = t1 + c • x1

/-- Second verification equation, `z•g2 = t2 + c•x2`. -/
@[expose] def DleqAcceptsRight (g2 x2 t2 : G) (c z : F) : Prop :=
  z • g2 = t2 + c • x2

/-- Both DLEQ verification equations. -/
@[expose] def DleqAccepts (g1 x1 g2 x2 t1 t2 : G) (c z : F) : Prop :=
  DleqAcceptsLeft g1 x1 t1 c z ∧ DleqAcceptsRight g2 x2 t2 c z

/-- The honest response passes the first verification equation. -/
theorem dleq_complete_left (g1 : G) (w c x : F) :
    DleqAcceptsLeft g1 (x • g1) (w • g1) c (dleqResponse w c x) := by
  simp [DleqAcceptsLeft, dleqResponse, add_smul, smul_smul]

/-- The honest response passes the second verification equation. -/
theorem dleq_complete_right (g2 : G) (w c x : F) :
    DleqAcceptsRight g2 (x • g2) (w • g2) c (dleqResponse w c x) := by
  simp [DleqAcceptsRight, dleqResponse, add_smul, smul_smul]

/-- Chaum–Pedersen completeness for both statements. -/
theorem dleq_complete (g1 g2 : G) (w c x : F) :
    DleqAccepts g1 (x • g1) g2 (x • g2) (w • g1) (w • g2) c
      (dleqResponse w c x) := by
  exact ⟨dleq_complete_left g1 w c x, dleq_complete_right g2 w c x⟩

/-- One side's residual, which must be zero for an accepting proof. -/
def dleqResidual (base statement commitment : G) (c z : F) : G :=
  z • base - commitment - c • statement

/-- Acceptance is equivalent to zero residual. -/
theorem dleqResidual_eq_zero_iff (base statement commitment : G) (c z : F) :
    dleqResidual base statement commitment c z = 0 ↔
      DleqAcceptsLeft base statement commitment c z := by
  simp [dleqResidual, DleqAcceptsLeft, sub_eq_iff_eq_add, add_comm]

/-- Aggregate completeness: if every individual equation accepts, every
publicly weighted sum of residuals is zero. -/
theorem dleq_batch_complete {ι : Type*} (proofs : Finset ι) (weight : ι → F)
    (base statement commitment : ι → G) (challenge response : ι → F)
    (hvalid : ∀ i ∈ proofs,
      DleqAcceptsLeft (base i) (statement i) (commitment i)
        (challenge i) (response i)) :
    ∑ i ∈ proofs, weight i •
      dleqResidual (base i) (statement i) (commitment i)
        (challenge i) (response i) = 0 := by
  apply Finset.sum_eq_zero
  intro i hi
  rw [(dleqResidual_eq_zero_iff (base i) (statement i) (commitment i)
    (challenge i) (response i)).mpr (hvalid i hi), smul_zero]

end OhmEcdsa
