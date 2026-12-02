module

public import OhmEcdsa.Feldman

public section

/-!
# Pedersen sharing and proof algebra for the C-3/H-3 candidate

This module models the equations in `docs/remediation/C3-H3.md`. A Pedersen
commitment evaluation is the sum of the two Feldman-style evaluations for the
value and blinding polynomials. The generic two-challenge lemmas establish the
algebraic extraction step for the power-opening and product Sigma protocols.

These are honest-case completeness and algebraic special-soundness results over
an abstract scalar module. They do not model random-oracle programming,
Fiat–Shamir soundness, zero knowledge, discrete-log hardness, or a full protocol
simulator, and they do not upgrade the project's UNSOUND status.
-/

namespace OhmEcdsa

open Polynomial

variable {F G : Type*} [Field F] [AddCommGroup G] [Module F G]

/-- Evaluation of a Pedersen commitment to value polynomial `p` and blinding
polynomial `b`: `p(x)•g + b(x)•h`. -/
noncomputable def pedersenEvalCommitment (g h : G) (p b : F[X]) (x : F) : G :=
  evalCommitment g p x + evalCommitment h b x

/-- Commitment evaluation commits to the value and blinding evaluations. -/
theorem pedersenEvalCommitment_eq_eval (g h : G) (p b : F[X]) (x : F) :
    pedersenEvalCommitment g h p b x = p.eval x • g + b.eval x • h := by
  simp [pedersenEvalCommitment, evalCommitment_eq_eval_smul]

/-- Pair-equality predicate for a Pedersen share `(share, blind)`. -/
@[expose] def PedersenAccepts (g h : G) (p b : F[X]) (x share blind : F) : Prop :=
  share • g + blind • h = pedersenEvalCommitment g h p b x

/-- Every correctly computed Pedersen share pair passes verification. -/
theorem pedersen_accepts_eval (g h : G) (p b : F[X]) (x : F) :
    PedersenAccepts g h p b x (p.eval x) (b.eval x) := by
  simp [PedersenAccepts, pedersenEvalCommitment_eq_eval]

/-- Pedersen commitment evaluation is additive in both polynomials. -/
theorem pedersenEvalCommitment_add (g h : G) (p q b d : F[X]) (x : F) :
    pedersenEvalCommitment g h (p + q) (b + d) x =
      pedersenEvalCommitment g h p b x + pedersenEvalCommitment g h q d x := by
  simp [pedersenEvalCommitment_eq_eval, add_smul, add_left_comm, add_assoc]

/-- Public scalar multiplication scales the value and blinding evaluations. -/
theorem pedersenEvalCommitment_smul (g h : G) (c : F) (p b : F[X]) (x : F) :
    pedersenEvalCommitment g h (c • p) (c • b) x =
      c • pedersenEvalCommitment g h p b x := by
  simp [pedersenEvalCommitment_eq_eval, smul_add, smul_smul]

/-- Adding a public constant changes only the value polynomial. -/
theorem pedersenEvalCommitment_add_const (g h : G) (p b : F[X]) (c x : F) :
    pedersenEvalCommitment g h (p + C c) b x =
      pedersenEvalCommitment g h p b x + c • g := by
  simp only [pedersenEvalCommitment_eq_eval, eval_add, eval_C, add_smul]
  abel

/-- With `h = ζ•g`, a Pedersen evaluation is evaluation of the combined
polynomial's scalar `p(x) + ζb(x)` at the single generator `g`. -/
theorem pedersenEvalCommitment_combined (g : G) (zeta : F) (p b : F[X]) (x : F) :
    pedersenEvalCommitment g (zeta • g) p b x =
      (p.eval x + zeta * b.eval x) • g := by
  simp [pedersenEvalCommitment_eq_eval, add_smul, smul_smul, mul_comm]

/-- Common Sigma response `r + c·s`. -/
@[expose] def sigmaResponse (r c s : F) : F := r + c * s

/-- One-base Sigma verification equation. -/
@[expose] def SigmaAccepts (base statement announcement : G) (c z : F) : Prop :=
  z • base = announcement + c • statement

/-- Two-base Sigma verification equation for responses `(z,z′)`. -/
@[expose] def SigmaPairAccepts
    (left right statement announcement : G) (c z z' : F) : Prop :=
  z • left + z' • right = announcement + c • statement

/-- Honest one-base response completes the verification equation. -/
theorem sigma_complete (base : G) (r c s : F) :
    SigmaAccepts base (s • base) (r • base) c (sigmaResponse r c s) := by
  simp [SigmaAccepts, sigmaResponse, add_smul, smul_smul]

/-- Honest two-base responses complete the verification equation. -/
theorem sigmaPair_complete (left right : G) (r r' c s s' : F) :
    SigmaPairAccepts left right (s • left + s' • right)
      (r • left + r' • right) c (sigmaResponse r c s)
      (sigmaResponse r' c s') := by
  simp only [SigmaPairAccepts, sigmaResponse, add_smul, smul_add, smul_smul]
  abel

/-- Response extraction from two challenges. -/
@[expose] def sigmaExtract (z₀ z₁ c₀ c₁ : F) : F :=
  (c₀ - c₁)⁻¹ * (z₀ - z₁)

/-- Algebraic special soundness for a one-base Sigma equation. -/
theorem sigmaExtract_accepted (base statement announcement : G)
    (c₀ c₁ z₀ z₁ : F) (hc : c₀ ≠ c₁)
    (h₀ : SigmaAccepts base statement announcement c₀ z₀)
    (h₁ : SigmaAccepts base statement announcement c₁ z₁) :
    sigmaExtract z₀ z₁ c₀ c₁ • base = statement := by
  simp only [SigmaAccepts] at h₀ h₁
  have hsub : (z₀ - z₁) • base = (c₀ - c₁) • statement := by
    calc
      (z₀ - z₁) • base = z₀ • base - z₁ • base := by rw [sub_smul]
      _ = (announcement + c₀ • statement) - (announcement + c₁ • statement) := by
        rw [h₀, h₁]
      _ = (c₀ - c₁) • statement := by
        rw [sub_smul]
        abel
  simp only [sigmaExtract, ← smul_smul]
  rw [hsub, smul_smul]
  have hc' : c₀ - c₁ ≠ 0 := sub_ne_zero.mpr hc
  rw [inv_mul_cancel₀ hc', one_smul]

/-- Algebraic special soundness for a two-base Sigma equation. -/
theorem sigmaPairExtract_accepted (left right statement announcement : G)
    (c₀ c₁ z₀ z₁ z₀' z₁' : F) (hc : c₀ ≠ c₁)
    (h₀ : SigmaPairAccepts left right statement announcement c₀ z₀ z₀')
    (h₁ : SigmaPairAccepts left right statement announcement c₁ z₁ z₁') :
    sigmaExtract z₀ z₁ c₀ c₁ • left + sigmaExtract z₀' z₁' c₀ c₁ • right =
      statement := by
  simp only [SigmaPairAccepts] at h₀ h₁
  have hsub : (z₀ - z₁) • left + (z₀' - z₁') • right =
      (c₀ - c₁) • statement := by
    calc
      (z₀ - z₁) • left + (z₀' - z₁') • right =
          (z₀ • left + z₀' • right) - (z₁ • left + z₁' • right) := by
        simp only [sub_smul]
        abel
      _ = (announcement + c₀ • statement) - (announcement + c₁ • statement) := by
        rw [h₀, h₁]
      _ = (c₀ - c₁) • statement := by
        rw [sub_smul]
        abel
  simp only [sigmaExtract, ← smul_smul]
  rw [← smul_add, hsub, smul_smul]
  have hc' : c₀ - c₁ ≠ 0 := sub_ne_zero.mpr hc
  rw [inv_mul_cancel₀ hc', one_smul]

/-- Acceptance of the C-3/H-3 `OpenPower` proof. -/
@[expose] def OpenPowerAccepts (g h base commitment power announcement₁ announcement₂ : G)
    (c z z' : F) : Prop :=
  SigmaPairAccepts g h commitment announcement₁ c z z' ∧
    SigmaAccepts base power announcement₂ c z

/-- Honest `OpenPower` transcripts verify. -/
theorem openPower_complete (g h base : G) (r r' c s s' : F) :
    OpenPowerAccepts g h base (s • g + s' • h) (s • base)
      (r • g + r' • h) (r • base) c
      (sigmaResponse r c s) (sigmaResponse r' c s') := by
  exact ⟨sigmaPair_complete g h r r' c s s', sigma_complete base r c s⟩

/-- Two `OpenPower` transcripts extract a pair satisfying both public
statements. -/
theorem openPower_extract (g h base commitment power announcement₁ announcement₂ : G)
    (c₀ c₁ z₀ z₁ z₀' z₁' : F) (hc : c₀ ≠ c₁)
    (h₀ : OpenPowerAccepts g h base commitment power announcement₁ announcement₂
      c₀ z₀ z₀')
    (h₁ : OpenPowerAccepts g h base commitment power announcement₁ announcement₂
      c₁ z₁ z₁') :
    sigmaExtract z₀ z₁ c₀ c₁ • g + sigmaExtract z₀' z₁' c₀ c₁ • h = commitment ∧
      sigmaExtract z₀ z₁ c₀ c₁ • base = power := by
  exact ⟨sigmaPairExtract_accepted g h commitment announcement₁ c₀ c₁ z₀ z₁ z₀' z₁'
      hc h₀.1 h₁.1,
    sigmaExtract_accepted base power announcement₂ c₀ c₁ z₀ z₁ hc h₀.2 h₁.2⟩

/-- Acceptance of the C-3/H-3 Pedersen product proof. -/
@[expose] def PedersenProductAccepts
    (g h inputA inputB product announcement₁ announcement₂ : G)
    (c zb zb' zy : F) : Prop :=
  SigmaPairAccepts g h inputB announcement₁ c zb zb' ∧
    SigmaPairAccepts inputA h product announcement₂ c zb zy

/-- Honest Pedersen product transcripts verify. -/
theorem pedersenProduct_complete (g h inputA : G) (rb rb' ry c b b' y : F) :
    PedersenProductAccepts g h inputA (b • g + b' • h) (b • inputA + y • h)
      (rb • g + rb' • h) (rb • inputA + ry • h) c
      (sigmaResponse rb c b) (sigmaResponse rb' c b') (sigmaResponse ry c y) := by
  exact ⟨sigmaPair_complete g h rb rb' c b b',
    sigmaPair_complete inputA h rb ry c b y⟩

/-- Two product-proof transcripts extract the claimed product witnesses. -/
theorem pedersenProduct_extract
    (g h inputA inputB product announcement₁ announcement₂ : G)
    (c₀ c₁ zb₀ zb₁ zb₀' zb₁' zy₀ zy₁ : F) (hc : c₀ ≠ c₁)
    (h₀ : PedersenProductAccepts g h inputA inputB product announcement₁ announcement₂
      c₀ zb₀ zb₀' zy₀)
    (h₁ : PedersenProductAccepts g h inputA inputB product announcement₁ announcement₂
      c₁ zb₁ zb₁' zy₁) :
    sigmaExtract zb₀ zb₁ c₀ c₁ • g + sigmaExtract zb₀' zb₁' c₀ c₁ • h = inputB ∧
      sigmaExtract zb₀ zb₁ c₀ c₁ • inputA + sigmaExtract zy₀ zy₁ c₀ c₁ • h =
        product := by
  exact ⟨sigmaPairExtract_accepted g h inputB announcement₁ c₀ c₁ zb₀ zb₁ zb₀' zb₁'
      hc h₀.1 h₁.1,
    sigmaPairExtract_accepted inputA h product announcement₂ c₀ c₁ zb₀ zb₁ zy₀ zy₁
      hc h₀.2 h₁.2⟩

/-- The product witness `y = c′ − a′·b` gives the committed product relation. -/
theorem pedersen_product_relation (g h : G) (a a' b c' : F) :
    b • (a • g + a' • h) + (c' - a' * b) • h = (a * b) • g + c' • h := by
  simp only [smul_add, sub_smul, smul_smul]
  rw [mul_comm b a, mul_comm b a']
  abel

/-- The signing value/blind pair is the same public linear combination as the
Pedersen commitment context. -/
theorem pedersen_sign_pair_relation (g h : G) (m r u u' z z' : F) :
    (m * u + r * z) • g + (m * u' + r * z') • h =
      m • (u • g + u' • h) + r • (z • g + z' • h) := by
  simp only [add_smul, smul_add, smul_smul]
  abel

end OhmEcdsa
