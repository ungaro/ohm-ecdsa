module

public import Mathlib

public section

/-!
# Certified signing intent safety (C-1/H-1 remediation)

This module models the revision-6 signing-certificate layer. It proves quorum
intersection and the I1–I5 abstract state-machine invariants. Signature
unforgeability, persistent-state conformance, running-machine non-rollback, and
the scheduled broadcast proof are explicit external obligations.
-/

namespace OhmEcdsa

/-- The acknowledgement threshold `q = floor((n+f)/2)+1`. -/
@[expose] def acknowledgementQuorum (n f : ℕ) : ℕ := (n + f) / 2 + 1

/-- Two acknowledgement quorums intersect in at least `f+1` positions. -/
theorem acknowledgementQuorum_intersection (n f : ℕ) :
    f + 1 ≤ 2 * acknowledgementQuorum n f - n := by
  unfold acknowledgementQuorum
  omega

variable {ι D : Type*} [DecidableEq ι]

/-- Two sufficiently large certificates over one committee share a signer outside
any corrupt set of cardinality at most `f`. -/
theorem certificates_share_honest
    {committee corrupt C₁ C₂ : Finset ι} {f : ℕ}
    (hC₁sub : C₁ ⊆ committee) (hC₂sub : C₂ ⊆ committee)
    (hC₁ : acknowledgementQuorum committee.card f ≤ C₁.card)
    (hC₂ : acknowledgementQuorum committee.card f ≤ C₂.card)
    (hcorrupt : corrupt.card ≤ f) :
    ∃ i, i ∈ C₁ ∧ i ∈ C₂ ∧ i ∉ corrupt := by
  have hunion : (C₁ ∪ C₂).card ≤ committee.card :=
    Finset.card_le_card (Finset.union_subset hC₁sub hC₂sub)
  have hcard := Finset.card_inter_add_card_union C₁ C₂
  have hbound := acknowledgementQuorum_intersection committee.card f
  have hinter : f + 1 ≤ (C₁ ∩ C₂).card := by
    dsimp only [acknowledgementQuorum] at *
    omega
  by_contra h
  have hsub : C₁ ∩ C₂ ⊆ corrupt := by
    intro i hi
    by_contra hiCorrupt
    exact h ⟨i, (Finset.mem_inter.mp hi).1, (Finset.mem_inter.mp hi).2, hiCorrupt⟩
  have hle := Finset.card_le_card hsub
  omega

/-- If each honest party acknowledges at most one intent, two valid certificates
cannot certify different intents. -/
theorem certified_intents_unique
    {committee corrupt C₁ C₂ : Finset ι} {f : ℕ}
    {intent₁ intent₂ : D} (Acknowledged : ι → D → Prop)
    (hC₁sub : C₁ ⊆ committee) (hC₂sub : C₂ ⊆ committee)
    (hC₁ : acknowledgementQuorum committee.card f ≤ C₁.card)
    (hC₂ : acknowledgementQuorum committee.card f ≤ C₂.card)
    (hcorrupt : corrupt.card ≤ f)
    (hack₁ : ∀ i ∈ C₁, Acknowledged i intent₁)
    (hack₂ : ∀ i ∈ C₂, Acknowledged i intent₂)
    (hunique : ∀ i, i ∉ corrupt → ∀ a b,
      Acknowledged i a → Acknowledged i b → a = b) :
    intent₁ = intent₂ := by
  obtain ⟨i, hi₁, hi₂, hiHonest⟩ :=
    certificates_share_honest hC₁sub hC₂sub hC₁ hC₂ hcorrupt
  exact hunique i hiHonest intent₁ intent₂ (hack₁ i hi₁) (hack₂ i hi₂)

/-! ## Abstract per-node signing state

`live` is positive, in-memory provenance. `acked` and `released` are persistent
choices keyed externally by `(X,id)`; `retired` is set on process start. `burn`
and `release` erase `live`. The model deliberately excludes running-machine
rollback, which could rewind all fields together.
-/

variable {R D : Type*}

structure SigningState (R D : Type*) where
  live : Option R
  burned : Bool
  acked : Option D
  released : Option D
  retired : Bool

def signingInitial : SigningState R D :=
  ⟨none, false, none, none, false⟩

/-- Atomic valid transition. Session validity, record identity, record/intent
matching, certificate validity, and authorization are explicit predicates. -/
inductive SigningStep
    (sessionValid recordUnique : R → Prop) (intentMatches : R → D → Prop)
    (certified authorized : D → Prop) : SigningState R D → SigningState R D → Prop where
  | complete (s : SigningState R D) (record : R)
      (hlive : s.live = none) (hretired : s.retired = false)
      (hburned : s.burned = false) (hacked : s.acked = none)
      (hreled : s.released = none)
      (hsession : sessionValid record) (hunique : recordUnique record) :
      SigningStep sessionValid recordUnique intentMatches certified authorized s
        { s with live := some record }
  | acknowledge (s : SigningState R D) (record : R) (intent : D)
      (hlive : s.live = some record) (hretired : s.retired = false)
      (hburned : s.burned = false) (hacked : s.acked = none)
      (hreled : s.released = none) (hmatch : intentMatches record intent) :
      SigningStep sessionValid recordUnique intentMatches certified authorized s
        { s with burned := true, acked := some intent }
  | release (s : SigningState R D) (record : R) (intent : D)
      (hlive : s.live = some record) (hretired : s.retired = false)
      (hburned : s.burned = true) (hacked : s.acked = some intent)
      (hreled : s.released = none) (hmatch : intentMatches record intent)
      (hcertified : certified intent) (hauthorized : authorized intent) :
      SigningStep sessionValid recordUnique intentMatches certified authorized s
        { s with live := none, released := some intent }
  | burn (s : SigningState R D) :
      SigningStep sessionValid recordUnique intentMatches certified authorized s
        { s with live := none, burned := true }
  | restart (s : SigningState R D) :
      SigningStep sessionValid recordUnique intentMatches certified authorized s
        { s with live := none, retired := true }

/-- Finite valid execution of the abstract signing driver. -/
inductive SigningTrace
    (sessionValid recordUnique : R → Prop) (intentMatches : R → D → Prop)
    (certified authorized : D → Prop) : SigningState R D → SigningState R D → Prop where
  | refl (s : SigningState R D) :
      SigningTrace sessionValid recordUnique intentMatches certified authorized s s
  | step {s t u : SigningState R D}
      (hstep : SigningStep sessionValid recordUnique intentMatches certified authorized s t)
      (htrace : SigningTrace sessionValid recordUnique intentMatches certified authorized t u) :
      SigningTrace sessionValid recordUnique intentMatches certified authorized s u

/-- An existing acknowledgement survives every later valid transition. -/
theorem signingStep_ack_stable
    (sessionValid recordUnique : R → Prop) (intentMatches : R → D → Prop)
    (certified authorized : D → Prop) {s t : SigningState R D}
    (hstep : SigningStep sessionValid recordUnique intentMatches certified authorized s t)
    {intent : D} (h : s.acked = some intent) :
    t.acked = some intent := by
  cases hstep <;> simp_all

/-- Persistent acknowledgement remains fixed under every finite continuation. -/
theorem signingTrace_ack_stable
    (sessionValid recordUnique : R → Prop) (intentMatches : R → D → Prop)
    (certified authorized : D → Prop) {s t : SigningState R D}
    (htrace : SigningTrace sessionValid recordUnique intentMatches certified authorized s t)
    {intent : D} (h : s.acked = some intent) :
    t.acked = some intent := by
  induction htrace with
  | refl => exact h
  | step hstep _ ih => exact ih (signingStep_ack_stable _ _ _ _ _ hstep h)

/-- Creating an acknowledgement requires positive live provenance and a matching
record/intent relation. -/
theorem acknowledge_requires_live
    (sessionValid recordUnique : R → Prop) (intentMatches : R → D → Prop)
    (certified authorized : D → Prop) {s t : SigningState R D} {intent : D}
    (hstep : SigningStep sessionValid recordUnique intentMatches certified authorized s t)
    (hprev : s.acked = none) (h : t.acked = some intent) :
    ∃ record, s.live = some record ∧ intentMatches record intent := by
  cases hstep <;> simp_all

/-- Release safety: every released intent has the same persistent acknowledgement
and a prior burn. -/
def ReleaseSafe (s : SigningState R D) : Prop :=
  ∀ intent, s.released = some intent → s.acked = some intent ∧ s.burned = true

/-- The release guard establishes and every other valid transition preserves
`ReleaseSafe`. -/
theorem signingStep_releaseSafe
    (sessionValid recordUnique : R → Prop) (intentMatches : R → D → Prop)
    (certified authorized : D → Prop) {s t : SigningState R D}
    (hstep : SigningStep sessionValid recordUnique intentMatches certified authorized s t)
    (h : ReleaseSafe s) : ReleaseSafe t := by
  intro intent hreleased
  cases hstep <;> simp_all [ReleaseSafe]

/-- Every finite valid execution preserves release safety. -/
theorem signingTrace_releaseSafe
    (sessionValid recordUnique : R → Prop) (intentMatches : R → D → Prop)
    (certified authorized : D → Prop) {s t : SigningState R D}
    (htrace : SigningTrace sessionValid recordUnique intentMatches certified authorized s t)
    (h : ReleaseSafe s) : ReleaseSafe t := by
  induction htrace with
  | refl => exact h
  | step hstep _ ih => exact ih (signingStep_releaseSafe _ _ _ _ _ hstep h)

/-- An existing release choice survives every later valid transition. -/
theorem signingStep_released_stable
    (sessionValid recordUnique : R → Prop) (intentMatches : R → D → Prop)
    (certified authorized : D → Prop) {s t : SigningState R D}
    (hstep : SigningStep sessionValid recordUnique intentMatches certified authorized s t)
    {intent : D} (h : s.released = some intent) :
    t.released = some intent := by
  cases hstep <;> simp_all

/-- Persistent release remains fixed under every finite continuation. -/
theorem signingTrace_released_stable
    (sessionValid recordUnique : R → Prop) (intentMatches : R → D → Prop)
    (certified authorized : D → Prop) {s t : SigningState R D}
    (htrace : SigningTrace sessionValid recordUnique intentMatches certified authorized s t)
    {intent : D} (h : s.released = some intent) :
    t.released = some intent := by
  induction htrace with
  | refl => exact h
  | step hstep _ ih => exact ih (signingStep_released_stable _ _ _ _ _ hstep h)

/-- Once retired by process start, no valid transition creates live provenance or
changes either persistent intent choice. -/
theorem signingStep_retired
    (sessionValid recordUnique : R → Prop) (intentMatches : R → D → Prop)
    (certified authorized : D → Prop) {s t : SigningState R D}
    (hstep : SigningStep sessionValid recordUnique intentMatches certified authorized s t)
    (hlive : s.live = none) (hretired : s.retired = true) :
    t.live = none ∧ t.acked = s.acked ∧ t.released = s.released ∧ t.retired = true := by
  cases hstep <;> simp_all

/-- Retirement is stable under finite valid traces: no post-restart
acknowledgement or release can be created for old state. -/
theorem signingTrace_retired
    (sessionValid recordUnique : R → Prop) (intentMatches : R → D → Prop)
    (certified authorized : D → Prop) {s t : SigningState R D}
    (htrace : SigningTrace sessionValid recordUnique intentMatches certified authorized s t)
    (hlive : s.live = none) (hretired : s.retired = true) :
    t.live = none ∧ t.acked = s.acked ∧ t.released = s.released ∧ t.retired = true := by
  induction htrace with
  | refl => exact ⟨hlive, rfl, rfl, hretired⟩
  | step hstep _ ih =>
      have hnext := signingStep_retired _ _ _ _ _ hstep hlive hretired
      have hrest := ih hnext.1 hnext.2.2.2
      exact ⟨hrest.1, hrest.2.1.trans hnext.2.1,
        hrest.2.2.1.trans hnext.2.2.1, hrest.2.2.2⟩

/-- Composition with certificate intersection: if both certificates bind their
signers' persistent acknowledgement states, they certify the same intent. -/
theorem certified_states_intents_unique
    {ι R D : Type*} [DecidableEq ι]
    {committee corrupt C₁ C₂ : Finset ι} {f : ℕ} {intent₁ intent₂ : D}
    (states : ι → SigningState R D)
    (hC₁sub : C₁ ⊆ committee) (hC₂sub : C₂ ⊆ committee)
    (hC₁ : acknowledgementQuorum committee.card f ≤ C₁.card)
    (hC₂ : acknowledgementQuorum committee.card f ≤ C₂.card)
    (hcorrupt : corrupt.card ≤ f)
    (hack₁ : ∀ i ∈ C₁, i ∉ corrupt → (states i).acked = some intent₁)
    (hack₂ : ∀ i ∈ C₂, i ∉ corrupt → (states i).acked = some intent₂) :
    intent₁ = intent₂ := by
  obtain ⟨i, hi₁, hi₂, hiHonest⟩ :=
    certificates_share_honest hC₁sub hC₂sub hC₁ hC₂ hcorrupt
  have ha := hack₁ i hi₁ hiHonest
  have hb := hack₂ i hi₂ hiHonest
  rw [ha] at hb
  exact Option.some.inj hb

end OhmEcdsa
