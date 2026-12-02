module

public import OhmEcdsa.IntentSafety

public section

/-!
# Event-sourced certified signing system

This module closes the I5 gap left by `IntentSafety`: every node carries append-
only acknowledgement/release event histories, certificates are sets of actual
acknowledgement events, and an honest release requires a certificate. Byzantine
nodes may append arbitrary events. Restart and disk rollback retain history but
retire the old id, preventing any later honest acknowledgement or release.
-/

namespace OhmEcdsa

variable {D : Type*}

/-- Event-sourced state for one node and one externally supplied `(X,id)`. -/
structure IntentNodeState (D : Type*) where
  live : Bool
  burned : Bool
  retired : Bool
  ackEvents : List D
  releaseEvents : List D

def intentNodeInitial : IntentNodeState D :=
  ⟨false, false, false, [], []⟩

/-- Honest local transitions other than release. Restart and rollback preserve
history; rollback clears live/persistent fields and retires the id. -/
inductive HonestLocalStep : IntentNodeState D → IntentNodeState D → Prop where
  | complete (s : IntentNodeState D)
      (hlive : s.live = false) (hretired : s.retired = false)
      (hburned : s.burned = false) (hacks : s.ackEvents = [])
      (hreleases : s.releaseEvents = []) :
      HonestLocalStep s { s with live := true }
  | acknowledge (s : IntentNodeState D) (intent : D)
      (hlive : s.live = true) (hretired : s.retired = false)
      (hburned : s.burned = false) (hacks : s.ackEvents = [])
      (_hreleases : s.releaseEvents = []) :
      HonestLocalStep s { s with burned := true, ackEvents := [intent] }
  | burn (s : IntentNodeState D) :
      HonestLocalStep s { s with live := false, burned := true }
  | restart (s : IntentNodeState D) :
      HonestLocalStep s { s with live := false, retired := true }
  | rollback (s : IntentNodeState D) :
      HonestLocalStep s
        ⟨false, false, true, s.ackEvents, s.releaseEvents⟩

/-- A certificate is a sufficiently large set of actual acknowledgement events,
not an opaque predicate. Histories may belong to honest or Byzantine signers. -/
def CertifiedBy {ι : Type*} [DecidableEq ι]
    (states : ι → IntentNodeState D) (committee : Finset ι) (f : ℕ) (intent : D) : Prop :=
  ∃ signers : Finset ι, signers ⊆ committee ∧
    acknowledgementQuorum committee.card f ≤ signers.card ∧
    ∀ i ∈ signers, intent ∈ (states i).ackEvents

/-- State after an honest certified release. -/
def releaseNode (s : IntentNodeState D) (intent : D) : IntentNodeState D :=
  { s with live := false, burned := true, releaseEvents := [intent] }

variable {ι : Type*} [DecidableEq ι]

/-- Interleaved system transition. Only honest nodes use the guarded local and
release rules; Byzantine nodes append arbitrary acknowledgement/release events. -/
inductive IntentSystemStep (committee corrupt : Finset ι) (f : ℕ)
    (authorized : D → Prop) :
    (ι → IntentNodeState D) → (ι → IntentNodeState D) → Prop where
  | honestLocal (states : ι → IntentNodeState D) (i : ι) (next : IntentNodeState D)
      (hi : i ∉ corrupt) (hstep : HonestLocalStep (states i) next) :
      IntentSystemStep committee corrupt f authorized states (Function.update states i next)
  | honestRelease (states : ι → IntentNodeState D) (i : ι) (intent : D)
      (hi : i ∉ corrupt)
      (hlive : (states i).live = true) (hretired : (states i).retired = false)
      (hburned : (states i).burned = true)
      (hacks : (states i).ackEvents = [intent])
      (hreleases : (states i).releaseEvents = [])
      (hcertified : CertifiedBy states committee f intent)
      (hauthorized : authorized intent) :
      IntentSystemStep committee corrupt f authorized states
        (Function.update states i (releaseNode (states i) intent))
  | byzantineAck (states : ι → IntentNodeState D) (i : ι) (intent : D)
      (hi : i ∈ corrupt) :
      IntentSystemStep committee corrupt f authorized states
        (Function.update states i
          { (states i) with ackEvents := (states i).ackEvents ++ [intent] })
  | byzantineRelease (states : ι → IntentNodeState D) (i : ι) (intent : D)
      (hi : i ∈ corrupt) :
      IntentSystemStep committee corrupt f authorized states
        (Function.update states i
          { (states i) with releaseEvents := (states i).releaseEvents ++ [intent] })

/-- Finite interleaving of per-node honest traces and arbitrary Byzantine events. -/
inductive IntentSystemTrace (committee corrupt : Finset ι) (f : ℕ)
    (authorized : D → Prop) :
    (ι → IntentNodeState D) → (ι → IntentNodeState D) → Prop where
  | refl (states : ι → IntentNodeState D) :
      IntentSystemTrace committee corrupt f authorized states states
  | step {states middle final : ι → IntentNodeState D}
      (hstep : IntentSystemStep committee corrupt f authorized states middle)
      (htrace : IntentSystemTrace committee corrupt f authorized middle final) :
      IntentSystemTrace committee corrupt f authorized states final

/-- Honest-node history safety: at most one acknowledgement and release, and every
release has exactly its acknowledgement event. -/
def NodeSafe (s : IntentNodeState D) : Prop :=
  s.ackEvents.length ≤ 1 ∧ s.releaseEvents.length ≤ 1 ∧
    ∀ intent, intent ∈ s.releaseEvents → s.ackEvents = [intent]

/-- Every guarded honest local transition preserves `NodeSafe`. -/
theorem honestLocalStep_nodeSafe {s t : IntentNodeState D}
    (hstep : HonestLocalStep s t) (h : NodeSafe s) : NodeSafe t := by
  cases hstep with
  | complete _ _ _ _ _ => simp_all [NodeSafe]
  | acknowledge _ _ _ _ _ _ => simp_all [NodeSafe]
  | burn => exact h
  | restart => exact h
  | rollback => exact h

/-- A certified release preserves history safety. -/
theorem releaseNode_nodeSafe {s : IntentNodeState D} {intent : D}
    (hacks : s.ackEvents = [intent]) (_hreleases : s.releaseEvents = []) :
    NodeSafe (releaseNode s intent) := by
  simp [NodeSafe, releaseNode, hacks]

/-- A list of length at most one cannot contain two different values. -/
theorem mem_unique_of_length_le_one {xs : List D} (h : xs.length ≤ 1)
    {a b : D} (ha : a ∈ xs) (hb : b ∈ xs) : a = b := by
  cases xs with
  | nil => simp at ha
  | cons x rest =>
      have hrestLength : rest.length = 0 :=
        Nat.eq_zero_of_le_zero (by simpa using h)
      have hrest : rest = [] := List.length_eq_zero_iff.mp hrestLength
      subst rest
      simp at ha hb
      exact ha.trans hb.symm

/-- Honest acknowledgement events are unique. -/
theorem nodeSafe_ack_unique {s : IntentNodeState D} (h : NodeSafe s)
    {a b : D} (ha : a ∈ s.ackEvents) (hb : b ∈ s.ackEvents) : a = b :=
  mem_unique_of_length_le_one h.1 ha hb

/-- Honest-node history safety is preserved by every system transition. -/
theorem intentSystemStep_nodeSafe
    (committee corrupt : Finset ι) (f : ℕ) (authorized : D → Prop)
    {states next : ι → IntentNodeState D}
    (hstep : IntentSystemStep committee corrupt f authorized states next)
    {j : ι} (hj : j ∉ corrupt) (h : NodeSafe (states j)) :
    NodeSafe (next j) := by
  cases hstep with
  | honestLocal i nextNode hi hlocal =>
      by_cases hij : i = j
      · subst j
        rw [Function.update_self]
        exact honestLocalStep_nodeSafe hlocal h
      · rw [Function.update_of_ne (Ne.symm hij)]
        exact h
  | honestRelease i intent hi hlive hretired hburned hacks hreleases hcert hauth =>
      by_cases hij : i = j
      · subst j
        rw [Function.update_self]
        exact releaseNode_nodeSafe hacks hreleases
      · rw [Function.update_of_ne (Ne.symm hij)]
        exact h
  | byzantineAck i intent hi =>
      by_cases hij : i = j
      · subst j
        exact (hj hi).elim
      · rw [Function.update_of_ne (Ne.symm hij)]
        exact h
  | byzantineRelease i intent hi =>
      by_cases hij : i = j
      · subst j
        exact (hj hi).elim
      · rw [Function.update_of_ne (Ne.symm hij)]
        exact h

/-- Honest-node history safety survives every finite system trace. -/
theorem intentSystemTrace_nodeSafe
    (committee corrupt : Finset ι) (f : ℕ) (authorized : D → Prop)
    {initial final : ι → IntentNodeState D}
    (htrace : IntentSystemTrace committee corrupt f authorized initial final)
    {j : ι} (hj : j ∉ corrupt) (h : NodeSafe (initial j)) :
    NodeSafe (final j) := by
  induction htrace with
  | refl => exact h
  | step hstep _ ih =>
      exact ih (intentSystemStep_nodeSafe _ _ _ _ hstep hj h)

/-- Two history-based certificates agree because their shared honest signer has
at most one acknowledgement event. -/
theorem certified_histories_unique
    {committee corrupt : Finset ι} {f : ℕ} {intent₁ intent₂ : D}
    {states : ι → IntentNodeState D}
    (hcert₁ : CertifiedBy states committee f intent₁)
    (hcert₂ : CertifiedBy states committee f intent₂)
    (hcorrupt : corrupt.card ≤ f)
    (hsafe : ∀ i, i ∉ corrupt → NodeSafe (states i)) :
    intent₁ = intent₂ := by
  rcases hcert₁ with ⟨C₁, hsub₁, hq₁, hmem₁⟩
  rcases hcert₂ with ⟨C₂, hsub₂, hq₂, hmem₂⟩
  exact certified_intents_unique (fun i intent => intent ∈ (states i).ackEvents)
    hsub₁ hsub₂ hq₁ hq₂ hcorrupt hmem₁ hmem₂
    (fun i hi _ _ ha hb => nodeSafe_ack_unique (hsafe i hi) ha hb)

/-- Local transitions do not change release history. -/
theorem honestLocalStep_releaseEvents {s t : IntentNodeState D}
    (hstep : HonestLocalStep s t) : t.releaseEvents = s.releaseEvents := by
  cases hstep <;> rfl

/-- Local transitions never remove acknowledgement events. -/
theorem honestLocalStep_ack_mono {s t : IntentNodeState D}
    (hstep : HonestLocalStep s t) {intent : D} (h : intent ∈ s.ackEvents) :
    intent ∈ t.ackEvents := by
  cases hstep <;> simp_all

/-- System transitions never remove acknowledgement events. -/
theorem intentSystemStep_ack_mono
    (committee corrupt : Finset ι) (f : ℕ) (authorized : D → Prop)
    {states next : ι → IntentNodeState D}
    (hstep : IntentSystemStep committee corrupt f authorized states next)
    {j : ι} {intent : D} (h : intent ∈ (states j).ackEvents) :
    intent ∈ (next j).ackEvents := by
  cases hstep with
  | honestLocal i nextNode hi hlocal =>
      by_cases hij : i = j
      · subst j
        rw [Function.update_self]
        exact honestLocalStep_ack_mono hlocal h
      · rw [Function.update_of_ne (Ne.symm hij)]
        exact h
  | honestRelease i releasedIntent hi hlive hretired hburned hacks hreleases hcert hauth =>
      by_cases hij : i = j
      · subst j
        rw [Function.update_self]
        exact h
      · rw [Function.update_of_ne (Ne.symm hij)]
        exact h
  | byzantineAck i newIntent hi =>
      by_cases hij : i = j
      · subst j
        rw [Function.update_self]
        exact List.mem_append_left _ h
      · rw [Function.update_of_ne (Ne.symm hij)]
        exact h
  | byzantineRelease i releasedIntent hi =>
      by_cases hij : i = j
      · subst j
        rw [Function.update_self]
        exact h
      · rw [Function.update_of_ne (Ne.symm hij)]
        exact h

/-- Certificates persist under every system transition. -/
theorem certifiedBy_mono
    (committee corrupt : Finset ι) (f : ℕ) (authorized : D → Prop)
    {states next : ι → IntentNodeState D} {intent : D}
    (hstep : IntentSystemStep committee corrupt f authorized states next)
    (h : CertifiedBy states committee f intent) :
    CertifiedBy next committee f intent := by
  rcases h with ⟨signers, hsub, hq, hmem⟩
  exact ⟨signers, hsub, hq, fun i hi =>
    intentSystemStep_ack_mono _ _ _ _ hstep (hmem i hi)⟩

/-- Every honest release in history has a certificate in the current history. -/
def ReleaseCertified (committee corrupt : Finset ι) (f : ℕ)
    (states : ι → IntentNodeState D) : Prop :=
  ∀ i, i ∉ corrupt → ∀ intent, intent ∈ (states i).releaseEvents →
    CertifiedBy states committee f intent

/-- The certificate requirement is established by honest release and preserved by
all transitions, including restart and rollback. -/
theorem intentSystemStep_releaseCertified
    (committee corrupt : Finset ι) (f : ℕ) (authorized : D → Prop)
    {states next : ι → IntentNodeState D}
    (hstep : IntentSystemStep committee corrupt f authorized states next)
    (h : ReleaseCertified committee corrupt f states) :
    ReleaseCertified committee corrupt f next := by
  have hstepOriginal := hstep
  cases hstep with
  | honestLocal i nextNode hi hlocal =>
      intro j hj intent hint
      by_cases hij : i = j
      · subst j
        rw [Function.update_self] at hint
        rw [honestLocalStep_releaseEvents hlocal] at hint
        exact certifiedBy_mono _ _ _ _ hstepOriginal (h i hi intent hint)
      · rw [Function.update_of_ne (Ne.symm hij)] at hint
        exact certifiedBy_mono _ _ _ _ hstepOriginal (h j hj intent hint)
  | honestRelease i releasedIntent hi hlive hretired hburned hacks hreleases hcert hauth =>
      intro j hj intent hint
      by_cases hij : i = j
      · subst j
        rw [Function.update_self] at hint
        have hnew : intent ∈ (releaseNode (states i) releasedIntent).releaseEvents := hint
        change intent ∈ [releasedIntent] at hnew
        have heq : intent = releasedIntent := by simpa using hnew
        subst intent
        exact certifiedBy_mono _ _ _ _ hstepOriginal hcert
      · rw [Function.update_of_ne (Ne.symm hij)] at hint
        exact certifiedBy_mono _ _ _ _ hstepOriginal (h j hj intent hint)
  | byzantineAck i newIntent hi =>
      intro j hj intent hint
      by_cases hij : i = j
      · subst j
        exact (hj hi).elim
      · rw [Function.update_of_ne (Ne.symm hij)] at hint
        exact certifiedBy_mono _ _ _ _ hstepOriginal (h j hj intent hint)
  | byzantineRelease i releasedIntent hi =>
      intro j hj intent hint
      by_cases hij : i = j
      · subst j
        exact (hj hi).elim
      · rw [Function.update_of_ne (Ne.symm hij)] at hint
        exact certifiedBy_mono _ _ _ _ hstepOriginal (h j hj intent hint)

/-- Release certificates persist through every finite system trace. -/
theorem intentSystemTrace_releaseCertified
    (committee corrupt : Finset ι) (f : ℕ) (authorized : D → Prop)
    {initial final : ι → IntentNodeState D}
    (htrace : IntentSystemTrace committee corrupt f authorized initial final)
    (h : ReleaseCertified committee corrupt f initial) :
    ReleaseCertified committee corrupt f final := by
  induction htrace with
  | refl => exact h
  | step hstep _ ih => exact ih (intentSystemStep_releaseCertified _ _ _ _ hstep h)

/-- I5 for actual honest releases at arbitrary times: two honest release events
have the same intent. Certificates contain real acknowledgement events, and
restart/rollback retain the histories used by the intersection argument.

Per-id rollback boundary: at least one honest node must retain the id, so the
fixed full-member fail-fast presign session refuses an overlapping rerun. If all
honest nodes are rolled back together, safety must instead be read per record
digest and requires a fresh independent rerun record/nonce. This id-keyed Lean
model does not prove that fresh-rerun property. -/
theorem honest_two_release_intents_unique
    (committee corrupt : Finset ι) (f : ℕ) (authorized : D → Prop)
    {initial final : ι → IntentNodeState D}
    (htrace : IntentSystemTrace committee corrupt f authorized initial final)
    (hinitialSafe : ∀ i, i ∉ corrupt → NodeSafe (initial i))
    (hinitialReleases : ∀ i, i ∉ corrupt → (initial i).releaseEvents = [])
    (hcorrupt : corrupt.card ≤ f)
    {j k : ι} {intent₁ intent₂ : D}
    (hj : j ∉ corrupt) (hk : k ∉ corrupt)
    (hrelease₁ : intent₁ ∈ (final j).releaseEvents)
    (hrelease₂ : intent₂ ∈ (final k).releaseEvents) :
    intent₁ = intent₂ := by
  have hsafe : ∀ i, i ∉ corrupt → NodeSafe (final i) := by
    intro i hi
    exact intentSystemTrace_nodeSafe _ _ _ _ htrace hi (hinitialSafe i hi)
  have hinitialCertified : ReleaseCertified committee corrupt f initial := by
    intro i hi intent hint
    rw [hinitialReleases i hi] at hint
    simp at hint
  have hcertified : ReleaseCertified committee corrupt f final :=
    intentSystemTrace_releaseCertified _ _ _ _ htrace hinitialCertified
  exact certified_histories_unique
    (hcertified j hj intent₁ hrelease₁) (hcertified k hk intent₂ hrelease₂)
    hcorrupt hsafe

/-- A concrete 2-of-3 committee with party 2 Byzantine. -/
def reach3Committee : Finset (Fin 3) := Finset.univ

def reach3Corrupt : Finset (Fin 3) := {2}

def reach3Initial : Fin 3 → IntentNodeState Unit := fun _ => intentNodeInitial

/-- Honest release is reachable, so I5 is not vacuous. The trace completes and
acknowledges at honest parties 0 and 1, appends the same acknowledgement at
Byzantine party 2, and releases at party 0 with the resulting 3-event
certificate. -/
theorem honest_release_reachable_2_of_3 :
    ∃ final : Fin 3 → IntentNodeState Unit,
      IntentSystemTrace reach3Committee reach3Corrupt 1 (fun _ => True)
        reach3Initial final ∧
      () ∈ (final 0).releaseEvents := by
  let s0 := reach3Initial
  let s1 := Function.update s0 0 { (s0 0) with live := true }
  let s2 := Function.update s1 0 { (s1 0) with burned := true, ackEvents := [()] }
  let s3 := Function.update s2 1 { (s2 1) with live := true }
  let s4 := Function.update s3 1 { (s3 1) with burned := true, ackEvents := [()] }
  let s5 := Function.update s4 2
    { (s4 2) with ackEvents := (s4 2).ackEvents ++ [()] }
  let s6 := Function.update s5 0 (releaseNode (s5 0) ())
  have h01 : IntentSystemStep reach3Committee reach3Corrupt 1 (fun _ => True) s0 s1 := by
    apply IntentSystemStep.honestLocal
    · decide
    · exact HonestLocalStep.complete _ rfl rfl rfl rfl rfl
  have h12 : IntentSystemStep reach3Committee reach3Corrupt 1 (fun _ => True) s1 s2 := by
    apply IntentSystemStep.honestLocal
    · decide
    · exact HonestLocalStep.acknowledge _ _ rfl rfl rfl rfl rfl
  have h23 : IntentSystemStep reach3Committee reach3Corrupt 1 (fun _ => True) s2 s3 := by
    apply IntentSystemStep.honestLocal
    · decide
    · exact HonestLocalStep.complete _ rfl rfl rfl rfl rfl
  have h34 : IntentSystemStep reach3Committee reach3Corrupt 1 (fun _ => True) s3 s4 := by
    apply IntentSystemStep.honestLocal
    · decide
    · exact HonestLocalStep.acknowledge _ _ rfl rfl rfl rfl rfl
  have h45 : IntentSystemStep reach3Committee reach3Corrupt 1 (fun _ => True) s4 s5 := by
    apply IntentSystemStep.byzantineAck
    decide
  have hcert : CertifiedBy s5 reach3Committee 1 () := by
    refine ⟨reach3Committee, Finset.Subset.refl _, ?_, ?_⟩
    · unfold acknowledgementQuorum
      decide
    · intro i _
      fin_cases i <;> simp [s5, s4, s3, s2, s1, s0, reach3Initial, Function.update]
  have h56 : IntentSystemStep reach3Committee reach3Corrupt 1 (fun _ => True) s5 s6 := by
    apply IntentSystemStep.honestRelease
    · decide
    · rfl
    · rfl
    · rfl
    · rfl
    · rfl
    · exact hcert
    · trivial
  have htrace : IntentSystemTrace reach3Committee reach3Corrupt 1 (fun _ => True) s0 s6 :=
    IntentSystemTrace.step h01 <| IntentSystemTrace.step h12 <|
      IntentSystemTrace.step h23 <| IntentSystemTrace.step h34 <|
        IntentSystemTrace.step h45 <| IntentSystemTrace.step h56 (IntentSystemTrace.refl s6)
  exact ⟨s6, htrace, by simp [s6, releaseNode]⟩

end OhmEcdsa
