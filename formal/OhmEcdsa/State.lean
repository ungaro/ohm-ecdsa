module

public import Mathlib

public section

/-!
# Single-use records and restart policy (SPEC §8.6, §10.3)

The record model makes failed operations explicit: insertion is accepted only
for an absent identifier, consumption only for a fresh record, and poisoning is
always accepted. Rejected operations leave the state unchanged. A poisoned
identifier models a durably burned id, including one whose production failed
before insertion.

The restart model removes blamed identifiers and returns the survivors only
when the unchanged threshold still satisfies `n′ ≥ 2T−1`. These are abstract
state machines, not a proof of atomicity or durability in the Rust storage
engine.
-/

namespace OhmEcdsa

/-- Lifecycle of one presignature identifier. -/
inductive RecordState where
  | absent
  | fresh
  | consumed
  | poisoned
  deriving DecidableEq

/-- Operations that may be attempted on a record identifier. -/
inductive RecordEvent where
  | insert
  | consume
  | poison
  deriving DecidableEq

/-- Whether an operation is accepted in the current state. -/
def recordEventAccepted : RecordState → RecordEvent → Prop
  | .absent, .insert => True
  | .fresh, .consume => True
  | _, .poison => True
  | _, _ => False

/-- State after an attempted operation; rejected operations are no-ops. -/
def recordStep (state : RecordState) (event : RecordEvent) : RecordState :=
  match state, event with
  | .absent, .insert => .fresh
  | .fresh, .consume => .consumed
  | _, .poison => .poisoned
  | state, _ => state

/-- Fresh records can be inserted only while absent. -/
theorem insert_accepted_iff (state : RecordState) :
    recordEventAccepted state .insert ↔ state = .absent := by
  cases state <;> simp [recordEventAccepted]

/-- Only a fresh record can be consumed. -/
theorem consume_accepted_iff (state : RecordState) :
    recordEventAccepted state .consume ↔ state = .fresh := by
  cases state <;> simp [recordEventAccepted]

/-- The first accepted consume moves `fresh` to `consumed`. -/
theorem consume_fresh : recordStep .fresh .consume = .consumed := by
  simp [recordStep]

/-- A second consume is rejected and cannot change the consumed state. -/
theorem consume_consumed :
    ¬ recordEventAccepted .consumed .consume ∧
      recordStep .consumed .consume = .consumed := by
  exact ⟨id, rfl⟩

/-- Duplicate insertion is rejected and leaves an existing record unchanged. -/
theorem insert_not_absent {state : RecordState} (h : state ≠ .absent) :
    ¬ recordEventAccepted state .insert ∧ recordStep state .insert = state := by
  cases state <;> simp_all [recordEventAccepted, recordStep]

/-- Poisoned identifiers are terminal under every later operation. -/
theorem poisoned_step (event : RecordEvent) :
    recordStep .poisoned event = .poisoned := by
  cases event <;> rfl

/-- A consumed record cannot return to `fresh` in one step. -/
theorem consumed_step_ne_fresh (event : RecordEvent) :
    recordStep .consumed event ≠ .fresh := by
  cases event <;> simp [recordStep]

/-- A fresh result can arise only from an accepted insertion into an absent
identifier, or a duplicate insertion rejected while already fresh. -/
theorem fresh_step_origin {state : RecordState} {event : RecordEvent}
    (h : recordStep state event = .fresh) :
    (state = .absent ∧ event = .insert) ∨
      (state = .fresh ∧ event = .insert) := by
  cases state <;> cases event <;> simp [recordStep] at h ⊢

/-- Execution of a finite sequence of attempted record operations. -/
def runRecord (initial : RecordState) (events : List RecordEvent) : RecordState :=
  events.foldl recordStep initial

/-- No sequence can resurrect a poisoned identifier. -/
theorem runRecord_poisoned (events : List RecordEvent) :
    runRecord .poisoned events = .poisoned := by
  induction events with
  | nil => rfl
  | cons event rest ih =>
    simp only [runRecord, List.foldl_cons]
    rw [poisoned_step]
    exact ih

/-- No sequence can move a consumed record back to `fresh`. -/
theorem runRecord_consumed_ne_fresh (events : List RecordEvent) :
    runRecord .consumed events ≠ .fresh := by
  induction events with
  | nil => simp [runRecord]
  | cons event rest ih =>
    simp only [runRecord, List.foldl_cons]
    cases event with
    | insert => exact ih
    | consume => exact ih
    | poison =>
      change runRecord .poisoned rest ≠ .fresh
      rw [runRecord_poisoned]
      simp

variable {ι : Type*} [DecidableEq ι]

/-- §10.3 restart: remove blamed parties and retain the unchanged threshold
only if the surviving committee is large enough. -/
def restartCommittee (current blamed : Finset ι) (threshold : ℕ) :
    Option (Finset ι) :=
  let survivors := current \ blamed
  if 1 ≤ threshold ∧ 2 * threshold - 1 ≤ survivors.card then some survivors else none

/-- A successful restart returns exactly the unblamed survivors, with the
honest-majority side condition checked explicitly. -/
theorem restartCommittee_eq_some_iff (current blamed : Finset ι)
    (threshold : ℕ) (survivors : Finset ι) :
    restartCommittee current blamed threshold = some survivors ↔
      1 ≤ threshold ∧ survivors = current \ blamed ∧
        2 * threshold - 1 ≤ survivors.card := by
  unfold restartCommittee
  dsimp only
  by_cases h : 1 ≤ threshold ∧ 2 * threshold - 1 ≤ (current \ blamed).card
  · rw [ite_eq_left h]
    constructor
    · intro hs
      have hs' : survivors = current \ blamed := (Option.some.inj hs).symm
      subst survivors
      exact ⟨h.1, rfl, h.2⟩
    · rintro ⟨_, rfl, _⟩
      rfl
  · rw [ite_eq_right h]
    constructor
    · intro hs
      cases hs
    · rintro ⟨ht, rfl, hcard⟩
      exact (h ⟨ht, hcard⟩).elim

/-- Restart is refused exactly for a zero threshold or too few survivors. -/
theorem restartCommittee_eq_none_iff (current blamed : Finset ι)
    (threshold : ℕ) :
    restartCommittee current blamed threshold = none ↔
      threshold = 0 ∨ (current \ blamed).card < 2 * threshold - 1 := by
  unfold restartCommittee
  dsimp only
  by_cases h : 1 ≤ threshold ∧ 2 * threshold - 1 ≤ (current \ blamed).card
  · rw [ite_eq_left h]
    constructor
    · intro hs
      cases hs
    · intro hno
      rcases hno with ht | hlt
      · omega
      · exact ((not_lt_of_ge h.2) hlt).elim
  · rw [ite_eq_right h]
    constructor
    · intro _
      by_cases ht : 1 ≤ threshold
      · exact Or.inr (not_le.mp fun hc => h ⟨ht, hc⟩)
      · exact Or.inl (by omega)
    · intro _
      rfl

/-- At zero slack, expelling any nonempty blamed subset is refused. The
threshold is not lowered to make the operation succeed. -/
theorem restartCommittee_zero_slack {current blamed : Finset ι} {threshold : ℕ}
    (hcard : current.card = 2 * threshold - 1) (hsub : blamed ⊆ current)
    (hblamed : blamed.Nonempty) :
    restartCommittee current blamed threshold = none := by
  rw [restartCommittee_eq_none_iff]
  right
  rw [Finset.card_sdiff_of_subset hsub]
  have hpos : 0 < blamed.card := Finset.card_pos.mpr hblamed
  have hle : blamed.card ≤ current.card := Finset.card_le_card hsub
  omega

end OhmEcdsa
