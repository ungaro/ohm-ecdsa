module

public import OhmEcdsa.Feldman
public import OhmEcdsa.Robustness

public section

/-!
# Verified openings with robust reconstruction (SPEC §4.6, §10.4)

An opening supplies one scalar per sender. The point-equality check partitions
the senders into accepted and rejected sets. In the prime-order-group model,
the accepted scalars are exactly the evaluations of the committed polynomial;
an honest-majority quorum of those accepted shares therefore reconstructs the
committed value after every rejected sender is removed.
-/

namespace OhmEcdsa

open Polynomial

variable {F G ι : Type*} [Field F] [AddCommGroup G] [Module F G]
  [DecidableEq ι]

/-- Senders whose supplied scalar passes the committed-share point check. -/
@[expose] noncomputable def acceptedSenders (g : G) (p : F[X]) (v : ι → F)
    (shares : ι → F) (all : Finset ι) : Finset ι := by
  classical
  exact all.filter fun i => Accepts g p (v i) (shares i)

/-- Senders whose supplied scalar fails the committed-share point check. -/
@[expose] noncomputable def rejectedSenders (g : G) (p : F[X]) (v : ι → F)
    (shares : ι → F) (all : Finset ι) : Finset ι := by
  classical
  exact all.filter fun i => ¬ Accepts g p (v i) (shares i)

variable [NoZeroSMulDivisors F G]

omit [DecidableEq ι] [NoZeroSMulDivisors F G] in
/-- Membership in the accepted set is exactly membership in the committee plus
acceptance of the supplied share. -/
theorem mem_acceptedSenders (g : G) (p : F[X]) (v : ι → F) (shares : ι → F)
    (all : Finset ι) (i : ι) :
    i ∈ acceptedSenders g p v shares all ↔
      i ∈ all ∧ Accepts g p (v i) (shares i) := by
  simp [acceptedSenders]

omit [DecidableEq ι] in
/-- Every accepted scalar is the unique evaluation fixed by the commitment. -/
theorem accepted_share_eq (g : G) (hg : g ≠ 0) (p : F[X]) (v : ι → F)
    (shares : ι → F) {all : Finset ι} {i : ι}
    (hi : i ∈ acceptedSenders g p v shares all) : shares i = p.eval (v i) := by
  exact (accepts_iff g hg p (v i) (shares i)).mp
    ((mem_acceptedSenders g p v shares all i).mp hi).2

omit [DecidableEq ι] in
/-- Accepted membership is equivalent to being a committee member supplying
exactly the scalar evaluation fixed by the commitment. -/
theorem mem_acceptedSenders_iff (g : G) (hg : g ≠ 0) (p : F[X])
    (v : ι → F) (shares : ι → F) (all : Finset ι) (i : ι) :
    i ∈ acceptedSenders g p v shares all ↔
      i ∈ all ∧ shares i = p.eval (v i) := by
  rw [mem_acceptedSenders, accepts_iff g hg]

omit [DecidableEq ι] in
/-- Every wrong scalar from a committee member is rejected. -/
theorem mem_rejectedSenders_of_ne (g : G) (hg : g ≠ 0) (p : F[X])
    (v : ι → F) (shares : ι → F) {all : Finset ι} {i : ι}
    (hi : i ∈ all) (hwrong : shares i ≠ p.eval (v i)) :
    i ∈ rejectedSenders g p v shares all := by
  classical
  simp only [rejectedSenders, Finset.mem_filter, hi, true_and]
  intro haccepted
  exact hwrong ((accepts_iff g hg p (v i) (shares i)).mp haccepted)

omit [NoZeroSMulDivisors F G] in
/-- Removing rejected senders leaves exactly the accepted senders. -/
theorem sdiff_rejectedSenders (g : G) (p : F[X]) (v : ι → F)
    (shares : ι → F) (all : Finset ι) :
    all \ rejectedSenders g p v shares all = acceptedSenders g p v shares all := by
  classical
  ext i
  simp [acceptedSenders, rejectedSenders]
  tauto

/-- Robust verified opening: all accepted shares are commitment-consistent,
and the accepted honest-majority quorum reconstructs the committed value at
an arbitrary point after all rejected senders are filtered out. -/
theorem robust_open_correct (g : G) (hg : g ≠ 0) (p : F[X]) (v : ι → F)
    (shares : ι → F) (all : Finset ι) (x : F) (threshold : ℕ)
    (hn : 2 * threshold - 1 ≤ all.card)
    (hf : (rejectedSenders g p v shares all).card ≤ threshold - 1)
    (hp : p.degree < threshold)
    (hvs : Set.InjOn v (↑(acceptedSenders g p v shares all) : Set ι)) :
    reconstruct (acceptedSenders g p v shares all) v shares x = p.eval x := by
  classical
  rw [← sdiff_rejectedSenders]
  calc
    reconstruct (all \ rejectedSenders g p v shares all) v shares x =
        reconstruct (all \ rejectedSenders g p v shares all) v
          (fun i => p.eval (v i)) x := by
      apply reconstruct_congr
      intro i hi
      apply accepted_share_eq g hg p v shares (all := all)
      rwa [← sdiff_rejectedSenders g p v shares all]
    _ = p.eval x := by
      have hsub : rejectedSenders g p v shares all ⊆ all :=
        Finset.filter_subset _ _
      apply robust_reconstruct (corrupt := rejectedSenders g p v shares all)
        p x hsub hn hf hp
      rwa [sdiff_rejectedSenders g p v shares all]

end OhmEcdsa
