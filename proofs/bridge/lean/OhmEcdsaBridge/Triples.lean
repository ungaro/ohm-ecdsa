module

public import OhmEcdsaBridge.Dleq
public import OhmEcdsa.RobustTriples
public import SignShare.Verification.Triples
public import SignShare.Verification.Recombination

public section

namespace OhmEcdsaBridge

open Polynomial
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open ohm_ecdsa

/-- The actual extracted T3 classifier returns party sets identical to the main
robust-opening model on the same commitment polynomial and entry list. -/
theorem classify_reshares_main_sets (com : primitives.vss.FeldmanCommitment)
    (ids : Slice Std.Usize) (shares : Slice k256.arithmetic.scalar.Scalar)
    (hlen : shares.val.length ≤ ids.val.length) :
    ∃ (vp : alloc.vec.Vec Std.Usize) (vs : alloc.vec.Vec k256.arithmetic.scalar.Scalar)
      (victims : alloc.vec.Vec Std.Usize) (first : core.option.Option Std.Usize),
      protocol.triples.classify_reshares com ids shares = ok (vp, vs, victims, first) ∧
      (OhmEcdsa.acceptedSenders (1 : k256.arithmetic.scalar.Scalar)
        (commitmentPoly com.points.val)
        (fun entry : Std.Usize × k256.arithmetic.scalar.Scalar => partyScalar entry.1)
        Prod.snd (ids.val.zip shares.val).toFinset).image Prod.fst = vp.val.toFinset ∧
      (OhmEcdsa.rejectedSenders (1 : k256.arithmetic.scalar.Scalar)
        (commitmentPoly com.points.val)
        (fun entry : Std.Usize × k256.arithmetic.scalar.Scalar => partyScalar entry.1)
        Prod.snd (ids.val.zip shares.val).toFinset).image Prod.fst = victims.val.toFinset := by
  obtain ⟨vp, vs, victims, first, htop, hp, hs, hb, hf⟩ :=
    classify_reshares_correct com ids shares hlen
  refine ⟨vp, vs, victims, first, htop, ?_, ?_⟩
  · rw [hp, acceptedSenders_image_bridge]
  · rw [hb, rejectedSenders_image_bridge]

/-- Extracted F3 verification is exactly the two public product bindings and
the main model's two-sided DLEQ predicate. -/
theorem product_proof_valid_main (sid tag : Slice Std.U8)
    (base_a base_b committed_product x1 x2 : k256.arithmetic.projective.ProjectivePoint)
    (proof : primitives.dleq.DleqProof) (htag : tags.TRIPLE_PRODUCT = ok tag) :
    protocol.triples.product_proof_valid sid base_a base_b committed_product x1 x2 proof = ok true ↔
      x1 = base_a ∧ x2 = committed_product ∧
      OhmEcdsa.DleqAccepts 1 x1 base_b x2 proof.t1 proof.t2
        (dleqChallengeModel sid tag 1 x1 base_b x2 proof.t1 proof.t2) proof.z := by
  rw [product_proof_valid_eq sid tag base_a base_b committed_product x1 x2 proof htag]
  simp [tripleProductSpec, dleqVerifySpec, OhmEcdsa.DleqAccepts,
    OhmEcdsa.DleqAcceptsLeft, OhmEcdsa.DleqAcceptsRight, smul_eq_mul]

/-- A column sum with an abstract selector is an ordinary zip-weighted sum. -/
theorem weightedColumnSum_eq_zipWeightedSum (receiver : Nat)
    (lambdas : List k256.arithmetic.scalar.Scalar)
    (dealers : List (alloc.vec.Vec k256.arithmetic.scalar.Scalar))
    (select : alloc.vec.Vec k256.arithmetic.scalar.Scalar → k256.arithmetic.scalar.Scalar)
    (hselect : ∀ dealer ∈ dealers, dealer.val.getD receiver 0 = select dealer) :
    weightedColumnSum receiver lambdas dealers =
      zipWeightedSum lambdas (dealers.map select) := by
  induction dealers generalizing lambdas with
  | nil => cases lambdas <;> rfl
  | cons dealer dealers ih =>
    cases lambdas with
    | nil => rfl
    | cons lambda lambdas =>
      have hhead := hselect dealer (by simp)
      have htail : ∀ d ∈ dealers, d.val.getD receiver 0 = select d := by
        intro d hd
        exact hselect d (by simp [hd])
      simp only [weightedColumnSum, zipWeightedSum, List.map_cons, hhead, ih lambdas htail]

/-- Committee-indexed column inputs denote an ordinary weighted sum. -/
theorem weightedColumnSum_map_eq_zip (ids : List Std.Usize) (receiver : Nat)
    (weight share : Std.Usize → k256.arithmetic.scalar.Scalar)
    (dealerVec : Std.Usize → alloc.vec.Vec k256.arithmetic.scalar.Scalar)
    (hselect : ∀ p ∈ ids, (dealerVec p).val.getD receiver 0 = share p) :
    weightedColumnSum receiver (ids.map weight) (ids.map dealerVec) =
      zipWeightedSum (ids.map weight) (ids.map share) := by
  induction ids with
  | nil => rfl
  | cons p ps ih =>
    have hhead := hselect p (by simp)
    have htail : ∀ q ∈ ps, (dealerVec q).val.getD receiver 0 = share q := by
      intro q hq
      exact hselect q (by simp [hq])
    simp only [weightedColumnSum, zipWeightedSum, List.map_cons, hhead, ih htail]

/-- On a distinct committee list, extracted weighted-column inputs denote the
same finite sum used by the main triple-factory correctness theorem. -/
theorem weightedColumnSum_map_main_sum (ids : List Std.Usize) (huniq : ids.Nodup)
    (receiver : Nat) (weight share : Std.Usize → k256.arithmetic.scalar.Scalar)
    (dealerVec : Std.Usize → alloc.vec.Vec k256.arithmetic.scalar.Scalar)
    (hselect : ∀ p ∈ ids, (dealerVec p).val.getD receiver 0 = share p) :
    weightedColumnSum receiver (ids.map weight) (ids.map dealerVec) =
      ∑ p ∈ ids.toFinset, weight p * share p := by
  rw [weightedColumnSum_map_eq_zip ids receiver weight share dealerVec hselect,
    zipWeightedSum_map]
  rw [← List.sum_toFinset (fun p => weight p * share p) huniq]

/-- The extracted receiver-share formula is exactly evaluation of the main
model's degree-reduced re-sharing polynomial. -/
theorem weightedColumnSum_eq_degreeReduction_eval (ids : List Std.Usize) (huniq : ids.Nodup)
    (receiver : Nat) (dealerVec : Std.Usize → alloc.vec.Vec k256.arithmetic.scalar.Scalar)
    (reshare : Std.Usize → k256.arithmetic.scalar.Scalar[X]) (x : k256.arithmetic.scalar.Scalar)
    (hselect : ∀ p ∈ ids, (dealerVec p).val.getD receiver 0 = (reshare p).eval x) :
    weightedColumnSum receiver
      (ids.map (fun p => OhmEcdsa.lagrangeWeight ids.toFinset partyScalar p 0))
      (ids.map dealerVec) =
      (OhmEcdsa.degreeReduction ids.toFinset partyScalar reshare).eval x := by
  rw [OhmEcdsa.degreeReduction_eval]
  exact weightedColumnSum_map_main_sum ids huniq receiver _ _ dealerVec hselect

#print axioms weightedColumnSum_map_main_sum
#print axioms weightedColumnSum_eq_degreeReduction_eval
#print axioms classify_reshares_main_sets
#print axioms product_proof_valid_main

end OhmEcdsaBridge
