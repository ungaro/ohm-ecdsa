module

public import OhmEcdsa.Open
public import OhmEcdsa.Triples

public section

/-!
# Robust Beaver-triple continuation (SPEC §7.2, §10.4)

For each dealer, valid received shares publicly reconstruct that dealer's
committed re-sharing polynomial at every receiver point. This is why a bad
re-shared share can be filtered without excluding the dealer's committed
product from the triple. The resulting Lagrange combination is still a
low-degree sharing of `α·β`.

Invalid DLEQ product proofs are not covered: they fail the explicit product
binding hypothesis and remain aborting faults in the protocol. Network evidence
and the request/supply rounds that collect the shares are outside this model.
-/

namespace OhmEcdsa

open Polynomial

variable {F G ι : Type*} [Field F] [AddCommGroup G] [Module F G]
  [NoZeroSMulDivisors F G] [DecidableEq ι]

/-- Robust T3 continuation: every dealer's accepted received shares reconstruct
its committed re-sharing everywhere, and the original triple-factory correctness
statement continues to hold after all invalid shares are filtered. -/
theorem robust_triple_factory_correct (g : G) (hg : g ≠ 0)
    {all : Finset ι} {v : ι → F} {threshold : ℕ}
    (alpha beta : F[X]) (reshare : ι → F[X]) (received : ι → ι → F)
    (hn : 2 * threshold - 1 ≤ all.card) (hvs : Set.InjOn v all)
    (halpha : alpha.degree < threshold) (hbeta : beta.degree < threshold)
    (hdegree : ∀ j ∈ all, (reshare j).degree < threshold)
    (hfaults : ∀ j ∈ all,
      (rejectedSenders g (reshare j) v (received j) all).card ≤ threshold - 1)
    (hbind : ∀ j ∈ all,
      (reshare j).eval 0 = alpha.eval (v j) * beta.eval (v j)) :
    (∀ j ∈ all, ∀ point : F,
      reconstruct (acceptedSenders g (reshare j) v (received j) all)
        v (received j) point = (reshare j).eval point) ∧
    (degreeReduction all v reshare).degree < threshold ∧
      (degreeReduction all v reshare).eval 0 = alpha.eval 0 * beta.eval 0 := by
  constructor
  · intro j hj point
    apply robust_open_correct g hg (reshare j) v (received j) all point threshold
      hn (hfaults j hj) (hdegree j hj)
    apply hvs.mono
    apply Finset.coe_subset.mpr
    intro i hi
    exact ((mem_acceptedSenders g (reshare j) v (received j) all i).mp hi).1
  · exact triple_factory_correct alpha beta reshare hn hvs halpha hbeta hdegree hbind

end OhmEcdsa
