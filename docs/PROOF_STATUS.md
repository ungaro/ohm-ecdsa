# Proof Status Ledger — POST-REVIEW SECURITY FREEZE

**Authoritative status:** [`SECURITY.md`](./SECURITY.md) — **UNSOUND**.
**External report:** [`reviews/2026-12-01-external-review.md`](./reviews/2026-12-01-external-review.md).

This ledger supersedes the pre-review labels in `SPEC.md` §11 and
`docs/proof/PROOF.md`. Historical “proved here” labels below the security
withdrawal notices are not current claims. Tests and Lean checks do not lift a
withdrawal.

## 1. Protocol-level claims

| Claim | Current status | Blocking evidence | What remains valid |
|---|---|---|---|
| C1 — correctness in every non-aborting execution | **WITHDRAWN** | C-1, M-1 | Honest-case ECDSA interpolation and algebra under correctly bound inputs |
| C2 — privacy from `(X, R, r, signatures)` | **WITHDRAWN** | C-2, H-3 | Statistical distribution arguments for narrowly identified masked openings only |
| C3 — blame soundness and framing-freeness | **WITHDRAWN** | H-2, H-4, M-6 | Unconditional rejection of a wrong scalar against an authenticated Feldman commitment |
| C4 — nonce/joint-secret uniformity and bounded bias | **WITHDRAWN** | M-2, M-5 | Uniformity of a fresh honest local sample before adversarial scheduling/retry analysis |
| C5 — reduction to Groth–Shoup presignature ECDSA | **WITHDRAWN** | C-3, M-8 | No completed reduction; the required auxiliary-view theorem is open |
| C6 — robust continuation as a system guarantee | **WITHDRAWN** | H-1, C-1 | Honest-majority interpolation after a consistently accepted valid-share set |

No C1–C6 row is “closed modulo external review.” External review found both
construction flaws and invalid proof steps.

## 2. Manuscript lemmas and assemblies

| Item | Current status | Reason |
|---|---|---|
| L1 — rushing DKG extraction/programming | **PROOF GAP** | M-3: the simulator ordering is not defined against a rushing adversary; commitment points do not directly supply scalar shares |
| L2 — Feldman hiding by zeroizing never-opened commitments | **FALSE AS STATED** | H-3: public key/signature equations distinguish the zeroized world; the claimed distinguisher-to-ECDLP step is invalid |
| Session-hygiene/composition lemma | **WITHDRAWN** | Depends on global message/id agreement and consumption properties contradicted by C-1 and M-4 |
| Game sequence §5 and assembled bound §8.3 | **WITHDRAWN** | G4 conflicts with §12.2; the view contains `k⁻¹·G` and `k⁻¹·X`, not simulatable from `(R, r)` as asserted |
| §13 trapdoor resolution and U1 game-based statement | **INVALID** | The reduction samples `x*` and nonces itself, so a forgery under that key solves no external challenge |
| U1/U2 — UC realization or plug-in | **NOT PROVED** | No valid game-based assembly; UC functionality also understates the actual auxiliary view |
| U3 — UC-DKG hybrid argument | **NOT ESTABLISHED AS WRITTEN** | Depends on the L1 rushing-simulation gap and the invalid broadcast/framing layer |
| Re-randomization/G1 | **OPEN AND FROZEN** | G1 was already a heuristic; C-1 also applies across messages/tweaks and M-8 is outside the former theorem |
| Abort-distribution indistinguishability | **WITHDRAWN AS A SYSTEM CLAIM** | Public predicates do not help when the underlying blame and accepted-set rules are wrong |

The old §7.3 “representation bookkeeping discharged” note does not rescue L2:
the counterexamples concern the statement and reduction logic, not merely
indexing.

## 3. Lean and extraction artifacts

The 161 principal Lean theorems remain kernel-checked **under their explicit
hypotheses**, subject to the reproducible build/audit commands. Their scope is:

- honest-case polynomial, Feldman, opening, signing, refresh/re-sharing,
  packed/KI, low-`s`, curve/subgroup, and state-transition algebra;
- DLEQ **completeness**, not special soundness, extraction, zero knowledge, or
  Fiat–Shamir security;
- C-3/H-3 candidate Pedersen commitment, Sigma completeness, and algebraic
  two-challenge extraction equations in `OhmEcdsa/Pedersen.lean`; these do not
  establish computational binding, HVZK, random-oracle security, auxiliary-view
  privacy, or the ECDSA reduction;
- product bindings, Beaver relations, and the nonce conversion relation as
  hypotheses where stated—not adversarial establishment of those relations;
- selected pure Rust-kernel models and direct specification bridges, not full
  session, network, storage, `k256`-internal, or compiled-code equivalence.
- `OhmEcdsa/IntentSafety.lean`: local certificate intersection, honest-only
  acknowledgement composition, persistent choice stability, positive live
  provenance, release guards, and restart retirement.
- `OhmEcdsa/IntentSystem.lean`: append-only per-node event histories, actual
  q-event certificates, history-preserving rollback, certificate persistence,
  `honest_two_release_intents_unique`, and the concrete
  `honest_release_reachable_2_of_3` non-vacuity witness. Per-id rollback safety
  assumes at least one honest node retains the id; a collective rollback requires
  a separate per-record/fresh-nonce argument not proved by this model.
  These are not system-security upgrades: signature authenticity, continuous
  non-rewound execution, actual storage/networking, scheduled broadcast, P1–P4
  privacy, and I11's session/record predicates remain outside the Lean result.

Finding M-9 additionally requires correction of the extraction RNG and batch-
weight models and clearer prose. `combine_robust`, used by the node signing
path, is not extraction-verified. The curve linkage does not connect the Rust
point implementation to the explicit curve model.

Accordingly, “complete C1 chain” must always be read as **honest-case algebraic
composition**, not a machine-checked proof of adversarial non-aborting C1.

## 4. Features with explicit prohibitions

| Feature | Status |
|---|---|
| Packed presign/sign | **BROKEN; prohibited pending redesign** (C-2) |
| KI storage relaxation / no epoch clear | **REVOKED** (H-5); all pool shares receive key-share-grade protection |
| Legacy one-round S1 signing | **PROHIBITED** until certified agreed intent, durable at-most-once acknowledgement, and burn-before-release (C-1) |
| Current echo acceptor | **NOT CONSISTENT** at `n = 2T−1` (H-1) |
| Legacy core/node complaint arbitration | **FRAMING-FAULTY** (H-2); isolated signed-evidence repair confirmed at `9c34f8f`, subject to CC-1 timing assumption |
| Legacy blame-token verifier | **FORGEABLE** against an honest dealer (H-4); core-envelope and scheduled-driver candidates were conditionally sound at `7cd4276` subject to the one-reveal premise now documented but not yet re-reviewed; the legacy auditor is unchanged |
| HD tweaks and re-randomization | **OUTSIDE ANY THEOREM** (M-8; G1 remains open) |
| Testnet/frontend demonstrations | **HISTORICAL INTEROPERABILITY ONLY**, not safe signing evidence |

## 5. Remediation gate

The reviewed C-1/H-1 design is [`remediation/C1-H1.md`](./remediation/C1-H1.md).
The next cryptographic candidate is
[`remediation/C3-H3.md`](./remediation/C3-H3.md): full Pedersen VSS,
proof-carrying `OpenPower`, Pedersen product proofs, and an external-challenge
simulation plan. External review assessed it **conditionally sound as a plan**
with Z-1–Z-4 met at the design level. The
[game-sequence and query-accounting draft](./remediation/C3-H3-GAMES.md) was judged
**conditionally sound as a proof draft** at `4ecd74d`: external review found no
flaw in the game order or distribution arguments. Review of `894fca8` closed
DD-2–DD-4 and confirmed DD-1's straight-line approach, while EE-1 required global
challenge-grinding accounting and EE-2 required fresh-encoding and `O(log q)`
scalar-multiplication costs. Review of `7cd4276` closed EE-1/EE-2 and reported no
open finding against the proof draft, while noting that §6/G6 remain arguments
rather than a complete proof. No accepted proof or C2/C5 repair is claimed;
all C1–C6 rows stay withdrawn.

A future status upgrade requires, in order:

1. reviewed C-1/H-1 design and normative state machines with positive current-
   process presign provenance, `(X,id)`-keyed consumption, asynchronous online
   certificates, arithmetic offline origins with preparation gaps, fixed
   private/complaint/defense rounds, and `W ≥ σ + d`;
2. negative regression tests for the external attacks, value-versus-`⊥`
   schedules, T-1 clock-skew boundaries, long-presign jitter, and recorded P4
   split views. An executing in-process DKG/presign driver, strict per-node
   message-driven DKG→presign→certified-sign state machines, 65 remediation tests,
   and eight real-TCP/buffering/adversarial integration tests now exist, including
   nonuniform and candidate-selective delivery, a
   3-of-5 relay-of-relay schedule, accept/reject boundary controls, signed-
   evidence complaint/framing controls, and the isolated H-4 token forgery/
   mutation matrix. The node also has a durable full arc and three public-state
   journal crash/fail-before-send/reservation tests; secret records and mid-round
   recovery remain memory-only. These tests do not cover the complete matrix or
   repair the legacy node;
3. a new proof of the unique-signing-polynomial and consumption invariants,
   with running-machine rollback excluded or handled by external monotonic
   state, and with offline timing retained as a key-safety assumption unless a
   separate P1–P4 split-view privacy proof closes it;
4. a valid C2/C5 strategy using either the actual auxiliary view or hiding
   commitments; the isolated fixed-CRS Pedersen VSS, `OpenPower`, and product-proof
   primitive layer and its 12 mutation/positive/codec/extraction tests now exist,
   but no Pedersen protocol driver, black-box simulator, or accepted proof does;
5. composition of the reviewed isolated signed-private-message complaint rule
   under its CC-1 timing assumption, plus review and integration of the isolated
   [H-4 signed-reveal token candidate](./remediation/H4.md) and authenticated,
   session-bound tokens for the remaining fault classes;
6. correction of the remaining implementation/model findings;
7. fresh independent cryptographic review.

No label may be upgraded merely because the old test suite passes.

## 6. Historical record

The previous ledger, proof document, paper, and commits remain in git history.
The included external review is verbatim. This freeze deliberately does not
rewrite history or convert the defects into editorial “caveats”; they are
withdrawn security claims.
