# Threat Model — OHM-ECDSA

Reviewer-facing consolidation of the security model. Every statement is
cited to its source; nothing here strengthens what the source says.
`SPEC.md` is the authoritative specification; `docs/proof/PROOF.md` is
the proof working document; `docs/runbook.md` is the operator runbook.
Per-claim proof status lives in `docs/PROOF_STATUS.md`.

> **POST-REVIEW STATUS: UNSOUND.** The model below is the *former intended
> model*, not a sufficient description of a secure system. C-1/C-2 break key
> privacy, H-1 invalidates the broadcast/timing assumption, H-2/H-4 invalidate
> framing-free blame, and C-3 invalidates unforgeability. See
> [`SECURITY.md`](./SECURITY.md) and [`PROOF_STATUS.md`](./PROOF_STATUS.md).
> No deployment is supported.

## 1. The security model in scope

- **Honest majority.** `n` servers, signing threshold `T`, `n ≥ 2T−1`;
  the adversary controls up to `T−1` servers (SPEC §2.1; enforced by
  `Params::new` in `src/lib.rs`).
- **Static, malicious, rushing corruptions.** The corruption set is
  chosen before the protocol starts; the adversary is active and rushing
  within each round (SPEC §2.1; PROOF §1, §10.1).
- **Timing (former claim invalidated).** Safety is not timing-independent
  under the current acceptor (H-1). The remediation design confines Dolev–Strong
  to scheduled DKG/presign rounds with `sid = H(SessionConfig)`, arithmetic
  origins separated by `T·W + Δ_prep`, early buffering, and `W ≥ σ + d`, where
  `d` is accept-to-accept and includes relay signing. P2P, complaint, and defense
  slots have fixed schedules and deadlines. The isolated revision-8 complaint
  rule broadcasts the dealer's signed private message as evidence and never
  blames an accuser merely because a public defense verifies; this candidate does
  not repair the legacy paths. Separate H-4 candidates bind tokens to signed
  reveal/share evidence. Review of `7cd4276` found no honest-dealer framing and
  rated both conditionally sound subject to a one-reveal-per-slot premise now
  stated in `remediation/H4.md`; that clarification is unreviewed. The scheduled
  form is integrated into the isolated driver; neither form repairs the legacy
  auditor. A valid defense also publishes the
  complainant's share: if an honest private input was delayed, this can give the
  adversary a `T`-th share and expose the joint secret (CC-1). Thus adopt-and-
  continue, as well as split-view privacy, is protected by the explicit offline
  **key-safety assumption** for P1–P4; no privacy survives its violation. The proposed online signing path sends intents directly and uses
  intersecting durable acknowledgement certificates; its unique-polynomial
  safety is asynchronous for an uncompromised key. General asynchronous or
  partially synchronous broadcast is not claimed.
- **Channels.** Authenticated point-to-point channels and signed envelopes are
  required, but the core `SigningTransport` also has slot-binding and false-
  attribution defects (M-6). Authentication alone does not provide agreement.
- **Broadcast (broken).** The signed-echo acceptor in SPEC §4.7 can return
  different values at `n = 2T−1` and does not provide totality (H-1). The
  proposed replacement is an established reliable-broadcast protocol with
  validity, agreement, and totality (`remediation/C1-H1.md`).
- **Identifiable abort (withdrawn).** Feldman point equality rejects wrong
  scalars, but honest accusers can be blamed (H-2), tokens can be forged (H-4),
  and the reference signing transport can blame unauthenticated senders (M-6).
- **Presignatures.** All key-dependent and KI-pool shares require key-share-
  grade protection and epoch invalidation (H-5). Per-party atomic consume is
  insufficient (C-1, M-4): the proposed implementation requires positive
  current-process presign provenance, a direct signed intent, an intersecting
  acknowledgement certificate, and durable `(X,id)` burn/at-most-once release
  state that survives refresh and is ineligible after every restart. Secret
  presignatures in the remediation profile are memory-only; only tombstones and
  public accountability state persist. Running-machine snapshot, clone, fork,
  or memory+disk rollback is excluded unless an external monotonic counter is
  introduced.
- **Storage posture (reference node, §13.3).** Secrets erased on `Drop`
  via `zeroize`; long-lived secrets wrapped in `mlock` buffers at the
  node boundary — **fail-open with a loud warning** when the OS refuses,
  so swap protection is an ops duty, not a guarantee. Secret files are
  sealed with ChaCha20-Poly1305 under a per-node storage key (`0600`;
  legacy cleartext rejected fail-closed). Store rollback (un-consuming
  spent presignatures by restoring an old directory) is **detected and
  refused** via the hash-chained journal plus sign-transcript
  cross-check; a *whole-directory* restore stays undetectable (startup
  warning) — rollback **prevention** needs state outside the directory
  (HSM monotonic counter or peer attestation) and remains a deployment
  concern.

## 2. Explicitly out of scope / not claimed

- **Adaptive/mobile corruptions** — static only (SPEC §1.3, §11.3(6);
  PROOF §11.6 "Not claimed": UC with adaptive corruptions, where the
  deferred-content trick does not obviously survive).
- **Dishonest majority** — different regime, not addressed (SPEC §1.3;
  PROOF §11.6).
- **UC security** — a porting roadmap, not a claim (PROOF §9, titled "a
  porting roadmap (not a proof)"). Theorem U3 (UC-DKG against rushing)
  is proved **at the level of the hybrid argument** with `ℱ_BC`
  realization bookkeeping remaining (PROOF §10.4, §11.6); Theorem U1
  (UC) is "unchanged — the roadmap of §9–§11 plus the same trapdoor
  mechanism … §13.2 is the candidate answer" (PROOF §13.4). UC with
  dishonest majority and liveness under full asynchrony are explicitly
  not claimed (PROOF §11.6).
- **The re-randomization mitigation (SPEC §9.4)** — a proof sketch with
  all attack cases analyzed, resting on the named F-uniformity heuristic
  **G1** and a model note (the case-(3) plug-in is in the GGM while
  cases (1)–(2) are ROM) (SPEC §11.3(8); PROOF §8.2.4, §8.2.6). G1 is
  empirically probed, not proved — small-scale evidence only
  (`analysis/g1_probe.sage`; results and "cited as such, not as a proof"
  caveat in `analysis/README.md`). The mitigation is EXPERIMENTAL and
  default-off in the implementation.
- **Idealized-model reach.** No valid reduction exists in the former ROM,
  AGM+ROM, or EC-GGM+ROM write-ups (C-3, H-3). A future direct argument must
  cover the auxiliary `(R, k⁻¹·G, k⁻¹·X, share points)` view or change the
  construction. ECDLP as the sole hardness assumption is not established.
- **Side channels** — `H(M)`, tweak handling, and network timing are out
  of scope; constant-time arithmetic comes from `k256` (SPEC §1.3,
  §13.3). HSM-backed share storage is a deployment concern (SPEC §13.3).
- **DoS beyond the documented guards** — the acceptor's unpruned SID cap lets
  one corrupt member disable every honest node without blame (H-6). The guards
  do not preserve service; no liveness-under-attack claim is made.
- **Fairness of signature release ordering** — abort is always possible;
  fairness of delivery only via the optional §10.4 robustness variant
  (SPEC §1.3, §9.5).
- **Production readiness** — external cryptographic review has already returned
  UNSOUND with reproduced key-recovery attacks. This is not a pending audit
  checkbox: the construction and proof must be repaired and reviewed again.
  §12 remains engineering analysis, not legal advice.
- **Formalization overreach** — the 161 Lean theorems establish algebraic and
  abstract state-machine properties. The hax/Aeneas bridge adds selected pure
  Rust-kernel conformance results, not full commit–reveal/RNG orchestration,
  network/storage behavior, `k256` internals, or compiled-code equivalence.
  No Lean result here proves the manuscript's ROM/AGM/EC-GGM reductions
  (`formal/README.md`; `formal/RUST_REFINEMENT.md`).

## 3. Trust assumptions a deployment actually makes

- **A fixed, vetted committee.** Honest majority is the model for
  key-management networks — a fixed, vetted set of servers (SPEC §1.1).
  Vetting is ops, not code.
- **The ceremony's out-of-band step is the trust root.** Real committees
  use the distributed H3 ceremony: each party runs `init` on its OWN
  machine, `.pub` bundles are exchanged over an authenticated channel,
  and EVERY party's fingerprint is confirmed on a second channel — "this
  step is the trust root — ops, not code" (`docs/runbook.md` §2). The
  one-process `setup`/`spawn-demo` ceremony is DEMO-ONLY. Nodes fail
  closed at startup when their own key/cert does not match the registry.
- **An OS CSPRNG per party.** The deterministic `sim::make_rngs` seeds
  are tests-only; production must use an OS CSPRNG per party (SPEC
  §13.2). Nonce uniformity is security-critical (SPEC §4.3).
- **Transport authentication as deployed.** The node's committee-pinned
  mTLS is a development stand-in for the deployment's own PKI; envelope
  signatures are always on (SPEC §13.1). Runbook §8 requires mTLS on
  every link, no plaintext reachability.
- **Storage-key custody.** The `OHM_STORAGE_KEY_CMD` helper is "the KMS
  plug-in point — not a KMS": key custody and rotation remain deployment
  concerns; a configured-but-failing helper fails closed, never silently
  generates (SPEC §13.3; runbook §3, §8).
- **Rollback-detection independence.** The detection cross-check is only
  as independent as its evidence: runbook §8 requires shipping
  `transcript.log` off-box; prevention itself needs an HSM monotonic
  counter or peer attestation (SPEC §13.3; runbook §7–§8).
- **Presignature-pool policy.** Pools are query-protected: nonces/ids
  disclosed to external requesters only at signing time; outstanding
  records per key are bounded and consumed under exactly one
  `(key, tweak)` pair — a documented **security parameter**, not a
  performance knob (SPEC §9.4, §11.3(7)). With committee insiders, the
  honest security level of HD-tweak signing is the GS21 generic bound
  (~85 bits), not 128 (SPEC §9.4).
