# Reviewer changelog — C-1/H-1 implementation and C-3/H-3 candidate

**Baseline:** `15ae34c` (`Add signing reachability witness and rollback
boundaries`). **Review head:** the commit introducing this changelog.
**Project status:** **UNSOUND**. Nothing in this batch lifts the security freeze
or establishes production readiness.

This batch has two separate review objects:

1. an isolated implementation of the already-reviewed C-1/H-1 revision-7 design;
2. a new, unreviewed C-3/H-3 hiding-commitment construction and proof plan.

The legacy core and node protocol paths were not redesigned or made safe by this
batch.

## 1. C-1/H-1: isolated reference implementation

A third workspace crate, `remediation/` (`ohm-ecdsa-remediation`), implements the
revision-7 state machines without exposing a legacy raw-record signing API.

### Direct certified signing

`remediation/src/intent.rs` adds:

- canonical ECDSA-signed intents carrying exact bounded message bytes, `X`,
  epoch, committee root, presignature id/sid, eligible signers, and record digest;
- actual signed acknowledgement events and verification of
  `q = ⌊(n+f)/2⌋ + 1` distinct current-committee signers;
- positive current-process presign provenance and admission refusal for known,
  terminal, bound, live, or overlapping ids;
- coordinator-authenticated burns, local `authorize(M)`, and durable-at-model-
  level `(X,id)` acknowledgement/burn/release state independent of epoch;
- restart, rollback, refresh, and acknowledgement-TTL transitions; snapshots
  contain history and public state, never secret presignature records;
- burn/erasure before release, verification against the receiver's own digest-
  matching public record, interpolation of at least `T` eligible shares, low-`s`
  normalization, and final `k256` ECDSA verification.

### Scheduled offline primitives

`remediation/src/broadcast.rs` and `schedule.rs` add:

- `SessionConfigV5` binding session kind, `X`, epoch, exact id/range, committee,
  threshold, slot count, and timing bounds, with `sid = H(config)`;
- arithmetic origins `O_k = start_time + (k−1)·(T·W+Δ_prep)`, broadcast deadlines
  `O_k+T·W`, and private-input deadlines `O_k+W`;
- signed Dolev–Strong chains with distinct signers, `length ≥ round`, maximum
  length `T`, receiver exclusion, early buffering, immediate relay of at most two
  candidates, and no relay of an incoming full-length chain;
- silent-sender `⊥` at the deadline, with no early quorum return;
- signed P2P inputs and fixed complaint/defense slots with canonical empty
  values and complaint-before-adjudication behavior.

### Negative and mutation tests

`remediation/tests/remediation.rs` contains 11 tests covering:

- a non-vacuous 2-of-3 full arc and a valid low-`s` signature;
- original cross-message C-1 attacks at 2-of-3, 3-of-5, and 4-of-7;
- restore-from-before-the-id at 3-of-5;
- below-quorum, duplicate, mixed-intent, forged, and wrong-signer certificates;
- non-coordinator burns, refresh, TTL expiry, denied authorization, and wrong
  signature shares;
- the T-1 boundary at `T = 3` and `T = 4`, including a known-bad `W < σ+d` split;
- silent senders, early full-length chains, candidate floods, private-input
  deadlines, fixed complaints/defenses, and sid separation.

### Implementation limits requiring review

- No mesh integration or network decoder; messages are typed and in-process.
- Persistence is a transition/snapshot model, not an fsynced journal. No real
  crash-durability claim is made.
- `Δ_prep` is configured, not measured.
- The tests do not cover every mutation in C-1/H-1 §8.3.
- The standing assumptions remain: offline timing bounds, an honest time source,
  no snapshot/clone/fork of a running node, and the documented per-id/collective
  rollback boundaries. P1–P4 split-view privacy remains unproved.

Start with `remediation/README.md`, then compare
`docs/remediation/STATE_MACHINES.md` against `remediation/src/intent.rs`,
`broadcast.rs`, and `schedule.rs`.

## 2. C-3/H-3: new candidate, not a completed repair

`docs/remediation/C3-H3.md` selects the first reviewer's hiding-commitment route.
It explicitly rejects the older key-only Path A as insufficient,
because Feldman commitments to `u/z` would still expose `k⁻¹·G` and `k⁻¹·X`.

The candidate specifies:

- Pedersen VSS for every secret sharing, with value/blinding share pairs;
- proof-carrying `OpenPower` rounds to reveal `X` and `R` without treating
  Pedersen commitment constants as Feldman public keys;
- a Pedersen product proof replacing the triple factory's Feldman DLEQ statement;
- unchanged OHM direct-inverse and Beaver equations: deal `u`, open `v = a·u`,
  derive `k = v⁻¹a`, compute `z = u·x`, and sign with `s = m·u+r·z`;
- online signature shares `(s_j,t_j)` checked against the public Pedersen linear
  combination, followed by interpolation, low-`s`, and final ECDSA verification;
- a Game-6-style combined-polynomial simulator using `ζ = log_g h`, with binding
  and NIZK-soundness games explicitly preceding the trapdoor-simulation game;
- an intended reduction to Groth–Shoup Theorem 3 using external `X`, `R`, and
  full-message signing results. The simulator never receives `x`, `k`, `u`, or
  `z` from the challenger.

The candidate deliberately excludes packed mode, KI, tweaks, re-randomization,
robust continuation, restart, refresh/migration, raw-hash signing, and multi-key
composition. Keygen is single-attempt and fail-closed to avoid silently assuming
a key-retry bias argument.

This is a proof plan with explicit obligations, not a claimed C2/C5 theorem.
The reviewer's seven questions are listed at the end of the document.

### New Lean evidence

`formal/OhmEcdsa/Pedersen.lean` adds 16 audited declarations for:

- Pedersen commitment evaluation, correct pair shares, linear operations, public
  constants, and the combined polynomial `ω + ζω′`;
- generic one-base and two-base Sigma completeness and algebraic two-challenge
  extraction;
- `OpenPower` and Pedersen-product completeness and extraction equations;
- the exact product-witness and signing value/blind-pair identities.

Writing these equations caught and corrected a design typo: the product witness
is `y = c′ − a′·b`, not `y = c′ − a·b′`.

The module does **not** prove computational hiding/binding, DLOG extraction,
Fiat–Shamir soundness, HVZK, auxiliary-view privacy, unforgeability, or Rust
conformance. It is not connected to the previous Feldman extraction theorems as
an implementation-equivalence claim.

## 3. Documentation changes

- `README.md`, `docs/README.md`, `docs/SECURITY.md`, `docs/PROOF_STATUS.md`,
  `docs/THREATMODEL.md`, `docs/ARCHITECTURE.md`, and `AGENTS.md` now expose the
  implementation and candidate while retaining UNSOUND/non-claim language.
- `docs/remediation/C1-H1.md` and `STATE_MACHINES.md` record the isolated
  implementation and its limits.
- `docs/proof/PROOF.md` points away from the withdrawn proof and notes that the
  old key-only Path A does not remove the `u/z` auxiliary view.
- `formal/README.md` and `formal/PROOF.md` document the new module and audit
  scope; `formal/OhmEcdsa.lean` and `formal/Audit.lean` include it.
- The Markdown and TeX paper sources and `docs/paper/main.pdf` reflect 244
  workspace tests and 161 audited declarations.

## 4. Verification performed

- `cargo test --workspace`: **244 passed** — 123 core, 110 node, 11 remediation.
- `cargo +1.75.0 check --workspace --all-targets`: passed.
- `cargo clippy -p ohm-ecdsa-remediation --all-targets --no-deps -- -D warnings`:
  passed. A full strict workspace Clippy run still reports pre-existing core
  warnings in `src/primitives/dleq.rs` and `src/lib.rs`; those unrelated legacy
  lines were not changed.
- Full project-local Lean build: passed, **18,302 jobs**.
- `formal/Audit.lean`: **161 declarations**, only `propext`,
  `Classical.choice`, and `Quot.sound`, or no axioms where applicable. No
  `sorry`, project axiom, or `native_decide` was added.
- Project Markdown check: **222 local links across 38 documents** passed.
- `git diff --check`: clean.
- Paper rebuilt with XeLaTeX; the changed implementation page was rendered and
  visually inspected.

Tests and kernel checks do not substitute for cryptographic or implementation
review.

## 5. Requested review order

1. **Implementation conformance:** compare the remediation crate with the
   revision-7 normative machines; inspect positive provenance, certificate
   handling, burn/release ordering, rollback modeling, and every known-bad test.
2. **Implementation boundaries:** assess which additional fsync, crash, mesh, and
   mutation evidence is necessary before C-1/H-1 can be called repaired in code.
3. **C-3/H-3 construction:** check the full Pedersen public view, product and
   `OpenPower` relations, P2/P4 correlations, and signing blinding shares.
4. **Reduction:** check the Game-6 adaptation, game ordering, abort/query
   accounting, fail-closed keygen restriction, and applicability of Groth–Shoup
   Theorem 3. Do not treat the Lean algebra as a computational proof.

## 6. Still open

C-2 packed mode, H-2 complaint framing, H-4 blame-token forgery, H-5/H-6, the
first review's medium/low items, and the final C2/C5 proof remain open. H-2/H-4
and medium/low remediation follow the cryptographic model repair. Fresh external
review is required before any status label changes.
