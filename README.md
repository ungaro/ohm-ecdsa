# OHM-ECDSA — UNSOUND / security remediation

> **SECURITY FREEZE — UNSOUND. Do not deploy or use for signing.**
> External cryptographic review confirmed long-term key-recovery attacks,
> inconsistent broadcast, honest-party framing, and an invalid unforgeability
> reduction. Read **[`docs/SECURITY.md`](./docs/SECURITY.md)** before anything
> else. Testnet transactions and passing tests are not security evidence.

OHM-ECDSA is an open research codebase exploring honest-majority threshold
ECDSA over secp256k1 from classical components. Its current construction is
**not safe**. The repository now serves as a transparent record of the design,
the external break, and the remediation work—not as a usable threshold wallet.

## Security status: external review

1. **[Security notice](./docs/SECURITY.md)** — current authoritative status and
   independently reproduced findings.
2. **[Full external review](./docs/reviews/2026-12-01-external-review.md)** —
   findings C-1–C-3, H-1–H-6, and the remaining implementation/model audit.
3. **[Post-review proof ledger](./docs/PROOF_STATUS.md)** — all withdrawn and
   narrowed claims.
4. **[C-1/H-1 remediation design](./docs/remediation/C1-H1.md)** — proposed
   asynchronous signing certificates with positive presign provenance, plus
   scheduled reliable broadcast for offline rounds. See the
   [normative state machines](./docs/remediation/STATE_MACHINES.md) and the
   [R-1–R-8](./docs/reviews/2026-12-02-c1-h1-design-review.md),
   [S-1–S-6](./docs/reviews/2026-12-02-c1-h1-design-review-2.md),
   [T-1–T-6](./docs/reviews/2026-12-02-c1-h1-design-review-3.md),
   [U-1/U-2](./docs/reviews/2026-12-02-c1-h1-design-review-4.md),
   [V-1–V-4](./docs/reviews/2026-12-02-c1-h1-design-review-5.md),
   [W-1–W-4](./docs/reviews/2026-12-02-c1-h1-design-review-6.md), and
   [X-1/X-2](./docs/reviews/2026-12-02-c1-h1-design-review-7.md) reviews.
   Evidence: [scheduled broadcast proof](./docs/remediation/DOLEV_STRONG_PROOF.md),
   [local intent safety](./formal/OhmEcdsa/IntentSafety.lean), and
   [trace-based two-release safety](./formal/OhmEcdsa/IntentSystem.lean).
5. **[C-3/H-3 candidate design](./docs/remediation/C3-H3.md)** — a full-Pedersen
   construction, `OpenPower`/product proofs, and external-challenge simulation.
   Z-1–Z-4 are closed at the design level. The
   **[game sequence and query-accounting draft](./docs/remediation/C3-H3-GAMES.md)**
   supplies explicit hybrids, joint distributions, straight-line EC-GGM extraction,
   and the candidate advantage expression. Review of `4ecd74d` found no flaw in the
   game order and distributions. Review of `894fca8` closed DD-2–DD-4 and confirmed
   DD-1's approach. Review of `7cd4276` closed EE-1/EE-2 and reported no open
   finding against the proof draft; its §6/G6 arguments still need to be developed
   into a complete proof. Isolated fixed-CRS Pedersen VSS, `OpenPower`, and product
   proof primitives now have positive, mutation, codec, and extraction tests. This
   is not an accepted unforgeability proof or a Pedersen protocol driver.
6. **[Implementation review](./docs/reviews/2026-12-02-remediation-implementation-review.md)**
   and **[Y/Z response changelog](./docs/reviews/2026-12-02-yz-remediation-changelog.md)** —
   Y-1–Y-5 implementation findings, fixes and remaining boundaries, plus the
   C-3/H-3 documentation responses. The
   [original review changelog](./docs/reviews/2026-12-02-remediation-implementation-changelog.md)
   records the baseline batch.
7. **[Documentation guide](./docs/README.md)** — historical design, formal
   artifacts, and reproduction commands.

The initial freeze left legacy protocol code unchanged. C-1/H-1 now have an
isolated reference implementation; C-3/H-3 have a candidate design, a proof draft
under line-by-line review, and algebraic Lean evidence only. Medium and low findings
remain queued behind the cryptographic model repair.

**Contents:** [Security status](#security-status-external-review) ·
[Motivation](#motivation-the-patent-situation) ·
[How it works](#how-it-works) · [Quick start](#quick-start) ·
[Usage](#usage) · [Examples](#examples) ·
[Choosing parameters](#choosing-parameters-t-n-b) ·
[Comparisons/use cases](#comparisons-and-use-cases) · [Status](#status) ·
[Documentation map](#documentation-map) · [Layout](#layout) ·
[Security notes](#security-notes) · [Patent notes](#patent-notes) ·
[License](#license)

## Motivation: the patent situation

A brief history, because it repeats.

Schnorr signatures were patented (US 4,995,082), so in 1991 NIST
standardized something else instead: DSA, and later ECDSA — a scheme
whose main virtue was not being Schnorr's patent. The Schnorr patent
expired in 2008; the workaround is still the world's signature scheme.

Now the sequel. Threshold ECDSA in the honest-majority setting is
thirty-year-old public science (GJKR, 1996). The two modern refinements
that make it fast in practice:

* **DJNPO20** (*Fast Threshold ECDSA with Honest Majority*, ePrint
  2020/501) — "appears covered by US Patent 11,757,657", as Jonathan
  Katz put it at NIST MPTS 2023. The patent was granted to **Sepior**
  in 2023; Sepior has since been renamed **Blockdaemon**, which sells
  institutional custody on, among other things, this technology.
* **KU24** (*key-independent batch presignatures*, ePrint 2024/2011) —
  described by **Dfns**, the authors' employer, on its own blog as
  "this patented protocol", saving everyone the guesswork.

So: a signature scheme that exists *because of a patent workaround* now
has its threshold evolution patented — including claim elements built
from 1989–1996 public literature (share exponentiation, honest-majority
multiplication) that the patent's own background section cites. The
circle of life.

OHM-ECDSA is the counter-move, assembled entirely from the same public
components, minus the claimed elements: deal `[k⁻¹]` directly instead
of the patented masked inversion; Beaver triples instead of the claimed
zero-sharings; Feldman point equality instead of the patented
honest-share counting check — a check which, unlike ours, cannot even
say *which* party cheated. Then publish everything, timestamped, so the
next one can't be patented either (§12.5). Apache-2.0, with its express
patent grant.

We acknowledge the inspiration of **Chelsea H. Komlo**'s call at the
Stanford Science of Blockchain 2026 conference (lightning talks):
[*"patenting cryptography is bad and holds the entire field back, as
we've seen with Schnorr/ECDSA. Don't patent
math."*](https://x.com/chelseakomlo/status/2081889904309702805)
OHM-ECDSA is one answer to that call.

## How it works (historical, withdrawn flow)

> The diagrams below describe the broken pre-review design. They omit the
> mandatory certified-intent/durable-consumption step and assume a broadcast
> primitive the implementation does not provide. Do not implement or deploy
> this flow; see [`docs/remediation/C1-H1.md`](./docs/remediation/C1-H1.md).

Heavy cryptography runs **offline**, in bulk, ahead of time. When a
message arrives, signing is **one broadcast round** of local arithmetic:

```mermaid
flowchart LR
    subgraph once["One-time setup"]
        KG["KeyGen §6<br/>commit-reveal DKG<br/>→ key shares [x], public key X"]
    end
    subgraph off["Offline factories — run ahead, in bulk"]
        TF["Triple factory §7<br/>Beaver triples<br/>(batched / packed)"]
        PF["Presign factory §8<br/>2 triples → presignature<br/>([k⁻¹], [k⁻¹x], R, r)"]
    end
    subgraph on["Online — per message"]
        SG["Sign §9<br/>ONE broadcast round"]
        OUT["(r, s)<br/>ordinary ECDSA signature"]
    end
    KG --> PF
    TF --> PF
    PF --> SG
    SG --> OUT
    SG -. "any wrong share:<br/>cheater identified by<br/>point equality §10" .-> AB["blame +<br/>still deliver §10.4"]
```

A 2-of-3 wallet story (any 2 of 3 parties can sign; no single party
learns anything alone):

```mermaid
sequenceDiagram
    participant P as 📱 Phone
    participant S as ☁️ Service
    participant R as 🏦 Recovery
    Note over P,R: Offline: presignature pool already stocked
    P->>S: sign "send 0.1 BTC" with presig #42
    S->>P: OK — go (one round)
    Note over P: s₁ = m·u₁ + r·z₁  (local math)
    Note over S: s₂ = m·u₂ + r·z₂  (local math)
    P->>S: s₁
    S->>P: s₂
    Note over P,S: each share verified against public<br/>commitments → s = λ₁s₁ + λ₂s₂ → (r, s)<br/>presig #42 consumed — never reusable
    Note over R: not needed — any 2 of 3 suffice.<br/>Lost phone? recover with R + S.
```

If either party broadcasts a wrong share, point-equality against the
public Feldman commitments fails **and names the cheater** — no proof
systems, no trusted hardware:

```mermaid
sequenceDiagram
    participant A as Alice (honest)
    participant M as Mallory (faulty)
    participant B as Bob (honest)
    Note over A,B: Sign round, presig #7
    M->>A: s̃_M  (a wrong share!)
    M->>B: s̃_M
    Note over A: s̃_M·G ≠ EvalCom(A[s], M) ✗
    Note over B: same check fails ✗
    Note over A,B: Mallory is NAMED — the public commitment<br/>is the evidence. Robust mode: exclude her,<br/>signature still delivered (§10.4)
```

More walkthrough diagrams (keygen ceremony, offline factories, cheater
blame, lost-phone recovery): [`docs/diagrams.md`](./docs/diagrams.md).
Normative per-phase diagrams: [`SPEC.md`](./SPEC.md) §5, §6, §8, §9.

## Quick start

Rust 1.75+ (MSRV), no system dependencies:

```bash
cargo test --workspace
```

309 tests workspace-wide at the documented revision (core 123: unit +
integration + the F1–F8 blame matrix + proptest properties + deterministic
test vectors; node 121: thread- and process-level suites covering the mesh,
persistence, ceremony, resilience, robustness, TLS, and the pool manager;
remediation 65: executing scheduled DKG→presign→certified-sign, C-1 rollback
attacks, exact-slot/early-buffer/ack-pool regressions, nonuniform and candidate-
selective delivery including a 3-of-5 relay-of-relay schedule, honest-receiver
outcome aggregation and relay-suppression controls, accept/reject boundary
controls, completion-capability and admission mutations, signed-share
guards, offline-fault provenance, signed private-share complaint/framing
controls, H-4 bound-token forgery/codec mutations, fixed-CRS Pedersen VSS/
`OpenPower`/product-proof positive, mutation, codec, and extraction tests, and
strict independent-node scheduled DKG and 34-round presign→certified-sign tests,
including 3-of-5, complaint/evidence faults, decision binding, and the real-TCP
full arc plus per-node H-2/H-4 evidence).
The exhaustive test inventory is in [`AGENTS.md`](./AGENTS.md), and the
claim-by-claim map is [`docs/TRACEABILITY.md`](./docs/TRACEABILITY.md):
end-to-end signing verified by `k256`'s ECDSA verifier, cheater identification
in every phase, robust continuation, expel-and-restart, refresh/re-sharing,
batch and packed generation, and single-use enforcement. Everything is
deterministic except proptest's OS-seeded case generation; failures print
their seed for reproduction. The EVM demo ([`demo-evm/`](./demo-evm/README.md),
32 tests including mock-RPC end-to-end) and frontend
([`frontend/smoke.mjs`](./frontend/smoke.mjs), 30 assertions) have separate
suites.

```bash
cargo run --release --example perf
```

prints the SPEC §13.5 wall-clock rows (keygen, triples, presign, sign,
batched and packed variants) as medians — `std::time::Instant` only, no
extra dependencies. Signatures produced are **ordinary ECDSA**: they
verify with any standard verifier (k256, OpenSSL, a bitcoin node).

## Usage

```rust
use ohm_ecdsa::{sim, Params};

let params = Params::new(3, 2).unwrap();            // 2-of-3, honest majority
let mut rngs = sim::make_rngs(params.n, 0xC0FFEE);  // OS CSPRNG in production

let keys    = sim::run_keygen(&params, b"key/0", &mut rngs).unwrap();
let presigs = sim::run_presign(&params, &keys, 1, &mut rngs, None).unwrap();

// any T parties sign; one round; low-s normalized
let sig = sim::run_sign(&params, &presigs[..2], b"hello threshold", None).unwrap();
```

## Examples

| Example | Shows | Command |
|---|---|---|
| `wallet_2_of_3` | 2-of-3 wallet: presig pool, single-use store, lost-phone recovery | `cargo run --example wallet_2_of_3` |
| `consortium_custody` | 3-of-5: batch presigs, T-party subset signing, HD-tweak sub-keys | `cargo run --example consortium_custody` |
| `identifiable_abort` | tampered share: fail-fast blame vs robust delivery (§10.4) | `cargo run --example identifiable_abort` |
| `blame_token` | §10.2/§A.4: signed envelopes, offline-verifiable blame tokens, forgery rejection | `cargo run --example blame_token` |
| `epoch_refresh` | §13.4 refresh + re-share to a new committee, X unchanged | `cargo run --example epoch_refresh` |

The companion crate ships networked demos over localhost real TCP with
echo broadcast and signed envelopes (see [`node/README.md`](./node/README.md)): the M2/M3a
per-party demo — three OS processes each holding only its own key, the
full arc keygen → presign → sign under the key their own keygen
produced, `cargo run -p ohm-ecdsa-node -- spawn-demo` (M3c: `--tls`
runs the same arc over committee-pinned mTLS; §8.7: `--ki` runs keygen →
KEY-FREE pool record → 2-round online KI sign) — and the original
M1 orchestrator demo (`-- m1-demo`). A mesh latency benchmark lives at
`cargo run --release -p ohm-ecdsa-node --example mesh_perf`.

## Choosing parameters (T, n, B)

`n ≥ 2T − 1` is the honest-majority condition (`Params::new` enforces
it). Signing needs any `T` parties; up to `T−1` may be malicious.
**Slack** (`n − (2T−1)`) is what expel-and-restart (§10.3) spends: at
zero slack, any expulsion forces committee re-sharing (§13.4). Packed
mode (§7.4) additionally requires `n ≥ 2T + 2B − 3` and moves the online
quorum to `T + B − 1` (privacy stays `T−1`):

| Committee | Tolerates | Sign quorum | Max packed B | Slack | Notes |
|---|---|---|---|---|---|
| 2-of-3 | 1 | 2 | 1 | 0 | minimal; expulsion ⇒ re-share |
| 2-of-5 | 1 | 2 | 2 | 2 | restarts + small packed batches |
| 3-of-5 | 2 | 3 | 1 | 0 | typical consortium size |
| 3-of-6 | 2 | 3 | 1 | 1 | one restart without re-sharing |
| 3-of-9 | 2 | 3 (packed: 5) | 3 | 4 | packed throughput mode |

## Comparisons and use cases

OHM-ECDSA targets vetted committees where identifiable abort and optional
robust delivery matter: custody, regulated issuance, validator infrastructure,
high-throughput signing services, and 2-of-3 wallet research. It is not a
2-of-2 or dishonest-majority protocol.

See **[`docs/USE_CASES.md`](./docs/USE_CASES.md)** for the dated DJNPO20/KU24
and open-source comparison tables, timing methodology, deployment scenarios,
and non-goals. Those pages are informative motivation, not part of the security
proof or an FTO opinion.

## Implementation inventory (not security status)

**The protocol is UNSOUND. The lists below record what code exists, not what is
safe or proved. Packed mode, legacy signing, KI storage relaxation, and new
testnet signatures are prohibited by [`docs/SECURITY.md`](./docs/SECURITY.md).**

**Implemented in the core library**

- Commit–reveal DKG with complaint arbitration; Feldman VSS and DLEQ proofs.
- Ordinary, batched, and packed Beaver triples and presignatures.
- One-round signing, optional key-independent pools with two-round binding,
  additive HD tweaks, and experimental default-off re-randomization.
- Identifiable abort, robust continuation, and expel-and-restart without
  silently lowering `T`.
- Single-use stores, refresh/re-sharing with `X` unchanged, signed envelopes,
  blame tokens, canonical wire encoding, and a deterministic simulator.

**Implemented around the core**

- [`node/`](./node/README.md): per-party OS processes over TCP/mTLS, durable
  sealed stores, transcript/blame archives, distributed ceremony, resilient
  sessions, robust drivers, pool management, metrics, and soak testing.
- [`remediation/`](./remediation/README.md): isolated revision-8 certified-signing,
  scheduled-broadcast, and signed complaint-evidence reference state machines with
  negative/mutation tests, plus real-TCP integration in `node/src/party/scheduled.rs`;
  not a production persistence layer or deployment runtime.
- [`formal/`](./formal/README.md): 161 machine-checked Lean theorems;
  [`proofs/`](./proofs/README.md): selected extracted Rust kernels directly
  bridged to that model, with explicit trusted boundaries.
- [`demo-evm/`](./demo-evm/README.md): five successful Sepolia/Plume testnet
  broadcasts, including the three-node mesh driver; testnet funds only.
- [`frontend/`](./frontend/README.md): wasm protocol walkthroughs, sabotage
  visualization, and the testnet/three.js explainer.
- [`fuzz/`](./fuzz/README.md) and [`analysis/`](./analysis/README.md): decoder
  fuzzing and the small-scale, control-validated G1 probe.

See [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) for the detailed module
map and engineering limitations.

**Not claimed / not finished:** external cryptographic or implementation audit;
production hardening beyond the documented reference-node scope; crash recovery
of finished rounds and full committee rejoin; robustness for arbitrary
transport/crash-stop faults; KI restart/robust pool production; ceremony
out-of-band authentication by code; KMS/HSM implementations and rekey tooling;
key rotation to a new `X`; UC or adaptive-corruption security; whole-session or
compiled-code Rust↔Lean equivalence; rollback prevention against a
whole-directory restore; and an FTO opinion.

## Documentation map

The complete annotated index and reviewer reading order is
**[`docs/README.md`](./docs/README.md)**. The main entry points are grouped
here by task.

### Protocol and security review

- **[Reviewer guide](./docs/README.md)** — reading order, assurance layers,
  current non-claims, and high-value review questions.
- **[Protocol specification](./SPEC.md)** — normative construction, fault
  taxonomy, security obligations, deployment topologies, and patent analysis.
- **[Threat model](./docs/THREATMODEL.md)** — in-scope adversary and deployment
  trust assumptions.
- **[Security proof](./docs/proof/PROOF.md)** — game-based proof working
  document and UC framework/roadmap.
- **[Proof status ledger](./docs/PROOF_STATUS.md)** — per-claim labels,
  assumption bases, open items, and verification commands.
- **[Claims → code → tests](./docs/TRACEABILITY.md)** — implementation and
  positive/negative test traceability, with gaps marked.
- **[Paper](./docs/paper/OHM-ECDSA.md)** — Markdown summary;
  [typeset PDF](./docs/paper/main.pdf) and [TeX source](./docs/paper/main.tex).
- **[G1 empirical probe](./analysis/README.md)** — design, archived results,
  and limitations of the Sage experiment.

### Formal verification

- **[Lean model](./formal/README.md)** — build instructions, 161 checked
  theorems, and scope.
- **[Theorem guide](./formal/PROOF.md)** — mathematical meaning and assurance
  boundaries.
- **[Rust→Lean refinement](./formal/RUST_REFINEMENT.md)** — extracted coverage,
  direct bridges, and trusted base.
- **[Extraction packages](./proofs/README.md)** — package layout, build,
  regeneration, and non-claims.

### Implementation and operation

- **[Architecture/status](./docs/ARCHITECTURE.md)** — repository and module
  map, implemented functionality, verification artifacts, and limitations.
- **[Node guide](./node/README.md)** — TCP/mTLS transport, distributed
  ceremony, stores, robust drivers, CLI, and tests.
- **[Operator runbook](./docs/runbook.md)** — research-deployment operations,
  monitoring, backup, and incident response.
- **[Visual walkthrough](./docs/diagrams.md)** — Alice/Bob/Mallory Mermaid
  diagrams.
- **[Comparisons/use cases](./docs/USE_CASES.md)** — dated ecosystem comparison
  and deployment motivation.
- **[EVM testnet demo](./demo-evm/README.md)** — Sepolia/Plume transactions,
  mesh driver, and nonce-reuse retrospective.
- **[Browser explainer](./frontend/README.md)** — wasm and three.js pages;
  [live site](https://ungaro.github.io/ohm-ecdsa/).
- **[Fuzzing](./fuzz/README.md)** — decoder targets, corpora, and archived run.

### Project and legal

- **[FTO briefing](./docs/fto-briefing.md)** — materials and questions for
  patent counsel; engineering analysis, not legal advice.
- **[Contributor/agent guide](./AGENTS.md)** — conventions, exhaustive test
  inventory, and security-sensitive development rules.
- **[Apache-2.0 license](./LICENSE)** — code license, including its express
  patent grant.

## Layout

- `src/`: core protocol library, layered as `primitives/`, `protocol/`, and
  `runtime/`, with flat public re-exports.
- `node/`: transport companion (`net/`, `party/`, `setup/`, `store/`).
- `remediation/`: isolated certified-signing and scheduled-broadcast profile.
- `formal/` and `proofs/`: main Lean model, extraction packages, and bridge.
- `tests/` and `node/tests/`: behavioral, fault, property, vector, process,
  persistence, TLS, and resilience suites.
- `docs/`: reviewer guide, proof/status documents, architecture, diagrams,
  operations, legal briefing, and paper.
- `analysis/`, `fuzz/`, `demo-evm/`, `frontend/`: separate empirical, security,
  testnet, and visualization tools.

See [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) for the detailed module
table. Contributions should keep `cargo fmt`, `cargo clippy --workspace
--all-targets`, and `cargo test --workspace` green and follow
[`AGENTS.md`](./AGENTS.md).

## Security notes

* **Current status is UNSOUND**: [`docs/SECURITY.md`](./docs/SECURITY.md).
* All presignature and KI-pool shares require key-share-grade protection and
  epoch invalidation; the former KI storage relaxation is revoked.
* Local atomic consume is insufficient. No share may be released without a
  certified signing intent, positive current-process presign provenance, the
  node's durable `(X,id)` burn and at-most-once acknowledgement, and its local
  authorization/record checks.
* Feldman point checks still reject wrong scalars, but the legacy complaint
  and token protocols do not provide framing-free blame. The isolated
  signed-private-message evidence repair is confirmed at `9c34f8f`, subject to
  the CC-1 defense-revelation/timing assumption.
* Historical deployment guidance in SPEC §13 and the runbook is frozen.

## Patent notes

The construction uses only 1989–2007 public-domain building blocks plus
openly published presignature algebra, and is engineered to practice no
element of US 11,757,657 B2 claim 1 and to differ materially from KU24
(element-by-element analysis: SPEC §12). Open-source ≠ patent-free; get
an FTO opinion for commercial custody use.

## License

Apache-2.0 (with its express patent grant). See `LICENSE`.

Maintained by **Alp Guneysel** (GitHub: [ungaro](https://github.com/ungaro)).
