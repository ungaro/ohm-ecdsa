# Implementation architecture and status

This guide describes the code that accompanies the protocol specification. For
the reviewer reading order and assurance boundaries, start with
[`docs/README.md`](./README.md). The implementation is **UNSOUND and frozen;
do not deploy or use it for signing**. “Implemented” below means code exists,
not that its security claim holds. See [`SECURITY.md`](./SECURITY.md).

## 1. Repository shape

The root Cargo workspace has three crates:

- **`ohm-ecdsa`** (`src/`): dependency-pure protocol library, with no
  networking, file I/O, async runtime, or unsafe code.
- **`ohm-ecdsa-node`** (`node/`): all networking, processes, durable stores,
  key-file handling, mTLS, metrics, and operator tooling. See
  [`../node/README.md`](../node/README.md).
- **`ohm-ecdsa-remediation`** (`remediation/`): isolated revision-7 certified-
  signing state machines plus an in-process DKG/presign driver over the scheduled
  primitives. It is not integrated into the node mesh and does not implement an
  fsynced store. See
  [`../remediation/README.md`](../remediation/README.md).

Workspace-excluded supporting projects:

| Path | Role |
|---|---|
| `formal/` | Lean 4/Mathlib mathematical model and axiom audit |
| `proofs/` | hax/Aeneas extraction packages and the direct cross-package theorem bridge |
| `analysis/` | SageMath empirical probe for G1; not a proof |
| `fuzz/` | cargo-fuzz/libFuzzer wire-decoder targets |
| `demo-evm/` | Sepolia/Plume testnet transaction demo; fake funds only |
| `frontend/` | Static wasm/three.js explainer; deterministic demonstrations |

## 2. Implemented protocol functionality

The core library implements:

- commit–reveal Pedersen DKG with public §6.1 complaint arbitration;
- Feldman VSS, verified openings, and Chaum–Pedersen DLEQ product proofs;
- Beaver triples: ordinary, batched (§7.3), packed Franklin–Yung (§7.4), and
  robust T3 reconstruction;
- key-dependent presignatures, batched/packed generation, and additive HD
  tweaks;
- optional key-independent pools (§8.7) with two-round online key binding;
- one-round signing with per-share identifiable abort and low-`s`
  normalization;
- optional robust continuation for openings, presign, triples, ordinary
  signing, and KI signing;
- §10.3 expel-and-restart with poisoned ids, original survivor ids where
  specified, bounded retries, and zero-slack refusal (`T` is never lowered);
- in-memory single-use stores and the key-free KI pool;
- §13.4 proactive refresh and committee-change re-sharing with `X` unchanged;
- the transport trait, deterministic simulator, canonical `Encode`/`Decode`
  format, signed envelopes, and offline-verifiable blame tokens;
- tamper hooks for deterministic positive and fault-injection tests.

The experimental multiplicative re-randomization candidate (§9.4) is present
but default-off. Its proof sketch and G1 heuristic are not upgraded by the
implementation or Sage probe.

## 3. Networked reference implementation

The node crate runs separate per-party OS processes over blocking `std::net`
TCP. It includes signed-echo consistent broadcast, strict per-node key
separation, distributed committee setup, optional committee-pinned TLS 1.3,
per-node offline factories, durable sealed stores, transcript/blame archives,
offline audit, reconnect/journal re-sync, timeouts and DoS guards, concurrent
sessions, opt-in robust/restart drivers, pool TTL management, metrics, and soak
testing.

Use these detailed guides rather than treating the demo CLI as a production
interface:

- [`../node/README.md`](../node/README.md) — architecture, commands, broadcast
  rule, configuration, and limitations.
- [`runbook.md`](./runbook.md) — ceremony, storage-key custody, pools, metrics,
  backup/restore, incident response, and security checklist.
- [`../demo-evm/README.md`](../demo-evm/README.md) — the testnet-only mesh and
  in-process transaction drivers.

## 4. Core module map

Sources are layered under `src/` and flat-re-exported from the crate root, so
public paths such as `ohm_ecdsa::shamir` and `ohm_ecdsa::sim` are independent
of the directory layering.

| Module | SPEC § | Contents |
|---|---|---|
| `lib.rs`, `error.rs` | 2, 10 | `Params`, `PartyId`, `Committee`, domain tags, session ids, `Error::Abort` and `IdentifiableAbort` |
| `primitives/shamir.rs` | 4.1, 7.4.1 | Shamir polynomials, arbitrary-point Lagrange interpolation, packed slots and constant packs |
| `primitives/vss.rs` | 4.2, 7.4.3 | Feldman commitments, evaluation, scaling, mixed-length addition, constant addition |
| `primitives/dleq.rs` | 4.4, 7.3 | Chaum–Pedersen proofs, aggregate verification, individual fallback |
| `primitives/open.rs` | 4.6, 7.4, 10.4 | Fail-fast and robust verified openings, arbitrary-point openings with explicit quorum |
| `protocol/dkg.rs` | 6, 6.1, 7.3, 7.4 | Message-oriented commit–reveal DKG, complaints, batch/explicit-polynomial dealing, tamper hooks |
| `protocol/triples.rs` | 7, 7.3, 7.4, 10.4 | Ordinary/batch/packed triple factories, robust public reconstruction, committee variants |
| `protocol/presign.rs` | 8, 8.5, 8.7, 10.4, 7.4.3 | Key-dependent/KI records, batch/packed generation, robust continuation, tamper hooks |
| `protocol/sign.rs` | 9, 9.4, 10.4, 8.7 | Share computation, verified/robust combine, packed quorum, KI binding/signing, experimental re-randomization |
| `protocol/refresh.rs` | 13.4 | Zero-constant refresh and publicly bound re-sharing with `X` unchanged |
| `runtime/store.rs` | 8.6, 8.7 | Atomic in-memory consume, duplicate rejection, epoch clearing, KI pool |
| `runtime/policy.rs` | 10.3 | Deterministic survivor committee and zero-slack refusal |
| `runtime/transport.rs` | 4.7, 10.2, 13.1, 13.2 | Transport seam, canonical wire format, signed envelopes, blame tokens, DKG drivers |
| `runtime/sim.rs` | 4.7, 10.3, 13.2 | Reference orchestrator, robust/restart/KI/packed drivers, deterministic test RNGs |

The node crate mirrors the layering under `node/src/`: `net/`, `party/`,
`setup/`, and `store/`; its detailed module table is in
[`../node/README.md`](../node/README.md).

### 4.1 Isolated remediation crate

| Module | Contents |
|---|---|
| `remediation/src/intent.rs` | Signed intents/acks, opaque driver completion, positive in-memory provenance, q-certificates, single-use signing permit, release/refresh/restart transitions, public-context share verification |
| `remediation/src/broadcast.rs` | Scheduled Dolev–Strong chains, sender-local send, early buffering, two-candidate immediate relay, full-length no-relay rule, silent-sender `⊥` |
| `remediation/src/schedule.rs` | Session binding, arithmetic origins/deadlines, preparation gaps, signed private slots, fixed complaint/defense schedule |
| `remediation/src/offline.rs` | Executing in-process DKG/triples/presign driver, per-link/per-candidate delays and relay suppression, honest-receiver-only outcome aggregation, canonical payload codec, signed-private-message complaint evidence, public defense adjudication, driver-issued `PresignCompletion` |
| `remediation/src/pedersen.rs` | Fixed hash-to-curve CRS, Pedersen VSS/pair openings, `OpenPower` and product Sigma proofs, canonical codecs, erasure, mutation/extraction tests; primitives only, no protocol driver |
| `remediation/src/distributed.rs` | Strict per-node scheduled DKG state machines, own-key/own-RNG isolation, one-shot stages, signed chain/private-message API, node/round-bound decisions, public complaint evidence |
| `remediation/src/distributed_presign.rs` | Independent 34-round presign nodes, local VSS/triple state, verified openings and nonce checks, local opaque completion into `CertifiedNode`, full certified-sign arc; delivery-agnostic, no durability |
| `node/src/party/scheduled.rs` | Real-TCP adapter for the scheduled state machines: signed-P2P-only chains/private inputs, intent/ack/share exchange, no legacy echo acceptor, bounded per-peer queues |
| `node/src/store/scheduled.rs` | Fsynced public snapshot journal for id reservations, completion commitments, acknowledgement/burn choices, and pre-send release markers; torn-tail recovery, no restored live records or mid-round secrets |
| `remediation/tests/remediation.rs` + `evidence.rs` + internal unit tests | 65 full-arc, C-1 rollback, certificate, completion-capability, H-2/H-4 evidence/framing, offline-fault, delivery/scheduling, Pedersen primitive/proof/codec, and independent-node DKG/presign/sign tests |

This is a reference implementation with loopback TCP integration. It has no
fsynced distributed protocol store, measured `Δ_prep`, production process launcher,
or production deployment claim.

## 5. Verification artifacts

- `cargo test --workspace`: **309 tests** at the documented revision — 123 core,
  121 node, and 65 remediation. The core includes the F1–F8 blame matrix,
  property tests, deterministic vectors, and five narrative-example smoke tests.
- [`TRACEABILITY.md`](./TRACEABILITY.md): security claims mapped to concrete
  implementation and positive/negative tests, with gaps marked.
- [`../formal/README.md`](../formal/README.md): 161 machine-checked main-model
  theorems and the standard-axiom audit, including algebraic-only evidence for
  the [`remediation/C3-H3.md`](./remediation/C3-H3.md) candidate, whose design and
  proof draft remain under external review.
- [`../formal/RUST_REFINEMENT.md`](../formal/RUST_REFINEMENT.md): selected pure
  Rust kernels extracted and connected to the main model. This is not full
  orchestration or compiled-code equivalence.
- [`../fuzz/README.md`](../fuzz/README.md): untrusted-decoder fuzzing and the
  archived run scope.
- [`../analysis/README.md`](../analysis/README.md): small-scale G1 probe and
  positive control.
- `demo-evm/` and `frontend/`: separate EVM and wasm/browser smoke suites.

## 6. Known engineering limitations

- External cryptographic review returned UNSOUND; the new remediation design,
  implementation, and Pedersen candidate still require fresh external review.
- In-flight/finished-round crash recovery and full committee rejoin after a
  complete restart remain open. Reconnection heals links, not all protocol
  state; the soak rejoin path is demo tooling.
- H4 robustness covers active protocol cheaters whose meshes remain alive, not
  arbitrary TLS-handshake or crash-stop failures.
- KI pool production remains in-memory; a KI restart wrapper and robust KI pool
  production are not implemented.
- No clean SIGINT handler, production KMS/HSM implementation, storage-key
  rekey tooling, or wire-format version negotiation is provided.
- Store rollback is detected in the documented journal/transcript cases, not
  prevented against a whole-directory restore without external state.
- Secret erasure and `mlock` are hardening measures, not proofs against swap,
  wear leveling, snapshots, side channels, or a compromised host.
- The H3 ceremony's out-of-band bundle/fingerprint authentication is an
  operational trust root, not something the code can establish itself.
- Key rotation to a new `X`, UC/adaptive security, and production certification
  remain out of scope.

The demos make the code executable and inspectable; they do not remove any of
these limitations.
