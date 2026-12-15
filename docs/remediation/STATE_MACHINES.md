# Normative Remediation State Machines — Draft for Review

**Status:** revision-8 design companion; an isolated reference implementation
exists in `remediation/`, with real-TCP integration in `node/src/party/scheduled.rs`,
but no production store or global security theorem. This document makes the transitions in
[`C1-H1.md`](./C1-H1.md) explicit. Revision 8 adds signed-private-message
complaint evidence to the isolated driver. It does not lift the repository's
UNSOUND status, change the framing-faulty legacy paths, or repair C2/C5, legacy
H-4, packed mode, or other withdrawn claims. The separate H-4 token candidate is
unreviewed and is not a state-machine transition in this document.

## 1. Conventions

- Every transition for one state-machine key is serialized. Two concurrently
  arriving events are processed in a definite local order; guards never execute
  concurrently against the same acknowledgement or release state.
- Network input is canonical, length-bounded, authenticated, and checked before
  allocation or secret computation.
- Persistent transitions are atomic and fsynced before their dependent network
  message. A failed persistence operation means no message and a fail-closed
  abort.
- Secret presignatures and partial offline secrets are memory-only. Persistent
  records contain no secret presignature material.
- `Abort` erases partial session secrets and produces no live presignature. It
  does not reset a `(X,id)` tombstone, acknowledgement, or release marker.
- `⊥` is a local or agreed invalid outcome according to the slot type. A silent-
  sender timeout is not a transferable proof of malice.

## 2. Offline session configuration and admission

### 2.1 Canonical configuration

```text
SessionConfigV5 {
  protocol_version,
  session_kind,            -- DKG, triples, or key-dependent presign
  X,                       -- required for presign; binds the output key
  epoch,
  id_range,                -- exact id, or canonical range for a batch
  committee_root,
  n,
  T,
  slot_schedule,          -- every broadcast, P2P, complaint, defense slot
  start_time,
  sigma,                  -- σ, pairwise honest origin-skew bound
  d,                      -- accept-to-accept bound, including relay signing
  W,                      -- W >= σ + d
  delta_prep,             -- Δ_prep, maximum decision-to-send bound
  delta_lead              -- Δ_lead >= Δ_prep + σ + d
}

sid = H("OHM-ECDSA/offline-session/v5" ‖ SessionConfigV5)
B = T·W + Δ_prep
O_k = start_time + (k−1)·B
broadcast_deadline_k = O_k + T·W
private_deadline_k = O_k + W
```

For key-dependent presign, `session_kind`, `X`, `epoch`, and `id_range` are
mandatory and bind every output. Each record uses the exact id selected from that
configured range, never a node-local allocator choice. Its public digest is

```text
presig_digest = H("OHM-ECDSA/presig-record/v1" ‖ sid ‖ id
                  ‖ R ‖ r ‖ A[u] ‖ A[z])
```

An honest node maintains `RecordBinding[X,presig_digest]` and holds each record
digest under exactly one id. A second different id for the same digest is
rejected and burned. The binding and `sid` are checked again at intent
acknowledgement.

`slot_schedule` assigns every slot to a protocol round before the session starts.
There are no dynamically created or conditionally numbered slots. Complaint and
defense rounds are present in every VSS-like session even when their values are
empty.

### 2.2 Admission state machine

```text
UNCONFIGURED
  └─ Configure(config) ─→ ADMITTED(sid)       [all admission guards pass]
                              └─ At start_time ─→ ACTIVE(round=1)

UNCONFIGURED/ADMITTED ─→ REFUSED              [any admission guard fails]
ADMITTED/ACTIVE ─→ ABORTED                    [any timing/persistence violation]
```

`Configure(config)` requires all of the following:

1. the configuration is authenticated and canonical;
2. `sid` matches the hash and the schedule is supported and complete;
   `session_kind` is supported, and presign configurations bind `X`, epoch, and
   an exact nonempty id/range;
3. `n ≥ 2T−1`, `W ≥ σ+d`, and `Δ_lead ≥ Δ_prep+σ+d`;
4. the node has an authenticated time source and its measured clock-offset plus
   scheduler-error budget is at most `σ/2`;
5. trusted `start_time − now ≥ Δ_lead`;
6. the heaviest configured payload, including batch DLEQ proofs, has a measured
   preparation bound within `Δ_prep` on the deployment hardware;
7. all configured state and buffers fit their admission caps;
8. no id in the configured presign `id_range` already occurs in `LivePresign`, a
   tombstone, acknowledgement/release history, or `RecordBinding`; any overlap
   refuses the session before new secrets are created.

Otherwise the session is refused before protocol secrets are consumed. Two nodes
with different configurations derive different sids and cannot exchange accepted
messages. Each invoked session nevertheless reaches its own scheduled timeouts.

The time source and the stated timing bounds are key-safety assumptions, not
merely liveness infrastructure. A detected later violation causes `ABORTED`; an
undetected violation invalidates the offline security claim.

## 3. Scheduled slot state machines

### 3.1 Slot kinds and deadlines

| Slot kind | Origin | Final outcome deadline | Required behavior when unused/silent |
|---|---|---|---|
| Dolev–Strong broadcast | `O_k` | `O_k + T·W` | Empty accepted set yields `⊥` |
| Signed private sender→receiver | `O_k` | `O_k + W` | Missing/invalid input yields `⊥/missing` |
| Complaint broadcast | its fixed round's `O_k` | `O_k + T·W` | Sender broadcasts canonical `Complaints(∅)` |
| Defense broadcast | its fixed round's `O_k` | `O_k + T·W` | Dealer broadcasts canonical `Defenses(∅)` |

Complaint formation waits for the preceding private-input deadline. Complaint
and defense slots occupy fixed subsequent protocol rounds. The arbitration rule
in §3.4 uses only agreed complaint evidence and public commitments; it never
consults a receiver's private inbox.

### 3.2 Dolev–Strong broadcast slot

State key: `(sid, protocol_round, slot_id, designated_sender)`.

```text
SCHEDULED
  └─ valid early chain ─→ SCHEDULED(buffered)
  └─ local O_k ─────────→ COLLECTING(round=1)

COLLECTING
  ├─ valid first/second candidate ─→ COLLECTING + immediate relay
  ├─ later distinct candidate ─────→ COLLECTING (ignored)
  └─ local O_k + T·W ──────────────→ DECIDED(value or ⊥)

DECIDED ─ persist public outcome/evidence ─→ FINAL
```

A candidate is a raw bounded payload digest. A valid chain:

1. names exactly the configured `(sid,protocol_round,slot_id,designated_sender)`
   and starts with that designated sender;
2. contains only distinct current-committee signers;
3. has valid signatures over the complete slot, payload digest, and ordered
   prefix;
4. has length at least the receiver's current Dolev–Strong round and at most `T`;
5. does not contain the receiver as an existing signer for a previously unseen
   candidate;
6. satisfies every encoding and resource bound.

Rules:

- The designated sender installs its own authenticated length-1 candidate with a
  local `send` transition at the origin; it never relays that chain to itself.
- Before the local origin, valid chains for this configured slot are buffered.
  At the origin, buffered chains are processed as round-1 arrivals.
- The first two distinct accepted candidates are retained. On accepting either
  with incoming length `< T`, the node appends its signature immediately and
  relays to every committee member. It never signs one candidate twice. An
  incoming length-`T` chain is retained without relay, since extension would
  exceed the valid length bound.
- Later distinct candidates are ignored. Two candidates are sufficient for `⊥`.
- A longer-than-current-round valid chain is accepted. Early arrival is not a
  reason to reject it.
- There is no early decision or quorum return.
- At the deadline, exactly one retained candidate yields its raw value; zero or
  two yields `⊥`. For one candidate, the common public validity predicate is
  applied and can map it to `⊥`.
- The public outcome and available F8 evidence are persisted before any next-
  round dependent message.

### 3.3 Private-input slot

State key: `(sid, protocol_round, slot_id, sender, receiver)`.

```text
SCHEDULED
  └─ valid early message ─→ SCHEDULED(buffered)
  └─ local O_k ───────────→ OPEN

OPEN
  ├─ first valid expected message ─→ ACCEPTED(value digest)
  ├─ conflicting/duplicate message ─→ ACCEPTED(original) + evidence
  └─ local O_k + W ────────────────→ MISSING/INVALID

ACCEPTED/MISSING/INVALID ─ persist public outcome ─→ FINAL
```

Only the designated sender and receiver are accepted. The receiver does not
relay the secret private payload. Persistent state carries the outcome and
digest/evidence, not the secret dealt share. Missing input becomes final at the
deadline and cannot be repaired by a late message.

### 3.4 Fixed complaint and defense slots

A VSS-like session has at least this fixed subsequence:

| Relative round | Fixed slots |
|---|---|
| `j` | Commitment broadcasts |
| `j+1` | Reveal broadcasts and all expected dealt-share P2P slots |
| `j+2` | One complaint broadcast per party, always present |
| `j+3` | One defense broadcast per required dealer, always present |

`Complaints(∅)` and `Defenses(∅)` are canonical signed values. An honest party
prepares them during that round's `Δ_prep` gap and sends by the round origin.
Silence yields `⊥`; empty complaint/defense values do not remove or renumber the
round. Finalization occurs only after the defense round's outcomes persist.

Each complaint entry has this normative shape:

```text
Complaint {
    dealer,
    evidence: Option<PrivateMessage>,  -- complete signed original P2P input
}
```

The evidence is valid for this complaint only when its `sid`, private-input round,
`from = dealer`, and `to = accuser` fields match exactly and its signature verifies
under the accused dealer's registered transport key. Every party applies this
rule to the agreed complaint broadcast:

1. **Authenticated bad original:** valid envelope and signature, but malformed or
   wrong-type/wrong-party payload, or a share failing the dealer's public Feldman
   commitment → blame the dealer and abort before defense adjudication.
2. **No proof of a bad original:** absent evidence, invalid signature, wrong slot,
   or a validly signed share that verifies → no evidence-based blame.
3. **Defense:** for every case in (2), the dealer's fixed defense must contain the
   correct share. A valid share is adopted and execution continues with **no
   accuser blame**; a missing or invalid defense blames the dealer.

The verdict function receives only agreed complaint/defense values, the session
configuration, public commitments, and the transport registry. It does not receive
`private_wire` or any receiver-only original-share classification. This is the
BB-1/H-2 repair confirmed in the isolated profile at `9c34f8f`, subject to I10/
CC-1; it does not change the legacy core/node or its H-4 token format. The separate
`H4.md`/`evidence.rs` candidate emits evidence from these slots but remains
unreviewed and outside the normative transitions in this document.

## 4. Offline session driver

```text
ACTIVE(k)
  ├─ all required slots FINAL and valid
  │      └─ persist round outcome ─→ PREPARING(k+1)
  ├─ reveal-round private share missing/invalid
  │      └─ record complaint obligation ─→ COMPLAINT_PENDING(j+2)
  ├─ any other required slot ⊥/missing/invalid
  │      └─ erase partial secrets ─→ ABORTED
  └─ detected timing/persistence overrun
         └─ erase partial secrets ─→ ABORTED

COMPLAINT_PENDING(j+2)
  └─ broadcast complaint with signed original-message evidence, or Complaints(∅),
     then participate in fixed defense round j+3 and persist adjudication
        ├─ authenticated malformed/commitment-invalid original
        │      └─ blame dealer; erase partial secrets ─→ ABORTED
        ├─ otherwise valid defense supplies the required correct share
        │      └─ adopt without accuser blame ─→ PREPARING(next)
        └─ unresolved/invalid/missing defense
               └─ blame dealer; erase partial secrets → ABORTED

PREPARING(k+1)
  └─ next payload signed and sent no later than O_(k+1)
         └─ ACTIVE(k+1)

ACTIVE(last) with valid final outputs
  └─ driver-specific verification ─→ COMPLETED
```

A missing or invalid private dealt share therefore does **not** make the receiver
silent before the complaint round. It creates a complaint for round `j+2`; any
abort follows the fixed defense/adjudication round unless signed evidence already
proves the dealer's original input invalid. Other unrecoverable broadcast failures
still abort immediately. Public evidence and the no-accuser-blame defense rule are
part of adjudication; scheduling alone would not establish framing-freeness.

At `O_k + T·W`, the node persists round `k`. The next origin is
`O_(k+1) = O_k + T·W + Δ_prep`, leaving exactly the preparation gap. The sender
must finish finalization, payload computation, signing, and queueing before that
origin. Round 1 uses `Δ_lead` for the equivalent initial preparation.

`d` covers an honest relay's acceptance through the receiver's acceptance of its
relay, including relay verification, signing, queueing, delivery, and receiver
verification. It is not only network latency.

The isolated `remediation/src/offline.rs` reference driver executes this schedule
for DKG and one-record base presign: four DKG rounds and 34 presign rounds,
including both triple factories and all P1–P4 openings. It uses actual per-
receiver broadcast slots and signed private slots, then issues opaque completion
capabilities. This is in-process reference evidence, not a production runtime.
`remediation/src/distributed.rs` and `distributed_presign.rs` additionally execute
strict per-node state machines, and `node/src/party/scheduled.rs` drives them over
real TCP using signed P2P envelopes inside mandatory committee-pinned mTLS. The
adapter rejects legacy broadcast/echo traffic, timestamps frames at socket read
on a monotonic anchored clock, authenticates future payloads before buffering,
uses bounded per-peer writer and mailbox quotas, and retains early online
messages. Its configurations must apply `SessionConfig::with_processing_slack`,
which reserves `Δ_prep` as additional `W` slack and rebinds the sid. Rejected
chains are transport noise, not local protocol aborts.
`node/src/store/scheduled.rs` additionally fsyncs a hash-chained public snapshot
journal for id reservations, completion commitments, acknowledgement/burn choices,
and pre-send release markers. A torn final frame heals to the last valid snapshot;
a malformed complete frame fails closed. Secret records and partial offline state
remain memory-only, restart never restores live eligibility, and mid-round
recovery is not implemented. Whole-directory rollback to an older self-consistent
journal remains undetectable without external state. The legacy node remains
unchanged.

A successful presign completion is the only event permitted to execute:

```text
insert LivePresign[(X,id)] =
  locally completed exact record with (presign_sid = sid, presig_digest)
```

Insertion requires the admitted configuration's `session_kind`, `X`, epoch, and
id range to cover this output, plus `RecordBinding[X,presig_digest] ∈ {absent,id}`.
An absent binding is durably recorded as `id`; a different existing id is
rejected and the record burned. Thus each honest node holds one digest under
exactly one id. Insertion occurs in memory only after all driver checks pass. An
aborted, restored, disk-loaded, peer-asserted, or partially completed session
cannot insert a live entry.

## 5. Online signing state machine

Online signing does not use offline slots, Dolev–Strong, `W`, `σ`, or `Δ_prep`.
Arbitrary delay, replay, partition, and reordering are safety inputs, not
protocol failures. Eventual delivery is needed only for liveness.

### 5.1 State and keys

```text
LivePresign[(X,id)]:
  current-process in-memory exact record and local completion capability

Persistent[(X,id)]:
  burn/tombstone
  at-most-one acknowledgement choice
  pre-send release marker
```

Epoch and `committee_root` are authenticated fields of an intent but never part
of the at-most-once key. Same-committee refresh does not reset this state.
Committee migration is refused by this profile.

### 5.2 Intent event

The coordinator directly signs and sends `SignIntentV3` to all committee members.
For each receiver, `ReceiveIntent(D)` executes exactly one serialized rule:

| Local state and guards | Action |
|---|---|
| No current-process `LivePresign[(X,id)]` | No acknowledgement, no release, no live-state creation |
| Missing/invalid coordinator signature, or signer is not the id's coordinator | Drop with no burn or other state change |
| Existing terminal burn/ack/release for `(X,id)` | Preserve it; retain conflict evidence if applicable |
| Live entry + valid coordinator signature + publicly invalid intent | Persist invalid burn, erase secrets; never acknowledge another intent for `(X,id)` |
| Live entry + valid coordinator signature + different `presign_sid` or `presig_digest` | Persist divergent burn, erase secrets; never acknowledge |
| First fully valid, coordinator-signed, session- and record-matching intent `D` | Atomically persist burn+`acknowledged(D)`, then send `IntentAckV3(D)` to every eligible signer and start `ack_ttl` |

Later conflicting intents never replace the first acknowledgement. A local
application may abandon a live id by persisting an abandonment burn and erasing
its secrets; no global agreement on abandonment is required. If `ack_ttl`
expires before a certified release, the node burns the id and erases the secret
record. This timer limits secret lifetime; it is not a safety assumption.

An acknowledgement attests to the single intent choice only. It does not assert
message authorization or delegate record verification to another node.

### 5.3 Certificate verification

`VerifyCertificate(D, C)` requires:

1. `D` has one canonical digest and `intent_sid = H(v3-domain ‖ X ‖ id)`;
2. every acknowledgement is valid for identical `(X,id,intent_sid,intent_digest)`;
3. all signers are distinct members of the same fixed current committee;
4. `|C| ≥ q = ⌊(n+f)/2⌋ + 1`, where `f = T−1`;
5. no acknowledgement comes from a revoked/unknown key or another session domain.

Every acknowledger sends to every eligible signer, so each signer verifies its
own certificate. No aggregator assertion is trusted.

### 5.4 Release event

`ReleaseShare(D, C)` requires all guards in one serialized transition:

```text
LivePresign[(X,id)] exists and matches D
persistent burned(X,id,D) and acknowledged(X,id,D) exist
VerifyCertificate(D,C) holds
D.epoch and D.committee_root are current
local signer belongs to D.eligible_signers
authorize(D.message) accepts
no share_released(X,id) marker exists
```

On success:

1. atomically persist `share_released(X,id)`;
2. construct a private in-memory single-use `CertifiedSigningPermit`;
3. compute `s_j = m·u_j + r·z_j` using that permit;
4. immediately zeroize `u_j`, `z_j`, and the remaining secret record, while
   retaining the validated public presignature context `(presign_sid, R, r,
   A[u], A[z])`;
5. send the share in `sign_sid = H(v3-share-domain ‖ intent_digest)` with `id`
   and the digest.

On any failure, release nothing. A crash after step 1 loses the share and may
stall signing; it cannot permit another release.

### 5.5 Share receipt and combination

A share receiver must already have a certified intent `D` and a valid certificate
`C`. It rejects shares with another key, id, digest, signer, or session. Each
share carries a sender signature over `(X,id,intent_sid,intent_digest,from,s)`;
a missing or invalid signature is dropped without blaming the party named in an
unauthenticated `from` field. Feldman point equality then checks the scalar
against the receiver's **own validated public presignature context**
`(presign_sid, R, r, A[u], A[z])`, whose session and digest match `D.presign_sid`
and `D.presig_digest`. The commitments are not taken from `D`, which carries only
their binding digest.

Any at least-`T` subset of valid shares from `D.eligible_signers` may be
interpolated. The result must pass ordinary ECDSA verification under `X` before
being returned. Wrong or missing shares do not unburn `(X,id)`.

## 6. Restart, refresh, and machine-rollback rules

### 6.1 Process start

At every process start:

1. initialize `LivePresign` empty;
2. load only persistent tombstones, acknowledgement/release markers, allocator
   metadata, and public evidence;
3. never load a secret presignature into live eligibility;
4. refuse acknowledgement/release for every pre-existing id, including an id
   absent from a restored directory;
5. admit only newly completed current-process presignatures into `LivePresign`.

### 6.2 Same-committee refresh

Refresh removes old live records and requires fresh presignatures. Every
`(X,id)` tombstone, acknowledgement choice, and release marker remains. An old-
epoch certificate cannot authorize a post-refresh share.

### 6.3 Committee migration

Re-sharing to a new or disjoint committee is refused. A future migration must
transfer and authenticate complete `(X,id)` consumption history and prove
certificate intersection across registries before enabling signing.

### 6.4 Running-machine rollback exclusion

A running node must not be snapshotted, cloned, live-migrated, forked with
secret state, or resumed from a memory+disk checkpoint. These operations can
restore both `LivePresign` and the journal without executing process start and
can violate acknowledgement uniqueness. They are outside the key-safety model.
An external monotonic acknowledgement counter is a future alternative, not an
existing feature.

## 7. Invariants for review and formalization

The I1–I4 abstract counterparts are kernel-checked in
[`../../formal/OhmEcdsa/IntentSafety.lean`](../../formal/OhmEcdsa/IntentSafety.lean).
The event-sourced system model and two-release I5 theorem are in
[`../../formal/OhmEcdsa/IntentSystem.lean`](../../formal/OhmEcdsa/IntentSystem.lean);
both are included in `formal/Audit.lean`. The exact scheduled-broadcast argument is
written separately in [`DOLEV_STRONG_PROOF.md`](./DOLEV_STRONG_PROOF.md). These
artifacts retain every model boundary below; they do not prove Rust conformance.

- **I1 — Certificate intersection.** Two `q`-certificates over the fixed
  committee intersect in at least `f+1` parties, hence an honest party.
- **I2 — Acknowledgement uniqueness.** One honest continuously executing node
  acknowledges at most one intent per `(X,id)`, independent of epoch.
- **I3 — Positive provenance.** Only a successful current-process presign driver
  can create live eligibility; network and disk cannot.
- **I4 — Durable release.** The node's burn and acknowledgement precede release;
  the pre-send release marker precedes share computation and transmission.
- **I5 — Unique polynomial.** I1–I4 imply at most one honest signing polynomial
  per `(X,id)` under the machine-rollback exclusion.
- **I6 — Relay progress.** With honest origin skew at most `σ`, accept-to-accept
  delay at most `d`, and `W ≥ σ+d`, an honest relay reaches a receiver round
  that accepts its lengthened chain.
- **I7 — Initial-sender validity.** The previous decision occurs at
  `O_k−Δ_prep`; an honest sender sends by `O_k`, and the initial chain is
  accepted by `O_k+σ+d ≤ O_k+W`.
- **I8 — Scheduled termination.** Every configured broadcast/P2P/complaint/
  defense slot has a final outcome at its deadline even when silent or empty.
- **I9 — No schedule drift.** Arithmetic origins do not accumulate decision or
  fsync jitter; early valid chains are buffered.
- **I10 — Offline key-safety assumption, including defense revelation (CC-1).**
  No privacy claim survives a violation of the offline timing/time-source
  assumptions; P1–P4 split-view privacy remains an independent proof obligation.
  A valid defense publicly reveals the dealer's share for the complaining
  receiver. If an honest receiver merely misses an honest dealer's private message
  because timing fails, the adversary can combine that published share with its
  own `T−1` shares and reconstruct that dealer's polynomial. Delaying every honest
  dealer to the same honest receiver exposes the joint secret—`x`, `u`, or the
  `β′` masking `x` in P4—and adopt-and-continue can then proceed with that secret
  exposed. The reference retains adopt-and-continue only under the stated timing
  assumption. Aborting every presign session that needs a defense is an available
  fail-safe hardening rule, but is not the behavior specified or tested here.
- **I11 — Record identity.** Session-bound digest generation and
  `RecordBinding` give an honest node exactly one id for each record digest.
- **I12 — Secret erasure.** Secrets are erased after share computation and on
  terminal burn, abandonment, refresh, or `ack_ttl` expiry; only public
  verification context may remain.
- **I13 — Public complaint adjudication.** Every complaint verdict is the same
  deterministic function of agreed signed evidence, defenses, public commitments,
  and the registry at every party; no receiver-only state changes the verdict.

I1–I5 do not establish ECDSA unforgeability, auxiliary-view privacy, nonce
uniformity, complaint framing-freeness, or secure committee migration.

## 8. Transition-level review tests

Before implementation is considered, tests must exercise at least:

- every illegal transition, including unknown-id acknowledgement, double
  acknowledgement, cross-epoch acknowledgement, release before fsync, permit
  reuse, and release after refresh;
- backup-before-id restore, backup-containing-id restore, and running-snapshot
  negative control distinguished from ordinary process restart;
- T = 3 and T = 4 origin-skew schedules at `W = σ+d`, including the exact T-1
  relay boundary and mutations with `W < σ+d`;
- initial senders with zero and maximal preparation time, the heaviest batch-
  DLEQ payload, and relays whose accept-to-accept work includes signing;
- early next-round chains, long presign jitter, silent P2P inputs producing
  complaints before adjudicated aborts, silent broadcast senders, empty
  complaints, empty defenses, and wrong-sid replay;
- signed bad original shares with correct defenses, valid-share false complaints,
  false missing-input claims, and wrong-slot/wrongly-signed evidence, proving
  respectively dealer attribution and defense-based continuation without accuser
  blame;
- non-coordinator invalid/mismatched intents causing no burn, coordinator-signed
  versions burning and erasing, uncertified `ack_ttl` expiry erasing, the
  same record digest under a second id being rejected, and admission overlap
  with any known id being refused;
- detected preparation/clock/persistence overruns aborting and erasing partial
  secrets, and P4 split-view transcripts retained for the separate privacy proof;
- each mutation listed in [`C1-H1.md`](./C1-H1.md) §8.3.

Passing these tests would establish implementation behavior only. The cited or
mechanized Dolev–Strong proof, the state-machine safety proofs, and the separate
P1–P4 privacy/unforgeability work remain necessary.
