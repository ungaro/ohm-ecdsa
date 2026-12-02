# Scheduled Dolev–Strong — Exact Proof Draft

**Status:** proof draft for external review, not yet independently accepted or
mechanized. This adapts the standard authenticated Dolev–Strong argument to the
revision-7 schedule in [`C1-H1.md`](./C1-H1.md) and
[`STATE_MACHINES.md`](./STATE_MACHINES.md). It applies only to scheduled offline
DKG/presign broadcasts, not to direct online signing.

## 1. Theorem and assumptions

Fix one configured broadcast slot in protocol round `k`.

- The committee has `n` distinct parties, at most `f = T−1` are Byzantine, and
  `n ≥ 2T−1`. Transport signatures are existentially unforgeable.
- Honest local activations of an arithmetic origin differ by at most `σ`.
- `d` is an accept-to-accept bound. For a relay it covers acceptance at the
  relayer, verification, immediate relay signing, queueing, network delivery,
  receiver queueing, verification, and acceptance. For an initial chain it
  conservatively covers send-to-acceptance.
- `W ≥ σ+d`, `B = T·W+Δ_prep`, and
  `O_k = start_time+(k−1)·B`.
- The preceding round's decision is persisted at `O_k−Δ_prep`. An honest sender
  finishes computation, signing, and queueing and sends by `O_k`. Round 1 uses
  `Δ_lead ≥ Δ_prep+σ+d` for initial preparation and distribution.
- A valid chain starts with the designated sender, has distinct committee
  signers, valid signatures, canonical encoding, and length at most `T`. At local
  Dolev–Strong round `r`, its length must be at least `r`. A previously unseen
  candidate's chain may not already contain the receiver.
- An honest party retains its first two distinct accepted candidates. If the
  incoming chain length is `< T`, it immediately relays after appending one
  signature; if the incoming length is already `T`, it retains without relaying.
  It signs one candidate at most once. Valid chains arriving before the local
  origin are buffered and treated as round-1 arrivals.
- At local `O_k+T·W`, the party outputs the unique retained candidate, or `⊥` if
  it retains zero or two candidates. A common public validity predicate may map a
  unique candidate to `⊥`. There is no early return.

**Target theorem.** Under these assumptions:

1. **Validity:** an honest designated sender's candidate is output by every online
   honest party.
2. **Agreement:** no two online honest parties output different values, including
   value-versus-`⊥` divergence.
3. **Scheduled termination:** every online honest party outputs by its local
   deadline, even if the designated sender is silent.

The common public predicate is deterministic, so it preserves agreement. The
proof below concerns the raw retained candidate before that predicate.

## 2. Timing lemmas

### Lemma 1 — initial-chain validity

An honest sender sends its length-1 chain by its local `O_k`. Any honest receiver
`q` has origin `O_q ≥ O_sender−σ` and accepts within `d`, hence no later than

```text
O_sender + d ≤ O_q + σ + d ≤ O_q + W.
```

The chain therefore arrives in `q`'s round 1 and has sufficient length. An honest
sender produces only that one candidate; unforgeability prevents another sender-
signed candidate. Validity follows once agreement is established.

### Lemma 2 — relay progress

Suppose honest `p` accepts candidate `v` in local round `r < T`, in a chain of
length `L` with `r ≤ L < T`. It immediately appends its signature and relays a
valid chain of length `L+1 ≤ T`.

Acceptance in round `r` occurs by `O_p+r·W`. Any honest `q` accepts the relay by

```text
O_p + r·W + d
  ≤ O_q + r·W + σ + d
  ≤ O_q + (r+1)·W.
```

If the relay arrives before `q`'s origin, it is buffered. Otherwise `q` accepts it
no later than local round `r+1`; an earlier arrival is also accepted because the
chain length is at least the current round. The two-candidate cap cannot suppress
this relay when `v` is one of `p`'s first two candidates.

### Lemma 3 — every accepted full-length chain has an earlier honest acceptance

Suppose an honest receiver accepts candidate `v` with a chain of length
`T = f+1` in **any** round. The chain contains an honest signer `h`.

Let `h` occupy position `ℓ` in that chain. For `T = 1`, there are no Byzantine
parties and Lemma 1 is already sufficient; now take `T ≥ 2`. If `ℓ = 1`, then `h`
is the honest designated sender and created `v` in round 1, before the final
round. Otherwise, before appending its signature, `h` accepted a chain of length
`ℓ−1`. Since `h` accepted that incoming chain, its local round was at most
`ℓ−1 < T`. In particular, even when `h` is the final signer, its incoming
length-`T−1` chain had to arrive before `h`'s final round; otherwise the length
rule would reject it.

Thus `h` accepted `v` before the final round with a shorter chain and relayed it
under Lemma 2. The receiver-not-in-chain rule prevents the final receiver from
being the supposedly earlier honest signer.

## 3. Agreement proof

Call a candidate **honestly accepted** if some online honest party retains it at
its final decision.

### Lemma 4 — every honestly accepted candidate reaches every honest party

Let `v` be honestly accepted by `p`.

- If `p`'s accepted chain has length `< T`, acceptance must have occurred before
  the final round (the length rule rejects such a chain in round `T`), so Lemma 2
  propagates it to every honest party by the next round.
- If `p`'s accepted chain already has length `T`, Lemma 3 supplies an honest
  signer who accepted a shorter chain before round `T`, whether `p` accepted early
  or in the final round. Lemma 2 propagates that signer's relay to every honest
  party. The full-length chain itself is not relayed again.

Every honestly accepted candidate is accepted by every online honest party before
its final deadline. This argument considers only each accepting node's first two
candidates; any candidate that is retained has been relayed under the cap.

### Lemma 5 — no singleton coexists with another candidate

Suppose `p` finishes with singleton `{v}` and another honest `q` retains a distinct
candidate `w`. By Lemma 4, `w` reaches `p`. Since `p` retained only `v`, this is a
contradiction: `p` had capacity for `w` and the chain-validity rules are common.
Likewise, Lemma 4 propagates `v` itself, so no honest party finishes empty.

Therefore every online honest party retains exactly the same singleton `{v}`, or
none has a singleton. In the latter case every party has zero or two candidates
and outputs `⊥`. The common public validity predicate cannot introduce a split.

## 4. Termination, silence, and scheduled composition

The arithmetic origin and local deadline exist independently of message arrival.
Consequently:

- no valid chain by `O_k+T·W` gives `⊥`;
- a silent designated sender cannot leave a slot waiting forever;
- every expected P2P input independently becomes accepted or `⊥/missing` at
  `O_k+W`;
- fixed complaint and defense slots run with canonical empty values when unused;
- a missing/invalid private dealt share produces a complaint in round `j+2`, and
  any abort follows the fixed defense/adjudication round.

For the next protocol round,

```text
O_(k+1) − (O_k+T·W) = Δ_prep.
```

Thus the persistence and preparation cost excluded from `d` is explicitly placed
between rounds. Since all origins are arithmetic, local decision/fsync jitter does
not accumulate into origin skew; early next-round messages are buffered.

## 5. Commit-before-reveal under skew

Commitment and reveal rounds occupy different arithmetic rounds. Once the
commitment round reaches its first honest deadline, its raw outcome and public
validity are fixed. Agreement shows all other honest deadlines produce the same
outcome. Reveal payloads are prepared only after the preceding round's persisted
outcome and the preparation gap. An honest reveal therefore cannot be used by a
rushing sender to alter an already decided commitment slot. Cross-`sid` replay is
rejected because `sid = H(SessionConfig)`.

## 6. What this proof does not establish

- It relies on the stated offline timing bounds and honest time source. These are
  key-safety assumptions while P1–P4 split-view privacy remains unproved.
- It does not prove framing-free complaint adjudication, blame-token soundness,
  private-share confidentiality, nonce uniformity, or ECDSA unforgeability.
- It does not mechanize implementation conformance, actual clock synchronization,
  persistent fsync behavior, or measurement of `Δ_prep`.
- It does not apply to direct online signing; the separate I1–I5 state-machine
  argument carries that layer.
- It deliberately asserts identical final **outputs**, not identical retained
  third-candidate sets.
