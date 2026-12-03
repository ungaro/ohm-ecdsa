# Reviewer changelog — AA/Z remediation response

**Baseline reviewed:** `39374ed`.
**Review addressed:** [`2026-12-03-offline-driver-review.md`](./2026-12-03-offline-driver-review.md).
**Project status:** **UNSOUND**. These are new review objects, not an accepted
security repair or a legacy-node upgrade.

## 1. AA-1/AA-2 — re-sharing degree and empty-vector rejection

`remediation/src/offline.rs` now requires every triple re-sharing commitment to
contain exactly `T` points before reading its constant term or checking the DLEQ
proof. A degree-(2T−2) deal and an empty commitment both produce a
`ProtocolAbort` blaming the dealer, with no live-record insertion and no indexing
panic.

`OfflineFault::BadTripleDegree` reproduces the attack in both the first triple
(round 9) and second triple (round 31). `OfflineFault::EmptyTripleDeal` covers the
zero-length decoder-to-driver path. The regression test checks the exact blamed
party and phase.

## 2. AA-3 — valid defenses repair missing private inputs

Complaint adjudication now distinguishes the receiver's original authenticated
input state:

- **Missing + valid defense:** adopt the published share and continue without
  blame.
- **Invalid + valid defense:** blame the dealer whose authenticated private share
  was invalid.
- **Valid + complaint:** blame the false accuser.
- **Missing or invalid defense:** blame the dealer.

Every complaint is adjudicated, not only the first. Valid adoptions are installed
before the local output computation. The regression test drops dealer 1's shares
to both other parties, completes through two valid defenses, and then obtains a
certificate and an ordinary valid ECDSA signature from the recovered records.
This addresses AA-3 and the all-complaints portion of AA-4; it does not claim the
broader H-2 evidence/framing review is complete.

A new `FalseComplaint` fault confirms that a receiver whose original share was
valid is still blamed when its accusation is false.

## 3. Other AA-4 corrections

- Presign hash commitments and DLEQ transcripts now use
  `OHM-ECDSA/remediation/presign/v1 ‖ H(SessionConfig) ‖ id`, binding them to the
  complete configuration, including `X`, epoch, and id range.
- Two conflicting signed candidates produce `ProtocolAbort` blaming their sender.
  Silent-sender timeout remains deliberately unblamed because timing alone is not
  transferable evidence of malice.
- Sender-signed non-canonical payloads are attributed to the sender. The new
  `MalformedBroadcast` fault exercises that path.
- Fault injection now covers high-degree/empty triple deals, false complaints, and
  malformed broadcasts in addition to silence, equivocation, dropped private
  inputs, and bad private scalars. Split-delivery schedules and the full §8.3
  matrix remain incomplete.

## 4. Z-3 primary-source evidence

The exact April 27, 2022 Groth–Shoup PDF is preserved at
[`sources/groth-shoup-2021-1330-2022-04-27.pdf`](./sources/groth-shoup-2021-1330-2022-04-27.pdf).
Its SHA-256 is
`1da02fcc621efeb4d86f541e280dedb87b9293d8769bca86e6cf6322df09a8b0`; it has 51
pages and PDF `CreationDate` 2022-04-27. Theorem 3 appears on printed page 24.
The quoted statement in `C3-H3.md` was checked against that page, including the
`N`, `U`, `O(UN)` running-time, and CR/RPR/RR/ZPR terms.

The [mirror version index](http://www.mirror.stargrave.org/eprint/eprint.iacr.org/2021/1330/)
maps this file to archive timestamp `20220427:172035` and filename
`1651080035.pdf`. This supplies source-verification evidence only; it does not
complete the protocol reduction or change the conditional C-3/H-3 status.

## 5. Verification

- `cargo test -p ohm-ecdsa-remediation`: **23 passed** (22 integration + one
  internal completion-capability mutation test).
- `cargo test --workspace`: **256 passed** — 123 core, 110 node, 23 remediation.
- `cargo +1.75.0 check --workspace --all-targets`, clippy with warnings denied,
  rustfmt, and `git diff --check`: passed.
- Project-local Markdown links and the rebuilt paper are checked as recorded in
  the current documentation.

Passing tests do not substitute for independent review. The legacy node remains
unchanged and prohibited by the security freeze.
