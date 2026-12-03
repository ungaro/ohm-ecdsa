# Reviewer cover note — isolated H-4 blame-token repair

**Baseline:** `894fca8` (DD-1–DD-4 proof-draft revisions).
**New design:** [`../remediation/H4.md`](../remediation/H4.md).
**New implementation:** `remediation/src/evidence.rs`.
**New tests:** `remediation/tests/evidence.rs`.
**Status:** unreviewed isolated candidate; the repository remains **UNSOUND**.

## Repair

`DealtShareBlameToken` contains a phase, the dealer's signed broadcast
`DkgMessage::Reveal`, and the dealer's signed point-to-point `DkgMessage::Share`.
There is no detached commitment vector. Offline verification requires:

- one registered dealer and valid signatures on both envelopes;
- a registered share receiver;
- equal token/reveal/share phases and equal reveal/share sid and logical round;
- broadcast reveal versus correctly addressed point-to-point share;
- exact agreement between envelope fields and payload dealer/receiver fields; and
- failure of the signed scalar against `EvalCom` of the **signed revealed**
  commitment.

The token has a versioned canonical encoding and fail-closed decoder. Unknown
phases, every truncation of the test vector, malformed fields, and trailing bytes
are rejected. `audit` combines decoding and verification.

## Evidence added

Five tests cover:

1. a genuine dealer-signed invalid share, verification, canonical roundtrip,
   wrong/empty/duplicate registries;
2. the original H-4 correct-share/detached-commitment forgery, a tampered reveal
   commitment, and a correctly signed reveal from another session;
3. correctly signed sid, phase, round, dealer, and token-label mismatches, so
   rejection exercises the binding rules rather than only bad signatures;
4. point-to-point/broadcast confusion, payload sender and addressee mismatches,
   unregistered receivers, and swapped payload variants;
5. all truncation offsets, invalid phase tags, trailing bytes, and the valid
   decoder control.

## Verification

- `cargo test --workspace`: **263 passed** — 123 core, 110 node, 30 remediation.
- `cargo test -p ohm-ecdsa-remediation`: **30 passed**.
- `cargo clippy -p ohm-ecdsa-remediation --all-targets --no-deps -- -D warnings`:
  passed.
- `cargo +1.75.0 check --workspace --all-targets`: passed.
- `cargo +nightly check --manifest-path fuzz/Cargo.toml --bin decode_arbitrary`:
  passed with the token included. No new timed fuzz run is claimed.
- `cargo fmt --all`: applied; `git diff --check`: passed.
- Documentation validation: **262 local links across 52 Markdown documents**.
- The 11-page paper rebuilt successfully; the updated implementation page was
  visually inspected.

## Boundaries and requested review

The legacy `transport::BlameToken` and legacy node `audit_token` are deliberately
unchanged and remain forgeable. The new token is not wired into the scheduled
in-process driver, whose `PrivateMessage`/`Chain` evidence differs from the core
`SignedEnvelope` shape. It covers only wrong Feldman-dealt scalars, not silence,
complaints, signing faults, or Pedersen value/blind pairs. No global C3 upgrade or
production claim is made.

Please check the exact binding rules, canonical decoder, original forgery control,
and the signed-mutation tests. The next integration step should design a token for
the driver's actual wire evidence rather than silently treating this standalone
primitive as an integrated H-4 repair.
