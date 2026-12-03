# Reviewer changelog — BB-1/H-2 evidence response

**Baseline reviewed:** `522105f`.
**Review addressed:** [`2026-12-03-bb1-review.md`](./2026-12-03-bb1-review.md).
**Project status:** **UNSOUND**. This is a new isolated review object, not a
legacy-node upgrade or an accepted global C3 repair.

## 1. BB-1 — publicly decidable complaint adjudication

I adopted the reviewer's option (b), together with the original H-2 repair rule.
`remediation/src/offline.rs` now retains each accepted `PrivateMessage` and puts a
clone in the receiver's broadcast complaint. Its canonical complaint encoding
carries the complete `sid`, private-input round, sender, receiver, payload, and
signature. The fixed complaint/defense schedule is unchanged.

`complaint_round_at` no longer accepts an `original_share` closure and has no
access to `private_wire`. Every party computes the same verdict from the agreed
complaint, public commitments, session configuration, and transport registry:

1. Evidence must match the exact `sid`, preceding private-input round, accused
   dealer, and accuser, and verify under that dealer's registered key.
2. If authenticated evidence has a malformed or wrong-type/wrong-party payload,
   or its scalar fails the dealer's Feldman commitment, the dealer is blamed
   before defense adjudication. A correct defense cannot reframe the receiver.
3. Missing evidence, wrong-slot evidence, a bad signature, or evidence containing
   a valid share proves no bad original and causes no evidence-based blame.
4. Every remaining complaint requires the fixed public defense. A valid share is
   adopted and execution continues **without accuser blame**; a missing or invalid
   defense blames the dealer.

Consequently, a corrupt receiver's false claim that a valid share was missing is
indistinguishable from an actual omission and cannot frame anyone. This implements
the requested H-2 evidence semantics in the isolated reference profile only. The
legacy core/node arbitration remains framing-faulty, H-4 remains open, and global
C3 stays withdrawn.

## 2. Regression and mutation evidence

The suite now has **25 tests** (24 integration tests plus one internal
completion-capability mutation test). New or revised controls include:

- `bad_private_share_evidence_blames_dealer_without_defense`: a signed bad
  original share produces dealer attribution from evidence.
- `correct_defense_cannot_reframe_bad_signed_private_share`: the original H-2
  attack is run for both a DKG dealt share (round 2) and a triple re-share
  (round 9); the dealer retains a correct defense, but the signed bad original
  still blames the dealer and never the honest receiver.
- `false_complaints_are_repaired_without_accuser_blame`: a false complaint is
  exercised with the valid original evidence, withheld evidence (a false missing
  claim), correctly signed evidence for the wrong slot, and exact-slot evidence
  signed by the wrong key. All four complete through the valid public defense,
  with consistent record digests and no blame.
- The existing missing-share test still recovers two omitted private inputs and
  then produces a valid certified ECDSA signature, covering the no-evidence
  adoption path end to end.

The earlier AA regression and mutation tests remain in the suite.

## 3. C-3/H-3 review disposition

The reviewer confirmed that the pinned April 27, 2022 Groth–Shoup PDF matches the
quoted Theorem 3, including the `U·N` factor and `O(UN)` running-time overhead,
and that ratio resistance is a required hash property. **Z-1–Z-4 are closed at
the design level.** The next reviewable object is the written game sequence with
explicit query counts. No completed reduction or Pedersen protocol implementation
is claimed here.

## 4. Verification

- `cargo test -p ohm-ecdsa-remediation`: **25 passed**.
- `cargo test --workspace`: **258 passed** — 123 core, 110 node, 25 remediation.
- `cargo +1.75.0 check --workspace --all-targets`, clippy with warnings denied,
  rustfmt, and `git diff --check`: passed.
- **237 local links across 45 Markdown documents** validated; the 11-page paper
  rebuilt successfully and its updated implementation page was visually checked.

Passing tests do not substitute for independent review. One process still computes
all parties' messages; split/late delivery, mesh integration, authenticated
configuration/time-source enforcement, measured `Δ_prep`, and fsynced journaling
remain outside this implementation. The legacy node remains unchanged and
prohibited by the security freeze.
