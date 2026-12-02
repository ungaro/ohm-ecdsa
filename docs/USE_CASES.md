# Comparisons and use cases (informative)

This page collects ecosystem and deployment motivation. It is **not** part of
the normative protocol or security proof. For claim boundaries, read
[`THREATMODEL.md`](./THREATMODEL.md) and [`PROOF_STATUS.md`](./PROOF_STATUS.md).
**The protocol is UNSOUND and all deployment scenarios are hypothetical future
motivation, not current recommendations.** Comparison cells claiming security,
robustness, or identifiable abort describe withdrawn pre-review claims. See
[`SECURITY.md`](./SECURITY.md).

## 1. Comparison with DJNPO20 and KU24

Against the two encumbered honest-majority protocols, on the metrics that are
machine-independent (sources and timing context: [`../SPEC.md`](../SPEC.md)
Appendix B):

| | DJNPO20 (patented) | KU24 (patented) | OHM-ECDSA |
|---|---|---|---|
| Online signing | 1 round | non-interactive, needs semi-honest coordinator | 1 round |
| Identifiable abort | ✗ (given up for speed) | ✗ (detects, can't blame) | ✓ — unconditional detection, computational attribution |
| Guaranteed delivery | ✗ | ✗ | ✓ (optional, SPEC §10.4) |
| Presignatures | key-independent | key-independent, batched | key-dependent by default; optional KI pools (§8.7) |
| Reported presig cost | 34 ms (AWS, LAN) | 1.3 ms amortized at batch 10,000 | 9.7 ms; 5.2 ms packed |
| Reported online cost | 19.9 ms end-to-end | ≈80 µs local + network | 0.28 ms local |
| Assumptions | ECDLP | ECDLP + GGM + coordinator | AGM+ROM; ECDLP + GS presignature EUF |
| Patent posture | US 11,757,657 | described as patented by Dfns | public design-around; FTO opinion not obtained |

Timings are quoted from the respective papers under different hardware and
network conditions — context, not a shootout. OHM's assumptions column
describes the game-based manuscript claim (proof §8.3): AGM+ROM under ECDLP
and the Groth–Shoup presignature-ECDSA assumption. It is not a plain-ROM
theorem.

## 2. Open-source landscape snapshot

The following table was checked against project documentation in **July 2026**.
It is a dated snapshot, not a continuously maintained census or an FTO opinion.

| Project | Regime | Identifiable abort | Presignatures | License | Notes |
|---|---|---|---|---|---|
| **OHM-ECDSA** (this repo) | honest majority | ✓ — unconditional detection, computational attribution | key-dependent; opt-in KI pools | Apache-2.0 (patent grant) | robust delivery opt-in; no coordinator |
| **near/mpc "Robust ECDSA"** (NEAR) | honest majority (DJNPO20-based) | ✗ (paper: abort, optional fairness) | key-independent | MIT | in production (Chain Signatures) — an open implementation of the patented protocol |
| **cait-sith** (cronokirby / NEAR fork) | arbitrary t-of-n | ✗ — explicitly disclaimed | key-dependent (triples key-independent) | MIT | sign ≈450 µs local (README, i5-4690K); NEAR fork in production |
| **cggmp21** (LFDT Lockness, ex-Dfns) | dishonest majority | ✗ — paper has it, crate doesn't | key-dependent | Apache-2.0 | Kudelski-audited; moved to LF Decentralized Trust |
| **ZenGo multi-party-ecdsa** | dishonest majority (GG18/GG20) | ✓ (GG20 only) | none | GPL-3.0 | unmaintained ("no security updates") |
| **tss-lib** (bnb-chain) | dishonest majority (GG18) | ✗ (culprit list only, no evidence) | none | MIT | audited (Kudelski 2019); Paillier precomputation ~1 min |
| **cb-mpc** (Coinbase) | dishonest majority (OT/DKLs-family) | ✗ | none | MIT | C++17, production lineage, 2025 release |
| **dkls23** (Silence Labs) | dishonest majority (OT) | ✗ | none | non-commercial | audited (Trail of Bits); license blocks commercial use |

The intended OHM-ECDSA niche is the combination of open availability, a
published patent design-around, cheater identification, and optional delivery
through faults. This is not a claim that no patent can apply: commercial use
still requires an FTO opinion (SPEC §12.6).

## 3. Deployment use cases

An Apache-2.0 implementation of a published patent design-around changes what
teams can build and operate themselves:

- **Self-hosted institutional custody.** Run and modify the MPC signing core
  without a per-wallet project royalty or a closed-source component in the
  security-critical path. The element-by-element analysis (SPEC §12) is public;
  commercial use still needs an FTO opinion.
- **Multi-key signing at scale (WaaS/KMS networks).** HD tweaks (§9.4) let one
  presignature pool serve an additive key tree at one-round online cost. The
  optional KI pool (§8.7) provides a commodity buffer any key can draw from at
  the price of a second online round. Unbound KI records are not
  key-equivalent, but remain strictly single-use security-sensitive records.
- **On-chain multisig replacement.** The output is an ordinary ECDSA signature
  under an ordinary key: threshold policy is invisible on-chain, with no
  multisig contract to deploy and with compatibility across ECDSA chains,
  including limited-scripting environments.
- **Regulated issuance (RWA/tokenized securities).** A 3-of-5 across legally
  accountable entities can enforce segregation of duties cryptographically.
  Identifiable abort names a sender for every verified deviation, and
  signed-envelope evidence supports offline blame-token checks (SPEC
  §10.2/§A.4). The node archives F2/F6 token files and logs other fault classes
  with consistent blame. Such evidence may support SLAs, insurance, and
  examiner reviews; its legal sufficiency remains a deployment/counsel
  question. HD tweaks derive per-fund or per-investor sub-keys locally.
- **Long-lived keys and committee maintenance.** Refresh (§13.4) re-randomizes
  shares while `X` stays fixed, and re-sharing moves shares to new operators.
  These are implemented key-hygiene mechanisms; they do **not** by themselves
  prove adaptive/mobile-corruption security, which remains out of scope.
- **Chain infrastructure.** In the NEAR Chain Signatures/ICP pattern, a
  validator committee holds the key, allowing chain-controlled native ECDSA
  accounts without a wrapped-asset bridge contract. OHM-ECDSA is an open
  signing-layer candidate for that topology, subject to its research status.
- **High-throughput hot operations.** Triples and presignatures are produced
  offline in bulk; online signing is one broadcast round plus sub-millisecond
  local math in the reference measurements. Honest majority also permits
  optional robust delivery: blame a saboteur and still produce the signature.
- **Seedless consumer-wallet research.** A 2-of-3 device/service/recovery
  topology gives a normal-wallet signing shape while no single party can sign.
  Apache-2.0 includes the project's express patent grant; third-party FTO and
  production security remain separate concerns.
- **Standardization and defensive publication.** Public specification and
  timestamped artifacts provide prior art against later patent claims and an
  openly reviewable candidate for standards discussions. Publication does not
  guarantee that a patent office or court reaches any particular result.

## 4. Where it does not fit

Do not use OHM-ECDSA for customer-facing 2-of-2 or deployments without an
honest-majority assumption; that is CGGMP/DKLs-class territory with different
machinery and trade-offs. OHM-ECDSA targets settings where a vetted committee
is the natural trust model: custodians, consortia, validator sets, issuers, and
auditors.

It also does not replace deployment policy, agent/payment authorization logic,
off-chain asset attestation, legal enforceability, HSM custody, or an
independent implementation audit. Threshold signing secures the authorization
leg; those surrounding systems remain necessary.
