//! Pedersen VSS and proof-carrying openings for the C-3/H-3 candidate.
//!
//! This module is an isolated primitive layer, not a protocol driver. Every
//! sharing carries a value/blind pair, public keys and nonce points require
//! `OpenPower`, and Beaver products use the product relation in
//! `docs/remediation/C3-H3.md` §2. The fixed second generator is derived with
//! k256's RFC-9380 secp256k1 hash-to-curve implementation; callers cannot supply
//! a generator or its discrete logarithm.
//!
//! These primitives establish algebraic completeness and fail-closed input
//! handling only. Computational binding, NIZK security, protocol privacy, and
//! unforgeability remain subject to the candidate proof and external review.

use k256::elliptic_curve::ff::Field;
use k256::elliptic_curve::hash2curve::{ExpandMsgXmd, GroupDigest};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{ProjectivePoint, Scalar, Secp256k1};
use ohm_ecdsa::shamir::{interpolate_at_zero, lagrange_coeffs, ShamirPoly};
use ohm_ecdsa::transport::{Decode, Encode};
use ohm_ecdsa::{scalar_from_digest, PartyId};
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::{RemediationError, Result};

const H_MESSAGE_TAG: &[u8] = b"OHM-ECDSA/pedersen-h/v1";
const H_DST: &[u8] = b"OHM-ECDSA_PEDERSEN_H_V1_SECP256K1_XMD:SHA-256_SSWU_RO_";
const CRS_DIGEST_TAG: &[u8] = b"OHM-ECDSA/pedersen-crs/v1";
const POWER_CHALLENGE_TAG: &[u8] = b"OHM-ECDSA/pedersen-open-power/v1";
const PRODUCT_CHALLENGE_TAG: &[u8] = b"OHM-ECDSA/pedersen-product/v1";

/// The fixed Pedersen CRS `(g,h)` and its context-binding digest.
#[derive(Clone, Copy, Debug)]
pub struct PedersenCrs {
    h: ProjectivePoint,
    digest: [u8; 32],
}

impl PedersenCrs {
    /// Derive `h` from the fixed generator using secp256k1 hash-to-curve.
    /// No constructor accepts an external second generator.
    pub fn secp256k1() -> Self {
        let generator = ProjectivePoint::GENERATOR
            .to_affine()
            .to_encoded_point(true);
        let mut message = Vec::with_capacity(H_MESSAGE_TAG.len() + 33);
        message.extend_from_slice(H_MESSAGE_TAG);
        message.extend_from_slice(generator.as_bytes());
        let h = Secp256k1::hash_from_bytes::<ExpandMsgXmd<Sha256>>(&[message.as_slice()], &[H_DST])
            .expect("the fixed secp256k1 hash-to-curve input is valid");
        assert_ne!(
            h,
            ProjectivePoint::IDENTITY,
            "Pedersen h must be non-identity"
        );

        let mut hash = Sha256::new();
        hash.update(CRS_DIGEST_TAG);
        hash.update(generator.as_bytes());
        hash.update(h.to_affine().to_encoded_point(true).as_bytes());
        let digest = hash.finalize().into();
        Self { h, digest }
    }

    /// Second generator `h`; its discrete logarithm to `g` is unknown in real execution.
    pub fn h(&self) -> &ProjectivePoint {
        &self.h
    }

    /// Digest bound into every Fiat–Shamir challenge.
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    fn commit(&self, value: &Scalar, blind: &Scalar) -> ProjectivePoint {
        ProjectivePoint::GENERATOR * value + self.h * blind
    }
}

/// A secret value/blind share pair. Its debug representation is deliberately absent.
#[derive(Clone)]
pub struct PedersenShare {
    pub value: Scalar,
    pub blind: Scalar,
}

impl PedersenShare {
    pub fn add(&self, rhs: &Self) -> Self {
        Self {
            value: self.value + rhs.value,
            blind: self.blind + rhs.blind,
        }
    }

    pub fn scale(&self, scalar: &Scalar) -> Self {
        Self {
            value: self.value * scalar,
            blind: self.blind * scalar,
        }
    }

    /// Add a public constant to the value while leaving the blind unchanged.
    pub fn add_const(&self, scalar: &Scalar) -> Self {
        Self {
            value: self.value + scalar,
            blind: self.blind,
        }
    }
}

impl Drop for PedersenShare {
    fn drop(&mut self) {
        self.value.zeroize();
        self.blind.zeroize();
    }
}

/// Value and blinding polynomials for one degree-`(T−1)` Pedersen sharing.
/// Fields are private and no `Debug` implementation exposes the coefficients.
pub struct PedersenPoly {
    values: ShamirPoly,
    blinds: ShamirPoly,
}

impl PedersenPoly {
    pub fn random(secret: Scalar, threshold: usize, rng: &mut impl RngCore) -> Self {
        assert!(threshold >= 1, "Pedersen threshold must be positive");
        Self {
            values: ShamirPoly::random(secret, threshold, &mut *rng),
            blinds: ShamirPoly::random(Scalar::random(&mut *rng), threshold, rng),
        }
    }

    pub fn share(&self, party: PartyId) -> PedersenShare {
        PedersenShare {
            value: self.values.eval(party),
            blind: self.blinds.eval(party),
        }
    }

    pub fn secret(&self) -> Scalar {
        self.values.eval_at(&Scalar::ZERO)
    }

    pub fn commitment(&self, crs: &PedersenCrs) -> PedersenCommitment {
        let points = self
            .values
            .coeffs
            .iter()
            .zip(self.blinds.coeffs.iter())
            .map(|(value, blind)| crs.commit(value, blind))
            .collect();
        PedersenCommitment { points }
    }

    pub fn add(&self, rhs: &Self) -> Self {
        Self {
            values: poly_add(&self.values, &rhs.values),
            blinds: poly_add(&self.blinds, &rhs.blinds),
        }
    }

    pub fn scale(&self, scalar: &Scalar) -> Self {
        Self {
            values: poly_scale(&self.values, scalar),
            blinds: poly_scale(&self.blinds, scalar),
        }
    }

    pub fn add_const(&self, scalar: &Scalar) -> Self {
        let mut values = poly_scale(&self.values, &Scalar::ONE);
        values.coeffs[0] += scalar;
        Self {
            values,
            blinds: poly_scale(&self.blinds, &Scalar::ONE),
        }
    }
}

fn poly_add(lhs: &ShamirPoly, rhs: &ShamirPoly) -> ShamirPoly {
    let (long, short) = if lhs.coeffs.len() >= rhs.coeffs.len() {
        (lhs, rhs)
    } else {
        (rhs, lhs)
    };
    let mut coeffs = Vec::with_capacity(long.coeffs.len());
    for (index, coefficient) in long.coeffs.iter().enumerate() {
        coeffs.push(*coefficient + short.coeffs.get(index).copied().unwrap_or(Scalar::ZERO));
    }
    ShamirPoly { coeffs }
}

fn poly_scale(poly: &ShamirPoly, scalar: &Scalar) -> ShamirPoly {
    ShamirPoly {
        coeffs: poly
            .coeffs
            .iter()
            .map(|coefficient| coefficient * scalar)
            .collect(),
    }
}

/// Commitments `C_l = a_l·g + b_l·h` to both sharing polynomials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PedersenCommitment {
    pub points: Vec<ProjectivePoint>,
}

impl PedersenCommitment {
    pub fn eval_at(&self, party: PartyId) -> ProjectivePoint {
        self.eval_at_point(&Scalar::from(party as u64))
    }

    pub fn eval_at_point(&self, point: &Scalar) -> ProjectivePoint {
        let mut acc = ProjectivePoint::IDENTITY;
        let mut power = Scalar::ONE;
        for commitment in &self.points {
            acc += *commitment * power;
            power *= point;
        }
        acc
    }

    pub fn verify_share(&self, crs: &PedersenCrs, party: PartyId, share: &PedersenShare) -> bool {
        party >= 1
            && !self.points.is_empty()
            && crs.commit(&share.value, &share.blind) == self.eval_at(party)
    }

    pub fn add(&self, rhs: &Self) -> Self {
        let (long, short) = if self.points.len() >= rhs.points.len() {
            (self, rhs)
        } else {
            (rhs, self)
        };
        let mut points = Vec::with_capacity(long.points.len());
        for (index, point) in long.points.iter().enumerate() {
            points.push(
                *point
                    + short
                        .points
                        .get(index)
                        .copied()
                        .unwrap_or(ProjectivePoint::IDENTITY),
            );
        }
        Self { points }
    }

    pub fn scale(&self, scalar: &Scalar) -> Self {
        Self {
            points: self.points.iter().map(|point| point * scalar).collect(),
        }
    }

    pub fn add_const(&self, scalar: &Scalar) -> Self {
        let mut points = self.points.clone();
        if let Some(constant) = points.first_mut() {
            *constant += ProjectivePoint::GENERATOR * scalar;
        }
        Self { points }
    }

    pub fn sum(commitments: impl IntoIterator<Item = Self>) -> Option<Self> {
        let mut commitments = commitments.into_iter();
        let first = commitments.next()?;
        Some(commitments.fold(first, |acc, commitment| acc.add(&commitment)))
    }
}

/// A broadcast `OpenPower` share and its relation proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerShare {
    pub point: ProjectivePoint,
    pub proof: PowerProof,
}

/// Proof that one pair opens `EvalCom(C,j)` and that `W_j = value·Q`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerProof {
    pub announcement_commitment: ProjectivePoint,
    pub announcement_power: ProjectivePoint,
    pub response_value: Scalar,
    pub response_blind: Scalar,
}

/// Proof for `B_j = b·g+b′·h` and `C_0 = b·A_j+y·h`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProductProof {
    pub announcement_b: ProjectivePoint,
    pub announcement_product: ProjectivePoint,
    pub response_b: Scalar,
    pub response_b_blind: Scalar,
    pub response_y: Scalar,
}

fn hash_bytes(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

fn hash_point(hash: &mut Sha256, point: &ProjectivePoint) {
    hash.update(point.to_affine().to_encoded_point(true).as_bytes());
}

fn hash_commitment(hash: &mut Sha256, commitment: &PedersenCommitment) {
    hash.update((commitment.points.len() as u64).to_be_bytes());
    for point in &commitment.points {
        hash_point(hash, point);
    }
}

#[allow(clippy::too_many_arguments)]
fn power_challenge(
    context: &[u8],
    crs: &PedersenCrs,
    commitment: &PedersenCommitment,
    party: PartyId,
    base: &ProjectivePoint,
    power: &ProjectivePoint,
    announcement_commitment: &ProjectivePoint,
    announcement_power: &ProjectivePoint,
) -> Scalar {
    let mut hash = Sha256::new();
    hash.update(POWER_CHALLENGE_TAG);
    hash.update(crs.digest());
    hash_bytes(&mut hash, context);
    hash_commitment(&mut hash, commitment);
    hash.update((party as u64).to_be_bytes());
    for point in [base, power, announcement_commitment, announcement_power] {
        hash_point(&mut hash, point);
    }
    scalar_from_digest(&hash.finalize())
}

/// Produce one `OpenPower(Q)` share. The caller supplies the complete session,
/// phase, round, sender, sharing-id, and CRS context as `context`.
pub fn prove_power(
    context: &[u8],
    crs: &PedersenCrs,
    commitment: &PedersenCommitment,
    party: PartyId,
    base: &ProjectivePoint,
    share: &PedersenShare,
    rng: &mut impl RngCore,
) -> Result<PowerShare> {
    if party == 0 || *base == ProjectivePoint::IDENTITY || commitment.points.is_empty() {
        return Err(RemediationError::InvalidParams(
            "invalid OpenPower statement",
        ));
    }
    if !commitment.verify_share(crs, party, share) {
        return Err(RemediationError::InvalidShare(party));
    }
    let point = *base * share.value;
    let random_value = Scalar::random(&mut *rng);
    let random_blind = Scalar::random(&mut *rng);
    let announcement_commitment = crs.commit(&random_value, &random_blind);
    let announcement_power = *base * random_value;
    let challenge = power_challenge(
        context,
        crs,
        commitment,
        party,
        base,
        &point,
        &announcement_commitment,
        &announcement_power,
    );
    Ok(PowerShare {
        point,
        proof: PowerProof {
            announcement_commitment,
            announcement_power,
            response_value: random_value + challenge * share.value,
            response_blind: random_blind + challenge * share.blind,
        },
    })
}

pub fn verify_power(
    context: &[u8],
    crs: &PedersenCrs,
    commitment: &PedersenCommitment,
    party: PartyId,
    base: &ProjectivePoint,
    share: &PowerShare,
) -> bool {
    if party == 0 || *base == ProjectivePoint::IDENTITY || commitment.points.is_empty() {
        return false;
    }
    let challenge = power_challenge(
        context,
        crs,
        commitment,
        party,
        base,
        &share.point,
        &share.proof.announcement_commitment,
        &share.proof.announcement_power,
    );
    let proof = &share.proof;
    ProjectivePoint::GENERATOR * proof.response_value + crs.h * proof.response_blind
        == proof.announcement_commitment + commitment.eval_at(party) * challenge
        && *base * proof.response_value == proof.announcement_power + share.point * challenge
}

fn sorted_unique<T>(shares: &[(PartyId, T)]) -> Result<Vec<&(PartyId, T)>> {
    let mut ordered: Vec<_> = shares.iter().collect();
    ordered.sort_by_key(|(party, _)| *party);
    if ordered.iter().any(|(party, _)| *party == 0) {
        return Err(RemediationError::InvalidParams("party zero is reserved"));
    }
    if ordered.windows(2).any(|window| window[0].0 == window[1].0) {
        return Err(RemediationError::InvalidParams("duplicate opening sender"));
    }
    Ok(ordered)
}

/// Verify signed-pair payloads and interpolate the value at zero from exactly
/// the first `T` distinct party ids. Authentication is the caller's transport duty.
pub fn open(
    crs: &PedersenCrs,
    commitment: &PedersenCommitment,
    threshold: usize,
    shares: &[(PartyId, PedersenShare)],
) -> Result<Scalar> {
    if threshold == 0 || commitment.points.len() != threshold {
        return Err(RemediationError::InvalidParams(
            "Pedersen opening requires an exact degree-(T−1) commitment",
        ));
    }
    if shares.len() < threshold {
        return Err(RemediationError::NotEnoughShares);
    }
    let ordered = sorted_unique(shares)?;
    for (party, share) in &ordered {
        if !commitment.verify_share(crs, *party, share) {
            return Err(RemediationError::InvalidShare(*party));
        }
    }
    let selected = &ordered[..threshold];
    let parties: Vec<_> = selected.iter().map(|(party, _)| *party).collect();
    let values: Vec<_> = selected.iter().map(|(_, share)| share.value).collect();
    Ok(interpolate_at_zero(&parties, &values))
}

/// Verify and interpolate an `OpenPower(Q)` result in the exponent.
pub fn open_power(
    context: &[u8],
    crs: &PedersenCrs,
    commitment: &PedersenCommitment,
    threshold: usize,
    base: &ProjectivePoint,
    shares: &[(PartyId, PowerShare)],
) -> Result<ProjectivePoint> {
    if threshold == 0 || commitment.points.len() != threshold || *base == ProjectivePoint::IDENTITY
    {
        return Err(RemediationError::InvalidParams(
            "invalid OpenPower interpolation",
        ));
    }
    if shares.len() < threshold {
        return Err(RemediationError::NotEnoughShares);
    }
    let ordered = sorted_unique(shares)?;
    for (party, share) in &ordered {
        if !verify_power(context, crs, commitment, *party, base, share) {
            return Err(RemediationError::InvalidShare(*party));
        }
    }
    let selected = &ordered[..threshold];
    let parties: Vec<_> = selected.iter().map(|(party, _)| *party).collect();
    let coefficients = lagrange_coeffs(&parties);
    let mut output = ProjectivePoint::IDENTITY;
    for ((_, share), coefficient) in selected.iter().zip(coefficients.iter()) {
        output += share.point * coefficient;
    }
    Ok(output)
}

/// Certify that `product` re-shares the product of the prover's local `a` and
/// `b` shares. A wrong product produces a proof that fails verification.
#[allow(clippy::too_many_arguments)]
pub fn prove_product(
    context: &[u8],
    crs: &PedersenCrs,
    a_commitment: &PedersenCommitment,
    b_commitment: &PedersenCommitment,
    party: PartyId,
    a_share: &PedersenShare,
    b_share: &PedersenShare,
    product: &PedersenPoly,
    rng: &mut impl RngCore,
) -> Result<ProductProof> {
    if party == 0
        || a_commitment.points.is_empty()
        || a_commitment.points.len() != b_commitment.points.len()
        || a_commitment.points.len() != product.values.coeffs.len()
    {
        return Err(RemediationError::InvalidParams("invalid product statement"));
    }
    if !a_commitment.verify_share(crs, party, a_share)
        || !b_commitment.verify_share(crs, party, b_share)
    {
        return Err(RemediationError::InvalidShare(party));
    }
    let product_commitment = product.commitment(crs);
    let a_j = a_commitment.eval_at(party);
    let b_j = b_commitment.eval_at(party);
    let c_zero = product_commitment.points[0];
    let c_blind = product.blinds.eval_at(&Scalar::ZERO);
    let y = c_blind - a_share.blind * b_share.value;

    let random_b = Scalar::random(&mut *rng);
    let random_b_blind = Scalar::random(&mut *rng);
    let random_y = Scalar::random(&mut *rng);
    let announcement_b = crs.commit(&random_b, &random_b_blind);
    let announcement_product = a_j * random_b + crs.h * random_y;
    let challenge = product_challenge(
        context,
        crs,
        party,
        &a_j,
        &b_j,
        &c_zero,
        &announcement_b,
        &announcement_product,
    );
    Ok(ProductProof {
        announcement_b,
        announcement_product,
        response_b: random_b + challenge * b_share.value,
        response_b_blind: random_b_blind + challenge * b_share.blind,
        response_y: random_y + challenge * y,
    })
}

#[allow(clippy::too_many_arguments)]
fn product_challenge(
    context: &[u8],
    crs: &PedersenCrs,
    party: PartyId,
    a_j: &ProjectivePoint,
    b_j: &ProjectivePoint,
    c_zero: &ProjectivePoint,
    announcement_b: &ProjectivePoint,
    announcement_product: &ProjectivePoint,
) -> Scalar {
    let mut hash = Sha256::new();
    hash.update(PRODUCT_CHALLENGE_TAG);
    hash.update(crs.digest());
    hash_bytes(&mut hash, context);
    hash.update((party as u64).to_be_bytes());
    for point in [a_j, b_j, c_zero, announcement_b, announcement_product] {
        hash_point(&mut hash, point);
    }
    scalar_from_digest(&hash.finalize())
}

pub fn verify_product(
    context: &[u8],
    crs: &PedersenCrs,
    a_commitment: &PedersenCommitment,
    b_commitment: &PedersenCommitment,
    product_commitment: &PedersenCommitment,
    party: PartyId,
    proof: &ProductProof,
) -> bool {
    if party == 0
        || a_commitment.points.is_empty()
        || a_commitment.points.len() != b_commitment.points.len()
        || a_commitment.points.len() != product_commitment.points.len()
    {
        return false;
    }
    let a_j = a_commitment.eval_at(party);
    let b_j = b_commitment.eval_at(party);
    let c_zero = product_commitment.points[0];
    let challenge = product_challenge(
        context,
        crs,
        party,
        &a_j,
        &b_j,
        &c_zero,
        &proof.announcement_b,
        &proof.announcement_product,
    );
    ProjectivePoint::GENERATOR * proof.response_b + crs.h * proof.response_b_blind
        == proof.announcement_b + b_j * challenge
        && a_j * proof.response_b + crs.h * proof.response_y
            == proof.announcement_product + c_zero * challenge
}

impl Encode for PedersenShare {
    fn encode(&self, out: &mut Vec<u8>) {
        self.value.encode(out);
        self.blind.encode(out);
    }
}

impl Decode for PedersenShare {
    fn decode(bytes: &[u8]) -> Option<(Self, usize)> {
        let (value, mut used) = Scalar::decode(bytes)?;
        let (blind, consumed) = Scalar::decode(bytes.get(used..)?)?;
        used += consumed;
        Some((Self { value, blind }, used))
    }
}

impl Encode for PedersenCommitment {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.points.len() as u64).to_be_bytes());
        for point in &self.points {
            point.encode(out);
        }
    }
}

impl Decode for PedersenCommitment {
    fn decode(bytes: &[u8]) -> Option<(Self, usize)> {
        let count_bytes: [u8; 8] = bytes.get(..8)?.try_into().ok()?;
        let count = u64::from_be_bytes(count_bytes);
        let mut used = 8usize;
        // Reject impossible counts before iteration or allocation. Valid identity
        // points occupy one byte, so this accepts every canonical encoding.
        if count > (bytes.len() - used) as u64 {
            return None;
        }
        let mut points = Vec::new();
        for _ in 0..count {
            let (point, consumed) = ProjectivePoint::decode(bytes.get(used..)?)?;
            points.push(point);
            used += consumed;
        }
        Some((Self { points }, used))
    }
}

impl Encode for PowerProof {
    fn encode(&self, out: &mut Vec<u8>) {
        self.announcement_commitment.encode(out);
        self.announcement_power.encode(out);
        self.response_value.encode(out);
        self.response_blind.encode(out);
    }
}

impl Decode for PowerProof {
    fn decode(bytes: &[u8]) -> Option<(Self, usize)> {
        let (announcement_commitment, mut used) = ProjectivePoint::decode(bytes)?;
        let (announcement_power, consumed) = ProjectivePoint::decode(bytes.get(used..)?)?;
        used += consumed;
        let (response_value, consumed) = Scalar::decode(bytes.get(used..)?)?;
        used += consumed;
        let (response_blind, consumed) = Scalar::decode(bytes.get(used..)?)?;
        used += consumed;
        Some((
            Self {
                announcement_commitment,
                announcement_power,
                response_value,
                response_blind,
            },
            used,
        ))
    }
}

impl Encode for PowerShare {
    fn encode(&self, out: &mut Vec<u8>) {
        self.point.encode(out);
        self.proof.encode(out);
    }
}

impl Decode for PowerShare {
    fn decode(bytes: &[u8]) -> Option<(Self, usize)> {
        let (point, mut used) = ProjectivePoint::decode(bytes)?;
        let (proof, consumed) = PowerProof::decode(bytes.get(used..)?)?;
        used += consumed;
        Some((Self { point, proof }, used))
    }
}

impl Encode for ProductProof {
    fn encode(&self, out: &mut Vec<u8>) {
        self.announcement_b.encode(out);
        self.announcement_product.encode(out);
        self.response_b.encode(out);
        self.response_b_blind.encode(out);
        self.response_y.encode(out);
    }
}

impl Decode for ProductProof {
    fn decode(bytes: &[u8]) -> Option<(Self, usize)> {
        let (announcement_b, mut used) = ProjectivePoint::decode(bytes)?;
        let (announcement_product, consumed) = ProjectivePoint::decode(bytes.get(used..)?)?;
        used += consumed;
        let (response_b, consumed) = Scalar::decode(bytes.get(used..)?)?;
        used += consumed;
        let (response_b_blind, consumed) = Scalar::decode(bytes.get(used..)?)?;
        used += consumed;
        let (response_y, consumed) = Scalar::decode(bytes.get(used..)?)?;
        used += consumed;
        Some((
            Self {
                announcement_b,
                announcement_product,
                response_b,
                response_b_blind,
                response_y,
            },
            used,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    fn rng() -> StdRng {
        StdRng::seed_from_u64(0x504544455253454e)
    }

    fn encoded<T: Encode>(value: &T) -> Vec<u8> {
        let mut bytes = Vec::new();
        value.encode(&mut bytes);
        bytes
    }

    fn extract(z_zero: Scalar, z_one: Scalar, c_zero: Scalar, c_one: Scalar) -> Scalar {
        (z_zero - z_one) * Option::<Scalar>::from((c_zero - c_one).invert()).unwrap()
    }

    #[test]
    fn fixed_crs_is_deterministic_and_non_identity() {
        let first = PedersenCrs::secp256k1();
        let second = PedersenCrs::secp256k1();
        assert_eq!(first.h(), second.h());
        assert_eq!(first.digest(), second.digest());
        assert_ne!(*first.h(), ProjectivePoint::IDENTITY);
        assert_ne!(*first.h(), ProjectivePoint::GENERATOR);
        let encoded = first.h().to_affine().to_encoded_point(true);
        assert_eq!(
            encoded.as_bytes(),
            &[
                0x03, 0xb0, 0x90, 0x07, 0x6e, 0xcb, 0x97, 0x4f, 0x11, 0x72, 0x68, 0xa3, 0x38, 0xf4,
                0x26, 0xaf, 0x5f, 0x59, 0x8e, 0x20, 0x9d, 0x74, 0x6e, 0x0f, 0x0e, 0x0b, 0x7d, 0x62,
                0x4a, 0xe1, 0x8e, 0x85, 0xd6,
            ]
        );
    }

    #[test]
    fn dealing_linear_operations_and_pair_opening() {
        let mut rng = rng();
        let crs = PedersenCrs::secp256k1();
        let first = PedersenPoly::random(Scalar::random(&mut rng), 3, &mut rng);
        let second = PedersenPoly::random(Scalar::random(&mut rng), 3, &mut rng);
        let combined = first.add(&second);
        let commitment = combined.commitment(&crs);
        let shares: Vec<_> = [1, 3, 4]
            .into_iter()
            .map(|party| (party, combined.share(party)))
            .collect();
        assert_eq!(
            open(&crs, &commitment, 3, &shares).unwrap(),
            first.secret() + second.secret()
        );

        let scalar = Scalar::from(7u64);
        let constant = Scalar::from(11u64);
        let transformed = first.scale(&scalar).add_const(&constant);
        let transformed_commitment = first.commitment(&crs).scale(&scalar).add_const(&constant);
        assert_eq!(transformed.commitment(&crs), transformed_commitment);
        let shares: Vec<_> = [2, 3, 5]
            .into_iter()
            .map(|party| (party, transformed.share(party)))
            .collect();
        assert_eq!(
            open(&crs, &transformed_commitment, 3, &shares).unwrap(),
            first.secret() * scalar + constant
        );
    }

    #[test]
    fn pair_mutations_duplicates_and_degree_fail_closed() {
        let mut rng = rng();
        let crs = PedersenCrs::secp256k1();
        let poly = PedersenPoly::random(Scalar::random(&mut rng), 2, &mut rng);
        let commitment = poly.commitment(&crs);
        let share = poly.share(1);
        let mut bad_value = share.clone();
        bad_value.value += Scalar::ONE;
        assert!(!commitment.verify_share(&crs, 1, &bad_value));
        let mut bad_blind = share.clone();
        bad_blind.blind += Scalar::ONE;
        assert!(!commitment.verify_share(&crs, 1, &bad_blind));
        assert!(!commitment.verify_share(&crs, 0, &share));

        assert!(matches!(
            open(&crs, &commitment, 2, &[(1, share.clone())]),
            Err(RemediationError::NotEnoughShares)
        ));
        assert!(matches!(
            open(
                &crs,
                &commitment,
                2,
                &[(1, share.clone()), (1, poly.share(1)), (2, poly.share(2))]
            ),
            Err(RemediationError::InvalidParams("duplicate opening sender"))
        ));
        assert!(matches!(
            open(&crs, &commitment, 3, &[(1, share), (2, poly.share(2))]),
            Err(RemediationError::InvalidParams(_))
        ));
    }

    #[test]
    fn open_power_interpolates_key_and_nonce_relations() {
        let mut rng = rng();
        let crs = PedersenCrs::secp256k1();
        let secret = Scalar::random(&mut rng);
        let poly = PedersenPoly::random(secret, 3, &mut rng);
        let commitment = poly.commitment(&crs);
        let base = ProjectivePoint::GENERATOR * Scalar::from(9u64);
        let shares: Vec<_> = [1, 3, 4]
            .into_iter()
            .map(|party| {
                (
                    party,
                    prove_power(
                        b"sid/phase/round/sharing",
                        &crs,
                        &commitment,
                        party,
                        &base,
                        &poly.share(party),
                        &mut rng,
                    )
                    .unwrap(),
                )
            })
            .collect();
        assert_eq!(
            open_power(
                b"sid/phase/round/sharing",
                &crs,
                &commitment,
                3,
                &base,
                &shares,
            )
            .unwrap(),
            base * secret
        );
        assert!(shares.iter().all(|(party, share)| verify_power(
            b"sid/phase/round/sharing",
            &crs,
            &commitment,
            *party,
            &base,
            share
        )));
    }

    #[test]
    fn open_power_rejects_bad_shares_and_sender_sets() {
        let mut rng = rng();
        let crs = PedersenCrs::secp256k1();
        let poly = PedersenPoly::random(Scalar::random(&mut rng), 2, &mut rng);
        let commitment = poly.commitment(&crs);
        let base = ProjectivePoint::GENERATOR;
        let shares: Vec<_> = [1, 2]
            .into_iter()
            .map(|party| {
                (
                    party,
                    prove_power(
                        b"context",
                        &crs,
                        &commitment,
                        party,
                        &base,
                        &poly.share(party),
                        &mut rng,
                    )
                    .unwrap(),
                )
            })
            .collect();
        let mut bad = shares.clone();
        bad[0].1.proof.response_value += Scalar::ONE;
        assert!(matches!(
            open_power(b"context", &crs, &commitment, 2, &base, &bad),
            Err(RemediationError::InvalidShare(1))
        ));
        assert!(matches!(
            open_power(
                b"context",
                &crs,
                &commitment,
                2,
                &base,
                &[shares[0].clone(), shares[0].clone()]
            ),
            Err(RemediationError::InvalidParams("duplicate opening sender"))
        ));
        assert!(matches!(
            open_power(b"context", &crs, &commitment, 3, &base, &shares),
            Err(RemediationError::InvalidParams(_))
        ));
        assert!(matches!(
            open_power(
                b"context",
                &crs,
                &commitment,
                2,
                &ProjectivePoint::IDENTITY,
                &shares
            ),
            Err(RemediationError::InvalidParams(_))
        ));
    }

    #[test]
    fn every_power_proof_mutation_is_rejected() {
        let mut rng = rng();
        let crs = PedersenCrs::secp256k1();
        let poly = PedersenPoly::random(Scalar::random(&mut rng), 2, &mut rng);
        let commitment = poly.commitment(&crs);
        let base = ProjectivePoint::GENERATOR;
        let original = prove_power(
            b"context",
            &crs,
            &commitment,
            1,
            &base,
            &poly.share(1),
            &mut rng,
        )
        .unwrap();
        assert!(verify_power(
            b"context",
            &crs,
            &commitment,
            1,
            &base,
            &original
        ));

        let mut bad = original.clone();
        bad.proof.announcement_commitment += ProjectivePoint::GENERATOR;
        assert!(!verify_power(b"context", &crs, &commitment, 1, &base, &bad));
        let mut bad = original.clone();
        bad.proof.announcement_power += ProjectivePoint::GENERATOR;
        assert!(!verify_power(b"context", &crs, &commitment, 1, &base, &bad));
        let mut bad = original.clone();
        bad.proof.response_value += Scalar::ONE;
        assert!(!verify_power(b"context", &crs, &commitment, 1, &base, &bad));
        let mut bad = original.clone();
        bad.proof.response_blind += Scalar::ONE;
        assert!(!verify_power(b"context", &crs, &commitment, 1, &base, &bad));
        let mut bad = original.clone();
        bad.point += ProjectivePoint::GENERATOR;
        assert!(!verify_power(b"context", &crs, &commitment, 1, &base, &bad));
        assert!(!verify_power(
            b"other",
            &crs,
            &commitment,
            1,
            &base,
            &original
        ));
        assert!(!verify_power(
            b"context",
            &crs,
            &commitment,
            2,
            &base,
            &original
        ));
        assert!(!verify_power(
            b"context",
            &crs,
            &commitment,
            1,
            &(base * Scalar::from(2u64)),
            &original
        ));
    }

    #[test]
    fn product_proof_establishes_a_beaver_product() {
        let mut rng = rng();
        let crs = PedersenCrs::secp256k1();
        let a = PedersenPoly::random(Scalar::random(&mut rng), 2, &mut rng);
        let b = PedersenPoly::random(Scalar::random(&mut rng), 2, &mut rng);
        let a_com = a.commitment(&crs);
        let b_com = b.commitment(&crs);
        let parties = [1, 2, 3];
        let coefficients = lagrange_coeffs(&parties);
        let products: Vec<_> = parties
            .iter()
            .map(|dealer| {
                let a_share = a.share(*dealer);
                let b_share = b.share(*dealer);
                let product = PedersenPoly::random(a_share.value * b_share.value, 2, &mut rng);
                let proof = prove_product(
                    b"triple/session/dealer",
                    &crs,
                    &a_com,
                    &b_com,
                    *dealer,
                    &a_share,
                    &b_share,
                    &product,
                    &mut rng,
                )
                .unwrap();
                assert!(verify_product(
                    b"triple/session/dealer",
                    &crs,
                    &a_com,
                    &b_com,
                    &product.commitment(&crs),
                    *dealer,
                    &proof
                ));
                product
            })
            .collect();
        let gamma_com = PedersenCommitment::sum(
            products
                .iter()
                .zip(coefficients.iter())
                .map(|(product, coefficient)| product.commitment(&crs).scale(coefficient)),
        )
        .unwrap();
        let gamma_shares: Vec<_> = [1, 3]
            .into_iter()
            .map(|receiver| {
                let mut iter = products.iter().zip(coefficients.iter());
                let (first, coefficient) = iter.next().unwrap();
                let share = iter.fold(
                    first.share(receiver).scale(coefficient),
                    |acc, (product, coefficient)| {
                        acc.add(&product.share(receiver).scale(coefficient))
                    },
                );
                (receiver, share)
            })
            .collect();
        let opened = open(&crs, &gamma_com, 2, &gamma_shares).unwrap();
        assert_eq!(opened, a.secret() * b.secret());

        let a_share = a.share(2);
        let b_share = b.share(2);
        let wrong = PedersenPoly::random(a_share.value * b_share.value + Scalar::ONE, 2, &mut rng);
        let wrong_proof = prove_product(
            b"triple/session/dealer",
            &crs,
            &a_com,
            &b_com,
            2,
            &a_share,
            &b_share,
            &wrong,
            &mut rng,
        )
        .unwrap();
        assert!(!verify_product(
            b"triple/session/dealer",
            &crs,
            &a_com,
            &b_com,
            &wrong.commitment(&crs),
            2,
            &wrong_proof
        ));
    }

    #[test]
    fn every_product_proof_mutation_is_rejected() {
        let mut rng = rng();
        let crs = PedersenCrs::secp256k1();
        let a = PedersenPoly::random(Scalar::random(&mut rng), 2, &mut rng);
        let b = PedersenPoly::random(Scalar::random(&mut rng), 2, &mut rng);
        let a_com = a.commitment(&crs);
        let b_com = b.commitment(&crs);
        let product = PedersenPoly::random(a.share(1).value * b.share(1).value, 2, &mut rng);
        let product_com = product.commitment(&crs);
        let original = prove_product(
            b"context",
            &crs,
            &a_com,
            &b_com,
            1,
            &a.share(1),
            &b.share(1),
            &product,
            &mut rng,
        )
        .unwrap();
        assert!(verify_product(
            b"context",
            &crs,
            &a_com,
            &b_com,
            &product_com,
            1,
            &original
        ));

        let mut bad = original.clone();
        bad.announcement_b += ProjectivePoint::GENERATOR;
        assert!(!verify_product(
            b"context",
            &crs,
            &a_com,
            &b_com,
            &product_com,
            1,
            &bad
        ));
        let mut bad = original.clone();
        bad.announcement_product += ProjectivePoint::GENERATOR;
        assert!(!verify_product(
            b"context",
            &crs,
            &a_com,
            &b_com,
            &product_com,
            1,
            &bad
        ));
        let mut bad = original.clone();
        bad.response_b += Scalar::ONE;
        assert!(!verify_product(
            b"context",
            &crs,
            &a_com,
            &b_com,
            &product_com,
            1,
            &bad
        ));
        let mut bad = original.clone();
        bad.response_b_blind += Scalar::ONE;
        assert!(!verify_product(
            b"context",
            &crs,
            &a_com,
            &b_com,
            &product_com,
            1,
            &bad
        ));
        let mut bad = original.clone();
        bad.response_y += Scalar::ONE;
        assert!(!verify_product(
            b"context",
            &crs,
            &a_com,
            &b_com,
            &product_com,
            1,
            &bad
        ));
        assert!(!verify_product(
            b"other",
            &crs,
            &a_com,
            &b_com,
            &product_com,
            1,
            &original
        ));
        assert!(!verify_product(
            b"context",
            &crs,
            &a_com,
            &b_com,
            &product_com,
            2,
            &original
        ));
        assert!(!verify_product(
            b"context",
            &crs,
            &PedersenCommitment {
                points: vec![ProjectivePoint::IDENTITY; 3],
            },
            &b_com,
            &product_com,
            1,
            &original
        ));
    }

    #[test]
    fn two_power_transcripts_extract_the_value_blind_pair() {
        let mut rng = rng();
        let crs = PedersenCrs::secp256k1();
        let poly = PedersenPoly::random(Scalar::random(&mut rng), 2, &mut rng);
        let share = poly.share(1);
        let commitment = poly.commitment(&crs).eval_at(1);
        let base = ProjectivePoint::GENERATOR * Scalar::from(5u64);
        let power = base * share.value;
        let random_value = Scalar::random(&mut rng);
        let random_blind = Scalar::random(&mut rng);
        let announcement_commitment = crs.commit(&random_value, &random_blind);
        let announcement_power = base * random_value;
        let c_zero = Scalar::from(17u64);
        let c_one = Scalar::from(29u64);
        let z_zero = random_value + c_zero * share.value;
        let z_one = random_value + c_one * share.value;
        let z_blind_zero = random_blind + c_zero * share.blind;
        let z_blind_one = random_blind + c_one * share.blind;
        for (challenge, response, response_blind) in
            [(c_zero, z_zero, z_blind_zero), (c_one, z_one, z_blind_one)]
        {
            assert_eq!(
                ProjectivePoint::GENERATOR * response + crs.h * response_blind,
                announcement_commitment + commitment * challenge
            );
            assert_eq!(base * response, announcement_power + power * challenge);
        }
        let value = extract(z_zero, z_one, c_zero, c_one);
        let blind = extract(z_blind_zero, z_blind_one, c_zero, c_one);
        assert_eq!(value, share.value);
        assert_eq!(blind, share.blind);
        assert_eq!(crs.commit(&value, &blind), commitment);
        assert_eq!(base * value, power);
        assert_eq!(
            announcement_commitment,
            crs.commit(&random_value, &random_blind)
        );
        assert_eq!(announcement_power, base * random_value);
    }

    #[test]
    fn two_product_transcripts_extract_the_product_witnesses() {
        let mut rng = rng();
        let crs = PedersenCrs::secp256k1();
        let a = PedersenPoly::random(Scalar::random(&mut rng), 2, &mut rng);
        let b = PedersenPoly::random(Scalar::random(&mut rng), 2, &mut rng);
        let a_share = a.share(1);
        let b_share = b.share(1);
        let product = PedersenPoly::random(a_share.value * b_share.value, 2, &mut rng);
        let a_j = a.commitment(&crs).eval_at(1);
        let b_j = b.commitment(&crs).eval_at(1);
        let c_blind = product.blinds.eval_at(&Scalar::ZERO);
        let y = c_blind - a_share.blind * b_share.value;
        let random_b = Scalar::random(&mut rng);
        let random_b_blind = Scalar::random(&mut rng);
        let random_y = Scalar::random(&mut rng);
        let c_zero = Scalar::from(3u64);
        let c_one = Scalar::from(19u64);
        let announcement_b = crs.commit(&random_b, &random_b_blind);
        let announcement_product = a_j * random_b + crs.h * random_y;
        let c_zero_product = product.commitment(&crs).points[0];
        for challenge in [c_zero, c_one] {
            let response_b = random_b + challenge * b_share.value;
            let response_b_blind = random_b_blind + challenge * b_share.blind;
            let response_y = random_y + challenge * y;
            assert_eq!(
                ProjectivePoint::GENERATOR * response_b + crs.h * response_b_blind,
                announcement_b + b_j * challenge
            );
            assert_eq!(
                a_j * response_b + crs.h * response_y,
                announcement_product + c_zero_product * challenge
            );
        }
        let extracted_b = extract(
            random_b + c_zero * b_share.value,
            random_b + c_one * b_share.value,
            c_zero,
            c_one,
        );
        let extracted_b_blind = extract(
            random_b_blind + c_zero * b_share.blind,
            random_b_blind + c_one * b_share.blind,
            c_zero,
            c_one,
        );
        let extracted_y = extract(random_y + c_zero * y, random_y + c_one * y, c_zero, c_one);
        assert_eq!(extracted_b, b_share.value);
        assert_eq!(extracted_b_blind, b_share.blind);
        assert_eq!(extracted_y, y);
        assert_eq!(crs.commit(&extracted_b, &extracted_b_blind), b_j);
        assert_eq!(
            a_j * extracted_b + crs.h * extracted_y,
            product.commitment(&crs).points[0]
        );
    }

    #[test]
    fn signing_pair_uses_the_same_public_linear_combination() {
        let mut rng = rng();
        let crs = PedersenCrs::secp256k1();
        let u = PedersenPoly::random(Scalar::random(&mut rng), 2, &mut rng);
        let z = PedersenPoly::random(Scalar::random(&mut rng), 2, &mut rng);
        let message = Scalar::random(&mut rng);
        let r = Scalar::random(&mut rng);
        let commitment = u
            .commitment(&crs)
            .scale(&message)
            .add(&z.commitment(&crs).scale(&r));
        let shares: Vec<_> = [1, 3]
            .into_iter()
            .map(|party| {
                (
                    party,
                    u.share(party)
                        .scale(&message)
                        .add(&z.share(party).scale(&r)),
                )
            })
            .collect();
        assert_eq!(
            open(&crs, &commitment, 2, &shares).unwrap(),
            message * u.secret() + r * z.secret()
        );
    }

    #[test]
    fn canonical_codecs_roundtrip_and_reject_malformed_input() {
        let mut rng = rng();
        let crs = PedersenCrs::secp256k1();
        let poly = PedersenPoly::random(Scalar::random(&mut rng), 2, &mut rng);
        let commitment = poly.commitment(&crs);
        let share = poly.share(1);
        let power = prove_power(
            b"context",
            &crs,
            &commitment,
            1,
            &ProjectivePoint::GENERATOR,
            &share,
            &mut rng,
        )
        .unwrap();
        let product_poly = PedersenPoly::random(poly.secret(), 2, &mut rng);
        let product = prove_product(
            b"context",
            &crs,
            &commitment,
            &commitment,
            1,
            &share,
            &share,
            &product_poly,
            &mut rng,
        )
        .unwrap();

        let bytes = encoded(&commitment);
        assert_eq!(
            PedersenCommitment::decode(&bytes),
            Some((commitment.clone(), bytes.len()))
        );
        let bytes = encoded(&share);
        let (decoded, used) = PedersenShare::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(decoded.value, share.value);
        assert_eq!(decoded.blind, share.blind);
        let bytes = encoded(&power);
        assert_eq!(
            PowerShare::decode(&bytes),
            Some((power.clone(), bytes.len()))
        );
        let bytes = encoded(&product);
        assert_eq!(
            ProductProof::decode(&bytes),
            Some((product.clone(), bytes.len()))
        );

        let mut trailing = encoded(&power);
        trailing.push(0);
        assert_eq!(
            PowerShare::decode(&trailing).map(|(_, used)| used),
            Some(trailing.len() - 1)
        );
        assert!(PowerShare::decode(&bytes[..bytes.len() - 1]).is_none());
        assert!(ProductProof::decode(&encoded(&product)[..20]).is_none());
        assert!(PedersenShare::decode(&[0xff; 64]).is_none());

        let mut over_count = (u64::MAX).to_be_bytes().to_vec();
        over_count.extend_from_slice(&encoded(&commitment)[8..]);
        assert!(PedersenCommitment::decode(&over_count).is_none());
        assert!(PedersenCommitment::decode(&encoded(&commitment)[..9]).is_none());
        let mut uncompressed = 1u64.to_be_bytes().to_vec();
        uncompressed.extend_from_slice(
            ProjectivePoint::GENERATOR
                .to_affine()
                .to_encoded_point(false)
                .as_bytes(),
        );
        assert!(PedersenCommitment::decode(&uncompressed).is_none());
        let identity = PedersenCommitment {
            points: vec![ProjectivePoint::IDENTITY],
        };
        let identity_bytes = encoded(&identity);
        assert_eq!(
            PedersenCommitment::decode(&identity_bytes),
            Some((identity, identity_bytes.len()))
        );
    }
}
