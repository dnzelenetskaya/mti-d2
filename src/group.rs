//! Elliptic curve helpers over NIST P-256.
//!
//! Points travel as `bin(x) || bin(y)`, 64 bytes, which is the encoding used
//! in the MTI/D2 description. P-256 has cofactor 1, so every valid point
//! other than the point at infinity lies in the prime order subgroup.

use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::elliptic_curve::Field;
use p256::{AffinePoint, EncodedPoint, FieldBytes, NonZeroScalar, ProjectivePoint, Scalar, U256};
use rand_core::{CryptoRng, RngCore};

use crate::Error;

/// Length of an encoded point, `bin(x) || bin(y)`.
pub const POINT_LEN: usize = 64;

/// The generator `P` of the group.
pub fn generator() -> ProjectivePoint {
    ProjectivePoint::GENERATOR
}

/// A long-term or ephemeral key pair `(d, [d]P)`.
#[derive(Clone)]
pub struct KeyPair {
    secret: NonZeroScalar,
    public: ProjectivePoint,
}

impl KeyPair {
    /// Generates a key pair with `d` uniform in `[1, q-1]`.
    pub fn generate(rng: &mut (impl CryptoRng + RngCore)) -> Self {
        let secret = NonZeroScalar::random(rng);
        Self::from_secret(secret)
    }

    /// Builds a key pair from a known non-zero secret.
    pub fn from_secret(secret: NonZeroScalar) -> Self {
        let public = generator() * *secret;
        Self { secret, public }
    }

    /// The secret scalar `d`.
    pub fn secret(&self) -> Scalar {
        *self.secret
    }

    /// The public point `[d]P`.
    pub fn public(&self) -> ProjectivePoint {
        self.public
    }
}

/// Encodes a point as `bin(x) || bin(y)`.
///
/// # Panics
/// Panics on the point at infinity, which never needs to be sent.
pub fn encode(p: &ProjectivePoint) -> [u8; POINT_LEN] {
    let ep = p.to_affine().to_encoded_point(false);
    let mut out = [0u8; POINT_LEN];
    out[..32].copy_from_slice(ep.x().expect("point at infinity"));
    out[32..].copy_from_slice(ep.y().expect("point at infinity"));
    out
}

/// Decodes and validates a point. It must satisfy the curve equation and
/// must not be the point at infinity.
pub fn decode(bytes: &[u8]) -> Result<ProjectivePoint, Error> {
    if bytes.len() != POINT_LEN {
        return Err(Error::Malformed);
    }
    let ep = EncodedPoint::from_affine_coordinates(
        FieldBytes::from_slice(&bytes[..32]),
        FieldBytes::from_slice(&bytes[32..]),
        false,
    );
    let affine: Option<AffinePoint> = AffinePoint::from_encoded_point(&ep).into();
    let point = ProjectivePoint::from(affine.ok_or(Error::InvalidPoint)?);
    if is_identity(&point) {
        return Err(Error::InvalidPoint);
    }
    Ok(point)
}

/// The affine x-coordinate `x(P)` as 32 big-endian bytes.
pub fn x_coord(p: &ProjectivePoint) -> [u8; 32] {
    p.to_affine().x().into()
}

/// Returns `true` for the point at infinity.
pub fn is_identity(p: &ProjectivePoint) -> bool {
    p.to_affine().to_encoded_point(false).is_identity()
}

/// Reduces 32 big-endian bytes modulo the group order `q`.
pub fn scalar_from_bytes(bytes: &[u8; 32]) -> Scalar {
    <Scalar as Reduce<U256>>::reduce_bytes(FieldBytes::from_slice(bytes))
}

/// Returns `true` when the scalar is zero modulo `q`.
pub fn scalar_is_zero(s: &Scalar) -> bool {
    bool::from(s.is_zero())
}

/// Samples a uniform non-zero scalar.
pub fn random_scalar(rng: &mut (impl CryptoRng + RngCore)) -> NonZeroScalar {
    NonZeroScalar::random(rng)
}

/// Samples a uniform scalar that may be zero (used only in tests).
pub fn random_any_scalar(rng: &mut (impl CryptoRng + RngCore)) -> Scalar {
    Scalar::random(rng)
}
