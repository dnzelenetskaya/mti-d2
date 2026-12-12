//! One-pass key encapsulation mechanisms built on Diffie–Hellman and MTI.
//!
//! All schemes encapsulate a 512-bit key from a sender A to a receiver B
//! with long-term key `Q_B = [d_B]P`; the encapsulation is the ephemeral
//! point `E_A = [ξ_A]P`.
//!
//! | scheme | sender secret `Q_AB` | receiver secret `Q_BA` | sender auth |
//! |---|---|---|---|
//! | [`ecies`] (ISO/IEC 18033-2) | `[ξ_A]Q_B` | `[d_B]E_A` | no |
//! | [`mti_linear`] (ECIES-MTI-KEM) | `[ξ_A + d_A]Q_B` | `[d_B](Q_A + E_A)` | broken |
//! | [`a1`] (ECIES-KEM-A1) | `[d_A + α ξ_A]Q_B` | `[d_B](Q_A + [α]E_A)` | yes |
//! | [`a2`] (ECIES-KEM-A2) | `hmac(K_PSK, E_A ‖ [ξ_A]Q_B)` | `hmac(K_PSK, E_A ‖ [d_B]E_A)` | yes |
//!
//! In A1 the coefficient is `α = hash(x(Q*) ‖ y(Q*)) mod q` and in A2 the
//! key is `K_PSK = hash(x(Q*) ‖ y(Q*))`, where `Q* = [d_A d_B]P` is the
//! static Diffie–Hellman point that only A and B can compute.
//!
//! The linear scheme is included to demonstrate the key forgery attack
//! described in [`mti_linear`]. When `Q*` enters the shared secret
//! linearly, an attacker can choose `E_I` so that `Q*` cancels out. The
//! hardened variants make the dependence on `Q*` non-linear.
//!
//! The key derivation function is `kdf(X) = hmac_512("MTI-KEM/kdf", X)`.

use p256::ProjectivePoint;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::group::{self, KeyPair, POINT_LEN};
use crate::suite::Suite;
use crate::Error;

/// An encapsulated key.
pub type Key = Zeroizing<[u8; 64]>;

/// An encapsulation is the encoded ephemeral point `E_A`.
pub type Encapsulation = [u8; POINT_LEN];

fn kdf<S: Suite>(e_a: &[u8; POINT_LEN], secret: &ProjectivePoint) -> Result<Key, Error> {
    if group::is_identity(secret) {
        return Err(Error::ZeroSecret);
    }
    Ok(Zeroizing::new(S::hmac512(
        b"MTI-KEM/kdf",
        &[e_a, &group::encode(secret)],
    )))
}

/// `Q* = [d_A]Q_B = [d_B]Q_A`, encoded as `x || y`.
fn static_point(
    own_secret: &p256::Scalar,
    peer_public: &ProjectivePoint,
) -> Zeroizing<[u8; POINT_LEN]> {
    Zeroizing::new(group::encode(&(*peer_public * *own_secret)))
}

/// ECIES-KEM, ISO/IEC 18033-2 (cofactor 1). No sender authentication.
pub mod ecies {
    use super::*;

    /// Encapsulates a fresh key to `q_b`.
    pub fn encapsulate<S: Suite>(
        q_b: &ProjectivePoint,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(Key, Encapsulation), Error> {
        let eph = KeyPair::generate(rng);
        let e_a = group::encode(&eph.public());
        let k = kdf::<S>(&e_a, &(*q_b * eph.secret()))?;
        Ok((k, e_a))
    }

    /// Recovers the key with the receiver's long-term secret.
    pub fn decapsulate<S: Suite>(b: &KeyPair, enc: &Encapsulation) -> Result<Key, Error> {
        let e_a = group::decode(enc)?;
        kdf::<S>(enc, &(e_a * b.secret()))
    }
}

/// ECIES-MTI-KEM, the linear MTI variant `Q_AB = [ξ_A + d_A]Q_B`.
///
/// **Insecure.** The receiver computes `Q_BA = [d_B](Q_A + E_A)`. An
/// attacker that picks any `γ` and sends `E_I = [γ]P - Q_A` makes the
/// receiver compute `[d_B][γ]P = [γ]Q_B`, which the attacker also knows,
/// so the receiver accepts a key chosen by the attacker as coming from A.
/// See [`mti_linear::forge`].
pub mod mti_linear {
    use super::*;

    /// Encapsulates a fresh key from `a` to `q_b`.
    pub fn encapsulate<S: Suite>(
        a: &KeyPair,
        q_b: &ProjectivePoint,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(Key, Encapsulation), Error> {
        let eph = KeyPair::generate(rng);
        let e_a = group::encode(&eph.public());
        let k = kdf::<S>(&e_a, &(*q_b * (eph.secret() + a.secret())))?;
        Ok((k, e_a))
    }

    /// Recovers the key sent by the owner of `q_a`.
    pub fn decapsulate<S: Suite>(
        b: &KeyPair,
        q_a: &ProjectivePoint,
        enc: &Encapsulation,
    ) -> Result<Key, Error> {
        let e_a = group::decode(enc)?;
        kdf::<S>(enc, &((*q_a + e_a) * b.secret()))
    }

    /// The key forgery attack. Using only public keys, produces an
    /// encapsulation that B decapsulates "from A" to a key known to the
    /// attacker.
    pub fn forge<S: Suite>(
        q_a: &ProjectivePoint,
        q_b: &ProjectivePoint,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(Key, Encapsulation), Error> {
        let gamma = group::random_scalar(rng);
        let e_i = group::generator() * *gamma - *q_a;
        let enc = group::encode(&e_i);
        let k = kdf::<S>(&enc, &(*q_b * *gamma))?;
        Ok((k, enc))
    }
}

/// ECIES-KEM-A1, with `Q_AB = [d_A + α ξ_A]Q_B` and secret `α = hash(Q*) mod q`.
pub mod a1 {
    use super::*;

    fn alpha<S: Suite>(q_star: &[u8; POINT_LEN]) -> p256::Scalar {
        let h = S::hash(&[q_star]);
        let mut b = [0u8; 32];
        b.copy_from_slice(&h[..32]);
        group::scalar_from_bytes(&b)
    }

    /// Encapsulates a fresh key from `a` to `q_b`.
    pub fn encapsulate<S: Suite>(
        a: &KeyPair,
        q_b: &ProjectivePoint,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(Key, Encapsulation), Error> {
        let eph = KeyPair::generate(rng);
        let e_a = group::encode(&eph.public());
        let alpha = alpha::<S>(&static_point(&a.secret(), q_b));
        let k = kdf::<S>(&e_a, &(*q_b * (a.secret() + alpha * eph.secret())))?;
        Ok((k, e_a))
    }

    /// Recovers the key sent by the owner of `q_a`.
    pub fn decapsulate<S: Suite>(
        b: &KeyPair,
        q_a: &ProjectivePoint,
        enc: &Encapsulation,
    ) -> Result<Key, Error> {
        let e_a = group::decode(enc)?;
        let alpha = alpha::<S>(&static_point(&b.secret(), q_a));
        kdf::<S>(enc, &((*q_a + e_a * alpha) * b.secret()))
    }
}

/// ECIES-KEM-A2, which is ECIES keyed with the pre-distributed secret `K_PSK = hash(Q*)`.
pub mod a2 {
    use super::*;

    fn derive<S: Suite>(
        q_star: &[u8; POINT_LEN],
        e_a: &[u8; POINT_LEN],
        dh: &ProjectivePoint,
    ) -> Result<Key, Error> {
        if group::is_identity(dh) {
            return Err(Error::ZeroSecret);
        }
        let psk = Zeroizing::new(S::hash(&[q_star]));
        Ok(Zeroizing::new(S::hmac512(
            psk.as_ref(),
            &[e_a, &group::encode(dh)],
        )))
    }

    /// Encapsulates a fresh key from `a` to `q_b`.
    pub fn encapsulate<S: Suite>(
        a: &KeyPair,
        q_b: &ProjectivePoint,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(Key, Encapsulation), Error> {
        let eph = KeyPair::generate(rng);
        let e_a = group::encode(&eph.public());
        let k = derive::<S>(
            &static_point(&a.secret(), q_b),
            &e_a,
            &(*q_b * eph.secret()),
        )?;
        Ok((k, e_a))
    }

    /// Recovers the key sent by the owner of `q_a`.
    pub fn decapsulate<S: Suite>(
        b: &KeyPair,
        q_a: &ProjectivePoint,
        enc: &Encapsulation,
    ) -> Result<Key, Error> {
        let e_a = group::decode(enc)?;
        derive::<S>(&static_point(&b.secret(), q_a), enc, &(e_a * b.secret()))
    }
}
