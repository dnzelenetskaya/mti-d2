//! The MTI/D2 authenticated key agreement protocol.
//!
//! MTI/D2 is a two-pass MTI-style key agreement followed by mutual explicit
//! key confirmation. With long-term keys `Q_A = [d_A]P`, `Q_B = [d_B]P` and
//! ephemeral keys `E_A = [ξ_A]P`, `E_B = [ξ_B]P` both parties compute
//!
//! ```text
//! Q_AB = [ξ_A + d_A](Q_B + E_B) = [(ξ_A + d_A)(ξ_B + d_B)]P = [ξ_B + d_B](Q_A + E_A) = Q_BA,
//! ```
//!
//! which needs a single scalar multiplication per party. The shared point
//! then keys a confirmation exchange in which every party proves knowledge
//! of `Q_AB` and binds both identities into the final key.
//!
//! Message flow in the pre-distributed certificate scenario.
//!
//! ```text
//!  A                                                  B
//!  ξ_A ∈ [1, q-1], E_A = [ξ_A]P
//!                    M1 = (N_A, E_A)          ─────▶
//!                                                     validate E_A, find Cert_A
//!                                                     ξ_B, E_B = [ξ_B]P
//!                                                     Q_BA = [ξ_B + d_B](Q_A + E_A)
//!                                                     X_B || Y_B = hmac(x(Q_BA), H1)
//!                                                     R_B = enc(X_B, ξ_BA)
//!                  ◀─────    M4 = (R_B, E_B, N_B)
//!  validate E_B, find Cert_B
//!  Q_AB = [ξ_A + d_A](Q_B + E_B)
//!  X_A || Y_A = hmac(x(Q_AB), H1)
//!  R_A = enc(X_A, ξ_AB), P_A = enc(X_A, R_B)
//!  T_A = mac(Y_A, ID_A || P_A || ξ_AB)
//!                    M6 = (R_A, T_A)          ─────▶
//!                                                     P_B = enc(X_B, R_A)
//!                                                     check T_A
//!                                                     T_B = mac(Y_B, ID_B || P_B || ξ_BA)
//!                  ◀─────    M7 = (T_B)
//!  check T_B
//!  K = hmac(x(Q_AB), H1 || ξ_AB || P_A)               K = hmac(x(Q_BA), H1 || P_B || ξ_BA)
//! ```
//!
//! where `H1 = ID_A || E_A || ID_B || E_B`. Since CTR encryption is an
//! involution, `P_A = ξ_BA` and `P_B = ξ_AB` for honest parties.
//!
//! Point checks follow the protocol description. Received ephemeral points
//! must be valid curve points, `x(E) != x(Q)` for the sender's long-term key,
//! and `x(Q + E) != x(P)`.
//!
//! Counter mode IVs. The description fixes the IV. Here each direction gets
//! its own constant IV, so the two ciphertexts `R_A`, `R_B` of one session,
//! which share the key `X_A = X_B`, never reuse a keystream.

use p256::ProjectivePoint;
use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::group::{self, KeyPair, POINT_LEN};
use crate::suite::{Suite, IV_LEN, TAG_LEN};
use crate::Error;

/// Length of a certificate serial number.
pub const SERIAL_LEN: usize = 32;
/// Length of the random challenges `ξ_AB`, `ξ_BA`.
pub const CHALLENGE_LEN: usize = 32;

/// IV for ciphertexts produced by the initiator (`R_A`).
const IV_A_TO_B: [u8; IV_LEN] = [0, 0, 0, 0, 0, 0, 0, 1];
/// IV for ciphertexts produced by the responder (`R_B`).
const IV_B_TO_A: [u8; IV_LEN] = [0, 0, 0, 0, 0, 0, 0, 2];

/// A public key certificate `{N, ID, Q}`. The CA signature is out of scope, and
/// certificates are assumed to be validated when they enter a [`Directory`].
#[derive(Clone, Debug)]
pub struct Certificate {
    /// Serial number `N`.
    pub serial: [u8; SERIAL_LEN],
    /// Subject identifier `ID`.
    pub id: Vec<u8>,
    /// Subject public key `Q`.
    pub public: ProjectivePoint,
}

/// Lookup of trusted certificates by serial number (`find(N)`).
pub trait Directory {
    /// Returns the certificate with serial number `serial`, if known.
    fn find(&self, serial: &[u8; SERIAL_LEN]) -> Option<&Certificate>;
}

impl Directory for Vec<Certificate> {
    fn find(&self, serial: &[u8; SERIAL_LEN]) -> Option<&Certificate> {
        self.iter().find(|c| &c.serial == serial)
    }
}

/// A party's long-term credentials, a key pair and its own certificate.
#[derive(Clone)]
pub struct Credentials {
    /// Long-term key pair `(d, Q)`.
    pub keys: KeyPair,
    /// Own certificate, carrying `Q`.
    pub cert: Certificate,
}

impl Credentials {
    /// Creates credentials with a fresh key pair.
    pub fn generate(
        id: &[u8],
        serial: [u8; SERIAL_LEN],
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Self {
        let keys = KeyPair::generate(rng);
        let cert = Certificate {
            serial,
            id: id.to_vec(),
            public: keys.public(),
        };
        Self { keys, cert }
    }
}

/// The established 512-bit session key.
pub struct SessionKey(Zeroizing<[u8; 64]>);

impl SessionKey {
    /// Raw key bytes.
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl core::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SessionKey(..)")
    }
}

/// M1, identification of A, `(N_A, E_A)`.
#[derive(Clone, Debug)]
pub struct M1 {
    /// Serial number of A's certificate.
    pub serial_a: [u8; SERIAL_LEN],
    /// Encoded ephemeral point `E_A`.
    pub e_a: [u8; POINT_LEN],
}

/// M4, identification of B, `(R_B, E_B, N_B)`.
#[derive(Clone, Debug)]
pub struct M4 {
    /// Encrypted challenge `R_B`.
    pub r_b: [u8; CHALLENGE_LEN],
    /// Encoded ephemeral point `E_B`.
    pub e_b: [u8; POINT_LEN],
    /// Serial number of B's certificate.
    pub serial_b: [u8; SERIAL_LEN],
}

/// M6, authentication of A, `(R_A, T_A)`.
#[derive(Clone, Debug)]
pub struct M6 {
    /// Encrypted challenge `R_A`.
    pub r_a: [u8; CHALLENGE_LEN],
    /// Confirmation tag `T_A`.
    pub t_a: [u8; TAG_LEN],
}

/// M7, authentication of B, `(T_B)`.
#[derive(Clone, Debug)]
pub struct M7 {
    /// Confirmation tag `T_B`.
    pub t_b: [u8; TAG_LEN],
}

macro_rules! wire {
    ($t:ty, $len:expr, [$($field:ident : $flen:expr),+]) => {
        impl $t {
            /// Encoded length in bytes.
            pub const LEN: usize = $len;

            /// Serializes the message as the concatenation of its fields.
            pub fn to_bytes(&self) -> Vec<u8> {
                let mut out = Vec::with_capacity(Self::LEN);
                $( out.extend_from_slice(&self.$field); )+
                out
            }

            /// Parses a message produced by `to_bytes`.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                if bytes.len() != Self::LEN {
                    return Err(Error::Malformed);
                }
                let mut off = 0;
                $(
                    let mut $field = [0u8; $flen];
                    $field.copy_from_slice(&bytes[off..off + $flen]);
                    off += $flen;
                )+
                let _ = off;
                Ok(Self { $($field),+ })
            }
        }
    };
}

wire!(M1, SERIAL_LEN + POINT_LEN, [serial_a: SERIAL_LEN, e_a: POINT_LEN]);
wire!(M4, CHALLENGE_LEN + POINT_LEN + SERIAL_LEN, [r_b: CHALLENGE_LEN, e_b: POINT_LEN, serial_b: SERIAL_LEN]);
wire!(M6, CHALLENGE_LEN + TAG_LEN, [r_a: CHALLENGE_LEN, t_a: TAG_LEN]);
wire!(M7, TAG_LEN, [t_b: TAG_LEN]);

/// Derived confirmation keys `X || Y = hmac_512(x(Q), H1)`.
struct ConfirmKeys {
    x: Zeroizing<[u8; 32]>,
    y: Zeroizing<[u8; 32]>,
}

fn h1(id_a: &[u8], e_a: &[u8; POINT_LEN], id_b: &[u8], e_b: &[u8; POINT_LEN]) -> Vec<u8> {
    let mut v = Vec::with_capacity(id_a.len() + id_b.len() + 2 * POINT_LEN);
    v.extend_from_slice(id_a);
    v.extend_from_slice(e_a);
    v.extend_from_slice(id_b);
    v.extend_from_slice(e_b);
    v
}

fn confirm_keys<S: Suite>(shared_x: &[u8; 32], h1: &[u8]) -> ConfirmKeys {
    let mut okm = S::hmac512(shared_x, &[h1]);
    let mut x = Zeroizing::new([0u8; 32]);
    let mut y = Zeroizing::new([0u8; 32]);
    x.copy_from_slice(&okm[..32]);
    y.copy_from_slice(&okm[32..]);
    okm.zeroize();
    ConfirmKeys { x, y }
}

fn encrypt<S: Suite>(
    key: &[u8; 32],
    iv: &[u8; IV_LEN],
    data: &[u8; CHALLENGE_LEN],
) -> [u8; CHALLENGE_LEN] {
    let mut out = *data;
    S::ctr(key, iv, &mut out);
    out
}

/// Checks a received ephemeral point `E` against the sender's long-term key
/// `Q` and computes `C = Q + E`, rejecting the degenerate cases from the
/// protocol description.
fn combine(q: &ProjectivePoint, e: &ProjectivePoint) -> Result<ProjectivePoint, Error> {
    if group::x_coord(e) == group::x_coord(q) {
        return Err(Error::DegeneratePoint);
    }
    let c = *q + *e;
    if group::is_identity(&c) || group::x_coord(&c) == group::x_coord(&group::generator()) {
        return Err(Error::DegeneratePoint);
    }
    Ok(c)
}

/// Computes `[ξ + d]C` and its x-coordinate.
fn shared_x(
    xi: &p256::Scalar,
    d: &p256::Scalar,
    c: &ProjectivePoint,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let k = *xi + *d;
    if group::scalar_is_zero(&k) {
        return Err(Error::ZeroSecret);
    }
    let q = *c * k;
    if group::is_identity(&q) {
        return Err(Error::ZeroSecret);
    }
    Ok(Zeroizing::new(group::x_coord(&q)))
}

/// Initiator (subject A) waiting for M4.
pub struct Initiator<'a, S: Suite, D: Directory> {
    creds: &'a Credentials,
    directory: &'a D,
    peer_id: Vec<u8>,
    xi: KeyPair,
    e_a: [u8; POINT_LEN],
    _suite: core::marker::PhantomData<S>,
}

/// Initiator waiting for M7.
pub struct InitiatorAwaitM7<S: Suite> {
    peer_id: Vec<u8>,
    keys: ConfirmKeys,
    shared_x: Zeroizing<[u8; 32]>,
    h1: Vec<u8>,
    xi_ab: Zeroizing<[u8; CHALLENGE_LEN]>,
    p_a: Zeroizing<[u8; CHALLENGE_LEN]>,
    _suite: core::marker::PhantomData<S>,
}

impl<'a, S: Suite, D: Directory> Initiator<'a, S, D> {
    /// Step t1. Starts a session with the subject identified by `peer_id`
    /// and returns M1.
    pub fn start(
        creds: &'a Credentials,
        directory: &'a D,
        peer_id: &[u8],
        rng: &mut (impl CryptoRng + RngCore),
    ) -> (Self, M1) {
        let xi = KeyPair::generate(rng);
        let e_a = group::encode(&xi.public());
        let m1 = M1 {
            serial_a: creds.cert.serial,
            e_a,
        };
        let st = Self {
            creds,
            directory,
            peer_id: peer_id.to_vec(),
            xi,
            e_a,
            _suite: Default::default(),
        };
        (st, m1)
    }

    /// Steps t11 to t15. Processes M4 and returns M6.
    pub fn handle_m4(
        self,
        m4: &M4,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(InitiatorAwaitM7<S>, M6), Error> {
        let cert_b = self
            .directory
            .find(&m4.serial_b)
            .ok_or(Error::UnknownCertificate)?;
        if cert_b.id != self.peer_id {
            return Err(Error::IdentityMismatch);
        }
        let e_b = group::decode(&m4.e_b)?;
        let c_b = combine(&cert_b.public, &e_b)?;
        let shared_x = shared_x(&self.xi.secret(), &self.creds.keys.secret(), &c_b)?;

        let h1 = h1(&self.creds.cert.id, &self.e_a, &cert_b.id, &m4.e_b);
        let keys = confirm_keys::<S>(&shared_x, &h1);

        let mut xi_ab = Zeroizing::new([0u8; CHALLENGE_LEN]);
        rng.fill_bytes(xi_ab.as_mut());
        let r_a = encrypt::<S>(&keys.x, &IV_A_TO_B, &xi_ab);
        let p_a = Zeroizing::new(encrypt::<S>(&keys.x, &IV_B_TO_A, &m4.r_b));
        let t_a = S::mac(
            &keys.y,
            &[&self.creds.cert.id, p_a.as_ref(), xi_ab.as_ref()],
        );

        let next = InitiatorAwaitM7 {
            peer_id: cert_b.id.clone(),
            keys,
            shared_x,
            h1,
            xi_ab,
            p_a,
            _suite: Default::default(),
        };
        Ok((next, M6 { r_a, t_a }))
    }
}

impl<S: Suite> InitiatorAwaitM7<S> {
    /// Step t18. Checks `T_B` and outputs the session key.
    pub fn handle_m7(self, m7: &M7) -> Result<SessionKey, Error> {
        let expected = S::mac(
            &self.keys.y,
            &[&self.peer_id, self.xi_ab.as_ref(), self.p_a.as_ref()],
        );
        if !bool::from(expected.ct_eq(&m7.t_b)) {
            return Err(Error::BadTag);
        }
        let k = S::hmac512(
            self.shared_x.as_ref(),
            &[&self.h1, self.xi_ab.as_ref(), self.p_a.as_ref()],
        );
        Ok(SessionKey(Zeroizing::new(k)))
    }
}

/// Responder (subject B) waiting for M6.
pub struct ResponderAwaitM6<S: Suite> {
    id_a: Vec<u8>,
    id_b: Vec<u8>,
    keys: ConfirmKeys,
    shared_x: Zeroizing<[u8; 32]>,
    h1: Vec<u8>,
    xi_ba: Zeroizing<[u8; CHALLENGE_LEN]>,
    _suite: core::marker::PhantomData<S>,
}

/// Responder entry point.
pub struct Responder;

impl Responder {
    /// Steps t3 to t10. Processes M1 and returns M4.
    pub fn handle_m1<S: Suite, D: Directory>(
        creds: &Credentials,
        directory: &D,
        m1: &M1,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(ResponderAwaitM6<S>, M4), Error> {
        let e_a = group::decode(&m1.e_a)?;
        let cert_a = directory
            .find(&m1.serial_a)
            .ok_or(Error::UnknownCertificate)?;
        let c_a = combine(&cert_a.public, &e_a)?;

        let xi = KeyPair::generate(rng);
        let e_b = group::encode(&xi.public());
        let shared_x = shared_x(&xi.secret(), &creds.keys.secret(), &c_a)?;

        let h1 = h1(&cert_a.id, &m1.e_a, &creds.cert.id, &e_b);
        let keys = confirm_keys::<S>(&shared_x, &h1);

        let mut xi_ba = Zeroizing::new([0u8; CHALLENGE_LEN]);
        rng.fill_bytes(xi_ba.as_mut());
        let r_b = encrypt::<S>(&keys.x, &IV_B_TO_A, &xi_ba);

        let st = ResponderAwaitM6 {
            id_a: cert_a.id.clone(),
            id_b: creds.cert.id.clone(),
            keys,
            shared_x,
            h1,
            xi_ba,
            _suite: Default::default(),
        };
        Ok((
            st,
            M4 {
                r_b,
                e_b,
                serial_b: creds.cert.serial,
            },
        ))
    }
}

impl<S: Suite> ResponderAwaitM6<S> {
    /// Steps t16 and t17. Checks `T_A`, returns M7 and the session key.
    pub fn handle_m6(self, m6: &M6) -> Result<(SessionKey, M7), Error> {
        let p_b = Zeroizing::new(encrypt::<S>(&self.keys.x, &IV_A_TO_B, &m6.r_a));
        let expected = S::mac(
            &self.keys.y,
            &[&self.id_a, self.xi_ba.as_ref(), p_b.as_ref()],
        );
        if !bool::from(expected.ct_eq(&m6.t_a)) {
            return Err(Error::BadTag);
        }
        let t_b = S::mac(
            &self.keys.y,
            &[&self.id_b, p_b.as_ref(), self.xi_ba.as_ref()],
        );
        let k = S::hmac512(
            self.shared_x.as_ref(),
            &[&self.h1, p_b.as_ref(), self.xi_ba.as_ref()],
        );
        Ok((SessionKey(Zeroizing::new(k)), M7 { t_b }))
    }
}
