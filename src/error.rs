//! Error type shared by all protocols in the crate.

use core::fmt;

/// Reasons a protocol step can be rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A received point is not a valid encoding of a curve point, or it is
    /// the point at infinity.
    InvalidPoint,
    /// A received point coincides (up to sign) with a long-term public key
    /// or with the base point, which the protocol forbids.
    DegeneratePoint,
    /// No certificate is known for the received serial number.
    UnknownCertificate,
    /// The certificate found for the peer carries an unexpected identity.
    IdentityMismatch,
    /// The computed shared secret is the point at infinity.
    ZeroSecret,
    /// A key confirmation tag did not verify.
    BadTag,
    /// A message has the wrong length.
    Malformed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Error::InvalidPoint => "invalid curve point",
            Error::DegeneratePoint => "degenerate point (equals a public key or the base point)",
            Error::UnknownCertificate => "unknown certificate serial number",
            Error::IdentityMismatch => "peer identity does not match the certificate",
            Error::ZeroSecret => "shared secret is the point at infinity",
            Error::BadTag => "key confirmation tag mismatch",
            Error::Malformed => "malformed message",
        };
        f.write_str(s)
    }
}

impl std::error::Error for Error {}
