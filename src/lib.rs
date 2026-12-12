//! # mti-d2
//!
//! Research implementation of key agreement protocols from the MTI family on
//! elliptic curves.
//!
//! * [`mti_d2`] is the MTI/D2 authenticated key agreement protocol with
//!   mutual explicit key confirmation, as described by D. N. Dobrina and
//!   A. Yu. Nesterenko;
//! * [`kem`] contains one-pass key encapsulation mechanisms, namely ECIES-KEM, the
//!   linear ECIES-MTI-KEM with sender authentication, and its hardened
//!   variants ECIES-KEM-A1 and ECIES-KEM-A2.
//!
//! The protocol logic is generic over a symmetric [`suite::Suite`]
//! (HMAC, CTR encryption and CMAC). Two suites are provided, namely
//! [`suite::Nist`] (SHA-512, AES-256) and, with the `gost` feature,
//! [`suite::Gost`] (Streebog-512, Kuznyechik). The group is NIST P-256.
//!
//! **This crate is a research and teaching artefact. It has not been
//! audited and must not be used to protect real data.**

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod group;
pub mod kem;
pub mod mti_d2;
pub mod suite;

pub use error::Error;
