//! Symmetric cryptographic suites.
//!
//! MTI/D2 needs four symmetric transformations.
//!
//! * `hash`, a 512-bit hash function;
//! * `hmac512`, the key derivation function `hmac_512(K, X)`;
//! * `ctr`, a block cipher in counter (gamma) mode with a 256-bit key and an
//!   initial counter value of half a block;
//! * `mac`, a block cipher based MAC (CMAC / OMAC) with a 256-bit key.

use cmac::Cmac;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha512};

/// Length of a CTR initial value, half of a 128-bit block.
pub const IV_LEN: usize = 8;
/// Length of a MAC tag, one 128-bit block.
pub const TAG_LEN: usize = 16;

/// A set of symmetric primitives used by the protocols in this crate.
pub trait Suite {
    /// Human readable name of the suite.
    const NAME: &'static str;

    /// 512-bit hash of the concatenation of `parts`.
    fn hash(parts: &[&[u8]]) -> [u8; 64];

    /// `hmac_512(key, parts[0] || parts[1] || ...)`.
    fn hmac512(key: &[u8], parts: &[&[u8]]) -> [u8; 64];

    /// Counter mode encryption in place. Decryption is the same operation.
    fn ctr(key: &[u8; 32], iv: &[u8; IV_LEN], buf: &mut [u8]);

    /// Block cipher MAC over the concatenation of `parts`.
    fn mac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; TAG_LEN];
}

fn ctr_block(iv: &[u8; IV_LEN]) -> [u8; 16] {
    // The counter block is IV || 0^64, incremented as a 128-bit integer,
    // as in GOST R 34.13-2015, Section 5.2, and NIST SP 800-38A.
    let mut block = [0u8; 16];
    block[..IV_LEN].copy_from_slice(iv);
    block
}

/// SHA-512, HMAC-SHA-512, AES-256-CTR and AES-256-CMAC.
pub struct Nist;

impl Suite for Nist {
    const NAME: &'static str = "NIST (SHA-512, AES-256)";

    fn hash(parts: &[&[u8]]) -> [u8; 64] {
        let mut h = Sha512::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().into()
    }

    fn hmac512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
        let mut m =
            <Hmac<Sha512> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
        for p in parts {
            m.update(p);
        }
        m.finalize().into_bytes().into()
    }

    fn ctr(key: &[u8; 32], iv: &[u8; IV_LEN], buf: &mut [u8]) {
        let mut c = ctr::Ctr128BE::<aes::Aes256>::new(key.into(), &ctr_block(iv).into());
        c.apply_keystream(buf);
    }

    fn mac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; TAG_LEN] {
        let mut m = <Cmac<aes::Aes256> as cmac::Mac>::new_from_slice(key).expect("32-byte key");
        for p in parts {
            cmac::Mac::update(&mut m, p);
        }
        m.finalize().into_bytes().into()
    }
}

/// Streebog-512 (GOST R 34.11-2012), HMAC-Streebog-512 (R 50.1.113-2016),
/// Kuznyechik (GOST R 34.12-2015) in CTR mode and CMAC (OMAC, GOST R
/// 34.13-2015).
#[cfg(feature = "gost")]
pub struct Gost;

#[cfg(feature = "gost")]
impl Suite for Gost {
    const NAME: &'static str = "GOST (Streebog-512, Kuznyechik)";

    fn hash(parts: &[&[u8]]) -> [u8; 64] {
        let mut h = streebog::Streebog512::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().into()
    }

    fn hmac512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
        let mut m = <hmac::SimpleHmac<streebog::Streebog512> as Mac>::new_from_slice(key)
            .expect("HMAC accepts any key length");
        for p in parts {
            m.update(p);
        }
        m.finalize().into_bytes().into()
    }

    fn ctr(key: &[u8; 32], iv: &[u8; IV_LEN], buf: &mut [u8]) {
        let mut c = ctr::Ctr128BE::<kuznyechik::Kuznyechik>::new(key.into(), &ctr_block(iv).into());
        c.apply_keystream(buf);
    }

    fn mac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; TAG_LEN] {
        let mut m =
            <Cmac<kuznyechik::Kuznyechik> as cmac::Mac>::new_from_slice(key).expect("32-byte key");
        for p in parts {
            cmac::Mac::update(&mut m, p);
        }
        m.finalize().into_bytes().into()
    }
}

#[cfg(all(test, feature = "gost"))]
mod gost_vectors {
    //! Known answer tests from GOST R 34.13-2015, Appendix A.2, and
    //! R 50.1.113-2016, Section 4.1.1.
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    const KEY: &str = "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef";
    const PLAIN: &str = concat!(
        "1122334455667700ffeeddccbbaa9988",
        "00112233445566778899aabbcceeff0a",
        "112233445566778899aabbcceeff0a00",
        "2233445566778899aabbcceeff0a0011"
    );

    #[test]
    fn kuznyechik_ctr() {
        let key: [u8; 32] = h(KEY).try_into().unwrap();
        let iv: [u8; IV_LEN] = h("1234567890abcef0").try_into().unwrap();
        let mut buf = h(PLAIN);
        Gost::ctr(&key, &iv, &mut buf);
        assert_eq!(
            hex::encode(buf),
            concat!(
                "f195d8bec10ed1dbd57b5fa240bda1b8",
                "85eee733f6a13e5df33ce4b33c45dee4",
                "a5eae88be6356ed3d5e877f13564a3a5",
                "cb91fab1f20cbab6d1c6d15820bdba73"
            )
        );
    }

    #[test]
    fn kuznyechik_cmac() {
        let key: [u8; 32] = h(KEY).try_into().unwrap();
        let tag = Gost::mac(&key, &[&h(PLAIN)]);
        assert_eq!(hex::encode(&tag[..8]), "336f4d296059fbe3");
    }

    #[test]
    fn hmac_streebog_512() {
        let key = h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let out = Gost::hmac512(&key, &[&h("0126bdb87800af214341456563780100")]);
        assert_eq!(
            hex::encode(out),
            concat!(
                "a59bab22ecae19c65fbde6e5f4e9f5d8549d31f037f9df9b905500e171923a77",
                "3d5f1530f2ed7e964cb2eedc29e9ad2f3afe93b2814f79f5000ffc0366c251e6"
            )
        );
    }
}
