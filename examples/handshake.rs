//! Runs one MTI/D2 session and the KEM forgery demo.
//!
//! cargo run --example handshake

use mti_d2::group::KeyPair;
use mti_d2::kem::{a1, mti_linear};
use mti_d2::mti_d2::*;
use mti_d2::suite::{Nist, Suite};
use rand_core::OsRng;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn handshake<S: Suite>() {
    let alice = Credentials::generate(b"alice", [1; SERIAL_LEN], &mut OsRng);
    let bob = Credentials::generate(b"bob", [2; SERIAL_LEN], &mut OsRng);
    let dir = vec![alice.cert.clone(), bob.cert.clone()];

    let (a, m1) = Initiator::<S, _>::start(&alice, &dir, b"bob", &mut OsRng);
    println!("  A -> B  M1  {} bytes", M1::LEN);
    let (b, m4) = Responder::handle_m1::<S, _>(&bob, &dir, &m1, &mut OsRng).expect("M1");
    println!("  B -> A  M4  {} bytes", M4::LEN);
    let (a, m6) = a.handle_m4(&m4, &mut OsRng).expect("M4");
    println!("  A -> B  M6  {} bytes", M6::LEN);
    let (kb, m7) = b.handle_m6(&m6).expect("M6");
    println!("  B -> A  M7  {} bytes", M7::LEN);
    let ka = a.handle_m7(&m7).expect("M7");

    assert_eq!(ka.as_bytes(), kb.as_bytes());
    println!("  K_AB = K_BA = {}...", &hex(ka.as_bytes())[..32]);
}

fn main() {
    println!("MTI/D2 with {}", Nist::NAME);
    handshake::<Nist>();
    #[cfg(feature = "gost")]
    {
        println!("MTI/D2 with {}", mti_d2::suite::Gost::NAME);
        handshake::<mti_d2::suite::Gost>();
    }

    println!("\nKey forgery against the linear ECIES-MTI-KEM");
    let a = KeyPair::generate(&mut OsRng);
    let b = KeyPair::generate(&mut OsRng);
    let (attacker, forged) =
        mti_linear::forge::<Nist>(&a.public(), &b.public(), &mut OsRng).unwrap();
    let linear = mti_linear::decapsulate::<Nist>(&b, &a.public(), &forged).unwrap();
    let hardened = a1::decapsulate::<Nist>(&b, &a.public(), &forged).unwrap();
    println!(
        "  attacker key         {}...",
        &hex(attacker.as_ref())[..32]
    );
    println!(
        "  B, ECIES-MTI-KEM     {}...  forged: {}",
        &hex(linear.as_ref())[..32],
        *attacker == *linear
    );
    println!(
        "  B, ECIES-KEM-A1      {}...  forged: {}",
        &hex(hardened.as_ref())[..32],
        *attacker == *hardened
    );
}
