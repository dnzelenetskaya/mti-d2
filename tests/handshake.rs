use mti_d2::group::{self, KeyPair};
use mti_d2::mti_d2::*;
use mti_d2::suite::{Nist, Suite};
use mti_d2::Error;
use rand_core::OsRng;

struct World {
    alice: Credentials,
    bob: Credentials,
    directory: Vec<Certificate>,
}

fn world() -> World {
    let alice = Credentials::generate(b"alice@example.org", [0xA1; SERIAL_LEN], &mut OsRng);
    let bob = Credentials::generate(b"bob@example.org", [0xB2; SERIAL_LEN], &mut OsRng);
    let directory = vec![alice.cert.clone(), bob.cert.clone()];
    World {
        alice,
        bob,
        directory,
    }
}

fn run<S: Suite>(w: &World) -> Result<([u8; 64], [u8; 64]), Error> {
    let (a, m1) = Initiator::<S, _>::start(&w.alice, &w.directory, b"bob@example.org", &mut OsRng);
    let (b, m4) = Responder::handle_m1::<S, _>(&w.bob, &w.directory, &m1, &mut OsRng)?;
    let (a, m6) = a.handle_m4(&m4, &mut OsRng)?;
    let (kb, m7) = b.handle_m6(&m6)?;
    let ka = a.handle_m7(&m7)?;
    Ok((*ka.as_bytes(), *kb.as_bytes()))
}

#[test]
fn honest_run_nist() {
    let w = world();
    let (ka, kb) = run::<Nist>(&w).unwrap();
    assert_eq!(ka, kb);
}

#[cfg(feature = "gost")]
#[test]
fn honest_run_gost() {
    let w = world();
    let (ka, kb) = run::<mti_d2::suite::Gost>(&w).unwrap();
    assert_eq!(ka, kb);
}

#[test]
fn fresh_keys_every_session() {
    let w = world();
    let (k1, _) = run::<Nist>(&w).unwrap();
    let (k2, _) = run::<Nist>(&w).unwrap();
    assert_ne!(k1, k2);
}

#[test]
fn shared_point_matches_algebra() {
    // [ξ_A + d_A](Q_B + E_B) == [ξ_B + d_B](Q_A + E_A)
    let (da, db) = (KeyPair::generate(&mut OsRng), KeyPair::generate(&mut OsRng));
    let (xa, xb) = (KeyPair::generate(&mut OsRng), KeyPair::generate(&mut OsRng));
    let lhs = (db.public() + xb.public()) * (xa.secret() + da.secret());
    let rhs = (da.public() + xa.public()) * (xb.secret() + db.secret());
    assert_eq!(group::encode(&lhs), group::encode(&rhs));
}

#[test]
fn messages_round_trip_through_bytes() {
    let w = world();
    let (a, m1) =
        Initiator::<Nist, _>::start(&w.alice, &w.directory, b"bob@example.org", &mut OsRng);
    let m1 = M1::from_bytes(&m1.to_bytes()).unwrap();
    let (b, m4) = Responder::handle_m1::<Nist, _>(&w.bob, &w.directory, &m1, &mut OsRng).unwrap();
    let m4 = M4::from_bytes(&m4.to_bytes()).unwrap();
    let (a, m6) = a.handle_m4(&m4, &mut OsRng).unwrap();
    let m6 = M6::from_bytes(&m6.to_bytes()).unwrap();
    let (kb, m7) = b.handle_m6(&m6).unwrap();
    let ka = a
        .handle_m7(&M7::from_bytes(&m7.to_bytes()).unwrap())
        .unwrap();
    assert_eq!(ka.as_bytes(), kb.as_bytes());
    assert_eq!(M1::from_bytes(&[0u8; 3]).unwrap_err(), Error::Malformed);
}

#[test]
fn tampered_r_b_is_rejected_by_a() {
    let w = world();
    let (a, m1) =
        Initiator::<Nist, _>::start(&w.alice, &w.directory, b"bob@example.org", &mut OsRng);
    let (b, mut m4) =
        Responder::handle_m1::<Nist, _>(&w.bob, &w.directory, &m1, &mut OsRng).unwrap();
    m4.r_b[0] ^= 1;
    let (_a, m6) = a.handle_m4(&m4, &mut OsRng).unwrap();
    assert_eq!(b.handle_m6(&m6).unwrap_err(), Error::BadTag);
}

#[test]
fn tampered_t_a_is_rejected_by_b() {
    let w = world();
    let (a, m1) =
        Initiator::<Nist, _>::start(&w.alice, &w.directory, b"bob@example.org", &mut OsRng);
    let (b, m4) = Responder::handle_m1::<Nist, _>(&w.bob, &w.directory, &m1, &mut OsRng).unwrap();
    let (_a, mut m6) = a.handle_m4(&m4, &mut OsRng).unwrap();
    m6.t_a[15] ^= 0x80;
    assert_eq!(b.handle_m6(&m6).unwrap_err(), Error::BadTag);
}

#[test]
fn tampered_t_b_is_rejected_by_a() {
    let w = world();
    let (a, m1) =
        Initiator::<Nist, _>::start(&w.alice, &w.directory, b"bob@example.org", &mut OsRng);
    let (b, m4) = Responder::handle_m1::<Nist, _>(&w.bob, &w.directory, &m1, &mut OsRng).unwrap();
    let (a, m6) = a.handle_m4(&m4, &mut OsRng).unwrap();
    let (_kb, mut m7) = b.handle_m6(&m6).unwrap();
    m7.t_b[0] ^= 1;
    assert_eq!(a.handle_m7(&m7).unwrap_err(), Error::BadTag);
}

#[test]
fn replaced_ephemeral_breaks_confirmation() {
    // A man in the middle swaps E_A for its own point. B derives a key that
    // A cannot match, so A's confirmation tag fails at B.
    let w = world();
    let (a, mut m1) =
        Initiator::<Nist, _>::start(&w.alice, &w.directory, b"bob@example.org", &mut OsRng);
    m1.e_a = group::encode(&KeyPair::generate(&mut OsRng).public());
    let (b, m4) = Responder::handle_m1::<Nist, _>(&w.bob, &w.directory, &m1, &mut OsRng).unwrap();
    let (_a, m6) = a.handle_m4(&m4, &mut OsRng).unwrap();
    assert_eq!(b.handle_m6(&m6).unwrap_err(), Error::BadTag);
}

#[test]
fn unknown_serial_and_wrong_identity_are_rejected() {
    let w = world();
    let (_a, mut m1) =
        Initiator::<Nist, _>::start(&w.alice, &w.directory, b"bob@example.org", &mut OsRng);
    m1.serial_a = [0xEE; SERIAL_LEN];
    assert_eq!(
        Responder::handle_m1::<Nist, _>(&w.bob, &w.directory, &m1, &mut OsRng).err(),
        Some(Error::UnknownCertificate)
    );

    // A expects Carol but the responder is Bob.
    let (a, m1) =
        Initiator::<Nist, _>::start(&w.alice, &w.directory, b"carol@example.org", &mut OsRng);
    let (_b, m4) = Responder::handle_m1::<Nist, _>(&w.bob, &w.directory, &m1, &mut OsRng).unwrap();
    assert_eq!(
        a.handle_m4(&m4, &mut OsRng).err(),
        Some(Error::IdentityMismatch)
    );
}

#[test]
fn degenerate_points_are_rejected() {
    let w = world();
    let (_a, mut m1) =
        Initiator::<Nist, _>::start(&w.alice, &w.directory, b"bob@example.org", &mut OsRng);

    // E_A = -Q_A would make C_A = Q_A + E_A the point at infinity.
    m1.e_a = group::encode(&(-w.alice.cert.public));
    assert_eq!(
        Responder::handle_m1::<Nist, _>(&w.bob, &w.directory, &m1, &mut OsRng).err(),
        Some(Error::DegeneratePoint)
    );

    // E_A = P - Q_A would make C_A = P.
    m1.e_a = group::encode(&(group::generator() - w.alice.cert.public));
    assert_eq!(
        Responder::handle_m1::<Nist, _>(&w.bob, &w.directory, &m1, &mut OsRng).err(),
        Some(Error::DegeneratePoint)
    );

    // A point off the curve.
    let mut bad = group::encode(&group::generator());
    bad[63] ^= 1;
    m1.e_a = bad;
    assert_eq!(
        Responder::handle_m1::<Nist, _>(&w.bob, &w.directory, &m1, &mut OsRng).err(),
        Some(Error::InvalidPoint)
    );
}
