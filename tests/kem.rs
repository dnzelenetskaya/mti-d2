use mti_d2::group::KeyPair;
use mti_d2::kem::{a1, a2, ecies, mti_linear};
use mti_d2::suite::Nist;
use rand_core::OsRng;

fn parties() -> (KeyPair, KeyPair) {
    (KeyPair::generate(&mut OsRng), KeyPair::generate(&mut OsRng))
}

#[test]
fn all_schemes_are_correct() {
    let (a, b) = parties();

    let (k, c) = ecies::encapsulate::<Nist>(&b.public(), &mut OsRng).unwrap();
    assert_eq!(*k, *ecies::decapsulate::<Nist>(&b, &c).unwrap());

    let (k, c) = mti_linear::encapsulate::<Nist>(&a, &b.public(), &mut OsRng).unwrap();
    assert_eq!(
        *k,
        *mti_linear::decapsulate::<Nist>(&b, &a.public(), &c).unwrap()
    );

    let (k, c) = a1::encapsulate::<Nist>(&a, &b.public(), &mut OsRng).unwrap();
    assert_eq!(*k, *a1::decapsulate::<Nist>(&b, &a.public(), &c).unwrap());

    let (k, c) = a2::encapsulate::<Nist>(&a, &b.public(), &mut OsRng).unwrap();
    assert_eq!(*k, *a2::decapsulate::<Nist>(&b, &a.public(), &c).unwrap());
}

#[cfg(feature = "gost")]
#[test]
fn hardened_schemes_with_gost_suite() {
    use mti_d2::suite::Gost;
    let (a, b) = parties();
    let (k, c) = a1::encapsulate::<Gost>(&a, &b.public(), &mut OsRng).unwrap();
    assert_eq!(*k, *a1::decapsulate::<Gost>(&b, &a.public(), &c).unwrap());
    let (k, c) = a2::encapsulate::<Gost>(&a, &b.public(), &mut OsRng).unwrap();
    assert_eq!(*k, *a2::decapsulate::<Gost>(&b, &a.public(), &c).unwrap());
}

/// The forgery succeeds against the linear MTI KEM. B accepts, as coming
/// from A, a key that the attacker knows, although the attacker used only
/// public keys.
#[test]
fn forgery_breaks_linear_mti_kem() {
    let (a, b) = parties();
    let (attacker_key, forged) =
        mti_linear::forge::<Nist>(&a.public(), &b.public(), &mut OsRng).unwrap();
    let receiver_key = mti_linear::decapsulate::<Nist>(&b, &a.public(), &forged).unwrap();
    assert_eq!(*attacker_key, *receiver_key);
}

/// The same forged encapsulation gives the attacker nothing against the
/// hardened variants, since the receiver's key differs from the attacker's guess.
#[test]
fn forgery_fails_against_a1_and_a2() {
    let (a, b) = parties();
    let (guess, forged) = mti_linear::forge::<Nist>(&a.public(), &b.public(), &mut OsRng).unwrap();
    assert_ne!(
        *guess,
        *a1::decapsulate::<Nist>(&b, &a.public(), &forged).unwrap()
    );
    assert_ne!(
        *guess,
        *a2::decapsulate::<Nist>(&b, &a.public(), &forged).unwrap()
    );
}

/// Sender authentication. B decapsulating "from C" gets a different key.
#[test]
fn hardened_schemes_bind_the_sender() {
    let (a, b) = parties();
    let c = KeyPair::generate(&mut OsRng);
    let (k, enc) = a1::encapsulate::<Nist>(&a, &b.public(), &mut OsRng).unwrap();
    assert_ne!(*k, *a1::decapsulate::<Nist>(&b, &c.public(), &enc).unwrap());
    let (k, enc) = a2::encapsulate::<Nist>(&a, &b.public(), &mut OsRng).unwrap();
    assert_ne!(*k, *a2::decapsulate::<Nist>(&b, &c.public(), &enc).unwrap());
}
