//! Round-trip tests for the classical providers.

use keystone_core::Algorithm;

#[cfg(feature = "classic-ed25519")]
#[test]
fn ed25519_round_trip() {
    use keystone_core::providers::SoftwareSigner;
    use keystone_core::signer::{Signer, Verifier};

    let s = SoftwareSigner;
    let kp = s.generate(Algorithm::Ed25519).unwrap();
    assert_eq!(kp.public.bytes.len(), 32);
    assert_eq!(kp.secret.bytes.len(), 32);

    let msg = b"hello";
    let sig = s.sign(&kp.secret, msg).unwrap();
    assert_eq!(sig.bytes.len(), 64);
    s.verify(&kp.public, msg, &sig).unwrap();

    // Tamper bit flip → reject.
    let mut bad = sig.clone();
    bad.bytes[0] ^= 1;
    assert!(s.verify(&kp.public, msg, &bad).is_err());
}

#[cfg(feature = "classic-secp256k1")]
#[test]
fn secp256k1_round_trip() {
    use keystone_core::providers::SoftwareSigner;
    use keystone_core::signer::{Signer, Verifier};

    let s = SoftwareSigner;
    let kp = s.generate(Algorithm::EcdsaSecp256k1).unwrap();
    assert_eq!(kp.public.bytes.len(), 33); // compressed SEC1
    assert_eq!(kp.secret.bytes.len(), 32);

    let msg = b"ethereum compatible payload";
    let sig = s.sign(&kp.secret, msg).unwrap();
    assert_eq!(sig.bytes.len(), 64); // compact r||s
    s.verify(&kp.public, msg, &sig).unwrap();

    // Different message → reject.
    assert!(s.verify(&kp.public, b"other payload", &sig).is_err());
}

#[cfg(feature = "classic-x25519")]
#[test]
fn x25519_agreement() {
    use keystone_core::kem::Ecdh;
    use keystone_core::providers::software::SoftwareX25519;

    let ecdh = SoftwareX25519;
    let alice = ecdh.generate(Algorithm::X25519).unwrap();
    let bob = ecdh.generate(Algorithm::X25519).unwrap();

    let alice_view = ecdh.agree(&alice.secret, &bob.public).unwrap();
    let bob_view = ecdh.agree(&bob.secret, &alice.public).unwrap();

    assert_eq!(alice_view.bytes, bob_view.bytes);
    assert_eq!(alice_view.bytes.len(), 32);
}
