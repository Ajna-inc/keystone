//! Round-trip tests for the newly added algorithms.

use keystone_core::providers::SoftwareSigner;
use keystone_core::signer::{Signer, Verifier};
use keystone_core::Algorithm;

fn sig_round_trip(alg: Algorithm) {
    let s = SoftwareSigner;
    let kp = s.generate(alg).expect("generate");
    let msg = b"the quick brown fox jumps over the lazy dog";
    let sig = s.sign(&kp.secret, msg).expect("sign");
    s.verify(&kp.public, msg, &sig).expect("verify");
    let mut bad = sig.clone();
    bad.bytes[0] ^= 1;
    assert!(s.verify(&kp.public, msg, &bad).is_err());
}

// ─── ECDSA P-256 / P-384 ───

#[cfg(feature = "classic-p256")]
#[test]
fn ecdsa_p256_round_trip() {
    sig_round_trip(Algorithm::EcdsaP256);
}

#[cfg(feature = "classic-p384")]
#[test]
fn ecdsa_p384_round_trip() {
    sig_round_trip(Algorithm::EcdsaP384);
}

// ─── RSA ───

#[cfg(feature = "classic-rsa")]
#[test]
fn rsa_2048_round_trip() {
    sig_round_trip(Algorithm::Rsa2048);
}

// ─── SLH-DSA (FIPS 205) ───
// Only test 128f since 128s/192s/256s keygen is slow (multiple seconds
// in debug). 128f sits at sub-100ms.

#[cfg(feature = "pq-slhdsa")]
#[test]
fn slh_dsa_sha2_128f_round_trip() {
    sig_round_trip(Algorithm::SlhDsaSha2_128f);
}

// ─── ECDH P-256 / P-384 ───

#[cfg(all(feature = "classic-p256", feature = "classic-x25519"))]
#[test]
fn ecdh_p256_agreement() {
    use keystone_core::kem::Ecdh;
    use keystone_core::providers::software::SoftwareEcdh;
    let e = SoftwareEcdh;
    let a = e.generate(Algorithm::EcdhP256).unwrap();
    let b = e.generate(Algorithm::EcdhP256).unwrap();
    let s1 = e.agree(&a.secret, &b.public).unwrap();
    let s2 = e.agree(&b.secret, &a.public).unwrap();
    assert_eq!(s1.bytes, s2.bytes);
    assert_eq!(s1.bytes.len(), 32);
}

#[cfg(all(feature = "classic-p384", feature = "classic-x25519"))]
#[test]
fn ecdh_p384_agreement() {
    use keystone_core::kem::Ecdh;
    use keystone_core::providers::software::SoftwareEcdh;
    let e = SoftwareEcdh;
    let a = e.generate(Algorithm::EcdhP384).unwrap();
    let b = e.generate(Algorithm::EcdhP384).unwrap();
    let s1 = e.agree(&a.secret, &b.public).unwrap();
    let s2 = e.agree(&b.secret, &a.public).unwrap();
    assert_eq!(s1.bytes, s2.bytes);
    assert_eq!(s1.bytes.len(), 48);
}

// ─── HPKE ───

#[cfg(feature = "hpke-suite")]
#[test]
fn hpke_x25519_aes256gcm_round_trip() {
    use keystone_core::hpke::{generate_x25519, open_x25519_aes256gcm, seal_x25519_aes256gcm};
    let recipient = generate_x25519().unwrap();
    let info = b"my-protocol/v1/sealed-secret";
    let aad = b"audit-tag";
    let pt = b"keystone HPKE round-trip test";
    let (encapped, ct) =
        seal_x25519_aes256gcm(&recipient.public_key, info, aad, pt).unwrap();
    let recovered =
        open_x25519_aes256gcm(&recipient.secret_key, &encapped, info, aad, &ct).unwrap();
    assert_eq!(recovered, pt);
    // Wrong AAD → reject.
    assert!(open_x25519_aes256gcm(&recipient.secret_key, &encapped, info, b"wrong", &ct).is_err());
}
