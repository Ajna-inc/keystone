//! Tests for AEAD, KDF, MAC, hash primitives.

#[cfg(any(feature = "aead-aes-gcm", feature = "aead-chacha20"))]
mod aead {
    use keystone_core::aead;
    use keystone_core::Algorithm;

    fn round_trip(alg: Algorithm) {
        let key = [0x42u8; 32];
        let nonce = [0x07u8; 12];
        let aad = b"binding-context";
        let pt = b"hello AEAD round-trip";

        let ct = aead::seal(alg, &key, &nonce, aad, pt).expect("seal");
        assert_eq!(ct.len(), pt.len() + 16); // tag appended

        let recovered = aead::open(alg, &key, &nonce, aad, &ct).expect("open");
        assert_eq!(recovered, pt);

        // Wrong AAD → fail.
        assert!(aead::open(alg, &key, &nonce, b"wrong-aad", &ct).is_err());

        // Tamper byte → fail.
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(aead::open(alg, &key, &nonce, aad, &bad).is_err());
    }

    #[cfg(feature = "aead-aes-gcm")]
    #[test]
    fn aes256gcm_round_trip() {
        round_trip(Algorithm::Aes256Gcm);
    }

    #[cfg(feature = "aead-chacha20")]
    #[test]
    fn chacha20poly1305_round_trip() {
        round_trip(Algorithm::ChaCha20Poly1305);
    }
}

#[cfg(feature = "hash-sha2")]
mod hash {
    use keystone_core::hash::{sha256, sha256_chunks, sha512};

    /// RFC 6234 §8.5 / FIPS-180-4 vector — "abc"
    #[test]
    fn sha256_known_vector() {
        let h = sha256(b"abc");
        assert_eq!(
            hex::encode(h),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha256_chunks_matches_concat() {
        let direct = sha256(b"hello world");
        let chunks = sha256_chunks(&[b"hello ", b"world"]);
        assert_eq!(direct, chunks);
    }

    #[test]
    fn sha512_known_vector() {
        let h = sha512(b"abc");
        // FIPS-180-4 §D.1
        let expected = "ddaf35a193617aba\
                        cc417349ae204131\
                        12e6fa4e89a97ea2\
                        0a9eeee64b55d39a\
                        2192992a274fc1a8\
                        36ba3c23a3feebbd\
                        454d4423643ce80e\
                        2a9ac94fa54ca49f";
        assert_eq!(hex::encode(h), expected);
    }
}

#[cfg(feature = "hash-sha3")]
mod hash3 {
    use keystone_core::hash::{sha3_256, sha3_512};

    /// NIST CAVS — empty-string SHA3-256.
    #[test]
    fn sha3_256_empty() {
        let h = sha3_256(b"");
        assert_eq!(
            hex::encode(h),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
    }

    #[test]
    fn sha3_512_empty() {
        let h = sha3_512(b"");
        let expected = "a69f73cca23a9ac5c8b567dc185a756e\
                        97c982164fe25859e0d1dcc1475c80a6\
                        15b2123af1f5f94c11e3e9402c3ac558\
                        f500199d95b6d3e301758586281dcd26";
        assert_eq!(hex::encode(h), expected);
    }
}

#[cfg(feature = "mac-hmac")]
mod mac {
    use keystone_core::mac::hmac_sha256;

    /// RFC 4231 §4.2 — HMAC-SHA-256 test case 1.
    #[test]
    fn hmac_sha256_rfc4231_case1() {
        let key = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
        let data = b"Hi There";
        let mac = hmac_sha256(&key, data).unwrap();
        assert_eq!(
            hex::encode(mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }
}

#[cfg(feature = "kdf-hkdf")]
mod kdf {
    use keystone_core::kdf::{hkdf_expand_sha256, hkdf_extract_sha256, hkdf_sha256};

    /// RFC 5869 §A.1 test vector for HKDF-SHA-256.
    #[test]
    fn hkdf_sha256_rfc5869_case1() {
        let ikm = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let okm = hkdf_sha256(&salt, &ikm, &info, 42).unwrap();
        assert_eq!(
            hex::encode(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn extract_then_expand_matches_one_shot() {
        let salt = b"salt";
        let ikm = b"input keying material";
        let info = b"context";
        let one_shot = hkdf_sha256(salt, ikm, info, 32).unwrap();
        let prk = hkdf_extract_sha256(salt, ikm);
        let split = hkdf_expand_sha256(&prk, info, 32).unwrap();
        assert_eq!(one_shot, split);
    }
}
