//! ML-KEM round-trip tests via the SoftwareKem.

#[cfg(feature = "pq-mlkem")]
mod mlkem {
    use keystone_core::kem::Kem;
    use keystone_core::providers::SoftwareKem;
    use keystone_core::Algorithm;

    fn round_trip(alg: Algorithm, ek_len: usize, ct_len: usize) {
        let kem = SoftwareKem;
        let kp = kem.generate(alg).expect("generate");
        assert_eq!(kp.public.algorithm, alg);
        assert_eq!(kp.secret.algorithm, alg);
        assert_eq!(kp.public.bytes.len(), ek_len);
        assert_eq!(kp.secret.bytes.len(), 64); // seed (d || z)

        let encap = kem.encapsulate(&kp.public).expect("encapsulate");
        assert_eq!(encap.algorithm, alg);
        assert_eq!(encap.ciphertext.len(), ct_len);
        assert_eq!(encap.shared_secret.bytes.len(), 32);

        let recovered = kem
            .decapsulate(&kp.secret, &encap.ciphertext)
            .expect("decapsulate");
        assert_eq!(recovered.bytes, encap.shared_secret.bytes);

        // ML-KEM is implicit-rejection: a tampered ciphertext gives a
        // pseudorandom but DIFFERENT shared secret, not an error.
        let mut bad_ct = encap.ciphertext.clone();
        bad_ct[0] ^= 1;
        let recovered_bad = kem
            .decapsulate(&kp.secret, &bad_ct)
            .expect("decapsulate (implicit rejection)");
        assert_ne!(recovered_bad.bytes, encap.shared_secret.bytes);
    }

    #[test]
    fn ml_kem_512_round_trip() {
        round_trip(Algorithm::MlKem512, 800, 768);
    }

    #[test]
    fn ml_kem_768_round_trip() {
        round_trip(Algorithm::MlKem768, 1184, 1088);
    }

    #[test]
    fn ml_kem_1024_round_trip() {
        round_trip(Algorithm::MlKem1024, 1568, 1568);
    }
}
