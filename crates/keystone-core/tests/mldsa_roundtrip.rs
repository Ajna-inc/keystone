//! ML-DSA round-trip tests via the SoftwareSigner.

#[cfg(feature = "pq-mldsa")]
mod mldsa {
    use keystone_core::providers::SoftwareSigner;
    use keystone_core::signer::{Signer, Verifier};
    use keystone_core::Algorithm;

    fn round_trip(alg: Algorithm, pk_len: usize, sig_len: usize) {
        let signer = SoftwareSigner;
        let kp = signer.generate(alg).expect("generate");
        assert_eq!(kp.public.algorithm, alg);
        assert_eq!(kp.secret.algorithm, alg);
        assert_eq!(kp.public.bytes.len(), pk_len);
        assert_eq!(kp.secret.bytes.len(), 32); // seed

        let msg = b"hello keystone";
        let sig = signer.sign(&kp.secret, msg).expect("sign");
        assert_eq!(sig.algorithm, alg);
        assert_eq!(sig.bytes.len(), sig_len);

        signer.verify(&kp.public, msg, &sig).expect("verify");

        // Tampering breaks verification.
        let mut bad = sig.clone();
        bad.bytes[0] ^= 1;
        assert!(signer.verify(&kp.public, msg, &bad).is_err());

        // Wrong message breaks verification.
        assert!(signer
            .verify(&kp.public, b"different message", &sig)
            .is_err());
    }

    #[test]
    fn ml_dsa_44_round_trip() {
        round_trip(Algorithm::MlDsa44, 1312, 2420);
    }

    #[test]
    fn ml_dsa_65_round_trip() {
        round_trip(Algorithm::MlDsa65, 1952, 3309);
    }

    #[test]
    fn ml_dsa_87_round_trip() {
        round_trip(Algorithm::MlDsa87, 2592, 4627);
    }
}
