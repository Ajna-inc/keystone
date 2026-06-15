//! Software ML-KEM-512/768/1024 via the RustCrypto `ml-kem` crate.
//!
//! Wire format:
//!   - secret key bytes = 64-byte FIPS-203 seed (d ‖ z).
//!     We store the compact seed; the decap key is reconstituted on
//!     each call. Keeps wallet storage small (64 B vs ~2-3 kB).
//!   - public key bytes = `EncapsulationKey::to_bytes()`.
//!     Sizes: 800 / 1184 / 1568 B for 512/768/1024.
//!   - ciphertext bytes = `Ciphertext::to_vec()`.
//!     Sizes: 768 / 1088 / 1568 B.
//!   - shared secret = 32 bytes (uniform across all parameter sets).
//!
//! `ml-kem` keeps its `KemParams` bound private, so we can't write
//! one generic over P. Each parameter set gets its own dispatch.

use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport, TryKeyInit};
use ml_kem::{
    DecapsulationKey512, DecapsulationKey768, DecapsulationKey1024,
    EncapsulationKey512, EncapsulationKey768, EncapsulationKey1024, Seed,
};

use crate::algorithm::Algorithm;
use crate::error::{CryptoError, Result};
use crate::kem::{Encapsulated, EncapsulationKey, SharedSecret};
use crate::key::{KeyPair, PublicKey, SecretKey};
use crate::rng::OsRng;

/// Length of an ML-KEM seed in bytes (d ‖ z, FIPS-203 §6.1).
const SEED_LEN: usize = 64;

/// Generate a per-parameter-set helper trio: keygen / encap / decap.
///
/// The repetition is unavoidable because `ml-kem` keeps its
/// `KemParams` trait crate-private, so a generic `fn<P: KemParams>`
/// would fail to compile from outside the crate.
macro_rules! impl_mlkem {
    ($algo:expr, $dk_ty:ty, $ek_ty:ty, $gen_fn:ident, $encap_fn:ident, $decap_fn:ident) => {
        fn $gen_fn() -> Result<KeyPair> {
            let mut seed_bytes = [0u8; SEED_LEN];
            getrandom::fill(&mut seed_bytes).map_err(|_| CryptoError::RngFailure)?;
            let seed: Seed = Array::from(seed_bytes);
            let dk: $dk_ty = <$dk_ty>::from_seed(seed);
            let ek: $ek_ty = dk.encapsulation_key().clone();
            Ok(KeyPair {
                public: PublicKey {
                    algorithm: $algo,
                    bytes: ek.to_bytes().as_slice().to_vec(),
                },
                secret: SecretKey {
                    algorithm: $algo,
                    bytes: seed_bytes.to_vec(),
                },
            })
        }

        fn $encap_fn(peer_public: &EncapsulationKey) -> Result<Encapsulated> {
            let ek = <$ek_ty>::new_from_slice(&peer_public.bytes)
                .map_err(|_| CryptoError::InvalidKey)?;
            let mut rng = OsRng;
            // ML-KEM encapsulate_with_rng is infallible — returns (Ct, K) directly.
            let (ct, k) = ek.encapsulate_with_rng(&mut rng);
            Ok(Encapsulated {
                algorithm: peer_public.algorithm,
                ciphertext: ct.as_slice().to_vec(),
                shared_secret: SharedSecret {
                    bytes: k.as_slice().to_vec(),
                },
            })
        }

        fn $decap_fn(secret: &SecretKey, ciphertext: &[u8]) -> Result<SharedSecret> {
            if secret.bytes.len() != SEED_LEN {
                return Err(CryptoError::InvalidKey);
            }
            let mut seed_bytes = [0u8; SEED_LEN];
            seed_bytes.copy_from_slice(&secret.bytes);
            let seed: Seed = Array::from(seed_bytes);
            let dk: $dk_ty = <$dk_ty>::from_seed(seed);
            // decapsulate_slice handles the byte-length check; the
            // KEM itself is implicit-rejection so the secret it
            // returns is always 32 bytes even on a forged ciphertext
            // (the bytes are pseudorandom in that case, per FIPS-203).
            let k = dk
                .decapsulate_slice(ciphertext)
                .map_err(|_| CryptoError::InvalidCiphertext)?;
            Ok(SharedSecret { bytes: k.as_slice().to_vec() })
        }
    };
}

impl_mlkem!(Algorithm::MlKem512, DecapsulationKey512, EncapsulationKey512, generate_512, encap_512, decap_512);
impl_mlkem!(Algorithm::MlKem768, DecapsulationKey768, EncapsulationKey768, generate_768, encap_768, decap_768);
impl_mlkem!(Algorithm::MlKem1024, DecapsulationKey1024, EncapsulationKey1024, generate_1024, encap_1024, decap_1024);

pub fn generate(algorithm: Algorithm) -> Result<KeyPair> {
    match algorithm {
        Algorithm::MlKem512 => generate_512(),
        Algorithm::MlKem768 => generate_768(),
        Algorithm::MlKem1024 => generate_1024(),
        _ => Err(CryptoError::AlgorithmNotSupported),
    }
}

pub fn encapsulate(peer_public: &EncapsulationKey) -> Result<Encapsulated> {
    match peer_public.algorithm {
        Algorithm::MlKem512 => encap_512(peer_public),
        Algorithm::MlKem768 => encap_768(peer_public),
        Algorithm::MlKem1024 => encap_1024(peer_public),
        _ => Err(CryptoError::AlgorithmNotSupported),
    }
}

pub fn decapsulate(secret: &SecretKey, ciphertext: &[u8]) -> Result<SharedSecret> {
    match secret.algorithm {
        Algorithm::MlKem512 => decap_512(secret, ciphertext),
        Algorithm::MlKem768 => decap_768(secret, ciphertext),
        Algorithm::MlKem1024 => decap_1024(secret, ciphertext),
        _ => Err(CryptoError::AlgorithmNotSupported),
    }
}
