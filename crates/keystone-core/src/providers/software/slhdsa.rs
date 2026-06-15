//! Software SLH-DSA (FIPS 205) via the RustCrypto `slh-dsa` crate.
//!
//! Stateless hash-based PQ signatures — the conservative alternative
//! to ML-DSA if you don't trust lattices. Signatures are bigger and
//! slower but rely only on hash function security.

use slh_dsa::signature::{Keypair as _, RandomizedSigner as _, SignatureEncoding as _, Verifier as _};
use slh_dsa::{
    Sha2_128f, Sha2_128s, Sha2_192s, Sha2_256s, Signature as SlhSig,
    SigningKey as SlhSk, VerifyingKey as SlhVk,
};

use crate::algorithm::Algorithm;
use crate::error::{CryptoError, Result};
use crate::key::{KeyPair, PublicKey, SecretKey, Signature};
use crate::rng::OsRng;

/// Per-parameter-set keygen/sign/verify trio. SLH-DSA's keys and
/// signatures are typed by ParameterSet, so we generate one
/// non-generic helper per algorithm — same shape as ML-KEM.
macro_rules! impl_slhdsa {
    ($alg:expr, $param:ty, $gen:ident, $sign:ident, $verify:ident) => {
        fn $gen() -> Result<KeyPair> {
            let mut rng = OsRng;
            let sk = SlhSk::<$param>::new(&mut rng);
            let vk = sk.verifying_key();
            Ok(KeyPair {
                public: PublicKey {
                    algorithm: $alg,
                    bytes: vk.to_bytes().to_vec(),
                },
                secret: SecretKey {
                    algorithm: $alg,
                    bytes: sk.to_bytes().to_vec(),
                },
            })
        }

        fn $sign(secret: &SecretKey, message: &[u8]) -> Result<Signature> {
            let sk = SlhSk::<$param>::try_from(secret.bytes.as_slice())
                .map_err(|_| CryptoError::InvalidKey)?;
            let mut rng = OsRng;
            let sig = sk.sign_with_rng(&mut rng, message);
            Ok(Signature {
                algorithm: secret.algorithm,
                bytes: sig.to_bytes().to_vec(),
            })
        }

        fn $verify(public: &PublicKey, message: &[u8], signature: &Signature) -> Result<()> {
            let vk = SlhVk::<$param>::try_from(public.bytes.as_slice())
                .map_err(|_| CryptoError::InvalidKey)?;
            let sig = SlhSig::<$param>::try_from(signature.bytes.as_slice())
                .map_err(|_| CryptoError::InvalidSignature)?;
            vk.verify(message, &sig)
                .map_err(|_| CryptoError::InvalidSignature)
        }
    };
}

impl_slhdsa!(Algorithm::SlhDsaSha2_128s, Sha2_128s, gen_128s, sign_128s, verify_128s);
impl_slhdsa!(Algorithm::SlhDsaSha2_128f, Sha2_128f, gen_128f, sign_128f, verify_128f);
impl_slhdsa!(Algorithm::SlhDsaSha2_192s, Sha2_192s, gen_192s, sign_192s, verify_192s);
impl_slhdsa!(Algorithm::SlhDsaSha2_256s, Sha2_256s, gen_256s, sign_256s, verify_256s);

pub fn generate(algorithm: Algorithm) -> Result<KeyPair> {
    match algorithm {
        Algorithm::SlhDsaSha2_128s => gen_128s(),
        Algorithm::SlhDsaSha2_128f => gen_128f(),
        Algorithm::SlhDsaSha2_192s => gen_192s(),
        Algorithm::SlhDsaSha2_256s => gen_256s(),
        _ => Err(CryptoError::AlgorithmNotSupported),
    }
}

pub fn sign(secret: &SecretKey, message: &[u8]) -> Result<Signature> {
    match secret.algorithm {
        Algorithm::SlhDsaSha2_128s => sign_128s(secret, message),
        Algorithm::SlhDsaSha2_128f => sign_128f(secret, message),
        Algorithm::SlhDsaSha2_192s => sign_192s(secret, message),
        Algorithm::SlhDsaSha2_256s => sign_256s(secret, message),
        _ => Err(CryptoError::AlgorithmNotSupported),
    }
}

pub fn verify(public: &PublicKey, message: &[u8], signature: &Signature) -> Result<()> {
    match public.algorithm {
        Algorithm::SlhDsaSha2_128s => verify_128s(public, message, signature),
        Algorithm::SlhDsaSha2_128f => verify_128f(public, message, signature),
        Algorithm::SlhDsaSha2_192s => verify_192s(public, message, signature),
        Algorithm::SlhDsaSha2_256s => verify_256s(public, message, signature),
        _ => Err(CryptoError::AlgorithmNotSupported),
    }
}
