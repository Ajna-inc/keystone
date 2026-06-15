//! Software provider — all algorithms backed by RustCrypto crates,
//! running in-process. This is the default provider.
//!
//! Each `Algorithm` variant routes to a module under this directory.

use crate::algorithm::Algorithm;
use crate::error::{CryptoError, Result};
#[cfg(any(feature = "classic-p256", feature = "classic-p384", feature = "classic-x25519"))]
use crate::kem::Ecdh;
#[cfg(feature = "pq-mlkem")]
use crate::kem::{Encapsulated, EncapsulationKey, Kem};
#[cfg(any(
    feature = "pq-mlkem",
    feature = "classic-p256",
    feature = "classic-p384",
    feature = "classic-x25519"
))]
use crate::kem::SharedSecret;
use crate::key::{KeyPair, PublicKey, SecretKey, Signature};
use crate::signer::{Signer, Verifier};

#[cfg(feature = "pq-mldsa")]
mod mldsa;
#[cfg(feature = "pq-mlkem")]
mod mlkem;
#[cfg(feature = "pq-slhdsa")]
mod slhdsa;
#[cfg(feature = "classic-ed25519")]
mod ed25519;
#[cfg(feature = "classic-secp256k1")]
mod secp256k1;
#[cfg(feature = "classic-p256")]
mod p256_impl;
#[cfg(feature = "classic-p384")]
mod p384_impl;
#[cfg(feature = "classic-rsa")]
mod rsa;
#[cfg(feature = "classic-x25519")]
mod x25519;

/// Software signer. Dispatches `generate` / `sign` based on the
/// algorithm carried in the secret key.
#[derive(Debug, Default, Clone, Copy)]
pub struct SoftwareSigner;

impl Signer for SoftwareSigner {
    fn generate(&self, algorithm: Algorithm) -> Result<KeyPair> {
        match algorithm {
            #[cfg(feature = "pq-mldsa")]
            Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
                mldsa::generate(algorithm)
            }
            #[cfg(feature = "pq-slhdsa")]
            Algorithm::SlhDsaSha2_128s
            | Algorithm::SlhDsaSha2_128f
            | Algorithm::SlhDsaSha2_192s
            | Algorithm::SlhDsaSha2_256s => slhdsa::generate(algorithm),
            #[cfg(feature = "classic-ed25519")]
            Algorithm::Ed25519 => ed25519::generate(),
            #[cfg(feature = "classic-secp256k1")]
            Algorithm::EcdsaSecp256k1 => secp256k1::generate(),
            #[cfg(feature = "classic-p256")]
            Algorithm::EcdsaP256 => p256_impl::generate(),
            #[cfg(feature = "classic-p384")]
            Algorithm::EcdsaP384 => p384_impl::generate(),
            #[cfg(feature = "classic-rsa")]
            Algorithm::Rsa2048 | Algorithm::Rsa3072 | Algorithm::Rsa4096 => {
                rsa::generate(algorithm)
            }
            a if a.is_signature() => Err(CryptoError::AlgorithmDisabled),
            _ => Err(CryptoError::AlgorithmNotSupported),
        }
    }

    fn sign(&self, secret: &SecretKey, message: &[u8]) -> Result<Signature> {
        match secret.algorithm {
            #[cfg(feature = "pq-mldsa")]
            Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
                mldsa::sign(secret, message)
            }
            #[cfg(feature = "pq-slhdsa")]
            Algorithm::SlhDsaSha2_128s
            | Algorithm::SlhDsaSha2_128f
            | Algorithm::SlhDsaSha2_192s
            | Algorithm::SlhDsaSha2_256s => slhdsa::sign(secret, message),
            #[cfg(feature = "classic-ed25519")]
            Algorithm::Ed25519 => ed25519::sign(secret, message),
            #[cfg(feature = "classic-secp256k1")]
            Algorithm::EcdsaSecp256k1 => secp256k1::sign(secret, message),
            #[cfg(feature = "classic-p256")]
            Algorithm::EcdsaP256 => p256_impl::sign(secret, message),
            #[cfg(feature = "classic-p384")]
            Algorithm::EcdsaP384 => p384_impl::sign(secret, message),
            #[cfg(feature = "classic-rsa")]
            Algorithm::Rsa2048 | Algorithm::Rsa3072 | Algorithm::Rsa4096 => {
                rsa::sign(secret, message)
            }
            a if a.is_signature() => Err(CryptoError::AlgorithmDisabled),
            _ => Err(CryptoError::AlgorithmNotSupported),
        }
    }
}

impl Verifier for SoftwareSigner {
    fn verify(
        &self,
        public: &PublicKey,
        message: &[u8],
        signature: &Signature,
    ) -> Result<()> {
        if public.algorithm != signature.algorithm {
            return Err(CryptoError::InvalidSignature);
        }
        match public.algorithm {
            #[cfg(feature = "pq-mldsa")]
            Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
                mldsa::verify(public, message, signature)
            }
            #[cfg(feature = "pq-slhdsa")]
            Algorithm::SlhDsaSha2_128s
            | Algorithm::SlhDsaSha2_128f
            | Algorithm::SlhDsaSha2_192s
            | Algorithm::SlhDsaSha2_256s => slhdsa::verify(public, message, signature),
            #[cfg(feature = "classic-ed25519")]
            Algorithm::Ed25519 => ed25519::verify(public, message, signature),
            #[cfg(feature = "classic-secp256k1")]
            Algorithm::EcdsaSecp256k1 => secp256k1::verify(public, message, signature),
            #[cfg(feature = "classic-p256")]
            Algorithm::EcdsaP256 => p256_impl::verify(public, message, signature),
            #[cfg(feature = "classic-p384")]
            Algorithm::EcdsaP384 => p384_impl::verify(public, message, signature),
            #[cfg(feature = "classic-rsa")]
            Algorithm::Rsa2048 | Algorithm::Rsa3072 | Algorithm::Rsa4096 => {
                rsa::verify(public, message, signature)
            }
            a if a.is_signature() => Err(CryptoError::AlgorithmDisabled),
            _ => Err(CryptoError::AlgorithmNotSupported),
        }
    }
}

/// Software KEM provider — ML-KEM dispatcher.
#[cfg(feature = "pq-mlkem")]
#[derive(Debug, Default, Clone, Copy)]
pub struct SoftwareKem;

#[cfg(feature = "pq-mlkem")]
impl Kem for SoftwareKem {
    fn generate(&self, algorithm: Algorithm) -> Result<KeyPair> {
        match algorithm {
            Algorithm::MlKem512 | Algorithm::MlKem768 | Algorithm::MlKem1024 => {
                mlkem::generate(algorithm)
            }
            _ => Err(CryptoError::AlgorithmNotSupported),
        }
    }

    fn encapsulate(&self, peer_public: &EncapsulationKey) -> Result<Encapsulated> {
        match peer_public.algorithm {
            Algorithm::MlKem512 | Algorithm::MlKem768 | Algorithm::MlKem1024 => {
                mlkem::encapsulate(peer_public)
            }
            _ => Err(CryptoError::AlgorithmNotSupported),
        }
    }

    fn decapsulate(
        &self,
        secret: &crate::kem::DecapsulationKey,
        ciphertext: &[u8],
    ) -> Result<SharedSecret> {
        match secret.algorithm {
            Algorithm::MlKem512 | Algorithm::MlKem768 | Algorithm::MlKem1024 => {
                mlkem::decapsulate(secret, ciphertext)
            }
            _ => Err(CryptoError::AlgorithmNotSupported),
        }
    }
}

/// Unified ECDH dispatcher — X25519, P-256, P-384.
#[cfg(any(feature = "classic-p256", feature = "classic-p384", feature = "classic-x25519"))]
#[derive(Debug, Default, Clone, Copy)]
pub struct SoftwareEcdh;

#[cfg(any(feature = "classic-p256", feature = "classic-p384", feature = "classic-x25519"))]
impl Ecdh for SoftwareEcdh {
    fn generate(&self, algorithm: Algorithm) -> Result<KeyPair> {
        match algorithm {
            #[cfg(feature = "classic-x25519")]
            Algorithm::X25519 => x25519::SoftwareX25519.generate(algorithm),
            #[cfg(feature = "classic-p256")]
            Algorithm::EcdhP256 => p256_impl::ecdh_generate(),
            #[cfg(feature = "classic-p384")]
            Algorithm::EcdhP384 => p384_impl::ecdh_generate(),
            _ => Err(CryptoError::AlgorithmNotSupported),
        }
    }

    fn agree(&self, secret: &SecretKey, peer_public: &PublicKey) -> Result<SharedSecret> {
        match secret.algorithm {
            #[cfg(feature = "classic-x25519")]
            Algorithm::X25519 => x25519::SoftwareX25519.agree(secret, peer_public),
            #[cfg(feature = "classic-p256")]
            Algorithm::EcdhP256 => p256_impl::ecdh_agree(secret, peer_public),
            #[cfg(feature = "classic-p384")]
            Algorithm::EcdhP384 => p384_impl::ecdh_agree(secret, peer_public),
            _ => Err(CryptoError::AlgorithmNotSupported),
        }
    }
}

#[cfg(feature = "classic-x25519")]
pub use x25519::SoftwareX25519;
