//! UniFFI scaffolding — same surface as WASM/NAPI/PyO3, exported to
//! Swift, Kotlin, and Python via UniFFI's codegen.
//!
//! `cargo build --release` produces a `libkeystone_uniffi.{dylib,so}`;
//! run `uniffi-bindgen generate src/keystone.udl --language {swift,kotlin,python}`
//! to emit the foreign bindings.

uniffi::include_scaffolding!("keystone");

use keystone_core::algorithm::Algorithm;
use keystone_core::kem::Kem as _;
use keystone_core::key::{PublicKey as CorePublicKey, SecretKey as CoreSecretKey, Signature as CoreSig};
use keystone_core::providers::{SoftwareKem, SoftwareSigner};
use keystone_core::signer::{Signer as _, Verifier as _};

/// UDL-side enum mapped to `keystone_core::CryptoError`.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    /// Unknown algorithm string.
    #[error("unknown algorithm")]
    UnknownAlgorithm,
    /// Algorithm disabled in this build.
    #[error("algorithm disabled")]
    AlgorithmDisabled,
    /// Algorithm not supported for this op.
    #[error("algorithm not supported")]
    AlgorithmNotSupported,
    /// Invalid key.
    #[error("invalid key")]
    InvalidKey,
    /// Invalid signature.
    #[error("invalid signature")]
    InvalidSignature,
    /// Invalid ciphertext.
    #[error("invalid ciphertext")]
    InvalidCiphertext,
    /// AEAD decryption failure.
    #[error("AEAD decryption failed")]
    DecryptionFailed,
    /// RNG failure.
    #[error("RNG failure")]
    RngFailure,
    /// Backend-specific error.
    #[error("backend error")]
    Backend,
}

impl From<keystone_core::error::CryptoError> for CryptoError {
    fn from(e: keystone_core::error::CryptoError) -> Self {
        use keystone_core::error::CryptoError as C;
        match e {
            C::UnknownAlgorithm => Self::UnknownAlgorithm,
            C::AlgorithmDisabled => Self::AlgorithmDisabled,
            C::AlgorithmNotSupported => Self::AlgorithmNotSupported,
            C::InvalidKey => Self::InvalidKey,
            C::InvalidSignature => Self::InvalidSignature,
            C::InvalidCiphertext => Self::InvalidCiphertext,
            C::DecryptionFailed => Self::DecryptionFailed,
            C::RngFailure => Self::RngFailure,
            C::Backend(_) => Self::Backend,
            _ => Self::Backend,
        }
    }
}

/// `KeyPair` shape exposed to UDL.
pub struct KeyPair {
    /// Algorithm name.
    pub algorithm: String,
    /// Public-key bytes.
    pub public_key: Vec<u8>,
    /// Secret-key bytes.
    pub secret_key: Vec<u8>,
}

/// Encapsulation output.
pub struct Encapsulated {
    /// KEM ciphertext.
    pub ciphertext: Vec<u8>,
    /// Shared secret recovered by sender.
    pub shared_secret: Vec<u8>,
}

fn parse(s: &str) -> Result<Algorithm, CryptoError> {
    s.parse::<Algorithm>().map_err(CryptoError::from)
}

/// Crate version.
pub fn version() -> String {
    keystone_core::VERSION.to_string()
}

/// Generate a signature keypair.
pub fn sign_generate(algorithm: String) -> Result<KeyPair, CryptoError> {
    let alg = parse(&algorithm)?;
    let kp = SoftwareSigner.generate(alg).map_err(CryptoError::from)?;
    Ok(KeyPair {
        algorithm: alg.as_str().to_string(),
        public_key: kp.public.bytes,
        secret_key: kp.secret.bytes.clone(),
    })
}

/// Sign a message.
pub fn sign(algorithm: String, secret_key: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    let alg = parse(&algorithm)?;
    let sk = CoreSecretKey { algorithm: alg, bytes: secret_key };
    Ok(SoftwareSigner.sign(&sk, &message).map_err(CryptoError::from)?.bytes.clone())
}

/// Verify a signature.
pub fn verify(algorithm: String, public_key: Vec<u8>, message: Vec<u8>, signature: Vec<u8>) -> Result<bool, CryptoError> {
    let alg = parse(&algorithm)?;
    let pk = CorePublicKey { algorithm: alg, bytes: public_key };
    let sig = CoreSig { algorithm: alg, bytes: signature };
    match SoftwareSigner.verify(&pk, &message, &sig) {
        Ok(()) => Ok(true),
        Err(keystone_core::error::CryptoError::InvalidSignature) => Ok(false),
        Err(other) => Err(CryptoError::from(other)),
    }
}

/// Generate a KEM keypair.
pub fn kem_generate(algorithm: String) -> Result<KeyPair, CryptoError> {
    let alg = parse(&algorithm)?;
    let kp = SoftwareKem.generate(alg).map_err(CryptoError::from)?;
    Ok(KeyPair {
        algorithm: alg.as_str().to_string(),
        public_key: kp.public.bytes,
        secret_key: kp.secret.bytes.clone(),
    })
}

/// Encapsulate to peer.
pub fn kem_encapsulate(algorithm: String, peer_public_key: Vec<u8>) -> Result<Encapsulated, CryptoError> {
    let alg = parse(&algorithm)?;
    let pk = CorePublicKey { algorithm: alg, bytes: peer_public_key };
    let e = SoftwareKem.encapsulate(&pk).map_err(CryptoError::from)?;
    Ok(Encapsulated { ciphertext: e.ciphertext, shared_secret: e.shared_secret.bytes.clone() })
}

/// Decapsulate.
pub fn kem_decapsulate(algorithm: String, secret_key: Vec<u8>, ciphertext: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    let alg = parse(&algorithm)?;
    let sk = CoreSecretKey { algorithm: alg, bytes: secret_key };
    Ok(SoftwareKem.decapsulate(&sk, &ciphertext).map_err(CryptoError::from)?.bytes.clone())
}

/// AEAD seal.
pub fn aead_seal(algorithm: String, key: Vec<u8>, nonce: Vec<u8>, aad: Vec<u8>, plaintext: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    let alg = parse(&algorithm)?;
    keystone_core::aead::seal(alg, &key, &nonce, &aad, &plaintext).map_err(CryptoError::from)
}

/// AEAD open.
pub fn aead_open(algorithm: String, key: Vec<u8>, nonce: Vec<u8>, aad: Vec<u8>, ciphertext: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    let alg = parse(&algorithm)?;
    keystone_core::aead::open(alg, &key, &nonce, &aad, &ciphertext).map_err(CryptoError::from)
}

/// SHA-256.
pub fn sha256(data: Vec<u8>) -> Vec<u8> {
    keystone_core::hash::sha256(&data).to_vec()
}

/// HMAC-SHA-256.
pub fn hmac_sha256(key: Vec<u8>, data: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    let m = keystone_core::mac::hmac_sha256(&key, &data).map_err(CryptoError::from)?;
    Ok(m.to_vec())
}

/// HKDF-SHA-256.
pub fn hkdf_sha256(salt: Vec<u8>, ikm: Vec<u8>, info: Vec<u8>, length: u32) -> Result<Vec<u8>, CryptoError> {
    keystone_core::kdf::hkdf_sha256(&salt, &ikm, &info, length as usize).map_err(CryptoError::from)
}
