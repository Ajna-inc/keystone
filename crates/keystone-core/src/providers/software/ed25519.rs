//! Software Ed25519 via the `ed25519-dalek` crate (RFC 8032).
//!
//! Wire format (matches RFC 8032 §5.1.5 / §5.1.6):
//!   - secret key bytes = 32-byte seed.
//!   - public key bytes = 32-byte compressed Edwards point.
//!   - signature bytes  = 64-byte (R, s) pair.

use ed25519_dalek::{
    Signature as Ed25519Sig, Signer as DalekSigner, SigningKey as DalekSk,
    VerifyingKey as DalekVk, SECRET_KEY_LENGTH, SIGNATURE_LENGTH,
    Verifier as DalekVerifier,
};

use crate::algorithm::Algorithm;
use crate::error::{CryptoError, Result};
use crate::key::{KeyPair, PublicKey, SecretKey, Signature};

pub fn generate() -> Result<KeyPair> {
    let mut seed = [0u8; SECRET_KEY_LENGTH];
    getrandom::fill(&mut seed).map_err(|_| CryptoError::RngFailure)?;
    let sk = DalekSk::from_bytes(&seed);
    let vk = sk.verifying_key();
    Ok(KeyPair {
        public: PublicKey {
            algorithm: Algorithm::Ed25519,
            bytes: vk.to_bytes().to_vec(),
        },
        secret: SecretKey {
            algorithm: Algorithm::Ed25519,
            bytes: seed.to_vec(),
        },
    })
}

pub fn sign(secret: &SecretKey, message: &[u8]) -> Result<Signature> {
    if secret.bytes.len() != SECRET_KEY_LENGTH {
        return Err(CryptoError::InvalidKey);
    }
    let mut seed = [0u8; SECRET_KEY_LENGTH];
    seed.copy_from_slice(&secret.bytes);
    let sk = DalekSk::from_bytes(&seed);
    let sig = sk.sign(message);
    Ok(Signature {
        algorithm: Algorithm::Ed25519,
        bytes: sig.to_bytes().to_vec(),
    })
}

pub fn verify(
    public: &PublicKey,
    message: &[u8],
    signature: &Signature,
) -> Result<()> {
    if public.bytes.len() != 32 {
        return Err(CryptoError::InvalidKey);
    }
    if signature.bytes.len() != SIGNATURE_LENGTH {
        return Err(CryptoError::InvalidSignature);
    }
    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(&public.bytes);
    let vk = DalekVk::from_bytes(&pk_arr).map_err(|_| CryptoError::InvalidKey)?;
    let mut sig_arr = [0u8; SIGNATURE_LENGTH];
    sig_arr.copy_from_slice(&signature.bytes);
    let sig = Ed25519Sig::from_bytes(&sig_arr);
    vk.verify_strict(message, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}
