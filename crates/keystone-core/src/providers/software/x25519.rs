//! Software X25519 ECDH via the `x25519-dalek` crate (RFC 7748).
//!
//! Wire format:
//!   - secret key bytes = 32-byte scalar (caller-supplied or generated).
//!     x25519-dalek does the canonical clamping internally on use.
//!   - public key bytes = 32-byte X25519 public (`u`-coordinate).
//!   - shared secret = 32 bytes.

use x25519_dalek::{PublicKey as XPub, StaticSecret};

use crate::algorithm::Algorithm;
use crate::error::{CryptoError, Result};
use crate::kem::{Ecdh, SharedSecret};
use crate::key::{KeyPair, PublicKey, SecretKey};

const KEY_LEN: usize = 32;

/// Software X25519 backend.
#[derive(Debug, Default, Clone, Copy)]
pub struct SoftwareX25519;

impl Ecdh for SoftwareX25519 {
    fn generate(&self, algorithm: Algorithm) -> Result<KeyPair> {
        if algorithm != Algorithm::X25519 {
            return Err(CryptoError::AlgorithmNotSupported);
        }
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes).map_err(|_| CryptoError::RngFailure)?;
        let sk = StaticSecret::from(bytes);
        let pk = XPub::from(&sk);
        // x25519-dalek auto-clamps on construction; export the clamped
        // form so the secret round-trips deterministically.
        let clamped = sk.to_bytes();
        Ok(KeyPair {
            public: PublicKey {
                algorithm: Algorithm::X25519,
                bytes: pk.as_bytes().to_vec(),
            },
            secret: SecretKey {
                algorithm: Algorithm::X25519,
                bytes: clamped.to_vec(),
            },
        })
    }

    fn agree(
        &self,
        secret: &SecretKey,
        peer_public: &PublicKey,
    ) -> Result<SharedSecret> {
        if secret.algorithm != Algorithm::X25519 || peer_public.algorithm != Algorithm::X25519 {
            return Err(CryptoError::AlgorithmNotSupported);
        }
        if secret.bytes.len() != KEY_LEN || peer_public.bytes.len() != KEY_LEN {
            return Err(CryptoError::InvalidKey);
        }
        let mut sk_arr = [0u8; KEY_LEN];
        sk_arr.copy_from_slice(&secret.bytes);
        let sk = StaticSecret::from(sk_arr);
        let mut pk_arr = [0u8; KEY_LEN];
        pk_arr.copy_from_slice(&peer_public.bytes);
        let pk = XPub::from(pk_arr);
        let shared = sk.diffie_hellman(&pk);
        // RFC 7748 §6.1: a zero shared secret means the peer
        // contributed a small-order point. Reject so callers don't
        // silently feed it into a KDF.
        let bytes = shared.to_bytes();
        if bytes.iter().all(|&b| b == 0) {
            return Err(CryptoError::InvalidKey);
        }
        Ok(SharedSecret { bytes: bytes.to_vec() })
    }
}
