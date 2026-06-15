//! Software secp256k1 ECDSA via the `k256` crate.
//!
//! Wire format:
//!   - secret key bytes = 32-byte scalar (big-endian).
//!   - public key bytes = 33-byte compressed SEC1 point (0x02/0x03 prefix).
//!   - signature bytes  = 64-byte r||s (low-s normalized per BIP-62 to
//!     prevent malleability). Use the DER-encoded form via a separate
//!     helper if you need ASN.1 — not exposed here.
//!
//! Messages are hashed inside this function with SHA-256 because
//! ECDSA only signs digests; pass an already-hashed value at your
//! own risk (you'd want a separate `sign_prehashed` API).

use k256::ecdsa::{
    signature::{Signer as K256Signer, Verifier as K256Verifier},
    Signature as K256Sig, SigningKey as K256Sk, VerifyingKey as K256Vk,
};

use crate::algorithm::Algorithm;
use crate::error::{CryptoError, Result};
use crate::key::{KeyPair, PublicKey, SecretKey, Signature};

const SCALAR_LEN: usize = 32;
const COMPRESSED_PK_LEN: usize = 33;
const COMPACT_SIG_LEN: usize = 64;

pub fn generate() -> Result<KeyPair> {
    // Loop until we draw a non-zero scalar inside the curve order.
    // The probability of any draw failing is ≈ 2^-128 so this is
    // effectively a single iteration; the loop exists for absolute
    // correctness, not performance.
    let mut buf = [0u8; SCALAR_LEN];
    let sk = loop {
        getrandom::fill(&mut buf).map_err(|_| CryptoError::RngFailure)?;
        if let Ok(sk) = K256Sk::from_slice(&buf) {
            break sk;
        }
    };
    let vk = sk.verifying_key();
    let pk_bytes = vk.to_encoded_point(true).as_bytes().to_vec();
    Ok(KeyPair {
        public: PublicKey {
            algorithm: Algorithm::EcdsaSecp256k1,
            bytes: pk_bytes,
        },
        secret: SecretKey {
            algorithm: Algorithm::EcdsaSecp256k1,
            bytes: buf.to_vec(),
        },
    })
}

pub fn sign(secret: &SecretKey, message: &[u8]) -> Result<Signature> {
    if secret.bytes.len() != SCALAR_LEN {
        return Err(CryptoError::InvalidKey);
    }
    let sk = K256Sk::from_slice(&secret.bytes).map_err(|_| CryptoError::InvalidKey)?;
    // ECDSA<k256> signs the SHA-256 of the message (digest is mixed in
    // by the trait's blanket impl over `Digest`). We use the
    // signature::Signer impl which internally hashes with the
    // associated digest algorithm — for k256, SHA-256 by default.
    let sig: K256Sig = sk.sign(message);
    // Normalize to low-s so the signature isn't malleable.
    let sig = sig.normalize_s().unwrap_or(sig);
    Ok(Signature {
        algorithm: Algorithm::EcdsaSecp256k1,
        bytes: sig.to_bytes().to_vec(),
    })
}

pub fn verify(
    public: &PublicKey,
    message: &[u8],
    signature: &Signature,
) -> Result<()> {
    if public.bytes.len() != COMPRESSED_PK_LEN {
        return Err(CryptoError::InvalidKey);
    }
    if signature.bytes.len() != COMPACT_SIG_LEN {
        return Err(CryptoError::InvalidSignature);
    }
    let vk = K256Vk::from_sec1_bytes(&public.bytes).map_err(|_| CryptoError::InvalidKey)?;
    let sig = K256Sig::from_slice(&signature.bytes).map_err(|_| CryptoError::InvalidSignature)?;
    vk.verify(message, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}
