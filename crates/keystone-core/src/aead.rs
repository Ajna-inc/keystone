//! Algorithm-agnostic AEAD primitives.
//!
//! Currently supports AES-256-GCM and ChaCha20-Poly1305 — both
//! take a 32-byte key and a 12-byte nonce, and both append a 16-byte
//! auth tag to the ciphertext. Same shape, same call surface.

use alloc::vec::Vec;

#[cfg(feature = "aead-aes-gcm")]
use aes_gcm::Aes256Gcm;
#[cfg(feature = "aead-chacha20")]
use chacha20poly1305::ChaCha20Poly1305;

#[cfg(any(feature = "aead-aes-gcm", feature = "aead-chacha20"))]
use aes_gcm::aead::{Aead, AeadInPlace, KeyInit, Payload};

use crate::algorithm::Algorithm;
use crate::error::{CryptoError, Result};

/// Required key length for both supported AEADs (32 bytes).
pub const KEY_LEN: usize = 32;
/// Required nonce length for both supported AEADs (12 bytes).
pub const NONCE_LEN: usize = 12;
/// Auth-tag length appended to ciphertext (16 bytes).
pub const TAG_LEN: usize = 16;

/// Seal `plaintext`. Output is `ciphertext || tag`. Caller MUST
/// ensure nonce uniqueness under `key` — reuse breaks GCM / CC20P1305
/// catastrophically. Use [`seal_with_random_nonce`] if unsure.
pub fn seal(
    algorithm: Algorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    check_lengths(key, nonce)?;
    match algorithm {
        #[cfg(feature = "aead-aes-gcm")]
        Algorithm::Aes256Gcm => seal_with::<Aes256Gcm>(key, nonce, aad, plaintext),
        #[cfg(feature = "aead-chacha20")]
        Algorithm::ChaCha20Poly1305 => seal_with::<ChaCha20Poly1305>(key, nonce, aad, plaintext),
        a if a.is_aead() => Err(CryptoError::AlgorithmDisabled),
        _ => Err(CryptoError::AlgorithmNotSupported),
    }
}

/// Open `ciphertext_with_tag` under the given AEAD algorithm.
pub fn open(
    algorithm: Algorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext_with_tag: &[u8],
) -> Result<Vec<u8>> {
    check_lengths(key, nonce)?;
    match algorithm {
        #[cfg(feature = "aead-aes-gcm")]
        Algorithm::Aes256Gcm => open_with::<Aes256Gcm>(key, nonce, aad, ciphertext_with_tag),
        #[cfg(feature = "aead-chacha20")]
        Algorithm::ChaCha20Poly1305 => {
            open_with::<ChaCha20Poly1305>(key, nonce, aad, ciphertext_with_tag)
        }
        a if a.is_aead() => Err(CryptoError::AlgorithmDisabled),
        _ => Err(CryptoError::AlgorithmNotSupported),
    }
}

/// Seal with a fresh OS-RNG nonce prepended to the ciphertext.
/// Output: `nonce || ciphertext || tag`. Open with
/// [`open_with_prefixed_nonce`].
pub fn seal_with_random_nonce(
    algorithm: Algorithm,
    key: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if key.len() != KEY_LEN {
        return Err(CryptoError::InvalidKey);
    }
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| CryptoError::RngFailure)?;
    let mut out = Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN);
    out.extend_from_slice(&nonce);
    let ct = seal(algorithm, key, &nonce, aad, plaintext)?;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open output from [`seal_with_random_nonce`].
pub fn open_with_prefixed_nonce(
    algorithm: Algorithm,
    key: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if ciphertext.len() < NONCE_LEN + TAG_LEN {
        return Err(CryptoError::DecryptionFailed);
    }
    let (nonce, ct) = ciphertext.split_at(NONCE_LEN);
    open(algorithm, key, nonce, aad, ct)
}

fn check_lengths(key: &[u8], nonce: &[u8]) -> Result<()> {
    if key.len() != KEY_LEN {
        return Err(CryptoError::InvalidKey);
    }
    if nonce.len() != NONCE_LEN {
        return Err(CryptoError::InvalidKey);
    }
    Ok(())
}

#[cfg(any(feature = "aead-aes-gcm", feature = "aead-chacha20"))]
fn seal_with<A>(key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>>
where
    A: KeyInit + AeadInPlace + Aead,
{
    let cipher = A::new_from_slice(key).map_err(|_| CryptoError::InvalidKey)?;
    let nonce_ga = aes_gcm::Nonce::<<A as aes_gcm::aead::AeadCore>::NonceSize>::from_slice(nonce);
    cipher
        .encrypt(nonce_ga, Payload { msg: plaintext, aad })
        .map_err(|_| CryptoError::Backend("aead seal failed"))
}

#[cfg(any(feature = "aead-aes-gcm", feature = "aead-chacha20"))]
fn open_with<A>(key: &[u8], nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>>
where
    A: KeyInit + AeadInPlace + Aead,
{
    let cipher = A::new_from_slice(key).map_err(|_| CryptoError::InvalidKey)?;
    let nonce_ga = aes_gcm::Nonce::<<A as aes_gcm::aead::AeadCore>::NonceSize>::from_slice(nonce);
    cipher
        .decrypt(nonce_ga, Payload { msg: ct, aad })
        .map_err(|_| CryptoError::DecryptionFailed)
}
