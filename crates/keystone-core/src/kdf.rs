//! HKDF (RFC 5869) helpers — Extract-then-Expand over SHA-256/SHA-512.
//!
//! `hkdf` does the full one-shot operation; `hkdf_extract` +
//! `hkdf_expand` are exposed for protocols that need to bind the
//! PRK separately (e.g. CFRG hybrid-PKE — pq-bridge uses this).

use alloc::vec::Vec;

use hkdf::Hkdf;

#[cfg(feature = "hash-sha2")]
use sha2::{Sha256, Sha512};

use crate::error::{CryptoError, Result};

/// Full one-shot HKDF-SHA-256: salt + IKM + info → `length` bytes.
#[cfg(feature = "hash-sha2")]
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>> {
    let h = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = alloc::vec![0u8; length];
    h.expand(info, &mut out).map_err(|_| CryptoError::Backend("hkdf expand: invalid length"))?;
    Ok(out)
}

/// Full one-shot HKDF-SHA-512: salt + IKM + info → `length` bytes.
#[cfg(feature = "hash-sha2")]
pub fn hkdf_sha512(salt: &[u8], ikm: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>> {
    let h = Hkdf::<Sha512>::new(Some(salt), ikm);
    let mut out = alloc::vec![0u8; length];
    h.expand(info, &mut out).map_err(|_| CryptoError::Backend("hkdf expand: invalid length"))?;
    Ok(out)
}

/// HKDF-Extract(salt, IKM) → 32-byte PRK using SHA-256.
#[cfg(feature = "hash-sha2")]
pub fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    prk.into()
}

/// HKDF-Expand under SHA-256 from an already-extracted PRK.
#[cfg(feature = "hash-sha2")]
pub fn hkdf_expand_sha256(prk: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>> {
    let h = Hkdf::<Sha256>::from_prk(prk).map_err(|_| CryptoError::InvalidKey)?;
    let mut out = alloc::vec![0u8; length];
    h.expand(info, &mut out).map_err(|_| CryptoError::Backend("hkdf expand: invalid length"))?;
    Ok(out)
}

/// HKDF-Extract(salt, IKM) → 64-byte PRK using SHA-512.
#[cfg(feature = "hash-sha2")]
pub fn hkdf_extract_sha512(salt: &[u8], ikm: &[u8]) -> [u8; 64] {
    let (prk, _) = Hkdf::<Sha512>::extract(Some(salt), ikm);
    prk.into()
}

/// HKDF-Expand under SHA-512 from an already-extracted PRK.
#[cfg(feature = "hash-sha2")]
pub fn hkdf_expand_sha512(prk: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>> {
    let h = Hkdf::<Sha512>::from_prk(prk).map_err(|_| CryptoError::InvalidKey)?;
    let mut out = alloc::vec![0u8; length];
    h.expand(info, &mut out).map_err(|_| CryptoError::Backend("hkdf expand: invalid length"))?;
    Ok(out)
}
