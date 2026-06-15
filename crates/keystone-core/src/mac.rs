//! HMAC helpers — HMAC-SHA-256 and HMAC-SHA-512.

use alloc::vec::Vec;

use hmac::{Hmac, Mac as _};

#[cfg(feature = "hash-sha2")]
use sha2::{Sha256, Sha512};

#[cfg(feature = "hash-sha2")]
type HmacSha256 = Hmac<Sha256>;
#[cfg(feature = "hash-sha2")]
type HmacSha512 = Hmac<Sha512>;

use crate::error::{CryptoError, Result};

/// HMAC-SHA-256(`key`, `data`) → 32 bytes.
#[cfg(feature = "hash-sha2")]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
    let mut m = HmacSha256::new_from_slice(key).map_err(|_| CryptoError::InvalidKey)?;
    m.update(data);
    Ok(m.finalize().into_bytes().into())
}

/// HMAC-SHA-512(`key`, `data`) → 64 bytes.
#[cfg(feature = "hash-sha2")]
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut m = HmacSha512::new_from_slice(key).map_err(|_| CryptoError::InvalidKey)?;
    m.update(data);
    Ok(m.finalize().into_bytes().to_vec())
}

/// HMAC-SHA-256 over multiple chunks (concatenated implicitly).
#[cfg(feature = "hash-sha2")]
pub fn hmac_sha256_chunks(key: &[u8], chunks: &[&[u8]]) -> Result<[u8; 32]> {
    let mut m = HmacSha256::new_from_slice(key).map_err(|_| CryptoError::InvalidKey)?;
    for c in chunks {
        m.update(c);
    }
    Ok(m.finalize().into_bytes().into())
}
