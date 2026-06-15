//! Hash function helpers — SHA-256, SHA-512 and SHA-3-256/512.
//!
//! Exposed as free functions because the call surface is trivial
//! (in, out, fixed length) and stuffing them behind a trait would
//! add ceremony without buying flexibility — each algorithm has a
//! single canonical implementation.

use alloc::vec::Vec;

#[cfg(feature = "hash-sha2")]
use sha2::{Digest as _, Sha256, Sha384, Sha512};
#[cfg(feature = "hash-sha3")]
use sha3::{Digest as _, Sha3_256, Sha3_512};

#[cfg(feature = "hash-sha2")]
/// SHA-256 → 32 bytes.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

#[cfg(feature = "hash-sha2")]
/// SHA-384 → 48 bytes. FIPS 180-4 §5.3.4 — SHA-384 has DIFFERENT IVs
/// from SHA-512 and is NOT obtained by truncating SHA-512.
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(data);
    h.finalize().into()
}

#[cfg(feature = "hash-sha2")]
/// SHA-512 → 64 bytes.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize().into()
}

#[cfg(feature = "hash-sha3")]
/// SHA3-256 → 32 bytes.
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    h.finalize().into()
}

#[cfg(feature = "hash-sha3")]
/// SHA3-512 → 64 bytes.
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    h.update(data);
    h.finalize().into()
}

/// Concatenate a slice of byte-slices and SHA-256 them in one pass.
/// Useful for transcript-hash style construction where you want to
/// avoid allocating an intermediate buffer.
#[cfg(feature = "hash-sha2")]
pub fn sha256_chunks(chunks: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for c in chunks {
        h.update(c);
    }
    h.finalize().into()
}

/// Concatenate a slice of byte-slices and SHA-512 them in one pass.
#[cfg(feature = "hash-sha2")]
pub fn sha512_chunks(chunks: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha512::new();
    for c in chunks {
        h.update(c);
    }
    h.finalize().to_vec()
}
