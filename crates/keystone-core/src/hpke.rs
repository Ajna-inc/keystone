//! HPKE (RFC 9180) helpers.
//!
//! Single-shot seal/open over the most common suite — Base mode,
//! DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM. That's the
//! configuration the signing/1.0 sealed-secret flow uses and what
//! most consumers actually want.
//!
//! For other suites (P-256 KEM, ChaCha20-Poly1305 AEAD), wire them
//! in the same shape — RFC 9180 §7 enumerates the canonical IDs.

use alloc::vec::Vec;

use hpke::{
    aead::AesGcm256,
    kdf::HkdfSha256,
    kem::X25519HkdfSha256,
    Deserializable, OpModeR, OpModeS, Serializable,
};

use crate::error::{CryptoError, Result};
// hpke 0.13 uses rand_core 0.9. Its `OsRng` is `TryCryptoRng`;
// `UnwrapErr` adapts it to the infallible `CryptoRng` that hpke
// wants.
use rand_core_09::{OsRng as TryOsRng, UnwrapErr};

fn os_rng() -> UnwrapErr<TryOsRng> {
    UnwrapErr(TryOsRng)
}

/// HPKE keypair for the X25519 KEM. Public key is 32 bytes; secret
/// key is 32 bytes (RFC 7748 clamped scalar).
pub struct HpkeKeyPair {
    /// Public key bytes (X25519 u-coordinate, 32 B).
    pub public_key: Vec<u8>,
    /// Secret key bytes (X25519 scalar, 32 B).
    pub secret_key: Vec<u8>,
}

/// Generate a new HPKE keypair under DHKEM(X25519, HKDF-SHA256).
pub fn generate_x25519() -> Result<HpkeKeyPair> {
    let mut rng = os_rng();
    let (sk, pk) =
        <X25519HkdfSha256 as hpke::Kem>::gen_keypair(&mut rng);
    Ok(HpkeKeyPair {
        public_key: pk.to_bytes().to_vec(),
        secret_key: sk.to_bytes().to_vec(),
    })
}

/// Seal `plaintext` to `recipient_public_key` under Base mode.
/// Returns `(encapsulated_key, ciphertext_with_tag)`.
pub fn seal_x25519_aes256gcm(
    recipient_public_key: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let pk_r =
        <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(recipient_public_key)
            .map_err(|_| CryptoError::InvalidKey)?;
    let mut rng = os_rng();
    let (encapped, ciphertext) = hpke::single_shot_seal::<
        AesGcm256,
        HkdfSha256,
        X25519HkdfSha256,
        _,
    >(&OpModeS::Base, &pk_r, info, plaintext, aad, &mut rng)
    .map_err(|_| CryptoError::Backend("hpke seal failed"))?;
    Ok((encapped.to_bytes().to_vec(), ciphertext))
}

/// Open an HPKE-sealed message under Base mode.
pub fn open_x25519_aes256gcm(
    recipient_secret_key: &[u8],
    encapped_key: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let sk_r =
        <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(recipient_secret_key)
            .map_err(|_| CryptoError::InvalidKey)?;
    let encapped = <X25519HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(encapped_key)
        .map_err(|_| CryptoError::InvalidCiphertext)?;
    hpke::single_shot_open::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &sk_r,
        &encapped,
        info,
        ciphertext,
        aad,
    )
    .map_err(|_| CryptoError::DecryptionFailed)
}
