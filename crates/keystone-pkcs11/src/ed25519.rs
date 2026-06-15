//! Ed25519 signing via PKCS#11 (CKM_EDDSA).
//!
//! Only supported on PKCS#11 v3.0+ tokens. Older tokens (including
//! SoftHSM versions before 2.6) will fail at `C_SignInit` with
//! CKR_MECHANISM_INVALID — callers can detect and fall back.

use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::Session;

use keystone_core::error::{CryptoError, Result};

/// Find the (private, public) handles for an Ed25519 key by label.
pub(crate) fn find_key_pair(session: &Session, label: &str) -> Result<(ObjectHandle, ObjectHandle)> {
    let priv_filter = [
        Attribute::Class(ObjectClass::PRIVATE_KEY),
        Attribute::KeyType(KeyType::EC_EDWARDS),
        Attribute::Label(label.as_bytes().to_vec()),
    ];
    let priv_handles = session
        .find_objects(&priv_filter)
        .map_err(|_| CryptoError::Backend("pkcs11: find Ed25519 private key failed"))?;
    let priv_handle = *priv_handles
        .first()
        .ok_or(CryptoError::Backend("pkcs11: Ed25519 private key not found"))?;

    let pub_filter = [
        Attribute::Class(ObjectClass::PUBLIC_KEY),
        Attribute::KeyType(KeyType::EC_EDWARDS),
        Attribute::Label(label.as_bytes().to_vec()),
    ];
    let pub_handles = session
        .find_objects(&pub_filter)
        .map_err(|_| CryptoError::Backend("pkcs11: find Ed25519 public key failed"))?;
    let pub_handle = *pub_handles
        .first()
        .ok_or(CryptoError::Backend("pkcs11: Ed25519 public key not found"))?;
    Ok((priv_handle, pub_handle))
}

/// Sign with CKM_EDDSA. Output is 64-byte (R, s) matching RFC 8032.
pub(crate) fn sign(
    session: &Session,
    priv_handle: ObjectHandle,
    message: &[u8],
) -> Result<[u8; 64]> {
    let params = EddsaParams::new(EddsaSignatureScheme::Ed25519);
    let raw = session
        .sign(&Mechanism::Eddsa(params), priv_handle, message)
        .map_err(|_| CryptoError::Backend("pkcs11: C_Sign (CKM_EDDSA) failed"))?;
    if raw.len() != 64 {
        return Err(CryptoError::Backend(
            "pkcs11: CKM_EDDSA signature was not 64 bytes",
        ));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Read the 32-byte compressed Ed25519 public key. PKCS#11 returns
/// CKA_EC_POINT as a DER OCTET STRING wrapping the raw 32-byte point.
pub(crate) fn read_public_key(session: &Session, pub_handle: ObjectHandle) -> Result<Vec<u8>> {
    let attrs = session
        .get_attributes(pub_handle, &[AttributeType::EcPoint])
        .map_err(|_| {
            CryptoError::Backend("pkcs11: C_GetAttributeValue(CKA_EC_POINT) failed for Ed25519")
        })?;
    let ec_point = attrs
        .into_iter()
        .find_map(|a| match a {
            Attribute::EcPoint(v) => Some(v),
            _ => None,
        })
        .ok_or(CryptoError::Backend(
            "pkcs11: CKA_EC_POINT not returned for Ed25519",
        ))?;
    parse_ed25519_point(&ec_point)
}

fn parse_ed25519_point(der: &[u8]) -> Result<Vec<u8>> {
    // Outer DER OCTET STRING tag + length + 32 bytes raw point.
    if der.first().copied() != Some(0x04) {
        return Err(CryptoError::Backend(
            "pkcs11: Ed25519 EC_POINT not OCTET STRING",
        ));
    }
    let len = *der.get(1).ok_or(CryptoError::Backend(
        "pkcs11: short Ed25519 EC_POINT",
    ))? as usize;
    let body = der.get(2..2 + len).ok_or(CryptoError::Backend(
        "pkcs11: Ed25519 EC_POINT body truncated",
    ))?;
    if body.len() != 32 {
        return Err(CryptoError::Backend(
            "pkcs11: Ed25519 EC_POINT body was not 32 bytes",
        ));
    }
    Ok(body.to_vec())
}
