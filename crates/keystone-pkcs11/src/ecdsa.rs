//! ECDSA signing via PKCS#11 (CKM_ECDSA).

use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::Session;

use keystone_core::error::{CryptoError, Result};
use keystone_core::hash::sha256;

const OID_SECP256K1: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a];
const OID_P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

pub(crate) fn find_secp256k1_key_pair(
    session: &Session,
    label: &str,
) -> Result<(ObjectHandle, ObjectHandle)> {
    find_ec_key_pair(session, label, OID_SECP256K1)
}

pub(crate) fn find_p256_key_pair(
    session: &Session,
    label: &str,
) -> Result<(ObjectHandle, ObjectHandle)> {
    find_ec_key_pair(session, label, OID_P256)
}

fn find_ec_key_pair(
    session: &Session,
    label: &str,
    expected_oid: &[u8],
) -> Result<(ObjectHandle, ObjectHandle)> {
    let priv_handle = find_unique_object(
        session,
        ObjectClass::PRIVATE_KEY,
        label,
        Some(expected_oid),
        "private",
    )?;
    let pub_handle = find_unique_object(
        session,
        ObjectClass::PUBLIC_KEY,
        label,
        Some(expected_oid),
        "public",
    )?;
    Ok((priv_handle, pub_handle))
}

fn find_unique_object(
    session: &Session,
    class: ObjectClass,
    label: &str,
    expected_curve_oid: Option<&[u8]>,
    kind_for_msg: &'static str,
) -> Result<ObjectHandle> {
    let filter = [
        Attribute::Class(class),
        Attribute::KeyType(KeyType::EC),
        Attribute::Label(label.as_bytes().to_vec()),
    ];
    let handles = session
        .find_objects(&filter)
        .map_err(|_| CryptoError::Backend("pkcs11: find_objects failed"))?;
    if handles.is_empty() {
        return Err(match kind_for_msg {
            "private" => CryptoError::Backend("pkcs11: private key not found"),
            _ => CryptoError::Backend("pkcs11: public key not found"),
        });
    }
    if handles.len() > 1 {
        return Err(CryptoError::Backend(
            "pkcs11: ambiguous label — multiple matching keys",
        ));
    }
    let handle = handles[0];
    if let Some(oid) = expected_curve_oid {
        let attrs = session
            .get_attributes(handle, &[AttributeType::EcParams])
            .map_err(|_| CryptoError::Backend("pkcs11: CKA_EC_PARAMS read failed"))?;
        let params = attrs
            .into_iter()
            .find_map(|a| match a {
                Attribute::EcParams(v) => Some(v),
                _ => None,
            })
            .ok_or(CryptoError::Backend("pkcs11: CKA_EC_PARAMS missing"))?;
        if params != oid {
            return Err(CryptoError::Backend(
                "pkcs11: on-card curve does not match requested algorithm",
            ));
        }
    }
    Ok(handle)
}

/// Sign `message` under a 32-byte-scalar EC key. Returns 64-byte compact r||s.
pub(crate) fn sign(
    session: &Session,
    priv_handle: ObjectHandle,
    message: &[u8],
    low_s_normalize: bool,
) -> Result<[u8; 64]> {
    let digest = sha256(message);
    let raw = session
        .sign(&Mechanism::Ecdsa, priv_handle, &digest)
        .map_err(|_| CryptoError::Backend("pkcs11: C_Sign failed"))?;
    let (r, s) = parse_signature(&raw)?;
    if r.iter().all(|&b| b == 0) || s.iter().all(|&b| b == 0) {
        return Err(CryptoError::InvalidSignature);
    }
    let s_out = if low_s_normalize { low_s_secp256k1(s)? } else { s };
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&r);
    out[32..].copy_from_slice(&s_out);
    Ok(out)
}

/// Read the compressed (33-byte SEC1) public key from CKA_EC_POINT.
pub(crate) fn read_public_key(session: &Session, pub_handle: ObjectHandle) -> Result<Vec<u8>> {
    let attrs = session
        .get_attributes(pub_handle, &[AttributeType::EcPoint])
        .map_err(|_| CryptoError::Backend("pkcs11: C_GetAttributeValue(CKA_EC_POINT) failed"))?;
    let ec_point = attrs
        .into_iter()
        .find_map(|a| match a {
            Attribute::EcPoint(v) => Some(v),
            _ => None,
        })
        .ok_or(CryptoError::Backend("pkcs11: CKA_EC_POINT not returned"))?;
    parse_ec_point_der(&ec_point)
}

fn parse_ec_point_der(der: &[u8]) -> Result<Vec<u8>> {
    let mut off = 0usize;
    if der.first().copied() != Some(0x04) {
        return Err(CryptoError::Backend("pkcs11: EC_POINT not OCTET STRING"));
    }
    off += 1;
    let inner_len = read_ber_length(der, &mut off)?;
    let inner = der
        .get(off..off.checked_add(inner_len).ok_or(CryptoError::InvalidKey)?)
        .ok_or(CryptoError::Backend("pkcs11: EC_POINT body truncated"))?;
    if inner.first().copied() != Some(0x04) || inner.len() != 65 {
        return Err(CryptoError::Backend(
            "pkcs11: EC_POINT inner not uncompressed 0x04 || X || Y",
        ));
    }
    let x = &inner[1..33];
    let y = &inner[33..65];
    let prefix = if y[31] & 1 == 0 { 0x02u8 } else { 0x03u8 };
    let mut out = Vec::with_capacity(33);
    out.push(prefix);
    out.extend_from_slice(x);
    Ok(out)
}

fn read_ber_length(der: &[u8], off: &mut usize) -> Result<usize> {
    let b0 = *der
        .get(*off)
        .ok_or(CryptoError::Backend("pkcs11: BER length missing"))?;
    *off += 1;
    if b0 & 0x80 == 0 {
        return Ok(b0 as usize);
    }
    let count = (b0 & 0x7f) as usize;
    if count == 0 || count > 4 {
        return Err(CryptoError::Backend("pkcs11: BER long-form length unsupported"));
    }
    let mut value: usize = 0;
    for _ in 0..count {
        let byte = *der
            .get(*off)
            .ok_or(CryptoError::Backend("pkcs11: BER length truncated"))?;
        value = value
            .checked_shl(8)
            .and_then(|v| v.checked_add(byte as usize))
            .ok_or(CryptoError::Backend("pkcs11: BER length overflow"))?;
        *off += 1;
    }
    Ok(value)
}

fn parse_signature(raw: &[u8]) -> Result<([u8; 32], [u8; 32])> {
    if raw.len() == 64 {
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&raw[..32]);
        s.copy_from_slice(&raw[32..]);
        return Ok((r, s));
    }
    let mut off = 0;
    if raw.first().copied() != Some(0x30) || raw.len() < 6 {
        return Err(CryptoError::Backend("pkcs11: malformed signature"));
    }
    off += 1;
    let seq_len = read_ber_length(raw, &mut off)?;
    if off.checked_add(seq_len) != Some(raw.len()) {
        return Err(CryptoError::Backend("pkcs11: DER SEQUENCE length mismatch"));
    }
    let r = read_der_integer(raw, &mut off)?;
    let s = read_der_integer(raw, &mut off)?;
    Ok((pad_left_32(&r)?, pad_left_32(&s)?))
}

fn read_der_integer(raw: &[u8], off: &mut usize) -> Result<Vec<u8>> {
    if raw.get(*off).copied() != Some(0x02) {
        return Err(CryptoError::Backend("pkcs11: signature INTEGER tag missing"));
    }
    *off += 1;
    let len = read_ber_length(raw, off)?;
    if len == 0 || len > 33 {
        return Err(CryptoError::Backend("pkcs11: signature INTEGER length out of range"));
    }
    let end = off
        .checked_add(len)
        .ok_or(CryptoError::Backend("pkcs11: signature INTEGER overflow"))?;
    let bytes = raw
        .get(*off..end)
        .ok_or(CryptoError::InvalidSignature)?
        .to_vec();
    *off = end;
    if bytes.len() > 1 && bytes[0] == 0x00 && bytes[1] & 0x80 == 0 {
        return Err(CryptoError::Backend(
            "pkcs11: non-minimal DER INTEGER encoding",
        ));
    }
    let stripped: Vec<u8> = if bytes.len() > 1 && bytes[0] == 0x00 {
        bytes[1..].to_vec()
    } else {
        bytes
    };
    if stripped.iter().all(|&b| b == 0) {
        return Err(CryptoError::InvalidSignature);
    }
    Ok(stripped)
}

fn pad_left_32(v: &[u8]) -> Result<[u8; 32]> {
    if v.len() > 32 {
        return Err(CryptoError::Backend("pkcs11: signature scalar >32 bytes"));
    }
    let mut out = [0u8; 32];
    out[32 - v.len()..].copy_from_slice(v);
    Ok(out)
}

fn low_s_secp256k1(s: [u8; 32]) -> Result<[u8; 32]> {
    use k256::elliptic_curve::{scalar::IsHigh, PrimeField};
    let scalar = k256::Scalar::from_repr(s.into())
        .into_option()
        .ok_or(CryptoError::Backend("pkcs11: signature s scalar out of range"))?;
    let normalized = if scalar.is_high().into() {
        -scalar
    } else {
        scalar
    };
    let bytes: [u8; 32] = normalized.to_bytes().into();
    Ok(bytes)
}
