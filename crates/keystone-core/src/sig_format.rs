//! ECDSA signature format helpers — DER ↔ compact (r||s).
//!
//! HSMs and cloud KMS commonly return DER-encoded ECDSA signatures
//! (`SEQUENCE { INTEGER r, INTEGER s }`). On-chain (Bitcoin / Ethereum)
//! and JOSE consumers want the 64-byte compact form. These helpers
//! bridge the two without pulling in a full ASN.1 crate.

use alloc::vec::Vec;

use crate::error::{CryptoError, Result};

const SCALAR_LEN: usize = 32;

/// DER → 64-byte `r||s` compact. Strict: minimal INTEGER encoding,
/// no trailing bytes, rejects zero/negative scalars.
pub fn der_to_compact(der: &[u8]) -> Result<[u8; 64]> {
    if der.first().copied() != Some(0x30) {
        return Err(CryptoError::InvalidSignature);
    }
    let mut off = 1usize;
    let seq_len = read_der_length(der, &mut off)?;
    if off + seq_len != der.len() {
        return Err(CryptoError::InvalidSignature);
    }
    let r = read_integer(der, &mut off)?;
    let s = read_integer(der, &mut off)?;
    if off != der.len() {
        return Err(CryptoError::InvalidSignature);
    }
    if r.iter().all(|&b| b == 0) || s.iter().all(|&b| b == 0) {
        return Err(CryptoError::InvalidSignature);
    }
    let mut out = [0u8; 64];
    pad_into(&r, &mut out[..SCALAR_LEN])?;
    pad_into(&s, &mut out[SCALAR_LEN..])?;
    Ok(out)
}

fn read_der_length(buf: &[u8], off: &mut usize) -> Result<usize> {
    let first = *buf.get(*off).ok_or(CryptoError::InvalidSignature)?;
    *off += 1;
    if first < 0x80 {
        return Ok(first as usize);
    }
    let n = (first & 0x7f) as usize;
    if n == 0 || n > 2 {
        return Err(CryptoError::InvalidSignature);
    }
    let bytes = buf
        .get(*off..*off + n)
        .ok_or(CryptoError::InvalidSignature)?;
    if bytes[0] == 0x00 {
        return Err(CryptoError::InvalidSignature);
    }
    let mut len = 0usize;
    for &b in bytes {
        len = (len << 8) | (b as usize);
    }
    *off += n;
    Ok(len)
}

/// Convert a 64-byte `r||s` compact ECDSA signature into a DER-encoded
/// `SEQUENCE { INTEGER r, INTEGER s }`. Output length depends on the
/// minimal BER encoding of each scalar.
pub fn compact_to_der(compact: &[u8]) -> Result<Vec<u8>> {
    if compact.len() != 64 {
        return Err(CryptoError::InvalidSignature);
    }
    let r = strip_leading_zeros(&compact[..SCALAR_LEN]);
    let s = strip_leading_zeros(&compact[SCALAR_LEN..]);
    // Each INTEGER may need a leading 0x00 to disambiguate sign when
    // the high bit is set (BER signed-integer rule).
    let r_enc = sign_extend(r);
    let s_enc = sign_extend(s);
    let total = 2 + r_enc.len() + 2 + s_enc.len();
    if total > 0xff {
        // Long-form length not needed for ECDSA signatures (~72 B max).
        return Err(CryptoError::InvalidSignature);
    }
    let mut out = Vec::with_capacity(2 + total);
    out.push(0x30);
    out.push(total as u8);
    out.push(0x02);
    out.push(r_enc.len() as u8);
    out.extend_from_slice(&r_enc);
    out.push(0x02);
    out.push(s_enc.len() as u8);
    out.extend_from_slice(&s_enc);
    Ok(out)
}

fn read_integer(der: &[u8], off: &mut usize) -> Result<Vec<u8>> {
    if der.get(*off).copied() != Some(0x02) {
        return Err(CryptoError::InvalidSignature);
    }
    *off += 1;
    let len = read_der_length(der, off)?;
    if len == 0 {
        return Err(CryptoError::InvalidSignature);
    }
    let raw = der
        .get(*off..*off + len)
        .ok_or(CryptoError::InvalidSignature)?
        .to_vec();
    *off += len;
    if raw.len() == 1 {
        if raw[0] & 0x80 != 0 {
            return Err(CryptoError::InvalidSignature);
        }
        return Ok(raw);
    }
    if raw[0] == 0x00 {
        if raw[1] & 0x80 == 0 {
            return Err(CryptoError::InvalidSignature);
        }
        return Ok(raw[1..].to_vec());
    }
    if raw[0] & 0x80 != 0 {
        return Err(CryptoError::InvalidSignature);
    }
    Ok(raw)
}

fn pad_into(scalar: &[u8], dst: &mut [u8]) -> Result<()> {
    if scalar.len() > dst.len() {
        return Err(CryptoError::InvalidSignature);
    }
    let pad = dst.len() - scalar.len();
    for b in dst.iter_mut().take(pad) {
        *b = 0;
    }
    dst[pad..].copy_from_slice(scalar);
    Ok(())
}

fn strip_leading_zeros(scalar: &[u8]) -> Vec<u8> {
    let mut i = 0;
    while i < scalar.len() - 1 && scalar[i] == 0 {
        i += 1;
    }
    scalar[i..].to_vec()
}

fn sign_extend(scalar: Vec<u8>) -> Vec<u8> {
    if !scalar.is_empty() && scalar[0] & 0x80 != 0 {
        let mut out = Vec::with_capacity(scalar.len() + 1);
        out.push(0x00);
        out.extend_from_slice(&scalar);
        out
    } else {
        scalar
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_compact_to_der_to_compact() {
        let compact: [u8; 64] = [
            0xab, 0xcd, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
            0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a,
            0x1b, 0x1c, 0x1d, 0x1e, 0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6,
            0xf5, 0xf4, 0xf3, 0xf2, 0xf1, 0xf0, 0xef, 0xee, 0xed, 0xec, 0xeb, 0xea, 0xe9, 0xe8,
            0xe7, 0xe6, 0xe5, 0xe4, 0xe3, 0xe2, 0xe1, 0xe0,
        ];
        let der = compact_to_der(&compact).unwrap();
        let back = der_to_compact(&der).unwrap();
        assert_eq!(compact.to_vec(), back.to_vec());
    }

    #[test]
    fn malformed_der_rejected() {
        assert!(der_to_compact(&[0x30, 0x00]).is_err());
        assert!(der_to_compact(&[]).is_err());
    }

    #[test]
    fn zero_scalar_rejected() {
        assert!(der_to_compact(&[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01]).is_err());
        assert!(der_to_compact(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00]).is_err());
    }

    #[test]
    fn non_minimal_integer_rejected() {
        assert!(der_to_compact(&[0x30, 0x08, 0x02, 0x02, 0x00, 0x01, 0x02, 0x02, 0x00, 0x80]).is_err());
    }

    #[test]
    fn empty_integer_rejected() {
        assert!(der_to_compact(&[0x30, 0x04, 0x02, 0x00, 0x02, 0x01, 0x01]).is_err());
    }

    #[test]
    fn trailing_bytes_rejected() {
        assert!(der_to_compact(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0xff]).is_err());
    }

    #[test]
    fn negative_integer_rejected() {
        assert!(der_to_compact(&[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01]).is_err());
    }
}
