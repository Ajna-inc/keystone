//! YubiKey PIV provider for `keystone`. Pure-Rust, no OpenSC
//! dependency.
//!
//! Supports PIV slots 9a (Authentication), 9c (Signing), 9d (Key
//! Management), 9e (Card Auth), and the 82–95 retired slots.
//! Algorithms: ECDSA P-256 / P-384, RSA-2048.
//!
//! ML-DSA / ML-KEM / Ed25519 are NOT supported by current YubiKey
//! PIV firmware; route those through the software provider.
//!
//! ## Secret hygiene
//!
//! - User PIN is held in `Zeroizing<String>` and the `Debug` impl
//!   redacts it. Same for the optional management key.
//! - Using `MgmKey::default()` (the factory key) is **disabled by
//!   default**. Production deployments MUST rotate the YubiKey's
//!   management key and pass it via `with_management_key`. To
//!   explicitly opt into the factory key for dev, call
//!   `.allow_factory_management_key_in_dev()`.
//!
//! ## RSA-2048 sign path
//!
//! YubiKey PIV's `sign_data` expects the caller to supply the
//! PKCS#1 v1.5 EMSA-encoded block for RSA — NOT a bare hash. We
//! construct that block here using the SHA-256 `DigestInfo` ASN.1
//! prefix per RFC 8017 §9.2.

#![deny(missing_docs)]

use core::fmt;

use keystone_core::algorithm::Algorithm;
use keystone_core::error::{CryptoError, Result};
use keystone_core::hash::sha256;
use keystone_core::key::{KeyPair, PublicKey, SecretKey, Signature};
use keystone_core::signer::Signer;

use yubikey::piv::{AlgorithmId, SlotId};
use yubikey::{MgmKey, YubiKey};
use zeroize::Zeroizing;

/// Configuration for a `YubiKeySigner`.
///
/// PIN and management key are wiped on drop; the manual `Debug`
/// impl redacts both.
#[derive(Clone)]
pub struct YubiKeyConfig {
    /// PIV slot ID, hex-encoded (e.g. `"9c"` for the Signature slot).
    pub slot_hex: String,
    /// User PIN. Wiped on drop.
    pub pin: Zeroizing<String>,
    /// Optional 24-byte 3DES management key. Wiped on drop.
    pub management_key: Option<Zeroizing<[u8; 24]>>,
    /// Opt-in to using the well-known factory management key when
    /// no `management_key` is supplied. **Off by default.**
    pub allow_factory_management_key: bool,
    /// Algorithm the slot was provisioned with.
    pub expected_algorithm: Algorithm,
}

impl YubiKeyConfig {
    /// Construct a config. Management key off, factory-default rejected.
    pub fn new(
        slot_hex: impl Into<String>,
        pin: impl Into<String>,
        expected_algorithm: Algorithm,
    ) -> Self {
        Self {
            slot_hex: slot_hex.into(),
            pin: Zeroizing::new(pin.into()),
            management_key: None,
            allow_factory_management_key: false,
            expected_algorithm,
        }
    }

    /// Provide a 24-byte management key (wiped on drop).
    #[must_use]
    pub fn with_management_key(mut self, key: [u8; 24]) -> Self {
        self.management_key = Some(Zeroizing::new(key));
        self
    }

    /// **Development only.** Enable use of the well-known factory
    /// management key. Production deployments MUST rotate their
    /// management key.
    #[must_use]
    pub fn allow_factory_management_key_in_dev(mut self) -> Self {
        self.allow_factory_management_key = true;
        self
    }
}

impl fmt::Debug for YubiKeyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YubiKeyConfig")
            .field("slot_hex", &self.slot_hex)
            .field("pin", &"<redacted>")
            .field(
                "management_key",
                &self.management_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "allow_factory_management_key",
                &self.allow_factory_management_key,
            )
            .field("expected_algorithm", &self.expected_algorithm)
            .finish()
    }
}

/// YubiKey PIV-backed signer.
pub struct YubiKeySigner {
    cfg: YubiKeyConfig,
}

impl YubiKeySigner {
    /// Build a signer. The YubiKey itself is opened on each operation
    /// so multiple processes can share the device.
    pub fn new(cfg: YubiKeyConfig) -> Self {
        Self { cfg }
    }

    fn open(&self) -> Result<YubiKey> {
        YubiKey::open()
            .map_err(|_| CryptoError::Backend("yubikey: device not found / not accessible"))
    }

    fn slot(&self) -> Result<SlotId> {
        let raw = u8::from_str_radix(self.cfg.slot_hex.trim_start_matches("0x"), 16)
            .map_err(|_| CryptoError::Backend("yubikey: slot must be hex (e.g. 9c)"))?;
        SlotId::try_from(raw).map_err(|_| CryptoError::Backend("yubikey: unknown slot id"))
    }

    fn mgm_key(&self) -> Result<MgmKey> {
        if let Some(bytes) = &self.cfg.management_key {
            return MgmKey::from_bytes(**bytes)
                .map_err(|_| CryptoError::Backend("yubikey: invalid management key bytes"));
        }
        if !self.cfg.allow_factory_management_key {
            return Err(CryptoError::Backend(
                "yubikey: no management_key supplied; refusing to use factory default \
                 (set allow_factory_management_key_in_dev() if intentional)",
            ));
        }
        Ok(MgmKey::default())
    }

    fn yk_algorithm(algorithm: Algorithm) -> Result<AlgorithmId> {
        match algorithm {
            Algorithm::EcdsaP256 => Ok(AlgorithmId::EccP256),
            Algorithm::EcdsaP384 => Ok(AlgorithmId::EccP384),
            Algorithm::Rsa2048 => Ok(AlgorithmId::Rsa2048),
            _ => Err(CryptoError::AlgorithmNotSupported),
        }
    }
}

impl Signer for YubiKeySigner {
    fn generate(&self, algorithm: Algorithm) -> Result<KeyPair> {
        let mut yk = self.open()?;
        let mgm = self.mgm_key()?;
        yk.authenticate(mgm)
            .map_err(|_| CryptoError::Backend("yubikey: mgm authenticate failed"))?;
        yk.verify_pin(self.cfg.pin.as_bytes())
            .map_err(|_| CryptoError::Backend("yubikey: PIN verify failed"))?;
        let slot = self.slot()?;
        let yk_alg = Self::yk_algorithm(algorithm)?;
        let public = yubikey::piv::generate(
            &mut yk,
            slot,
            yk_alg,
            yubikey::PinPolicy::Default,
            yubikey::TouchPolicy::Default,
        )
        .map_err(|_| CryptoError::Backend("yubikey: keygen failed"))?;
        use der::Encode;
        let pk_bytes = public
            .to_der()
            .map_err(|_| CryptoError::Backend("yubikey: SPKI DER encode failed"))?;
        Ok(KeyPair {
            public: PublicKey {
                algorithm,
                bytes: pk_bytes,
            },
            secret: SecretKey {
                algorithm,
                bytes: self.cfg.slot_hex.as_bytes().to_vec(),
            },
        })
    }

    fn sign(&self, secret: &SecretKey, message: &[u8]) -> Result<Signature> {
        if secret.algorithm != self.cfg.expected_algorithm {
            return Err(CryptoError::Backend(
                "yubikey: SecretKey.algorithm does not match the signer's expected_algorithm",
            ));
        }
        let mut yk = self.open()?;
        yk.verify_pin(self.cfg.pin.as_bytes())
            .map_err(|_| CryptoError::Backend("yubikey: PIN verify failed"))?;
        let slot = self.slot()?;
        let yk_alg = Self::yk_algorithm(secret.algorithm)?;

        // Each algorithm class needs a different input shape:
        //   ECDSA (P-256/P-384): pre-hashed digest
        //   RSA-2048:            PKCS#1 v1.5-encoded DigestInfo block
        let signing_input: Zeroizing<Vec<u8>> = match secret.algorithm {
            Algorithm::EcdsaP256 | Algorithm::EcdsaP384 => {
                Zeroizing::new(sha256(message).to_vec())
            }
            Algorithm::Rsa2048 => {
                let digest = sha256(message);
                Zeroizing::new(pkcs1_v15_emsa_encode_sha256(&digest, 256)?)
            }
            _ => return Err(CryptoError::AlgorithmNotSupported),
        };

        let sig_buffer = yubikey::piv::sign_data(&mut yk, &signing_input, yk_alg, slot)
            .map_err(|_| CryptoError::Backend("yubikey: sign failed"))?;
        Ok(Signature {
            algorithm: secret.algorithm,
            bytes: sig_buffer.to_vec(),
        })
    }
}

/// EMSA-PKCS1-v1_5 encoding (RFC 8017 §9.2) for SHA-256 digests.
/// Wire format: `0x00 0x01 0xFF…0xFF 0x00 DigestInfo(SHA-256, digest)`
/// padded to `em_len` bytes (the RSA modulus byte length).
fn pkcs1_v15_emsa_encode_sha256(digest: &[u8; 32], em_len: usize) -> Result<Vec<u8>> {
    // SHA-256 DigestInfo ASN.1 prefix (RFC 8017 §9.2 note 1).
    const SHA256_PREFIX: &[u8] = &[
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    let t_len = SHA256_PREFIX.len() + digest.len();
    if em_len < t_len + 11 {
        return Err(CryptoError::Backend("yubikey: RSA EM length too small"));
    }
    let ps_len = em_len - t_len - 3;
    let mut out = Vec::with_capacity(em_len);
    out.push(0x00);
    out.push(0x01);
    out.extend(core::iter::repeat(0xff).take(ps_len));
    out.push(0x00);
    out.extend_from_slice(SHA256_PREFIX);
    out.extend_from_slice(digest);
    debug_assert_eq!(out.len(), em_len);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emsa_pkcs1v15_layout_matches_rfc8017_example() {
        let d = [0u8; 32];
        let em = pkcs1_v15_emsa_encode_sha256(&d, 256).unwrap();
        assert_eq!(em.len(), 256);
        assert_eq!(em[0], 0x00);
        assert_eq!(em[1], 0x01);
        let zero_at = 2 + em[2..]
            .iter()
            .position(|&b| b == 0x00)
            .expect("EMSA must contain a 0x00 separator after PS padding");
        assert!(em[2..zero_at].iter().all(|&b| b == 0xff));
        // DigestInfo prefix starts immediately after the separator.
        assert_eq!(em[zero_at + 1], 0x30);
    }

    #[test]
    fn config_debug_redacts_pin_and_mgm() {
        let cfg = YubiKeyConfig::new("9c", "123456", Algorithm::EcdsaP256)
            .with_management_key([0xa5; 24]);
        let s = format!("{cfg:?}");
        assert!(!s.contains("123456"));
        assert!(!s.contains("a5a5"));
        assert!(s.contains("<redacted>"));
    }
}
