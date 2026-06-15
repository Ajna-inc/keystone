//! macOS Keychain provider for `keystone`.
//!
//! Uses `security-framework` to talk to the Keychain APIs. Keys
//! are referenced by label and can be marked as biometry-gated
//! (Touch ID prompt on each sign) via the host UI policy at
//! provisioning time.
//!
//! Algorithms exposed today (Apple security framework supports
//! more — wire as needed):
//!   - ECDSA P-256 (secp256r1)
//!   - RSA-2048 / 4096
//!
//! Off-macOS builds compile to a stub that always returns
//! `Backend("keychain: macOS-only provider")` so the crate can sit
//! in a cross-platform workspace.

#![deny(missing_docs)]

use keystone_core::algorithm::Algorithm;
use keystone_core::error::{CryptoError, Result};
use keystone_core::key::{KeyPair, SecretKey, Signature};
use keystone_core::signer::Signer;

/// Configuration for a `KeychainSigner`.
#[derive(Debug, Clone)]
pub struct KeychainConfig {
    /// Key label (kSecAttrLabel).
    pub label: String,
    /// Algorithm the key was provisioned with.
    pub expected_algorithm: Algorithm,
}

/// macOS Keychain backed signer.
#[derive(Debug, Clone)]
pub struct KeychainSigner {
    cfg: KeychainConfig,
}

impl KeychainSigner {
    /// Construct.
    pub fn new(cfg: KeychainConfig) -> Self {
        Self { cfg }
    }
}

#[cfg(target_os = "macos")]
mod impl_macos {
    use super::*;
    use security_framework::item::{ItemClass, ItemSearchOptions, Reference, SearchResult};

    pub fn find_private_key(label: &str) -> Result<security_framework::key::SecKey> {
        let mut search = ItemSearchOptions::new();
        search.class(ItemClass::key());
        search.label(label);
        search.load_refs(true);
        let results = search
            .search()
            .map_err(|_| CryptoError::Backend("keychain: search failed"))?;
        for r in results {
            if let SearchResult::Ref(Reference::Key(k)) = r {
                return Ok(k);
            }
        }
        Err(CryptoError::Backend("keychain: key not found by label"))
    }

    pub fn sign(label: &str, algorithm: Algorithm, message: &[u8]) -> Result<Vec<u8>> {
        use security_framework::key::Algorithm as SecAlgo;
        let key = find_private_key(label)?;
        let sec_alg = match algorithm {
            Algorithm::EcdsaP256 => SecAlgo::ECDSASignatureMessageX962SHA256,
            Algorithm::Rsa2048 | Algorithm::Rsa4096 => SecAlgo::RSASignatureMessagePSSSHA256,
            _ => return Err(CryptoError::AlgorithmNotSupported),
        };
        key.create_signature(sec_alg, message)
            .map_err(|_| CryptoError::Backend("keychain: SecKeyCreateSignature failed"))
    }
}

impl Signer for KeychainSigner {
    fn generate(&self, _algorithm: Algorithm) -> Result<KeyPair> {
        Err(CryptoError::Backend(
            "keychain keygen needs ACL/biometry policy — use SecKeyCreateRandomKey from host code",
        ))
    }

    fn sign(&self, secret: &SecretKey, message: &[u8]) -> Result<Signature> {
        if secret.algorithm != self.cfg.expected_algorithm {
            return Err(CryptoError::Backend(
                "keychain: SecretKey.algorithm does not match the signer's expected_algorithm",
            ));
        }
        let label = core::str::from_utf8(&secret.bytes).map_err(|_| CryptoError::InvalidKey)?;
        if label != self.cfg.label {
            return Err(CryptoError::Backend(
                "keychain: SecretKey label does not match the signer's configured label",
            ));
        }
        let _ = label;
        #[cfg(target_os = "macos")]
        {
            let bytes = impl_macos::sign(label, secret.algorithm, message)?;
            return Ok(Signature {
                algorithm: secret.algorithm,
                bytes,
            });
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (secret, message);
            Err(CryptoError::Backend("keychain: macOS-only provider"))
        }
    }
}
