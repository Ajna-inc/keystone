//! Secure-mobile trait stub.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

use keystone_core::algorithm::Algorithm;
use keystone_core::error::{CryptoError, Result};
use keystone_core::key::{KeyPair, PublicKey, SecretKey, Signature};
use keystone_core::signer::Signer;

use std::sync::{Arc, RwLock};

/// Bridge trait the host app implements.
pub trait SecureMobileBridge: Send + Sync {
    /// Generate a new enclave-resident key for the given algorithm and label.
    fn generate(&self, algorithm: Algorithm, label: &str) -> Result<Vec<u8>>;

    /// Sign with the key referenced by `label`.
    fn sign(&self, algorithm: Algorithm, label: &str, message: &[u8]) -> Result<Vec<u8>>;

    /// Read the public key for an existing label.
    fn public_key(&self, algorithm: Algorithm, label: &str) -> Result<Vec<u8>>;

    /// Delete the key referenced by `label` from secure storage.
    fn delete(&self, label: &str) -> Result<()>;
}

static BRIDGE: RwLock<Option<Arc<dyn SecureMobileBridge>>> = RwLock::new(None);

/// Register the host-side bridge.
pub fn register_bridge(bridge: Arc<dyn SecureMobileBridge>) {
    let mut guard = BRIDGE.write().unwrap_or_else(|p| p.into_inner());
    *guard = Some(bridge);
}

/// Unregister the bridge.
pub fn unregister_bridge() {
    let mut guard = BRIDGE.write().unwrap_or_else(|p| p.into_inner());
    *guard = None;
}

fn with_bridge<F, R>(f: F) -> Result<R>
where
    F: FnOnce(&Arc<dyn SecureMobileBridge>) -> Result<R>,
{
    let guard = BRIDGE.read().unwrap_or_else(|p| p.into_inner());
    match guard.as_ref() {
        Some(arc) => {
            let bridge = arc.clone();
            drop(guard);
            f(&bridge)
        }
        None => Err(CryptoError::Backend(
            "secure-mobile: bridge not registered (host app must call register_bridge at boot)",
        )),
    }
}

/// Signer that routes through the registered `SecureMobileBridge`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SecureMobileSigner;

impl SecureMobileSigner {
    /// Delete the enclave key referenced by `secret`.
    pub fn delete(&self, secret: &SecretKey) -> Result<()> {
        let label = core::str::from_utf8(&secret.bytes).map_err(|_| CryptoError::InvalidKey)?;
        with_bridge(|b| b.delete(label))
    }
}

impl Signer for SecureMobileSigner {
    fn generate(&self, algorithm: Algorithm) -> Result<KeyPair> {
        let label = uuid_label()?;
        let public_bytes = with_bridge(|b| b.generate(algorithm, &label))?;
        Ok(KeyPair {
            public: PublicKey {
                algorithm,
                bytes: public_bytes,
            },
            secret: SecretKey {
                algorithm,
                bytes: label.into_bytes(),
            },
        })
    }

    fn sign(&self, secret: &SecretKey, message: &[u8]) -> Result<Signature> {
        let label = core::str::from_utf8(&secret.bytes).map_err(|_| CryptoError::InvalidKey)?;
        let sig = with_bridge(|b| b.sign(secret.algorithm, label, message))?;
        Ok(Signature {
            algorithm: secret.algorithm,
            bytes: sig,
        })
    }
}

fn uuid_label() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| CryptoError::RngFailure)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_label_is_v4_format() {
        let l = uuid_label().expect("rng");
        assert_eq!(l.len(), 36);
        assert_eq!(l.chars().nth(14), Some('4'));
        assert!(matches!(l.chars().nth(19), Some('8' | '9' | 'a' | 'b')));
    }

    #[test]
    fn no_bridge_returns_backend_error() {
        unregister_bridge();
        let s = SecureMobileSigner;
        let r = s.generate(Algorithm::Ed25519);
        assert!(r.is_err());
    }
}
