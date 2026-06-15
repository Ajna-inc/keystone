//! `Pkcs11Signer` — implements `keystone_core::Signer` for PKCS#11 token keys.

use core::fmt;

use cryptoki::context::Pkcs11;
use once_cell::sync::OnceCell;

use keystone_core::algorithm::Algorithm;
use keystone_core::error::{CryptoError, Result};
use keystone_core::key::{KeyPair, PublicKey, SecretKey, Signature};
use keystone_core::signer::Signer;

use crate::config::{Pkcs11Config, Pkcs11KeySpec};
use crate::{ecdsa, ed25519, session};

/// PKCS#11-backed signer. `SecretKey` values carry the label, not key bytes.
pub struct Pkcs11Signer {
    cfg: Pkcs11Config,
    ctx: OnceCell<Pkcs11>,
}

impl Pkcs11Signer {
    /// Construct from a connection config.
    pub fn new(cfg: Pkcs11Config) -> Self {
        Self {
            cfg,
            ctx: OnceCell::new(),
        }
    }

    fn ctx(&self) -> Result<&Pkcs11> {
        self.ctx.get_or_try_init(|| session::load_module(&self.cfg))
    }

    /// Read the public key for an existing token key.
    pub fn public_key(&self, algorithm: Algorithm, spec: &Pkcs11KeySpec) -> Result<PublicKey> {
        let ctx = self.ctx()?;
        let sess = session::open_session(ctx, &self.cfg)?;
        let bytes = match algorithm {
            Algorithm::EcdsaSecp256k1 => {
                let (_, pub_h) = ecdsa::find_secp256k1_key_pair(&sess, &spec.label)?;
                ecdsa::read_public_key(&sess, pub_h)?
            }
            Algorithm::EcdsaP256 => {
                let (_, pub_h) = ecdsa::find_p256_key_pair(&sess, &spec.label)?;
                ecdsa::read_public_key(&sess, pub_h)?
            }
            Algorithm::Ed25519 => {
                let (_, pub_h) = ed25519::find_key_pair(&sess, &spec.label)?;
                ed25519::read_public_key(&sess, pub_h)?
            }
            _ => return Err(CryptoError::AlgorithmNotSupported),
        };
        Ok(PublicKey { algorithm, bytes })
    }

    /// Sign `message` with the key identified by `spec`.
    pub fn sign_with_label(
        &self,
        algorithm: Algorithm,
        spec: &Pkcs11KeySpec,
        message: &[u8],
    ) -> Result<Signature> {
        let ctx = self.ctx()?;
        let sess = session::open_session(ctx, &self.cfg)?;
        let bytes = match algorithm {
            Algorithm::EcdsaSecp256k1 => {
                let (priv_h, _) = ecdsa::find_secp256k1_key_pair(&sess, &spec.label)?;
                ecdsa::sign(&sess, priv_h, message, /* low_s */ true)?.to_vec()
            }
            Algorithm::EcdsaP256 => {
                let (priv_h, _) = ecdsa::find_p256_key_pair(&sess, &spec.label)?;
                ecdsa::sign(&sess, priv_h, message, /* low_s */ false)?.to_vec()
            }
            Algorithm::Ed25519 => {
                let (priv_h, _) = ed25519::find_key_pair(&sess, &spec.label)?;
                ed25519::sign(&sess, priv_h, message)?.to_vec()
            }
            _ => return Err(CryptoError::AlgorithmNotSupported),
        };
        Ok(Signature { algorithm, bytes })
    }
}

impl fmt::Debug for Pkcs11Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs11Signer")
            .field("cfg", &self.cfg)
            .field("ctx_initialized", &self.ctx.get().is_some())
            .finish()
    }
}

impl Signer for Pkcs11Signer {
    fn generate(&self, _algorithm: Algorithm) -> Result<KeyPair> {
        Err(CryptoError::Backend(
            "pkcs11 keygen must go through operator tooling (pkcs11-tool / vendor admin)",
        ))
    }

    fn sign(&self, secret: &SecretKey, message: &[u8]) -> Result<Signature> {
        let label = core::str::from_utf8(&secret.bytes).map_err(|_| CryptoError::InvalidKey)?;
        let spec = Pkcs11KeySpec {
            label: label.to_string(),
        };
        self.sign_with_label(secret.algorithm, &spec, message)
    }
}
