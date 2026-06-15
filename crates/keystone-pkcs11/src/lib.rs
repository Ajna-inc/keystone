//! PKCS#11 provider for `keystone`.
//!
//! Works against any PKCS#11 v2.40+ token: SoftHSM, AWS CloudHSM
//! (just point at `libcloudhsm_pkcs11.so`), Luna, YubiHSM, Nitrokey,
//! Azure Dedicated HSM, etc.
//!
//! Supported algorithms — limited by what current HSM vendors
//! actually ship:
//!   - ECDSA secp256k1 (CKM_ECDSA + curve OID)
//!   - Ed25519 (CKM_EDDSA, requires PKCS#11 v3.0+ tokens)
//!
//! ML-DSA / ML-KEM are explicitly NOT supported here — no PKCS#11
//! mechanism has been standardized yet. Use the software provider
//! in hybrid mode for the post-quantum leg.

#![deny(missing_docs)]

mod config;
mod ecdsa;
mod ed25519;
mod session;
mod signer;

pub use config::{Pkcs11Config, Pkcs11KeySpec};
pub use signer::Pkcs11Signer;

/// Re-export so consumers don't need to depend on `cryptoki` directly
/// just to read error messages.
pub use cryptoki::error::Error as CryptokiError;
