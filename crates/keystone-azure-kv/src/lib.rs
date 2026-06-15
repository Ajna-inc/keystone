//! Azure Key Vault provider for `keystone`.
//!
//! Auth uses a caller-supplied Azure AD access token (audience
//! `https://vault.azure.net`). DefaultAzureCredential, env-based,
//! managed-identity, and SP credential strategies are out of scope —
//! get a token from your preferred chain and pass it in.
//!
//! Supported algorithms (subset of Key Vault):
//!   - ECDSA P-256 (`ES256`)
//!   - ECDSA P-384 (`ES384`)
//!
//! secp256k1 and Ed25519 are NOT supported by Azure Key Vault as of
//! mid-2026.

#![deny(missing_docs)]

mod signer;

pub use signer::{AzureKvConfig, AzureKvSigner};
