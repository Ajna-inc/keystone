//! TPM 2.0 provider for `keystone`.
//!
//! Gated behind the `enabled` feature because it pulls in the
//! `tss-esapi` C bindings — workspaces without `tpm2-tss` libraries
//! installed need to be able to skip this crate.
//!
//! Algorithms supported (TPM 2.0 spec):
//!   - ECDSA P-256 / P-384
//!   - RSA-2048 / 4096 (PKCS#1 v1.5 + PSS)
//!
//! Keys live in the TPM's hierarchy (Endorsement / Storage / Owner)
//! and are referenced by persistent handle (`0x81xxxxxx`). Generation
//! and persistence are operator concerns — use `tpm2_create` +
//! `tpm2_evictcontrol` from `tpm2-tools` to provision the keys.

#![deny(missing_docs)]

#[cfg(feature = "enabled")]
mod inner;

#[cfg(feature = "enabled")]
pub use inner::{TpmConfig, TpmSigner};

#[cfg(not(feature = "enabled"))]
/// Placeholder so the crate can be referenced unconditionally; enable
/// the `enabled` feature to get the real implementation.
pub struct TpmSigner;
