//! GCP Cloud KMS provider for `keystone`.
//!
//! Signs via Cloud KMS over HTTPS. Auth uses a caller-supplied
//! OAuth2 access token — get one from `gcloud auth print-access-token`
//! or the GCE/GKE metadata server (`/computeMetadata/v1/instance/
//! service-accounts/default/token`). Rolling your own token fetcher
//! keeps this crate dependency-light.
//!
//! Supported algorithms (subset of GCP KMS — only what we map to
//! keystone-core's Algorithm enum):
//!   - Ed25519 (`EC_SIGN_ED25519`)
//!   - ECDSA P-256 (`EC_SIGN_P256_SHA256`)
//!   - ECDSA P-384 (`EC_SIGN_P384_SHA384`)
//!
//! secp256k1 is NOT supported by GCP KMS as of mid-2026.
//! ML-DSA / ML-KEM are not supported either.

#![deny(missing_docs)]

mod signer;

pub use signer::{GcpKmsConfig, GcpKmsSigner};
