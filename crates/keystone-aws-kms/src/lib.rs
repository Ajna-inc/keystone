//! AWS KMS provider for `keystone`.
//!
//! Signs via AWS KMS — keys never leave AWS. Supports the algorithms
//! KMS itself supports (mid-2026):
//!   - secp256k1 ECDSA (`ECC_SECG_P256K1` → `ECDSA_SHA_256`)
//!   - ECDSA P-256 (`ECC_NIST_P256` → `ECDSA_SHA_256`)
//!   - ECDSA P-384 (`ECC_NIST_P384` → `ECDSA_SHA_384`)
//!
//! Ed25519 is not supported by AWS KMS as of mid-2026. ML-DSA / ML-KEM
//! are not supported either — use the software provider for those.

#![deny(missing_docs)]

mod signer;

pub use signer::{AwsKmsConfig, AwsKmsSigner};
