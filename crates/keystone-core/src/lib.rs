//! # keystone-core
//!
//! Algorithm-agnostic `Signer` + `Kem` + symmetric surface backed by
//! RustCrypto crates. Pure Rust, `no_std`-friendly, WASM-clean.
//!
//! The crate is a thin curation layer: it picks one well-maintained
//! implementation per primitive, normalizes them behind a small set
//! of traits, and exposes a single [`Algorithm`] enum so consumers
//! (Rust, JS via WASM, Python via FFI) can pick a primitive at
//! runtime without knowing which crate provides it.

#![cfg_attr(not(feature = "std"), no_std)]
#![deny(missing_docs)]
#![deny(unsafe_code)]

extern crate alloc;

pub mod algorithm;
pub mod error;
pub mod key;
pub mod signer;
pub mod kem;
pub mod providers;
pub mod rng;
pub mod sig_format;
#[cfg(feature = "hpke-suite")]
pub mod hpke;

#[cfg(feature = "aead")]
pub mod aead;
#[cfg(feature = "kdf")]
pub mod kdf;
#[cfg(feature = "mac")]
pub mod mac;
#[cfg(feature = "hash")]
pub mod hash;

pub use algorithm::Algorithm;
pub use error::{CryptoError, Result};
pub use key::{KeyHandle, PublicKey, SecretKey, Signature};
pub use signer::{Signer, Verifier};
pub use kem::{Ecdh, Kem, EncapsulationKey, DecapsulationKey, Encapsulated, SharedSecret};

/// Crate version string for runtime introspection (e.g. WASM `version()`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
