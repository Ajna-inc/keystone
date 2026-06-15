//! Provider implementations.
//!
//! Each provider supplies one or more of the core traits (`Signer`,
//! `Verifier`, `Kem`). Software is the only provider compiled into
//! this crate; HSM/cloud-KMS providers live in sibling crates so
//! their heavy SDK deps don't pull into every consumer.

pub mod software;

pub use software::SoftwareSigner;
#[cfg(feature = "pq-mlkem")]
pub use software::SoftwareKem;
