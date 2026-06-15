//! Algorithm-agnostic `Signer` + `Verifier` traits.
//!
//! Every signing algorithm (ML-DSA, Ed25519, ECDSA, …) implements the
//! same two traits. Higher layers (Software / PKCS#11 / AWS-KMS) take
//! a `&dyn Signer` so they don't have to know which primitive is in
//! use.

use crate::error::Result;
use crate::key::{KeyPair, PublicKey, SecretKey, Signature};

/// Produces signatures.
///
/// Implementations are owned by the *provider* (e.g. `SoftwareSigner`,
/// `Pkcs11Signer`). Each provider supports a subset of `Algorithm`
/// values; calls to an unsupported algorithm return
/// `CryptoError::AlgorithmNotSupported`.
pub trait Signer {
    /// Generate a fresh keypair for the given algorithm.
    fn generate(&self, algorithm: crate::Algorithm) -> Result<KeyPair>;

    /// Sign `message` with `secret`. The returned signature carries
    /// the algorithm so verification can route correctly.
    fn sign(&self, secret: &SecretKey, message: &[u8]) -> Result<Signature>;
}

/// Verifies signatures. Decoupled from `Signer` because a verifier
/// only needs the public key — never the secret — so it composes
/// cleanly with cold storage / over-the-wire scenarios.
pub trait Verifier {
    /// Verify `signature` over `message` under `public`. Returns
    /// `Ok(())` on success, `CryptoError::InvalidSignature` on failure.
    /// `Ok(())` MUST NOT be returned for a bad signature.
    fn verify(
        &self,
        public: &PublicKey,
        message: &[u8],
        signature: &Signature,
    ) -> Result<()>;
}
