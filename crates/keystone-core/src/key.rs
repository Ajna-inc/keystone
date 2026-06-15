//! Key, signature, and handle types.
//!
//! All key bytes are carried as `Vec<u8>` rather than fixed-size
//! arrays because the same `KeyHandle` shape has to cross FFI to JS
//! and Python, where typed-array sizes don't compose.

use alloc::vec::Vec;
use zeroize::ZeroizeOnDrop;

use crate::algorithm::Algorithm;

/// A public key + the algorithm it was generated under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// Which algorithm this key belongs to.
    pub algorithm: Algorithm,
    /// Raw public-key bytes (length is algorithm-dependent).
    pub bytes: Vec<u8>,
}

/// A secret key paired with its algorithm. Bytes are wiped on drop.
#[derive(Clone, ZeroizeOnDrop)]
pub struct SecretKey {
    /// Which algorithm this key belongs to. (`#[zeroize(skip)]` because
    /// `Algorithm` is `Copy` and has nothing to wipe.)
    #[zeroize(skip)]
    pub algorithm: Algorithm,
    /// Raw secret-key bytes (length is algorithm-dependent).
    pub bytes: Vec<u8>,
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretKey")
            .field("algorithm", &self.algorithm)
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// A signature produced by one of the signature algorithms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// Algorithm that produced this signature.
    pub algorithm: Algorithm,
    /// Raw signature bytes (length is algorithm-dependent).
    pub bytes: Vec<u8>,
}

/// A keypair, returned by `Signer::generate` and friends.
#[derive(Debug, Clone)]
pub struct KeyPair {
    /// Public half.
    pub public: PublicKey,
    /// Secret half.
    pub secret: SecretKey,
}

/// A backend-agnostic handle to a key. The bytes themselves may live
/// in software memory (`SoftwareKeyHandle`), on an HSM (`Pkcs11Handle`),
/// or behind a cloud KMS endpoint (`AwsKmsHandle`). Consumers only see
/// `Algorithm` + provider id + opaque identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyHandle {
    /// Algorithm this handle was generated under.
    pub algorithm: Algorithm,
    /// Provider that owns this handle (e.g. "software", "pkcs11",
    /// "aws-kms"). Used to dispatch to the right backend.
    pub provider: &'static str,
    /// Stable identifier; meaning is provider-specific (URI, ARN,
    /// PKCS#11 label, software UUID).
    pub id: alloc::string::String,
    /// Public-key bytes (cached so verify ops don't need the backend).
    pub public_key: Vec<u8>,
}
