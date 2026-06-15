//! Single error type carried across every FFI boundary.

/// Result alias used throughout the crate.
pub type Result<T> = core::result::Result<T, CryptoError>;

/// Crate-wide error type. Variants are stable across versions so they
/// can be mapped to FFI error codes.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum CryptoError {
    /// The algorithm string did not match any known variant.
    UnknownAlgorithm,
    /// The algorithm is recognized but not compiled into this build
    /// (cargo feature disabled).
    AlgorithmDisabled,
    /// The algorithm is recognized but not applicable for this
    /// operation (e.g. trying to sign with a KEM algorithm).
    AlgorithmNotSupported,
    /// Public or secret key was the wrong length / shape.
    InvalidKey,
    /// Signature was the wrong length, malformed, or failed verification.
    InvalidSignature,
    /// KEM ciphertext failed validation or decapsulation rejected it.
    InvalidCiphertext,
    /// AEAD decryption failed (auth tag mismatch or short input).
    DecryptionFailed,
    /// Underlying RNG returned an error.
    RngFailure,
    /// Catch-all for backend errors the caller can't act on.
    Backend(&'static str),
}

impl core::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownAlgorithm => f.write_str("unknown algorithm identifier"),
            Self::AlgorithmDisabled => f.write_str("algorithm not enabled in this build"),
            Self::AlgorithmNotSupported => f.write_str("algorithm not supported for this operation"),
            Self::InvalidKey => f.write_str("invalid key"),
            Self::InvalidSignature => f.write_str("invalid signature"),
            Self::InvalidCiphertext => f.write_str("invalid ciphertext"),
            Self::DecryptionFailed => f.write_str("AEAD decryption failed"),
            Self::RngFailure => f.write_str("random number generator failure"),
            Self::Backend(s) => write!(f, "backend error: {s}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for CryptoError {}
