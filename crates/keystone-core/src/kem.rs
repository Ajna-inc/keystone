//! Algorithm-agnostic KEM trait. Covers ML-KEM today; X25519 (via
//! DHKEM) and X-Wing fit the same shape and can be added later.

use alloc::vec::Vec;
use zeroize::ZeroizeOnDrop;

use crate::algorithm::Algorithm;
use crate::error::Result;
use crate::key::{PublicKey, SecretKey};

/// A KEM encapsulation public key (alias for the generic `PublicKey`
/// type — kept distinct so call sites can express intent).
pub type EncapsulationKey = PublicKey;

/// A KEM decapsulation secret key.
pub type DecapsulationKey = SecretKey;

/// Output of encapsulation: the ciphertext to send to the holder of
/// the decap key, plus the shared secret the sender already has.
#[derive(Debug, Clone)]
pub struct Encapsulated {
    /// Algorithm that produced this encapsulation.
    pub algorithm: Algorithm,
    /// Ciphertext to transmit to the decapsulator.
    pub ciphertext: Vec<u8>,
    /// Shared secret recovered by both sides.
    pub shared_secret: SharedSecret,
}

/// 32-byte shared secret output by every supported KEM. Wiped on drop.
#[derive(Clone, ZeroizeOnDrop)]
pub struct SharedSecret {
    /// 32-byte secret bytes.
    pub bytes: Vec<u8>,
}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SharedSecret")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// Static-key Diffie-Hellman key agreement (X25519 today; ECDH on
/// other curves can be plugged in the same way). Kept separate from
/// `Kem` because the message shape is different — DH is one-shot
/// public-public, KEM has a sender ciphertext.
pub trait Ecdh {
    /// Generate a fresh Diffie-Hellman keypair for the given
    /// algorithm.
    fn generate(&self, algorithm: Algorithm) -> Result<crate::key::KeyPair>;

    /// Compute the shared secret between our `secret` and the peer's
    /// public key. Returns a 32-byte secret for X25519.
    fn agree(
        &self,
        secret: &crate::key::SecretKey,
        peer_public: &crate::key::PublicKey,
    ) -> Result<SharedSecret>;
}

/// Implementations of a Key Encapsulation Mechanism.
pub trait Kem {
    /// Generate a fresh KEM keypair for the given algorithm.
    fn generate(&self, algorithm: Algorithm) -> Result<crate::key::KeyPair>;

    /// Encapsulate to `peer_public` — produces ciphertext (to send) and
    /// shared secret (already locally held).
    fn encapsulate(&self, peer_public: &EncapsulationKey) -> Result<Encapsulated>;

    /// Decapsulate `ciphertext` under `secret` to recover the same
    /// shared secret the sender produced.
    fn decapsulate(
        &self,
        secret: &DecapsulationKey,
        ciphertext: &[u8],
    ) -> Result<SharedSecret>;
}
