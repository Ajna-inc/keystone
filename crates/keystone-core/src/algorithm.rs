//! Algorithm identifiers — the single string-comparable enum that
//! crosses every FFI boundary. JS/Python/Swift consumers pick by
//! variant name; Rust consumers match on the enum.

use core::fmt;

/// Algorithm identifier used everywhere a primitive is selected at
/// runtime. Each variant maps to exactly one underlying implementation
/// (see `providers/`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    // ─── Post-quantum signatures (FIPS 204 / ML-DSA) ───
    /// ML-DSA-44 — NIST cat 2, ~128-bit symmetric equivalent.
    MlDsa44,
    /// ML-DSA-65 — NIST cat 3, ~192-bit. The recommended ML-DSA set.
    MlDsa65,
    /// ML-DSA-87 — NIST cat 5, ~256-bit.
    MlDsa87,

    // ─── Post-quantum signatures (FIPS 205 / SLH-DSA, stateless hash-based) ───
    /// SLH-DSA-SHA2-128s — cat 1, small signature, slower.
    SlhDsaSha2_128s,
    /// SLH-DSA-SHA2-128f — cat 1, fast variant.
    SlhDsaSha2_128f,
    /// SLH-DSA-SHA2-192s — cat 3, small signature.
    SlhDsaSha2_192s,
    /// SLH-DSA-SHA2-256s — cat 5, small signature.
    SlhDsaSha2_256s,

    // ─── Post-quantum KEM (FIPS 203 / ML-KEM) ───
    /// ML-KEM-512 — NIST cat 1.
    MlKem512,
    /// ML-KEM-768 — NIST cat 3. The recommended ML-KEM set.
    MlKem768,
    /// ML-KEM-1024 — NIST cat 5.
    MlKem1024,

    // ─── Classical signatures ───
    /// Ed25519 (RFC 8032).
    Ed25519,
    /// ECDSA over secp256k1 (Bitcoin / Ethereum curve).
    EcdsaSecp256k1,
    /// ECDSA over NIST P-256 (secp256r1, prime256v1).
    EcdsaP256,
    /// ECDSA over NIST P-384 (secp384r1).
    EcdsaP384,
    /// ECDSA over NIST P-521 (secp521r1) — KMS-only on most clouds.
    EcdsaP521,

    /// RSA-2048 signing/encryption (RSASSA-PSS or PKCS#1 v1.5 — caller picks).
    Rsa2048,
    /// RSA-3072 signing/encryption.
    Rsa3072,
    /// RSA-4096 signing/encryption.
    Rsa4096,

    // ─── Classical key agreement ───
    /// X25519 (RFC 7748).
    X25519,
    /// ECDH on NIST P-256.
    EcdhP256,
    /// ECDH on NIST P-384.
    EcdhP384,

    // ─── Symmetric AEAD ───
    /// AES-256-GCM (NIST SP 800-38D).
    Aes256Gcm,
    /// AES-128-GCM (NIST SP 800-38D).
    Aes128Gcm,
    /// ChaCha20-Poly1305 (RFC 8439).
    ChaCha20Poly1305,
}

impl Algorithm {
    /// Stable lowercase string identifier suitable for wire formats
    /// (JWA-style). NEVER change these without a major version bump.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ml-dsa-44",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
            Self::SlhDsaSha2_128s => "slh-dsa-sha2-128s",
            Self::SlhDsaSha2_128f => "slh-dsa-sha2-128f",
            Self::SlhDsaSha2_192s => "slh-dsa-sha2-192s",
            Self::SlhDsaSha2_256s => "slh-dsa-sha2-256s",
            Self::MlKem512 => "ml-kem-512",
            Self::MlKem768 => "ml-kem-768",
            Self::MlKem1024 => "ml-kem-1024",
            Self::Ed25519 => "ed25519",
            Self::EcdsaSecp256k1 => "ecdsa-secp256k1",
            Self::EcdsaP256 => "ecdsa-p256",
            Self::EcdsaP384 => "ecdsa-p384",
            Self::EcdsaP521 => "ecdsa-p521",
            Self::Rsa2048 => "rsa-2048",
            Self::Rsa3072 => "rsa-3072",
            Self::Rsa4096 => "rsa-4096",
            Self::X25519 => "x25519",
            Self::EcdhP256 => "ecdh-p256",
            Self::EcdhP384 => "ecdh-p384",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
        }
    }

    /// True for signing/verification algorithms.
    pub const fn is_signature(self) -> bool {
        matches!(
            self,
            Self::MlDsa44
                | Self::MlDsa65
                | Self::MlDsa87
                | Self::SlhDsaSha2_128s
                | Self::SlhDsaSha2_128f
                | Self::SlhDsaSha2_192s
                | Self::SlhDsaSha2_256s
                | Self::Ed25519
                | Self::EcdsaSecp256k1
                | Self::EcdsaP256
                | Self::EcdsaP384
                | Self::EcdsaP521
                | Self::Rsa2048
                | Self::Rsa3072
                | Self::Rsa4096
        )
    }

    /// True for KEM algorithms (encapsulate / decapsulate).
    pub const fn is_kem(self) -> bool {
        matches!(self, Self::MlKem512 | Self::MlKem768 | Self::MlKem1024)
    }

    /// True for static-key Diffie-Hellman key agreement.
    pub const fn is_ecdh(self) -> bool {
        matches!(self, Self::X25519 | Self::EcdhP256 | Self::EcdhP384)
    }

    /// True for symmetric AEAD ciphers.
    pub const fn is_aead(self) -> bool {
        matches!(
            self,
            Self::Aes256Gcm | Self::Aes128Gcm | Self::ChaCha20Poly1305
        )
    }

    /// True if this algorithm is classically secure but vulnerable to
    /// a sufficiently large quantum computer. Useful for hybrid-mode
    /// policy decisions.
    pub const fn is_post_quantum(self) -> bool {
        matches!(
            self,
            Self::MlDsa44
                | Self::MlDsa65
                | Self::MlDsa87
                | Self::SlhDsaSha2_128s
                | Self::SlhDsaSha2_128f
                | Self::SlhDsaSha2_192s
                | Self::SlhDsaSha2_256s
                | Self::MlKem512
                | Self::MlKem768
                | Self::MlKem1024
        )
    }

    /// True for RSA algorithms (any modulus size).
    pub const fn is_rsa(self) -> bool {
        matches!(self, Self::Rsa2048 | Self::Rsa3072 | Self::Rsa4096)
    }

    /// RSA modulus size in bits, or `None` for non-RSA algorithms.
    pub const fn rsa_bits(self) -> Option<usize> {
        match self {
            Self::Rsa2048 => Some(2048),
            Self::Rsa3072 => Some(3072),
            Self::Rsa4096 => Some(4096),
            _ => None,
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::str::FromStr for Algorithm {
    type Err = crate::CryptoError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "ml-dsa-44" => Self::MlDsa44,
            "ml-dsa-65" => Self::MlDsa65,
            "ml-dsa-87" => Self::MlDsa87,
            "slh-dsa-sha2-128s" => Self::SlhDsaSha2_128s,
            "slh-dsa-sha2-128f" => Self::SlhDsaSha2_128f,
            "slh-dsa-sha2-192s" => Self::SlhDsaSha2_192s,
            "slh-dsa-sha2-256s" => Self::SlhDsaSha2_256s,
            "ml-kem-512" => Self::MlKem512,
            "ml-kem-768" => Self::MlKem768,
            "ml-kem-1024" => Self::MlKem1024,
            "ed25519" => Self::Ed25519,
            "ecdsa-secp256k1" => Self::EcdsaSecp256k1,
            "ecdsa-p256" => Self::EcdsaP256,
            "ecdsa-p384" => Self::EcdsaP384,
            "ecdsa-p521" => Self::EcdsaP521,
            "rsa-2048" => Self::Rsa2048,
            "rsa-3072" => Self::Rsa3072,
            "rsa-4096" => Self::Rsa4096,
            "x25519" => Self::X25519,
            "ecdh-p256" => Self::EcdhP256,
            "ecdh-p384" => Self::EcdhP384,
            "aes-256-gcm" => Self::Aes256Gcm,
            "aes-128-gcm" => Self::Aes128Gcm,
            "chacha20-poly1305" => Self::ChaCha20Poly1305,
            _ => return Err(crate::CryptoError::UnknownAlgorithm),
        })
    }
}
