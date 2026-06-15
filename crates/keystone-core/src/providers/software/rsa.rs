//! Software RSA — sign/verify (RSASSA-PSS by default) via the
//! RustCrypto `rsa` crate.
//!
//! Wire format:
//!   - secret key bytes = PKCS#8 DER (RFC 5958 PrivateKeyInfo)
//!   - public key bytes = SubjectPublicKeyInfo (SPKI) DER
//!   - signature bytes  = raw RSA signature (modulus-size bytes)
//!
//! We standardize on PSS with SHA-256 because PKCS#1 v1.5 is
//! considered legacy. Callers that need PKCS#1 v1.5 (e.g. for
//! existing PKI compat) should use the dedicated helper functions
//! below instead of the `Signer` trait dispatch.

use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use rsa::pss::{Signature as PssSignature, SigningKey as PssSigningKey, VerifyingKey as PssVerifyingKey};
use rsa::signature::{
    Keypair as _, RandomizedSigner as _, SignatureEncoding as _, Verifier as _,
};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;

use crate::algorithm::Algorithm;
use crate::error::{CryptoError, Result};
use crate::key::{KeyPair, PublicKey, SecretKey, Signature};
// rsa 0.9 still uses rand_core 0.6, so we route through the aliased
// dep instead of our 0.10-based `rng::OsRng`.
use rand_core_06::OsRng;

pub fn generate(algorithm: Algorithm) -> Result<KeyPair> {
    let bits = algorithm
        .rsa_bits()
        .ok_or(CryptoError::AlgorithmNotSupported)?;
    let mut rng = OsRng;
    let sk = RsaPrivateKey::new(&mut rng, bits)
        .map_err(|_| CryptoError::Backend("rsa: keygen failed"))?;
    let pk = RsaPublicKey::from(&sk);
    let sk_der = sk
        .to_pkcs8_der()
        .map_err(|_| CryptoError::Backend("rsa: pkcs8 encode"))?;
    let pk_der = pk
        .to_public_key_der()
        .map_err(|_| CryptoError::Backend("rsa: spki encode"))?;
    Ok(KeyPair {
        public: PublicKey {
            algorithm,
            bytes: pk_der.as_bytes().to_vec(),
        },
        secret: SecretKey {
            algorithm,
            bytes: sk_der.as_bytes().to_vec(),
        },
    })
}

pub fn sign(secret: &SecretKey, message: &[u8]) -> Result<Signature> {
    let sk = RsaPrivateKey::from_pkcs8_der(&secret.bytes)
        .map_err(|_| CryptoError::InvalidKey)?;
    let signing: PssSigningKey<Sha256> = PssSigningKey::new(sk);
    let mut rng = OsRng;
    let sig: PssSignature = signing.sign_with_rng(&mut rng, message);
    Ok(Signature {
        algorithm: secret.algorithm,
        bytes: sig.to_bytes().to_vec(),
    })
}

pub fn verify(
    public: &PublicKey,
    message: &[u8],
    signature: &Signature,
) -> Result<()> {
    let pk = RsaPublicKey::from_public_key_der(&public.bytes)
        .map_err(|_| CryptoError::InvalidKey)?;
    let verifying: PssVerifyingKey<Sha256> = PssVerifyingKey::new(pk);
    let sig = PssSignature::try_from(signature.bytes.as_slice())
        .map_err(|_| CryptoError::InvalidSignature)?;
    verifying
        .verify(message, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}
