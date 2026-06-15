//! Software ML-DSA-44/65/87 via the RustCrypto `ml-dsa` crate.
//!
//! Wire format:
//!   - secret key bytes = 32-byte FIPS-204 seed (Algorithm 1's ξ).
//!     We store the compact seed; the expanded key is derived on
//!     each sign call. Keeps wallet storage small (32 B vs ~4 kB).
//!   - public key bytes = `VerifyingKey::encode()` (Algorithm 22).
//!     Sizes: 1312 / 1952 / 2592 B for 44/65/87.
//!   - signature bytes  = `Signature::encode()` (Algorithm 26).
//!     Sizes: 2420 / 3309 / 4627 B for 44/65/87.

use ml_dsa::signature::{Keypair, Signer as MlDsaSign, Verifier as MlDsaVerify};
use ml_dsa::{
    EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed,
    Signature as MlDsaSignatureType, SigningKey, VerifyingKey,
};

use crate::algorithm::Algorithm;
use crate::error::{CryptoError, Result};
use crate::key::{KeyPair, PublicKey, SecretKey, Signature};

/// Length of an ML-DSA seed in bytes (FIPS 204 §3.6.1).
const SEED_LEN: usize = 32;

pub fn generate(algorithm: Algorithm) -> Result<KeyPair> {
    match algorithm {
        Algorithm::MlDsa44 => generate_for::<MlDsa44>(algorithm),
        Algorithm::MlDsa65 => generate_for::<MlDsa65>(algorithm),
        Algorithm::MlDsa87 => generate_for::<MlDsa87>(algorithm),
        _ => Err(CryptoError::AlgorithmNotSupported),
    }
}

fn generate_for<P: MlDsaParams>(algorithm: Algorithm) -> Result<KeyPair> {
    let mut seed_bytes = [0u8; SEED_LEN];
    getrandom::fill(&mut seed_bytes).map_err(|_| CryptoError::RngFailure)?;
    let seed: Seed = seed_bytes.into();
    let sk = SigningKey::<P>::from_seed(&seed);
    let vk = sk.verifying_key();
    Ok(KeyPair {
        public: PublicKey {
            algorithm,
            bytes: vk.encode().to_vec(),
        },
        secret: SecretKey {
            algorithm,
            bytes: seed_bytes.to_vec(),
        },
    })
}

pub fn sign(secret: &SecretKey, message: &[u8]) -> Result<Signature> {
    match secret.algorithm {
        Algorithm::MlDsa44 => sign_for::<MlDsa44>(secret, message),
        Algorithm::MlDsa65 => sign_for::<MlDsa65>(secret, message),
        Algorithm::MlDsa87 => sign_for::<MlDsa87>(secret, message),
        _ => Err(CryptoError::AlgorithmNotSupported),
    }
}

fn sign_for<P: MlDsaParams>(secret: &SecretKey, message: &[u8]) -> Result<Signature> {
    if secret.bytes.len() != SEED_LEN {
        return Err(CryptoError::InvalidKey);
    }
    let mut seed_bytes = [0u8; SEED_LEN];
    seed_bytes.copy_from_slice(&secret.bytes);
    let seed: Seed = seed_bytes.into();
    let sk = SigningKey::<P>::from_seed(&seed);
    let sig: MlDsaSignatureType<P> = sk.sign(message);
    Ok(Signature {
        algorithm: secret.algorithm,
        bytes: sig.encode().to_vec(),
    })
}

pub fn verify(
    public: &PublicKey,
    message: &[u8],
    signature: &Signature,
) -> Result<()> {
    match public.algorithm {
        Algorithm::MlDsa44 => verify_for::<MlDsa44>(public, message, signature),
        Algorithm::MlDsa65 => verify_for::<MlDsa65>(public, message, signature),
        Algorithm::MlDsa87 => verify_for::<MlDsa87>(public, message, signature),
        _ => Err(CryptoError::AlgorithmNotSupported),
    }
}

fn verify_for<P: MlDsaParams>(
    public: &PublicKey,
    message: &[u8],
    signature: &Signature,
) -> Result<()> {
    let enc_vk = EncodedVerifyingKey::<P>::try_from(public.bytes.as_slice())
        .map_err(|_| CryptoError::InvalidKey)?;
    let vk = VerifyingKey::<P>::decode(&enc_vk);
    let sig = MlDsaSignatureType::<P>::decode(
        &<MlDsaSignatureType<P> as ml_dsa::SignatureEncoding>::Repr::try_from(
            signature.bytes.as_slice(),
        )
        .map_err(|_| CryptoError::InvalidSignature)?,
    )
    .ok_or(CryptoError::InvalidSignature)?;
    vk.verify(message, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}
