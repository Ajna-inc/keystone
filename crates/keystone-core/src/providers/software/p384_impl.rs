//! Software ECDSA / ECDH over NIST P-384 (secp384r1).

use p384::ecdsa::{
    signature::{Signer as P384Signer, Verifier as P384Verifier},
    Signature as P384Sig, SigningKey, VerifyingKey,
};
use p384::elliptic_curve::sec1::ToEncodedPoint;
use p384::{PublicKey as P384Public, SecretKey as P384Secret};

use crate::algorithm::Algorithm;
use crate::error::{CryptoError, Result};
use crate::kem::SharedSecret;
use crate::key::{KeyPair, PublicKey, SecretKey, Signature};

const SCALAR_LEN: usize = 48;
const COMPRESSED_PK_LEN: usize = 49;
const COMPACT_SIG_LEN: usize = 96;

pub fn generate() -> Result<KeyPair> {
    let mut buf = [0u8; SCALAR_LEN];
    let sk = loop {
        getrandom::fill(&mut buf).map_err(|_| CryptoError::RngFailure)?;
        if let Ok(sk) = SigningKey::from_slice(&buf) {
            break sk;
        }
    };
    let vk = sk.verifying_key();
    Ok(KeyPair {
        public: PublicKey {
            algorithm: Algorithm::EcdsaP384,
            bytes: vk.to_encoded_point(true).as_bytes().to_vec(),
        },
        secret: SecretKey {
            algorithm: Algorithm::EcdsaP384,
            bytes: buf.to_vec(),
        },
    })
}

pub fn sign(secret: &SecretKey, message: &[u8]) -> Result<Signature> {
    if secret.bytes.len() != SCALAR_LEN {
        return Err(CryptoError::InvalidKey);
    }
    let sk = SigningKey::from_slice(&secret.bytes).map_err(|_| CryptoError::InvalidKey)?;
    let sig: P384Sig = sk.sign(message);
    Ok(Signature {
        algorithm: secret.algorithm,
        bytes: sig.to_bytes().to_vec(),
    })
}

pub fn verify(public: &PublicKey, message: &[u8], signature: &Signature) -> Result<()> {
    if public.bytes.len() != COMPRESSED_PK_LEN && public.bytes.len() != 97 {
        return Err(CryptoError::InvalidKey);
    }
    if signature.bytes.len() != COMPACT_SIG_LEN {
        return Err(CryptoError::InvalidSignature);
    }
    let vk = VerifyingKey::from_sec1_bytes(&public.bytes).map_err(|_| CryptoError::InvalidKey)?;
    let sig = P384Sig::from_slice(&signature.bytes).map_err(|_| CryptoError::InvalidSignature)?;
    vk.verify(message, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

pub fn ecdh_generate() -> Result<KeyPair> {
    let mut buf = [0u8; SCALAR_LEN];
    let sk = loop {
        getrandom::fill(&mut buf).map_err(|_| CryptoError::RngFailure)?;
        if let Ok(sk) = P384Secret::from_slice(&buf) {
            break sk;
        }
    };
    let pk = sk.public_key();
    Ok(KeyPair {
        public: PublicKey {
            algorithm: Algorithm::EcdhP384,
            bytes: pk.to_encoded_point(true).as_bytes().to_vec(),
        },
        secret: SecretKey {
            algorithm: Algorithm::EcdhP384,
            bytes: buf.to_vec(),
        },
    })
}

pub fn ecdh_agree(secret: &SecretKey, peer_public: &PublicKey) -> Result<SharedSecret> {
    let sk = P384Secret::from_slice(&secret.bytes).map_err(|_| CryptoError::InvalidKey)?;
    let pk = P384Public::from_sec1_bytes(&peer_public.bytes).map_err(|_| CryptoError::InvalidKey)?;
    let shared = p384::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
    let bytes = shared.raw_secret_bytes().to_vec();
    if bytes.iter().all(|&b| b == 0) {
        return Err(CryptoError::InvalidKey);
    }
    Ok(SharedSecret { bytes })
}
