//! NAPI-RS native Node addon — same surface as the WASM crate, but
//! runs as a `.node` shared lib instead of crossing a WASM boundary.

#![deny(clippy::all)]

use napi::bindgen_prelude::*;
use napi_derive::napi;

use keystone_core::algorithm::Algorithm;
use keystone_core::kem::Kem as _;
use keystone_core::key::{PublicKey, SecretKey, Signature};
use keystone_core::providers::{SoftwareKem, SoftwareSigner};
use keystone_core::signer::{Signer as _, Verifier as _};

fn err(e: keystone_core::error::CryptoError) -> Error {
    Error::from_reason(format!("{}", e))
}

fn parse_algorithm(s: &str) -> Result<Algorithm> {
    s.parse::<Algorithm>().map_err(err)
}

const MAX_FFI_BYTES: usize = 64 * 1024 * 1024;

fn bound(name: &'static str, buf: &Uint8Array) -> Result<()> {
    if buf.len() > MAX_FFI_BYTES {
        return Err(Error::from_reason(format!(
            "keystone-napi: '{}' exceeds {}-byte FFI input limit",
            name, MAX_FFI_BYTES
        )));
    }
    Ok(())
}

/// `{ algorithm, publicKey, secretKey }` returned to JS.
#[napi(object)]
pub struct NapiKeyPair {
    pub algorithm: String,
    pub public_key: Uint8Array,
    pub secret_key: Uint8Array,
}

#[napi]
pub fn version() -> String {
    keystone_core::VERSION.to_string()
}

#[napi]
pub fn sign_generate(algorithm: String) -> Result<NapiKeyPair> {
    let alg = parse_algorithm(&algorithm)?;
    let kp = SoftwareSigner.generate(alg).map_err(err)?;
    Ok(NapiKeyPair {
        algorithm: alg.as_str().to_string(),
        public_key: Uint8Array::new(kp.public.bytes),
        secret_key: Uint8Array::new(kp.secret.bytes.clone()),
    })
}

#[napi]
pub fn sign(algorithm: String, secret_key: Uint8Array, message: Uint8Array) -> Result<Uint8Array> {
    bound("secret_key", &secret_key)?;
    bound("message", &message)?;
    let alg = parse_algorithm(&algorithm)?;
    let sk = SecretKey {
        algorithm: alg,
        bytes: secret_key.to_vec(),
    };
    let sig = SoftwareSigner.sign(&sk, &message).map_err(err)?;
    Ok(Uint8Array::new(sig.bytes))
}

#[napi]
pub fn verify(
    algorithm: String,
    public_key: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
) -> Result<bool> {
    bound("public_key", &public_key)?;
    bound("message", &message)?;
    bound("signature", &signature)?;
    let alg = parse_algorithm(&algorithm)?;
    let pk = PublicKey {
        algorithm: alg,
        bytes: public_key.to_vec(),
    };
    let sig = Signature {
        algorithm: alg,
        bytes: signature.to_vec(),
    };
    match SoftwareSigner.verify(&pk, &message, &sig) {
        Ok(()) => Ok(true),
        Err(keystone_core::error::CryptoError::InvalidSignature) => Ok(false),
        Err(other) => Err(err(other)),
    }
}

#[napi]
pub fn kem_generate(algorithm: String) -> Result<NapiKeyPair> {
    let alg = parse_algorithm(&algorithm)?;
    let kp = SoftwareKem.generate(alg).map_err(err)?;
    Ok(NapiKeyPair {
        algorithm: alg.as_str().to_string(),
        public_key: Uint8Array::new(kp.public.bytes),
        secret_key: Uint8Array::new(kp.secret.bytes.clone()),
    })
}

#[napi(object)]
pub struct NapiEncapsulated {
    pub ciphertext: Uint8Array,
    pub shared_secret: Uint8Array,
}

#[napi]
pub fn kem_encapsulate(algorithm: String, peer_public_key: Uint8Array) -> Result<NapiEncapsulated> {
    bound("peer_public_key", &peer_public_key)?;
    let alg = parse_algorithm(&algorithm)?;
    let pk = PublicKey {
        algorithm: alg,
        bytes: peer_public_key.to_vec(),
    };
    let out = SoftwareKem.encapsulate(&pk).map_err(err)?;
    Ok(NapiEncapsulated {
        ciphertext: Uint8Array::new(out.ciphertext),
        shared_secret: Uint8Array::new(out.shared_secret.bytes.clone()),
    })
}

#[napi]
pub fn kem_decapsulate(
    algorithm: String,
    secret_key: Uint8Array,
    ciphertext: Uint8Array,
) -> Result<Uint8Array> {
    bound("secret_key", &secret_key)?;
    bound("ciphertext", &ciphertext)?;
    let alg = parse_algorithm(&algorithm)?;
    let sk = SecretKey {
        algorithm: alg,
        bytes: secret_key.to_vec(),
    };
    let ss = SoftwareKem.decapsulate(&sk, &ciphertext).map_err(err)?;
    Ok(Uint8Array::new(ss.bytes.clone()))
}

#[napi]
pub fn aead_seal(
    algorithm: String,
    key: Uint8Array,
    nonce: Uint8Array,
    aad: Uint8Array,
    plaintext: Uint8Array,
) -> Result<Uint8Array> {
    bound("key", &key)?;
    bound("nonce", &nonce)?;
    bound("aad", &aad)?;
    bound("plaintext", &plaintext)?;
    let alg = parse_algorithm(&algorithm)?;
    let ct = keystone_core::aead::seal(alg, &key, &nonce, &aad, &plaintext).map_err(err)?;
    Ok(Uint8Array::new(ct))
}

#[napi]
pub fn aead_open(
    algorithm: String,
    key: Uint8Array,
    nonce: Uint8Array,
    aad: Uint8Array,
    ciphertext: Uint8Array,
) -> Result<Uint8Array> {
    bound("key", &key)?;
    bound("nonce", &nonce)?;
    bound("aad", &aad)?;
    bound("ciphertext", &ciphertext)?;
    let alg = parse_algorithm(&algorithm)?;
    let pt = keystone_core::aead::open(alg, &key, &nonce, &aad, &ciphertext).map_err(err)?;
    Ok(Uint8Array::new(pt))
}

#[napi]
pub fn sha256(data: Uint8Array) -> Result<Uint8Array> {
    bound("data", &data)?;
    Ok(Uint8Array::new(keystone_core::hash::sha256(&data).to_vec()))
}

#[napi]
pub fn hmac_sha256(key: Uint8Array, data: Uint8Array) -> Result<Uint8Array> {
    bound("key", &key)?;
    bound("data", &data)?;
    let mac = keystone_core::mac::hmac_sha256(&key, &data).map_err(err)?;
    Ok(Uint8Array::new(mac.to_vec()))
}

#[napi]
pub fn hkdf_sha256(
    salt: Uint8Array,
    ikm: Uint8Array,
    info: Uint8Array,
    length: u32,
) -> Result<Uint8Array> {
    bound("salt", &salt)?;
    bound("ikm", &ikm)?;
    bound("info", &info)?;
    if (length as usize) > MAX_FFI_BYTES {
        return Err(Error::from_reason(format!(
            "keystone-napi: 'length' exceeds {}-byte FFI output limit",
            MAX_FFI_BYTES
        )));
    }
    let out =
        keystone_core::kdf::hkdf_sha256(&salt, &ikm, &info, length as usize).map_err(err)?;
    Ok(Uint8Array::new(out))
}
