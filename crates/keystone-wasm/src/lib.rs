//! wasm-bindgen exports for keystone.
//!
//! Build with:
//!   wasm-pack build --target nodejs   # for Node
//!   wasm-pack build --target web      # for browsers
//!   wasm-pack build --target bundler  # for Webpack / Vite

#![allow(non_snake_case)]

use wasm_bindgen::prelude::*;

use keystone_core::algorithm::Algorithm;
use keystone_core::kem::Kem as _;
use keystone_core::key::{PublicKey, SecretKey, Signature};
use keystone_core::providers::{SoftwareKem, SoftwareSigner};
use keystone_core::signer::{Signer as _, Verifier as _};

fn err(e: keystone_core::error::CryptoError) -> JsValue {
    JsValue::from_str(&format!("{}", e))
}

fn parse_algorithm(s: &str) -> Result<Algorithm, JsValue> {
    s.parse::<Algorithm>().map_err(err)
}

const MAX_FFI_BYTES: usize = 64 * 1024 * 1024;

fn bound(name: &'static str, buf: &[u8]) -> Result<(), JsValue> {
    if buf.len() > MAX_FFI_BYTES {
        return Err(JsValue::from_str(&format!(
            "keystone-wasm: '{}' exceeds {}-byte FFI input limit",
            name, MAX_FFI_BYTES
        )));
    }
    Ok(())
}

/// Crate version (for debugging).
#[wasm_bindgen]
pub fn version() -> String {
    keystone_core::VERSION.to_string()
}

/// `{ publicKey: Uint8Array, secretKey: Uint8Array }` — opaque from JS;
/// pass back into `sign` / `verify`.
#[wasm_bindgen]
pub struct WasmKeyPair {
    algorithm: String,
    public_key: Vec<u8>,
    secret_key: Vec<u8>,
}

#[wasm_bindgen]
impl WasmKeyPair {
    /// Algorithm tag (string).
    #[wasm_bindgen(getter)]
    pub fn algorithm(&self) -> String {
        self.algorithm.clone()
    }
    /// Public-key bytes.
    #[wasm_bindgen(getter, js_name = "publicKey")]
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }
    /// Secret-key bytes (caller is responsible for handling securely).
    #[wasm_bindgen(getter, js_name = "secretKey")]
    pub fn secret_key(&self) -> Vec<u8> {
        self.secret_key.clone()
    }
}

// ─── Signatures (software provider) ───

/// Generate a fresh keypair for the given algorithm.
#[wasm_bindgen(js_name = "signGenerate")]
pub fn sign_generate(algorithm: &str) -> Result<WasmKeyPair, JsValue> {
    let alg = parse_algorithm(algorithm)?;
    let kp = SoftwareSigner.generate(alg).map_err(err)?;
    Ok(WasmKeyPair {
        algorithm: alg.as_str().to_string(),
        public_key: kp.public.bytes,
        secret_key: kp.secret.bytes.clone(),
    })
}

/// Sign `message` with `secret_key` for `algorithm`.
#[wasm_bindgen(js_name = "sign")]
pub fn sign(algorithm: &str, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
    bound("secret_key", secret_key)?;
    bound("message", message)?;
    let alg = parse_algorithm(algorithm)?;
    let sk = SecretKey {
        algorithm: alg,
        bytes: secret_key.to_vec(),
    };
    let sig = SoftwareSigner.sign(&sk, message).map_err(err)?;
    Ok(sig.bytes)
}

/// Verify `signature` over `message` under `public_key` for `algorithm`.
/// Returns `true` if valid, `false` otherwise. Throws on shape errors
/// (wrong-length keys / sigs / algorithm).
#[wasm_bindgen(js_name = "verify")]
pub fn verify(
    algorithm: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, JsValue> {
    bound("public_key", public_key)?;
    bound("message", message)?;
    bound("signature", signature)?;
    let alg = parse_algorithm(algorithm)?;
    let pk = PublicKey {
        algorithm: alg,
        bytes: public_key.to_vec(),
    };
    let sig = Signature {
        algorithm: alg,
        bytes: signature.to_vec(),
    };
    match SoftwareSigner.verify(&pk, message, &sig) {
        Ok(()) => Ok(true),
        Err(keystone_core::error::CryptoError::InvalidSignature) => Ok(false),
        Err(other) => Err(err(other)),
    }
}

// ─── KEM (software provider) ───

/// Generate a fresh KEM keypair.
#[wasm_bindgen(js_name = "kemGenerate")]
pub fn kem_generate(algorithm: &str) -> Result<WasmKeyPair, JsValue> {
    let alg = parse_algorithm(algorithm)?;
    let kp = SoftwareKem.generate(alg).map_err(err)?;
    Ok(WasmKeyPair {
        algorithm: alg.as_str().to_string(),
        public_key: kp.public.bytes,
        secret_key: kp.secret.bytes.clone(),
    })
}

/// Encapsulated output: ciphertext + shared secret.
#[wasm_bindgen]
pub struct WasmEncapsulated {
    ciphertext: Vec<u8>,
    shared_secret: Vec<u8>,
}

#[wasm_bindgen]
impl WasmEncapsulated {
    /// Ciphertext to transmit to the decapsulator.
    #[wasm_bindgen(getter)]
    pub fn ciphertext(&self) -> Vec<u8> {
        self.ciphertext.clone()
    }
    /// Shared secret derived locally by the sender.
    #[wasm_bindgen(getter, js_name = "sharedSecret")]
    pub fn shared_secret(&self) -> Vec<u8> {
        self.shared_secret.clone()
    }
}

/// Encapsulate to `peer_public_key`.
#[wasm_bindgen(js_name = "kemEncapsulate")]
pub fn kem_encapsulate(algorithm: &str, peer_public_key: &[u8]) -> Result<WasmEncapsulated, JsValue> {
    bound("peer_public_key", peer_public_key)?;
    let alg = parse_algorithm(algorithm)?;
    let pk = PublicKey {
        algorithm: alg,
        bytes: peer_public_key.to_vec(),
    };
    let out = SoftwareKem.encapsulate(&pk).map_err(err)?;
    Ok(WasmEncapsulated {
        ciphertext: out.ciphertext,
        shared_secret: out.shared_secret.bytes.clone(),
    })
}

/// Decapsulate `ciphertext` with `secret_key`. Returns the 32-byte
/// shared secret.
#[wasm_bindgen(js_name = "kemDecapsulate")]
pub fn kem_decapsulate(algorithm: &str, secret_key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, JsValue> {
    bound("secret_key", secret_key)?;
    bound("ciphertext", ciphertext)?;
    let alg = parse_algorithm(algorithm)?;
    let sk = SecretKey {
        algorithm: alg,
        bytes: secret_key.to_vec(),
    };
    let ss = SoftwareKem.decapsulate(&sk, ciphertext).map_err(err)?;
    Ok(ss.bytes.clone())
}

// ─── AEAD ───

/// AES-256-GCM or ChaCha20-Poly1305 — pick via `algorithm`.
#[wasm_bindgen(js_name = "aeadSeal")]
pub fn aead_seal(algorithm: &str, key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, JsValue> {
    bound("key", key)?;
    bound("nonce", nonce)?;
    bound("aad", aad)?;
    bound("plaintext", plaintext)?;
    let alg = parse_algorithm(algorithm)?;
    keystone_core::aead::seal(alg, key, nonce, aad, plaintext).map_err(err)
}

/// Open `ciphertext` (includes 16-byte tag). Throws on auth failure.
#[wasm_bindgen(js_name = "aeadOpen")]
pub fn aead_open(algorithm: &str, key: &[u8], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, JsValue> {
    bound("key", key)?;
    bound("nonce", nonce)?;
    bound("aad", aad)?;
    bound("ciphertext", ciphertext)?;
    let alg = parse_algorithm(algorithm)?;
    keystone_core::aead::open(alg, key, nonce, aad, ciphertext).map_err(err)
}

// ─── Hash / MAC / KDF ───

/// SHA-256 → 32 bytes.
#[wasm_bindgen(js_name = "sha256")]
pub fn sha256(data: &[u8]) -> Result<Vec<u8>, JsValue> {
    bound("data", data)?;
    Ok(keystone_core::hash::sha256(data).to_vec())
}

/// SHA-512 → 64 bytes.
#[wasm_bindgen(js_name = "sha512")]
pub fn sha512(data: &[u8]) -> Result<Vec<u8>, JsValue> {
    bound("data", data)?;
    Ok(keystone_core::hash::sha512(data).to_vec())
}

/// HMAC-SHA-256 → 32 bytes.
#[wasm_bindgen(js_name = "hmacSha256")]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, JsValue> {
    bound("key", key)?;
    bound("data", data)?;
    keystone_core::mac::hmac_sha256(key, data)
        .map(|m| m.to_vec())
        .map_err(err)
}

/// HKDF-SHA-256 one-shot.
#[wasm_bindgen(js_name = "hkdfSha256")]
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, JsValue> {
    bound("salt", salt)?;
    bound("ikm", ikm)?;
    bound("info", info)?;
    if length > MAX_FFI_BYTES {
        return Err(JsValue::from_str(&format!(
            "keystone-wasm: 'length' exceeds {}-byte FFI output limit",
            MAX_FFI_BYTES
        )));
    }
    keystone_core::kdf::hkdf_sha256(salt, ikm, info, length).map_err(err)
}
