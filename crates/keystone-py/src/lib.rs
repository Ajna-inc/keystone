//! PyO3 Python bindings.
//!
//! Build with: `maturin build --release` from this crate's directory.
//! Returns `keystone-0.1.0-cp3X-...whl` ready to install.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use keystone_core::algorithm::Algorithm;
use keystone_core::kem::Kem as _;
use keystone_core::key::{PublicKey, SecretKey, Signature};
use keystone_core::providers::{SoftwareKem, SoftwareSigner};
use keystone_core::signer::{Signer as _, Verifier as _};

fn err(e: keystone_core::error::CryptoError) -> PyErr {
    PyValueError::new_err(format!("{}", e))
}

fn parse_algorithm(s: &str) -> PyResult<Algorithm> {
    s.parse::<Algorithm>().map_err(err)
}

const MAX_FFI_BYTES: usize = 64 * 1024 * 1024;

fn bound(name: &'static str, buf: &[u8]) -> PyResult<()> {
    if buf.len() > MAX_FFI_BYTES {
        return Err(PyValueError::new_err(format!(
            "keystone-py: '{}' exceeds {}-byte FFI input limit",
            name, MAX_FFI_BYTES
        )));
    }
    Ok(())
}

/// `(public_key, secret_key)` returned to Python.
#[pyfunction]
fn sign_generate<'py>(py: Python<'py>, algorithm: &str) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let alg = parse_algorithm(algorithm)?;
    let kp = SoftwareSigner.generate(alg).map_err(err)?;
    Ok((PyBytes::new_bound(py, &kp.public.bytes), PyBytes::new_bound(py, &kp.secret.bytes)))
}

#[pyfunction]
fn sign<'py>(py: Python<'py>, algorithm: &str, secret_key: &[u8], message: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    bound("secret_key", secret_key)?;
    bound("message", message)?;
    let alg = parse_algorithm(algorithm)?;
    let sk = SecretKey { algorithm: alg, bytes: secret_key.to_vec() };
    let sig = SoftwareSigner.sign(&sk, message).map_err(err)?;
    Ok(PyBytes::new_bound(py, &sig.bytes))
}

#[pyfunction]
fn verify(algorithm: &str, public_key: &[u8], message: &[u8], signature: &[u8]) -> PyResult<bool> {
    bound("public_key", public_key)?;
    bound("message", message)?;
    bound("signature", signature)?;
    let alg = parse_algorithm(algorithm)?;
    let pk = PublicKey { algorithm: alg, bytes: public_key.to_vec() };
    let sig = Signature { algorithm: alg, bytes: signature.to_vec() };
    match SoftwareSigner.verify(&pk, message, &sig) {
        Ok(()) => Ok(true),
        Err(keystone_core::error::CryptoError::InvalidSignature) => Ok(false),
        Err(other) => Err(err(other)),
    }
}

#[pyfunction]
fn kem_generate<'py>(py: Python<'py>, algorithm: &str) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let alg = parse_algorithm(algorithm)?;
    let kp = SoftwareKem.generate(alg).map_err(err)?;
    Ok((PyBytes::new_bound(py, &kp.public.bytes), PyBytes::new_bound(py, &kp.secret.bytes)))
}

#[pyfunction]
fn kem_encapsulate<'py>(py: Python<'py>, algorithm: &str, peer_public_key: &[u8]) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    bound("peer_public_key", peer_public_key)?;
    let alg = parse_algorithm(algorithm)?;
    let pk = PublicKey { algorithm: alg, bytes: peer_public_key.to_vec() };
    let out = SoftwareKem.encapsulate(&pk).map_err(err)?;
    Ok((PyBytes::new_bound(py, &out.ciphertext), PyBytes::new_bound(py, &out.shared_secret.bytes)))
}

#[pyfunction]
fn kem_decapsulate<'py>(py: Python<'py>, algorithm: &str, secret_key: &[u8], ciphertext: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    bound("secret_key", secret_key)?;
    bound("ciphertext", ciphertext)?;
    let alg = parse_algorithm(algorithm)?;
    let sk = SecretKey { algorithm: alg, bytes: secret_key.to_vec() };
    let ss = SoftwareKem.decapsulate(&sk, ciphertext).map_err(err)?;
    Ok(PyBytes::new_bound(py, &ss.bytes))
}

#[pyfunction]
fn aead_seal<'py>(py: Python<'py>, algorithm: &str, key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    bound("key", key)?;
    bound("nonce", nonce)?;
    bound("aad", aad)?;
    bound("plaintext", plaintext)?;
    let alg = parse_algorithm(algorithm)?;
    let ct = keystone_core::aead::seal(alg, key, nonce, aad, plaintext).map_err(err)?;
    Ok(PyBytes::new_bound(py, &ct))
}

#[pyfunction]
fn aead_open<'py>(py: Python<'py>, algorithm: &str, key: &[u8], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    bound("key", key)?;
    bound("nonce", nonce)?;
    bound("aad", aad)?;
    bound("ciphertext", ciphertext)?;
    let alg = parse_algorithm(algorithm)?;
    let pt = keystone_core::aead::open(alg, key, nonce, aad, ciphertext).map_err(err)?;
    Ok(PyBytes::new_bound(py, &pt))
}

#[pyfunction]
fn sha256<'py>(py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    bound("data", data)?;
    Ok(PyBytes::new_bound(py, &keystone_core::hash::sha256(data)))
}

#[pyfunction]
fn hmac_sha256<'py>(py: Python<'py>, key: &[u8], data: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    bound("key", key)?;
    bound("data", data)?;
    let m = keystone_core::mac::hmac_sha256(key, data).map_err(err)?;
    Ok(PyBytes::new_bound(py, &m))
}

#[pyfunction]
fn hkdf_sha256<'py>(py: Python<'py>, salt: &[u8], ikm: &[u8], info: &[u8], length: usize) -> PyResult<Bound<'py, PyBytes>> {
    bound("salt", salt)?;
    bound("ikm", ikm)?;
    bound("info", info)?;
    if length > MAX_FFI_BYTES {
        return Err(PyValueError::new_err(format!(
            "keystone-py: 'length' exceeds {}-byte FFI output limit",
            MAX_FFI_BYTES
        )));
    }
    let out = keystone_core::kdf::hkdf_sha256(salt, ikm, info, length).map_err(err)?;
    Ok(PyBytes::new_bound(py, &out))
}

#[pyfunction]
fn version() -> &'static str {
    keystone_core::VERSION
}

#[pymodule]
fn keystone(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(version, m)?)?;
    m.add_function(wrap_pyfunction!(sign_generate, m)?)?;
    m.add_function(wrap_pyfunction!(sign, m)?)?;
    m.add_function(wrap_pyfunction!(verify, m)?)?;
    m.add_function(wrap_pyfunction!(kem_generate, m)?)?;
    m.add_function(wrap_pyfunction!(kem_encapsulate, m)?)?;
    m.add_function(wrap_pyfunction!(kem_decapsulate, m)?)?;
    m.add_function(wrap_pyfunction!(aead_seal, m)?)?;
    m.add_function(wrap_pyfunction!(aead_open, m)?)?;
    m.add_function(wrap_pyfunction!(sha256, m)?)?;
    m.add_function(wrap_pyfunction!(hmac_sha256, m)?)?;
    m.add_function(wrap_pyfunction!(hkdf_sha256, m)?)?;
    Ok(())
}
