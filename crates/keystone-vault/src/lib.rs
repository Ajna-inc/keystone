//! HashiCorp Vault + OpenBao provider for `keystone`.

#![deny(missing_docs)]

use keystone_core::algorithm::Algorithm;
use keystone_core::error::{CryptoError, Result};
use keystone_core::hash::{sha256, sha384, sha512};
use keystone_core::key::{KeyPair, SecretKey, Signature};
use keystone_core::signer::Signer;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::Deserialize;

/// Configuration for a `VaultSigner`.
#[derive(Clone)]
pub struct VaultConfig {
    /// Vault server address (must start with `https://`).
    pub address: String,
    /// Vault token (X-Vault-Token header).
    pub token: zeroize::Zeroizing<String>,
    /// Optional namespace.
    pub namespace: Option<String>,
    /// Transit mount path.
    pub mount: String,
    /// Key name inside the Transit engine.
    pub key_name: String,
    /// Algorithm the configured key was created with.
    pub expected_algorithm: keystone_core::algorithm::Algorithm,
}

impl core::fmt::Debug for VaultConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VaultConfig")
            .field("address", &self.address)
            .field("token", &"<redacted>")
            .field("namespace", &self.namespace)
            .field("mount", &self.mount)
            .field("key_name", &self.key_name)
            .field("expected_algorithm", &self.expected_algorithm)
            .finish()
    }
}

/// Vault Transit-backed signer.
#[derive(Clone)]
pub struct VaultSigner {
    cfg: VaultConfig,
    http: reqwest::Client,
    rt: std::sync::Arc<tokio::runtime::Runtime>,
}

impl core::fmt::Debug for VaultSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VaultSigner").field("cfg", &self.cfg).finish()
    }
}

#[derive(Deserialize)]
struct SignResp {
    data: SignData,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignData {
    signature: String,
}

fn validate_no_control(s: &str, label: &'static str) -> Result<()> {
    if s.chars().any(|c| c.is_control()) {
        return Err(CryptoError::Backend(label));
    }
    Ok(())
}

fn validate_url_segment(s: &str, label: &'static str) -> Result<()> {
    if s.is_empty()
        || s.chars()
            .any(|c| c.is_control() || c == '/' || c == '?' || c == '#' || c == '%')
    {
        return Err(CryptoError::Backend(label));
    }
    Ok(())
}

impl VaultSigner {
    /// Build a signer.
    pub fn new(mut cfg: VaultConfig) -> Result<Self> {
        if !cfg.address.starts_with("https://") {
            return Err(CryptoError::Backend(
                "vault: address must start with https://",
            ));
        }
        validate_url_segment(&cfg.mount, "vault: invalid mount")?;
        validate_url_segment(&cfg.key_name, "vault: invalid key_name")?;
        let trimmed = cfg.token.trim().to_string();
        validate_no_control(&trimmed, "vault: token contains control characters")?;
        cfg.token = zeroize::Zeroizing::new(trimmed);
        if let Some(ns) = &cfg.namespace {
            validate_no_control(ns, "vault: namespace contains control characters")?;
        }
        if !cfg.expected_algorithm.is_signature() {
            return Err(CryptoError::Backend(
                "vault: expected_algorithm must be a signature algorithm",
            ));
        }
        let rt = std::sync::Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .map_err(|_| CryptoError::Backend("vault: failed to start tokio runtime"))?,
        );
        let http = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .timeout(std::time::Duration::from_secs(15))
            .connect_timeout(std::time::Duration::from_secs(5))
            .build()
            .map_err(|_| CryptoError::Backend("vault: failed to build HTTP client"))?;
        Ok(Self { cfg, http, rt })
    }

    fn sign_url(&self) -> String {
        format!(
            "{}/v1/{}/sign/{}",
            self.cfg.address.trim_end_matches('/'),
            self.cfg.mount,
            self.cfg.key_name
        )
    }

    fn hash_algorithm(algorithm: Algorithm) -> Result<&'static str> {
        match algorithm {
            Algorithm::EcdsaP256 | Algorithm::Rsa2048 => Ok("sha2-256"),
            Algorithm::EcdsaP384 | Algorithm::Rsa3072 => Ok("sha2-384"),
            Algorithm::EcdsaP521 | Algorithm::Rsa4096 => Ok("sha2-512"),
            Algorithm::Ed25519 => Ok("none"),
            _ => Err(CryptoError::AlgorithmNotSupported),
        }
    }

    fn precomputed_digest(algorithm: Algorithm, message: &[u8]) -> Result<Vec<u8>> {
        Ok(match algorithm {
            Algorithm::EcdsaP256 | Algorithm::Rsa2048 => sha256(message).to_vec(),
            Algorithm::EcdsaP384 | Algorithm::Rsa3072 => sha384(message).to_vec(),
            Algorithm::EcdsaP521 | Algorithm::Rsa4096 => sha512(message).to_vec(),
            Algorithm::Ed25519 => message.to_vec(),
            _ => return Err(CryptoError::AlgorithmNotSupported),
        })
    }
}

impl Signer for VaultSigner {
    fn generate(&self, _algorithm: Algorithm) -> Result<KeyPair> {
        Err(CryptoError::Backend(
            "vault keygen must go through the Transit API / IaC, not via Signer::generate",
        ))
    }

    fn sign(&self, secret: &SecretKey, message: &[u8]) -> Result<Signature> {
        if secret.algorithm != self.cfg.expected_algorithm {
            return Err(CryptoError::Backend(
                "vault: SecretKey.algorithm does not match the signer's expected_algorithm",
            ));
        }
        let hash_alg = Self::hash_algorithm(secret.algorithm)?;
        let input = Self::precomputed_digest(secret.algorithm, message)?;
        let mut body = serde_json::json!({
            "input": B64.encode(input),
            "prehashed": secret.algorithm != Algorithm::Ed25519,
            "hash_algorithm": hash_alg,
        });
        // Force PSS for RSA — Vault defaults to PKCS#1 v1.5 otherwise.
        if secret.algorithm.is_rsa() {
            body["signature_algorithm"] = serde_json::Value::String("pss".into());
        }
        let token: zeroize::Zeroizing<String> =
            zeroize::Zeroizing::new(self.cfg.token.as_str().to_string());
        let namespace = self.cfg.namespace.clone();
        let http = self.http.clone();
        let url = self.sign_url();
        let raw = self.rt.block_on(async move {
            let mut req = http
                .post(&url)
                .header("X-Vault-Token", token.as_str())
                .json(&body);
            if let Some(ns) = namespace {
                req = req.header("X-Vault-Namespace", ns);
            }
            let resp = req
                .send()
                .await
                .map_err(|_| CryptoError::Backend("vault: HTTP sign request failed"))?;
            if !resp.status().is_success() {
                return Err(CryptoError::Backend("vault: Sign non-2xx"));
            }
            let parsed: SignResp = resp
                .json()
                .await
                .map_err(|_| CryptoError::Backend("vault: malformed sign response"))?;
            let sig = parsed.data.signature;
            let rest = sig
                .strip_prefix("vault:v")
                .ok_or(CryptoError::Backend("vault: signature missing 'vault:v' prefix"))?;
            let (ver_str, b64) = rest
                .split_once(':')
                .ok_or(CryptoError::Backend("vault: signature missing version separator"))?;
            let _: u32 = ver_str
                .parse()
                .map_err(|_| CryptoError::Backend("vault: signature version not an integer"))?;
            B64.decode(b64)
                .map_err(|_| CryptoError::Backend("vault: signature not base64"))
        })?;
        Ok(Signature {
            algorithm: secret.algorithm,
            bytes: raw,
        })
    }
}
