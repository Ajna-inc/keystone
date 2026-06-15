//! AzureKvSigner — REST-based Key Vault signer.

use keystone_core::algorithm::Algorithm;
use keystone_core::error::{CryptoError, Result};
use keystone_core::hash::{sha256, sha384, sha512};
use keystone_core::key::{KeyPair, SecretKey, Signature};
use keystone_core::signer::Signer;

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use serde::Deserialize;

/// Configuration for `AzureKvSigner`.
#[derive(Clone)]
pub struct AzureKvConfig {
    /// Vault base URL (must start with `https://`).
    pub vault_url: String,
    /// Key name inside the vault.
    pub key_name: String,
    /// Optional key version (None = latest).
    pub key_version: Option<String>,
    /// Azure AD access token.
    pub access_token: zeroize::Zeroizing<String>,
    /// Algorithm the configured key was created with.
    pub expected_algorithm: keystone_core::algorithm::Algorithm,
}

impl core::fmt::Debug for AzureKvConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AzureKvConfig")
            .field("vault_url", &self.vault_url)
            .field("key_name", &self.key_name)
            .field("key_version", &self.key_version)
            .field("access_token", &"<redacted>")
            .field("expected_algorithm", &self.expected_algorithm)
            .finish()
    }
}

/// Azure Key Vault-backed signer.
#[derive(Clone)]
pub struct AzureKvSigner {
    cfg: AzureKvConfig,
    http: reqwest::Client,
    rt: std::sync::Arc<tokio::runtime::Runtime>,
}

impl core::fmt::Debug for AzureKvSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AzureKvSigner").field("cfg", &self.cfg).finish()
    }
}

#[derive(Deserialize)]
struct SignResp {
    value: String,
}

const ALLOWED_VAULT_SUFFIXES: &[&str] = &[
    ".vault.azure.net",
    ".vault.azure.cn",
    ".vault.usgovcloudapi.net",
    ".managedhsm.azure.net",
];

fn validate_vault_url(url: &str) -> Result<()> {
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(CryptoError::Backend(
            "azure-kv: vault_url must start with https://",
        ));
    };
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty() {
        return Err(CryptoError::Backend("azure-kv: vault_url missing host"));
    }
    if host.contains('@') {
        return Err(CryptoError::Backend(
            "azure-kv: vault_url must not contain userinfo",
        ));
    }
    if !ALLOWED_VAULT_SUFFIXES
        .iter()
        .any(|s| host.ends_with(s))
    {
        return Err(CryptoError::Backend(
            "azure-kv: vault_url host not in allowlist (vault.azure.net / managedhsm.azure.net / etc.)",
        ));
    }
    Ok(())
}

fn validate_segment(s: &str, label: &'static str) -> Result<()> {
    if s.is_empty() {
        return Err(CryptoError::Backend(label));
    }
    if s.chars()
        .any(|c| c.is_control() || c == '/' || c == '?' || c == '#' || c == '%')
    {
        return Err(CryptoError::Backend(label));
    }
    Ok(())
}

impl AzureKvSigner {
    /// Build a signer.
    pub fn new(cfg: AzureKvConfig) -> Result<Self> {
        validate_vault_url(&cfg.vault_url)?;
        validate_segment(&cfg.key_name, "azure-kv: invalid key_name")?;
        if let Some(v) = &cfg.key_version {
            validate_segment(v, "azure-kv: invalid key_version")?;
        }
        if !cfg.expected_algorithm.is_signature() {
            return Err(CryptoError::Backend(
                "azure-kv: expected_algorithm must be a signature algorithm",
            ));
        }
        let rt = std::sync::Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .map_err(|_| CryptoError::Backend("azure-kv: failed to start tokio runtime"))?,
        );
        let http = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .timeout(std::time::Duration::from_secs(15))
            .connect_timeout(std::time::Duration::from_secs(5))
            .build()
            .map_err(|_| CryptoError::Backend("azure-kv: failed to build HTTP client"))?;
        Ok(Self { cfg, http, rt })
    }

    fn sign_url(&self) -> String {
        let base = self.cfg.vault_url.trim_end_matches('/');
        match self.cfg.key_version.as_deref() {
            Some(v) => format!("{}/keys/{}/{}/sign?api-version=7.4", base, self.cfg.key_name, v),
            None => format!("{}/keys/{}/sign?api-version=7.4", base, self.cfg.key_name),
        }
    }

    fn sign_alg_label(algorithm: Algorithm) -> Result<&'static str> {
        match algorithm {
            Algorithm::EcdsaSecp256k1 => Err(CryptoError::AlgorithmNotSupported),
            Algorithm::Ed25519 => Err(CryptoError::AlgorithmNotSupported),
            Algorithm::EcdsaP256 => Ok("ES256"),
            Algorithm::EcdsaP384 => Ok("ES384"),
            Algorithm::EcdsaP521 => Ok("ES512"),
            Algorithm::Rsa2048 => Ok("PS256"),
            Algorithm::Rsa3072 => Ok("PS384"),
            Algorithm::Rsa4096 => Ok("PS512"),
            _ => Err(CryptoError::AlgorithmNotSupported),
        }
    }

    /// PKCS#1 v1.5 ("RS*") label variant.
    pub fn sign_alg_label_rs(algorithm: Algorithm) -> Result<&'static str> {
        match algorithm {
            Algorithm::Rsa2048 => Ok("RS256"),
            Algorithm::Rsa3072 => Ok("RS384"),
            Algorithm::Rsa4096 => Ok("RS512"),
            _ => Err(CryptoError::AlgorithmNotSupported),
        }
    }
}

impl Signer for AzureKvSigner {
    fn generate(&self, _algorithm: Algorithm) -> Result<KeyPair> {
        Err(CryptoError::Backend(
            "azure-kv keygen must be done via Key Vault API / IaC, not via Signer::generate",
        ))
    }

    fn sign(&self, secret: &SecretKey, message: &[u8]) -> Result<Signature> {
        if secret.algorithm != self.cfg.expected_algorithm {
            return Err(CryptoError::Backend(
                "azure-kv: SecretKey.algorithm does not match the signer's expected_algorithm",
            ));
        }
        let alg_label = Self::sign_alg_label(secret.algorithm)?;
        let digest_bytes: Vec<u8> = if alg_label.ends_with("256") {
            sha256(message).to_vec()
        } else if alg_label.ends_with("384") {
            sha384(message).to_vec()
        } else {
            sha512(message).to_vec()
        };
        let body = serde_json::json!({
            "alg": alg_label,
            "value": B64URL.encode(digest_bytes),
        });
        let token: zeroize::Zeroizing<String> =
            zeroize::Zeroizing::new(self.cfg.access_token.as_str().to_string());
        let http = self.http.clone();
        let url = self.sign_url();
        let raw = self.rt.block_on(async move {
            let resp = http
                .post(&url)
                .bearer_auth(&*token)
                .json(&body)
                .send()
                .await
                .map_err(|_| CryptoError::Backend("azure-kv: HTTP sign request failed"))?;
            if !resp.status().is_success() {
                return Err(CryptoError::Backend("azure-kv: Sign non-2xx"));
            }
            let parsed: SignResp = resp
                .json()
                .await
                .map_err(|_| CryptoError::Backend("azure-kv: malformed sign response"))?;
            B64URL
                .decode(parsed.value)
                .map_err(|_| CryptoError::Backend("azure-kv: signature not base64url"))
        })?;
        Ok(Signature {
            algorithm: secret.algorithm,
            bytes: raw,
        })
    }
}
