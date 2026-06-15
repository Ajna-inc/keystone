//! GcpKmsSigner — REST-based Cloud KMS signer.

use keystone_core::algorithm::Algorithm;
use keystone_core::error::{CryptoError, Result};
use keystone_core::hash::{sha256, sha384, sha512};
use keystone_core::key::{KeyPair, SecretKey, Signature};
use keystone_core::signer::Signer;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::Deserialize;

/// Configuration for `GcpKmsSigner`.
#[derive(Clone)]
pub struct GcpKmsConfig {
    /// Full resource path of the key version.
    pub key_version: String,
    /// OAuth2 access token.
    pub access_token: zeroize::Zeroizing<String>,
    /// Algorithm the configured key was created with.
    pub expected_algorithm: keystone_core::algorithm::Algorithm,
}

impl core::fmt::Debug for GcpKmsConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GcpKmsConfig")
            .field("key_version", &self.key_version)
            .field("access_token", &"<redacted>")
            .field("expected_algorithm", &self.expected_algorithm)
            .finish()
    }
}

/// GCP KMS-backed signer.
#[derive(Clone)]
pub struct GcpKmsSigner {
    cfg: GcpKmsConfig,
    http: reqwest::Client,
    rt: std::sync::Arc<tokio::runtime::Runtime>,
}

impl core::fmt::Debug for GcpKmsSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GcpKmsSigner").field("cfg", &self.cfg).finish()
    }
}

#[derive(Deserialize)]
struct AsymmetricSignResp {
    signature: String,
}

#[derive(Deserialize)]
struct PublicKeyResp {
    pem: String,
}

impl GcpKmsSigner {
    /// Build a signer.
    pub fn new(cfg: GcpKmsConfig) -> Result<Self> {
        if !cfg.expected_algorithm.is_signature() {
            return Err(CryptoError::Backend(
                "gcp-kms: expected_algorithm must be a signature algorithm",
            ));
        }
        let rt = std::sync::Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .map_err(|_| CryptoError::Backend("gcp-kms: failed to start tokio runtime"))?,
        );
        let http = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .timeout(std::time::Duration::from_secs(15))
            .connect_timeout(std::time::Duration::from_secs(5))
            .build()
            .map_err(|_| CryptoError::Backend("gcp-kms: failed to build HTTP client"))?;
        Ok(Self { cfg, http, rt })
    }

    /// Fetch the public key PEM for the configured key version.
    pub fn public_key_pem(&self) -> Result<String> {
        let url = format!(
            "https://cloudkms.googleapis.com/v1/{}/publicKey",
            self.cfg.key_version
        );
        let token: zeroize::Zeroizing<String> =
            zeroize::Zeroizing::new(self.cfg.access_token.as_str().to_string());
        let http = self.http.clone();
        self.rt.block_on(async move {
            let resp = http
                .get(&url)
                .bearer_auth(&*token)
                .send()
                .await
                .map_err(|_| CryptoError::Backend("gcp-kms: HTTP request failed"))?;
            if !resp.status().is_success() {
                return Err(CryptoError::Backend("gcp-kms: GetPublicKey non-2xx"));
            }
            let body: PublicKeyResp = resp
                .json()
                .await
                .map_err(|_| CryptoError::Backend("gcp-kms: malformed publicKey response"))?;
            Ok(body.pem)
        })
    }
}

impl Signer for GcpKmsSigner {
    fn generate(&self, _algorithm: Algorithm) -> Result<KeyPair> {
        Err(CryptoError::Backend(
            "gcp-kms keygen must be done via the Cloud KMS API / IaC, not via Signer::generate",
        ))
    }

    fn sign(&self, secret: &SecretKey, message: &[u8]) -> Result<Signature> {
        if secret.algorithm != self.cfg.expected_algorithm {
            return Err(CryptoError::Backend(
                "gcp-kms: SecretKey.algorithm does not match the signer's expected_algorithm",
            ));
        }
        let url = format!(
            "https://cloudkms.googleapis.com/v1/{}:asymmetricSign",
            self.cfg.key_version
        );
        let body = match secret.algorithm {
            Algorithm::Ed25519 => serde_json::json!({
                "data": B64.encode(message),
            }),
            Algorithm::EcdsaP256 | Algorithm::Rsa2048 => serde_json::json!({
                "digest": { "sha256": B64.encode(sha256(message)) }
            }),
            Algorithm::EcdsaP384 | Algorithm::Rsa3072 => serde_json::json!({
                "digest": { "sha384": B64.encode(sha384(message)) }
            }),
            Algorithm::Rsa4096 => serde_json::json!({
                "digest": { "sha512": B64.encode(sha512(message)) }
            }),
            _ => return Err(CryptoError::AlgorithmNotSupported),
        };
        let token: zeroize::Zeroizing<String> =
            zeroize::Zeroizing::new(self.cfg.access_token.as_str().to_string());
        let http = self.http.clone();
        let raw = self.rt.block_on(async move {
            let resp = http
                .post(&url)
                .bearer_auth(&*token)
                .json(&body)
                .send()
                .await
                .map_err(|_| CryptoError::Backend("gcp-kms: HTTP sign request failed"))?;
            if !resp.status().is_success() {
                return Err(CryptoError::Backend("gcp-kms: AsymmetricSign non-2xx"));
            }
            let parsed: AsymmetricSignResp = resp
                .json()
                .await
                .map_err(|_| CryptoError::Backend("gcp-kms: malformed sign response"))?;
            B64.decode(parsed.signature)
                .map_err(|_| CryptoError::Backend("gcp-kms: signature not base64"))
        })?;
        Ok(Signature {
            algorithm: secret.algorithm,
            bytes: raw,
        })
    }
}
