//! AwsKmsSigner — signs via AWS KMS.

use keystone_core::algorithm::Algorithm;
use keystone_core::error::{CryptoError, Result};
use keystone_core::hash::{sha256, sha384, sha512};
use keystone_core::key::{KeyPair, SecretKey, Signature};
use keystone_core::signer::Signer;

use aws_sdk_kms::primitives::Blob;
use aws_sdk_kms::types::{MessageType, SigningAlgorithmSpec};
use aws_sdk_kms::Client;

/// Configuration for `AwsKmsSigner`.
#[derive(Debug, Clone)]
pub struct AwsKmsConfig {
    /// Key identifier — ARN, key ID, or alias.
    pub key_id: String,
    /// Optional region override.
    pub region: Option<String>,
    /// Algorithm the configured KMS key was created with.
    pub expected_algorithm: Algorithm,
}

/// AWS-KMS-backed signer.
#[derive(Debug, Clone)]
pub struct AwsKmsSigner {
    cfg: AwsKmsConfig,
    client: Client,
    rt: std::sync::Arc<tokio::runtime::Runtime>,
}

impl AwsKmsSigner {
    /// Build a signer.
    pub fn new(cfg: AwsKmsConfig) -> Result<Self> {
        if !cfg.expected_algorithm.is_signature() {
            return Err(CryptoError::Backend(
                "aws-kms: expected_algorithm must be a signature algorithm",
            ));
        }
        let rt = std::sync::Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .map_err(|_| CryptoError::Backend("aws-kms: failed to start tokio runtime"))?,
        );
        let client = rt.block_on(async {
            let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest());
            if let Some(r) = &cfg.region {
                loader = loader.region(aws_config::Region::new(r.clone()));
            }
            let aws_cfg = loader.load().await;
            Client::new(&aws_cfg)
        });
        Ok(Self { cfg, client, rt })
    }

    /// Fetch the SubjectPublicKeyInfo DER bytes for the configured key.
    pub fn public_key_der(&self) -> Result<Vec<u8>> {
        let client = self.client.clone();
        let key_id = self.cfg.key_id.clone();
        self.rt.block_on(async move {
            let out = client
                .get_public_key()
                .key_id(key_id)
                .send()
                .await
                .map_err(|_| CryptoError::Backend("aws-kms: GetPublicKey failed"))?;
            let blob = out
                .public_key()
                .ok_or(CryptoError::Backend("aws-kms: empty public key"))?;
            Ok(blob.as_ref().to_vec())
        })
    }

    fn signing_alg(algorithm: Algorithm) -> Result<SigningAlgorithmSpec> {
        match algorithm {
            Algorithm::EcdsaSecp256k1 | Algorithm::EcdsaP256 => Ok(SigningAlgorithmSpec::EcdsaSha256),
            Algorithm::EcdsaP384 => Ok(SigningAlgorithmSpec::EcdsaSha384),
            Algorithm::EcdsaP521 => Ok(SigningAlgorithmSpec::EcdsaSha512),
            Algorithm::Rsa2048 => Ok(SigningAlgorithmSpec::RsassaPssSha256),
            Algorithm::Rsa3072 => Ok(SigningAlgorithmSpec::RsassaPssSha384),
            Algorithm::Rsa4096 => Ok(SigningAlgorithmSpec::RsassaPssSha512),
            _ => Err(CryptoError::AlgorithmNotSupported),
        }
    }

    /// PKCS#1 v1.5 variant for legacy PKI compat.
    pub fn signing_alg_pkcs1v15(algorithm: Algorithm) -> Result<SigningAlgorithmSpec> {
        match algorithm {
            Algorithm::Rsa2048 => Ok(SigningAlgorithmSpec::RsassaPkcs1V15Sha256),
            Algorithm::Rsa3072 => Ok(SigningAlgorithmSpec::RsassaPkcs1V15Sha384),
            Algorithm::Rsa4096 => Ok(SigningAlgorithmSpec::RsassaPkcs1V15Sha512),
            _ => Err(CryptoError::AlgorithmNotSupported),
        }
    }
}

impl Signer for AwsKmsSigner {
    fn generate(&self, _algorithm: Algorithm) -> Result<KeyPair> {
        Err(CryptoError::Backend(
            "aws-kms keygen must be done via CreateKey API / IaC, not via Signer::generate",
        ))
    }

    fn sign(&self, secret: &SecretKey, message: &[u8]) -> Result<Signature> {
        if secret.algorithm != self.cfg.expected_algorithm {
            return Err(CryptoError::Backend(
                "aws-kms: SecretKey.algorithm does not match the signer's expected_algorithm",
            ));
        }
        let signing_alg = Self::signing_alg(secret.algorithm)?;
        let digest: Vec<u8> = match signing_alg {
            SigningAlgorithmSpec::EcdsaSha256
            | SigningAlgorithmSpec::RsassaPssSha256
            | SigningAlgorithmSpec::RsassaPkcs1V15Sha256 => sha256(message).to_vec(),
            SigningAlgorithmSpec::EcdsaSha384
            | SigningAlgorithmSpec::RsassaPssSha384
            | SigningAlgorithmSpec::RsassaPkcs1V15Sha384 => sha384(message).to_vec(),
            SigningAlgorithmSpec::EcdsaSha512
            | SigningAlgorithmSpec::RsassaPssSha512
            | SigningAlgorithmSpec::RsassaPkcs1V15Sha512 => sha512(message).to_vec(),
            _ => return Err(CryptoError::Backend("aws-kms: unsupported algorithm spec")),
        };
        let client = self.client.clone();
        let key_id = self.cfg.key_id.clone();
        let blob = Blob::new(digest);
        let raw = self.rt.block_on(async move {
            let out = client
                .sign()
                .key_id(key_id)
                .message(blob)
                .message_type(MessageType::Digest)
                .signing_algorithm(signing_alg)
                .send()
                .await
                .map_err(|_| CryptoError::Backend("aws-kms: Sign failed"))?;
            out.signature()
                .map(|b| b.as_ref().to_vec())
                .ok_or(CryptoError::Backend("aws-kms: empty signature"))
        })?;
        Ok(Signature {
            algorithm: secret.algorithm,
            bytes: raw,
        })
    }
}
