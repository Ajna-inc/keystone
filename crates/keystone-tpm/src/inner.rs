//! TPM 2.0 Signer. Sign-only; key provisioning goes through tpm2-tools.

use core::str::FromStr;

use keystone_core::algorithm::Algorithm;
use keystone_core::error::{CryptoError, Result};
use keystone_core::hash::{sha256, sha384};
use keystone_core::key::{KeyPair, SecretKey, Signature};
use keystone_core::signer::Signer;

use tss_esapi::handles::{KeyHandle, ObjectHandle, PersistentTpmHandle, TpmHandle};
use tss_esapi::interface_types::algorithm::HashingAlgorithm;
use tss_esapi::structures::{
    Digest, HashScheme, Signature as TpmSignature, SignatureScheme,
};
use tss_esapi::tcti_ldr::TctiNameConf;
use tss_esapi::Context;

#[derive(Debug, Clone)]
pub struct TpmConfig {
    /// `device:/dev/tpm0`, `device:/dev/tpmrm0`, `tabrmd`, or
    /// `swtpm:`/`mssim:` when `allow_simulator` is set.
    pub tcti: String,
    /// Persistent handle in `0x81000000..=0x81FFFFFF`.
    pub persistent_handle: u32,
    pub expected_algorithm: Algorithm,
    pub allow_simulator: bool,
}

impl TpmConfig {
    pub fn new(
        tcti: impl Into<String>,
        persistent_handle: u32,
        expected_algorithm: Algorithm,
    ) -> Self {
        Self {
            tcti: tcti.into(),
            persistent_handle,
            expected_algorithm,
            allow_simulator: false,
        }
    }

    /// **Development only.**
    #[must_use]
    pub fn with_allow_simulator(mut self) -> Self {
        self.allow_simulator = true;
        self
    }
}

pub struct TpmSigner {
    cfg: TpmConfig,
}

impl TpmSigner {
    pub fn new(cfg: TpmConfig) -> Result<Self> {
        if !(0x81000000..=0x81FFFFFF).contains(&cfg.persistent_handle) {
            return Err(CryptoError::Backend(
                "tpm: persistent_handle must be 0x81xxxxxx (persistent range per TPM 2.0 spec)",
            ));
        }
        if !cfg.expected_algorithm.is_signature() {
            return Err(CryptoError::Backend(
                "tpm: expected_algorithm must be a signature algorithm",
            ));
        }
        validate_tcti(&cfg.tcti, cfg.allow_simulator)?;
        Ok(Self { cfg })
    }

    fn open(&self) -> Result<Context> {
        let tcti = TctiNameConf::from_str(&self.cfg.tcti)
            .map_err(|_| CryptoError::Backend("tpm: invalid TCTI string"))?;
        Context::new(tcti).map_err(|_| CryptoError::Backend("tpm: Context::new failed"))
    }
}

fn validate_tcti(tcti: &str, allow_simulator: bool) -> Result<()> {
    let scheme = tcti.split(':').next().unwrap_or("");
    match scheme {
        "device" | "tabrmd" => Ok(()),
        "swtpm" | "mssim" => {
            if allow_simulator {
                Ok(())
            } else {
                Err(CryptoError::Backend(
                    "tpm: simulator TCTI refused (call with_allow_simulator() in dev only)",
                ))
            }
        }
        _ => Err(CryptoError::Backend(
            "tpm: unsupported TCTI scheme (use device: or tabrmd:)",
        )),
    }
}

fn pad_left(v: &[u8], n: usize) -> Result<Vec<u8>> {
    if v.len() > n {
        return Err(CryptoError::Backend("tpm: ECC scalar exceeds curve size"));
    }
    let mut out = vec![0u8; n];
    out[n - v.len()..].copy_from_slice(v);
    Ok(out)
}

fn ec_hash_for(algorithm: Algorithm) -> Result<HashingAlgorithm> {
    match algorithm {
        Algorithm::EcdsaP256 => Ok(HashingAlgorithm::Sha256),
        Algorithm::EcdsaP384 => Ok(HashingAlgorithm::Sha384),
        _ => Err(CryptoError::AlgorithmNotSupported),
    }
}

fn scalar_bytes_for(algorithm: Algorithm) -> Result<usize> {
    match algorithm {
        Algorithm::EcdsaP256 => Ok(32),
        Algorithm::EcdsaP384 => Ok(48),
        _ => Err(CryptoError::AlgorithmNotSupported),
    }
}

impl Signer for TpmSigner {
    fn generate(&self, _algorithm: Algorithm) -> Result<KeyPair> {
        Err(CryptoError::Backend(
            "tpm keygen must go through tpm2-tools / IaC (policy + hierarchy + attestation)",
        ))
    }

    fn sign(&self, secret: &SecretKey, message: &[u8]) -> Result<Signature> {
        if secret.algorithm != self.cfg.expected_algorithm {
            return Err(CryptoError::Backend(
                "tpm: SecretKey.algorithm does not match the signer's expected_algorithm",
            ));
        }

        let mut ctx = self.open()?;
        let persistent = PersistentTpmHandle::new(self.cfg.persistent_handle)
            .map_err(|_| CryptoError::Backend("tpm: invalid persistent handle"))?;
        let object: ObjectHandle = ctx
            .tr_from_tpm_public(TpmHandle::Persistent(persistent))
            .map_err(|_| CryptoError::Backend("tpm: failed to resolve persistent handle"))?
            .into();
        let key: KeyHandle = object
            .try_into()
            .map_err(|_| CryptoError::Backend("tpm: persistent handle is not a key object"))?;

        let (digest_bytes, scheme): (Vec<u8>, SignatureScheme) = match secret.algorithm {
            Algorithm::EcdsaP256 => (
                sha256(message).to_vec(),
                SignatureScheme::EcDsa {
                    hash_scheme: HashScheme::new(ec_hash_for(Algorithm::EcdsaP256)?),
                },
            ),
            Algorithm::EcdsaP384 => (
                sha384(message).to_vec(),
                SignatureScheme::EcDsa {
                    hash_scheme: HashScheme::new(ec_hash_for(Algorithm::EcdsaP384)?),
                },
            ),
            Algorithm::Rsa2048 | Algorithm::Rsa4096 => (
                sha256(message).to_vec(),
                SignatureScheme::RsaPss {
                    hash_scheme: HashScheme::new(HashingAlgorithm::Sha256),
                },
            ),
            _ => return Err(CryptoError::AlgorithmNotSupported),
        };

        let digest =
            Digest::try_from(digest_bytes).map_err(|_| CryptoError::Backend("tpm: digest wrap failed"))?;

        let sig: TpmSignature = ctx
            .sign(key, digest, scheme, Default::default())
            .map_err(|_| CryptoError::Backend("tpm: Esys_Sign failed"))?;

        let bytes = match sig {
            TpmSignature::EcDsa(e) => {
                let n = scalar_bytes_for(secret.algorithm)?;
                let r_padded = pad_left(e.signature_r(), n)?;
                let s_padded = pad_left(e.signature_s(), n)?;
                let mut out = Vec::with_capacity(2 * n);
                out.extend_from_slice(&r_padded);
                out.extend_from_slice(&s_padded);
                out
            }
            TpmSignature::RsaPss(r) | TpmSignature::RsaSsa(r) => r.signature().to_vec(),
            _ => return Err(CryptoError::Backend("tpm: unsupported signature shape")),
        };

        Ok(Signature {
            algorithm: secret.algorithm,
            bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_swtpm_by_default() {
        let r = validate_tcti("swtpm:port=2321", false);
        assert!(r.is_err());
    }

    #[test]
    fn accepts_swtpm_when_explicitly_allowed() {
        validate_tcti("swtpm:port=2321", true).expect("dev opt-in");
    }

    #[test]
    fn accepts_device_and_tabrmd() {
        validate_tcti("device:/dev/tpm0", false).expect("device tcti");
        validate_tcti("tabrmd", false).expect("tabrmd tcti");
    }

    #[test]
    fn rejects_unknown_scheme() {
        assert!(validate_tcti("http://malicious", false).is_err());
        assert!(validate_tcti("file:/etc/passwd", false).is_err());
    }

    #[test]
    fn pad_left_pads_and_rejects_too_long() {
        assert_eq!(pad_left(&[1, 2, 3], 5).unwrap(), vec![0, 0, 1, 2, 3]);
        assert!(pad_left(&[1, 2, 3, 4, 5, 6], 4).is_err());
    }
}
