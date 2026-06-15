//! OpenSSH agent provider for `keystone`.
//!
//! Talks to a running ssh-agent via the standard `SSH_AUTH_SOCK`
//! Unix socket. Most useful as a delegation backend — your service
//! can sign with the user's ssh-agent key (which itself may live
//! on a YubiKey / TPM / cloud-KMS that ssh-agent already knows
//! about).
//!
//! Algorithms: whatever ssh-agent has loaded. We expose Ed25519 and
//! ECDSA P-256/P-384/P-521 — that's the practical set most agents
//! ship today.
//!
//! Limitation: agent doesn't support keygen (use `ssh-keygen` + agent
//! `add` instead) and doesn't expose private key material (that's
//! the whole point).

#![deny(missing_docs)]

use keystone_core::algorithm::Algorithm;
use keystone_core::error::{CryptoError, Result};
use keystone_core::key::{KeyPair, SecretKey, Signature};
use keystone_core::signer::Signer;

use ssh_agent_client_rs::Client;
use ssh_key::PublicKey as SshPublicKey;

/// Configuration for an `SshAgentSigner`.
#[derive(Debug, Clone)]
pub struct SshAgentConfig {
    /// Path to the agent socket. Default = `$SSH_AUTH_SOCK`.
    pub socket_path: Option<String>,
    /// Public-key string (in `authorized_keys` line format) of the
    /// key the agent should sign with. Used to disambiguate when
    /// the agent holds multiple keys.
    pub public_key_openssh: String,
}

/// OpenSSH-agent backed signer.
pub struct SshAgentSigner {
    cfg: SshAgentConfig,
}

impl SshAgentSigner {
    /// Construct.
    pub fn new(cfg: SshAgentConfig) -> Self {
        Self { cfg }
    }

    fn open(&self) -> Result<Client> {
        let path = match &self.cfg.socket_path {
            Some(p) => p.clone(),
            None => std::env::var("SSH_AUTH_SOCK")
                .map_err(|_| CryptoError::Backend("ssh-agent: SSH_AUTH_SOCK not set"))?,
        };
        Client::connect(std::path::Path::new(&path).as_ref())
            .map_err(|_| CryptoError::Backend("ssh-agent: connect failed"))
    }
}

impl Signer for SshAgentSigner {
    fn generate(&self, _algorithm: Algorithm) -> Result<KeyPair> {
        Err(CryptoError::Backend(
            "ssh-agent keygen: use ssh-keygen + ssh-add; agent itself doesn't generate keys",
        ))
    }

    fn sign(&self, secret: &SecretKey, message: &[u8]) -> Result<Signature> {
        let mut client = self.open()?;
        let pk = SshPublicKey::from_openssh(&self.cfg.public_key_openssh)
            .map_err(|_| CryptoError::Backend("ssh-agent: invalid public_key_openssh"))?;
        let algo = pk.algorithm();
        let pk_algo = algo.as_str();
        let expected = match secret.algorithm {
            Algorithm::Ed25519 => "ssh-ed25519",
            Algorithm::EcdsaP256 => "ecdsa-sha2-nistp256",
            Algorithm::EcdsaP384 => "ecdsa-sha2-nistp384",
            Algorithm::EcdsaP521 => "ecdsa-sha2-nistp521",
            Algorithm::Rsa2048 | Algorithm::Rsa3072 | Algorithm::Rsa4096 => "ssh-rsa",
            _ => {
                return Err(CryptoError::Backend(
                    "ssh-agent: unsupported algorithm for SecretKey",
                ));
            }
        };
        if pk_algo != expected {
            return Err(CryptoError::Backend(
                "ssh-agent: SecretKey.algorithm does not match the public_key_openssh algorithm",
            ));
        }
        let sig = client
            .sign(&pk, message)
            .map_err(|_| CryptoError::Backend("ssh-agent: sign failed"))?;
        Ok(Signature {
            algorithm: secret.algorithm,
            // ssh-agent returns a typed `Signature`; we serialize to
            // the raw signature blob (excluding the algorithm string
            // prefix that's in the SSH wire format) so downstream
            // verifiers can use it generically. Callers wanting the
            // full SSH wire format can re-add the prefix from the
            // public key's algorithm name.
            bytes: sig.as_bytes().to_vec(),
        })
    }
}
