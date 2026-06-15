//! URI-scheme dispatch over keystone Signer providers.

use keystone_core::algorithm::Algorithm;
use keystone_core::error::{CryptoError, Result};
use keystone_core::key::{KeyPair, SecretKey, Signature};
use keystone_core::signer::Signer;

#[cfg(feature = "software")]
use keystone_core::providers::SoftwareSigner;

/// Allowlists for sensitive caller-supplied resource paths.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub allowed_pkcs11_modules: Option<Vec<String>>,
    pub allowed_ssh_agent_sockets: Option<Vec<String>>,
}

impl Policy {
    pub fn deny_all_native_modules() -> Self {
        Self {
            allowed_pkcs11_modules: Some(Vec::new()),
            allowed_ssh_agent_sockets: Some(Vec::new()),
        }
    }

    pub fn permissive() -> Self {
        Self {
            allowed_pkcs11_modules: None,
            allowed_ssh_agent_sockets: None,
        }
    }

    #[must_use]
    pub fn with_pkcs11_modules(mut self, modules: Vec<String>) -> Self {
        self.allowed_pkcs11_modules = Some(modules);
        self
    }

    #[must_use]
    pub fn with_ssh_agent_sockets(mut self, sockets: Vec<String>) -> Self {
        self.allowed_ssh_agent_sockets = Some(sockets);
        self
    }
}

/// Dispatched signer.
pub enum AnySigner {
    #[cfg(feature = "software")]
    /// Software (RustCrypto).
    Software(SoftwareSigner),
    #[cfg(feature = "pkcs11")]
    /// PKCS#11 (SoftHSM / CloudHSM / Luna / YubiHSM).
    Pkcs11(keystone_pkcs11::Pkcs11Signer),
    #[cfg(feature = "aws-kms")]
    /// AWS KMS.
    AwsKms(keystone_aws_kms::AwsKmsSigner),
    #[cfg(feature = "gcp-kms")]
    /// GCP Cloud KMS.
    GcpKms(keystone_gcp_kms::GcpKmsSigner),
    #[cfg(feature = "azure-kv")]
    /// Azure Key Vault.
    AzureKv(keystone_azure_kv::AzureKvSigner),
    #[cfg(feature = "secure-mobile")]
    /// Mobile enclave bridge.
    SecureMobile(keystone_secure_mobile::SecureMobileSigner),
    #[cfg(feature = "yubikey")]
    /// YubiKey PIV.
    YubiKey(keystone_yubikey::YubiKeySigner),
    #[cfg(feature = "vault")]
    /// HashiCorp Vault / OpenBao Transit engine.
    Vault(keystone_vault::VaultSigner),
    #[cfg(feature = "keychain")]
    /// macOS Keychain.
    Keychain(keystone_keychain::KeychainSigner),
    #[cfg(feature = "ssh-agent")]
    /// OpenSSH agent.
    SshAgent(keystone_ssh_agent::SshAgentSigner),
}

impl AnySigner {
    pub fn from_uri(uri: &str) -> Result<Self> {
        Self::from_uri_with_policy(uri, &Policy::permissive())
    }

    pub fn from_uri_with_policy(uri: &str, policy: &Policy) -> Result<Self> {
        let (scheme, body) = uri
            .split_once("://")
            .ok_or(CryptoError::Backend("dispatch: URI missing '://'"))?;
        match scheme {
            #[cfg(feature = "software")]
            "software" => Ok(Self::Software(SoftwareSigner)),
            #[cfg(feature = "pkcs11")]
            "pkcs11" => Self::pkcs11(body, policy),
            #[cfg(feature = "aws-kms")]
            "awskms" => Self::aws(body),
            #[cfg(feature = "gcp-kms")]
            "gcpkms" => Self::gcp(body),
            #[cfg(feature = "azure-kv")]
            "azurekms" => Self::azure(body),
            #[cfg(feature = "secure-mobile")]
            "securemobile" => Ok(Self::SecureMobile(
                keystone_secure_mobile::SecureMobileSigner,
            )),
            #[cfg(feature = "yubikey")]
            "yubikey" => Self::yubikey(body),
            #[cfg(feature = "vault")]
            "hashivault" | "vault" => Self::vault(body),
            #[cfg(feature = "keychain")]
            "keychain" => Self::keychain(body),
            #[cfg(feature = "ssh-agent")]
            "ssh-agent" => Self::ssh_agent(body, policy),
            _ => Err(CryptoError::Backend("dispatch: unknown URI scheme")),
        }
    }

    #[cfg(feature = "pkcs11")]
    fn pkcs11(body: &str, policy: &Policy) -> Result<Self> {
        let (path, query) = body.split_once('?').unwrap_or((body, ""));
        let params = parse_query(query)?;
        let pin = take_param(&params, "pin")
            .ok_or(CryptoError::Backend("pkcs11 URI: missing 'pin'"))?;
        let slot = take_param(&params, "slot").and_then(|v| v.parse().ok());
        match &policy.allowed_pkcs11_modules {
            Some(allow) if !allow.iter().any(|m| m == path) => {
                return Err(CryptoError::Backend(
                    "pkcs11 URI: module path not in Policy.allowed_pkcs11_modules",
                ));
            }
            _ => {}
        }
        if path.contains("..") || path.is_empty() {
            return Err(CryptoError::Backend("pkcs11 URI: invalid module path"));
        }
        Ok(Self::Pkcs11(keystone_pkcs11::Pkcs11Signer::new(
            keystone_pkcs11::Pkcs11Config {
                module_path: path.to_string(),
                user_pin: zeroize::Zeroizing::new(pin),
                slot_index: slot,
            },
        )))
    }

    #[cfg(feature = "aws-kms")]
    fn aws(body: &str) -> Result<Self> {
        let (key_id, query) = body.split_once('?').unwrap_or((body, ""));
        let params = parse_query(query)?;
        let region = take_param(&params, "region");
        let alg_str = take_param(&params, "alg").ok_or(CryptoError::Backend(
            "awskms URI: missing 'alg' (e.g. alg=ecdsa-p256)",
        ))?;
        let expected_algorithm: Algorithm = alg_str
            .parse()
            .map_err(|_| CryptoError::Backend("awskms URI: invalid 'alg'"))?;
        Ok(Self::AwsKms(keystone_aws_kms::AwsKmsSigner::new(
            keystone_aws_kms::AwsKmsConfig {
                key_id: key_id.to_string(),
                region,
                expected_algorithm,
            },
        )?))
    }

    #[cfg(feature = "gcp-kms")]
    fn gcp(body: &str) -> Result<Self> {
        let (key_version, query) = body.split_once('?').unwrap_or((body, ""));
        let params = parse_query(query)?;
        let token = take_param(&params, "token")
            .ok_or(CryptoError::Backend("gcp-kms URI: missing 'token'"))?;
        let alg_str = take_param(&params, "alg")
            .ok_or(CryptoError::Backend("gcp-kms URI: missing 'alg'"))?;
        let expected_algorithm: Algorithm = alg_str
            .parse()
            .map_err(|_| CryptoError::Backend("gcp-kms URI: invalid 'alg'"))?;
        Ok(Self::GcpKms(keystone_gcp_kms::GcpKmsSigner::new(
            keystone_gcp_kms::GcpKmsConfig {
                key_version: key_version.to_string(),
                access_token: zeroize::Zeroizing::new(token),
                expected_algorithm,
            },
        )?))
    }

    #[cfg(feature = "azure-kv")]
    fn azure(body: &str) -> Result<Self> {
        let (host_path, query) = body.split_once('?').unwrap_or((body, ""));
        let parts: Vec<&str> = host_path.split('/').collect();
        if parts.len() < 3 || parts[1] != "keys" {
            return Err(CryptoError::Backend(
                "azure-kv URI: expected vault/keys/name[/version]",
            ));
        }
        let params = parse_query(query)?;
        let token = take_param(&params, "token")
            .ok_or(CryptoError::Backend("azure-kv URI: missing 'token'"))?;
        let alg_str = take_param(&params, "alg")
            .ok_or(CryptoError::Backend("azure-kv URI: missing 'alg'"))?;
        let expected_algorithm: Algorithm = alg_str
            .parse()
            .map_err(|_| CryptoError::Backend("azure-kv URI: invalid 'alg'"))?;
        Ok(Self::AzureKv(keystone_azure_kv::AzureKvSigner::new(
            keystone_azure_kv::AzureKvConfig {
                vault_url: format!("https://{}", parts[0]),
                key_name: parts[2].to_string(),
                key_version: parts
                    .get(3)
                    .map(|s| s.to_string())
                    .filter(|s| !s.is_empty()),
                access_token: zeroize::Zeroizing::new(token),
                expected_algorithm,
            },
        )?))
    }

    #[cfg(feature = "yubikey")]
    fn yubikey(body: &str) -> Result<Self> {
        let (slot_hex, query) = body.split_once('?').unwrap_or((body, ""));
        let params = parse_query(query)?;
        let pin = take_param(&params, "pin")
            .ok_or(CryptoError::Backend("yubikey URI: missing 'pin'"))?;
        let alg_str = take_param(&params, "alg")
            .ok_or(CryptoError::Backend("yubikey URI: missing 'alg'"))?;
        let expected_algorithm: Algorithm = alg_str
            .parse()
            .map_err(|_| CryptoError::Backend("yubikey URI: invalid 'alg'"))?;
        Ok(Self::YubiKey(keystone_yubikey::YubiKeySigner::new(
            keystone_yubikey::YubiKeyConfig::new(slot_hex.to_string(), pin, expected_algorithm),
        )))
    }

    #[cfg(feature = "vault")]
    fn vault(body: &str) -> Result<Self> {
        // body shape: <vault-host>/<mount>/<key-name>?token=...&alg=...&namespace=...
        let (host_path, query) = body.split_once('?').unwrap_or((body, ""));
        let parts: Vec<&str> = host_path.splitn(3, '/').collect();
        if parts.len() != 3 {
            return Err(CryptoError::Backend(
                "vault URI: expected vault-host/mount/key-name",
            ));
        }
        let params = parse_query(query)?;
        let token = take_param(&params, "token")
            .ok_or(CryptoError::Backend("vault URI: missing 'token'"))?;
        let alg_str = take_param(&params, "alg")
            .ok_or(CryptoError::Backend("vault URI: missing 'alg'"))?;
        let expected_algorithm: Algorithm = alg_str
            .parse()
            .map_err(|_| CryptoError::Backend("vault URI: invalid 'alg'"))?;
        Ok(Self::Vault(keystone_vault::VaultSigner::new(
            keystone_vault::VaultConfig {
                address: format!("https://{}", parts[0]),
                token: zeroize::Zeroizing::new(token),
                namespace: take_param(&params, "namespace"),
                mount: parts[1].to_string(),
                key_name: parts[2].to_string(),
                expected_algorithm,
            },
        )?))
    }

    #[cfg(feature = "keychain")]
    fn keychain(body: &str) -> Result<Self> {
        let (label, query) = body.split_once('?').unwrap_or((body, ""));
        if label.is_empty() || label.chars().any(|c| c.is_control()) {
            return Err(CryptoError::Backend("keychain URI: invalid label"));
        }
        let params = parse_query(query)?;
        let alg_str = take_param(&params, "alg")
            .ok_or(CryptoError::Backend("keychain URI: missing 'alg'"))?;
        let expected_algorithm: Algorithm = alg_str
            .parse()
            .map_err(|_| CryptoError::Backend("keychain URI: invalid 'alg'"))?;
        Ok(Self::Keychain(keystone_keychain::KeychainSigner::new(
            keystone_keychain::KeychainConfig {
                label: label.to_string(),
                expected_algorithm,
            },
        )))
    }

    #[cfg(feature = "ssh-agent")]
    fn ssh_agent(body: &str, policy: &Policy) -> Result<Self> {
        let (_, query) = body.split_once('?').unwrap_or((body, ""));
        let params = parse_query(query)?;
        let public_key_openssh = take_param(&params, "key")
            .ok_or(CryptoError::Backend("ssh-agent URI: missing 'key' param"))?;
        let socket = take_param(&params, "socket");
        if let (Some(allowed), Some(sock)) =
            (policy.allowed_ssh_agent_sockets.as_ref(), socket.as_ref())
        {
            if !allowed.iter().any(|s| s == sock) {
                return Err(CryptoError::Backend(
                    "ssh-agent URI: socket not in Policy.allowed_ssh_agent_sockets",
                ));
            }
        }
        Ok(Self::SshAgent(keystone_ssh_agent::SshAgentSigner::new(
            keystone_ssh_agent::SshAgentConfig {
                socket_path: socket,
                public_key_openssh,
            },
        )))
    }
}

impl Signer for AnySigner {
    fn generate(&self, algorithm: Algorithm) -> Result<KeyPair> {
        match self {
            #[cfg(feature = "software")]
            Self::Software(s) => s.generate(algorithm),
            #[cfg(feature = "pkcs11")]
            Self::Pkcs11(s) => s.generate(algorithm),
            #[cfg(feature = "aws-kms")]
            Self::AwsKms(s) => s.generate(algorithm),
            #[cfg(feature = "gcp-kms")]
            Self::GcpKms(s) => s.generate(algorithm),
            #[cfg(feature = "azure-kv")]
            Self::AzureKv(s) => s.generate(algorithm),
            #[cfg(feature = "secure-mobile")]
            Self::SecureMobile(s) => s.generate(algorithm),
            #[cfg(feature = "yubikey")]
            Self::YubiKey(s) => s.generate(algorithm),
            #[cfg(feature = "vault")]
            Self::Vault(s) => s.generate(algorithm),
            #[cfg(feature = "keychain")]
            Self::Keychain(s) => s.generate(algorithm),
            #[cfg(feature = "ssh-agent")]
            Self::SshAgent(s) => s.generate(algorithm),
        }
    }

    fn sign(&self, secret: &SecretKey, message: &[u8]) -> Result<Signature> {
        match self {
            #[cfg(feature = "software")]
            Self::Software(s) => s.sign(secret, message),
            #[cfg(feature = "pkcs11")]
            Self::Pkcs11(s) => s.sign(secret, message),
            #[cfg(feature = "aws-kms")]
            Self::AwsKms(s) => s.sign(secret, message),
            #[cfg(feature = "gcp-kms")]
            Self::GcpKms(s) => s.sign(secret, message),
            #[cfg(feature = "azure-kv")]
            Self::AzureKv(s) => s.sign(secret, message),
            #[cfg(feature = "secure-mobile")]
            Self::SecureMobile(s) => s.sign(secret, message),
            #[cfg(feature = "yubikey")]
            Self::YubiKey(s) => s.sign(secret, message),
            #[cfg(feature = "vault")]
            Self::Vault(s) => s.sign(secret, message),
            #[cfg(feature = "keychain")]
            Self::Keychain(s) => s.sign(secret, message),
            #[cfg(feature = "ssh-agent")]
            Self::SshAgent(s) => s.sign(secret, message),
        }
    }
}

#[allow(dead_code)]
fn parse_query(q: &str) -> Result<Vec<(String, String)>> {
    if q.is_empty() {
        return Ok(Vec::new());
    }
    q.split('&')
        .map(|pair| {
            let (k, v) = pair.split_once('=').ok_or(CryptoError::Backend(
                "dispatch: query pair missing '='",
            ))?;
            Ok((url_decode_safe(k)?, url_decode_safe(v)?))
        })
        .collect()
}

#[allow(dead_code)]
fn take_param(params: &[(String, String)], key: &str) -> Option<String> {
    params
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
}

fn url_decode_safe(s: &str) -> Result<String> {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let h = bytes
                .get(i + 1)
                .and_then(|&b| from_hex(b))
                .ok_or(CryptoError::Backend(
                    "dispatch: malformed percent-encoding",
                ))?;
            let l = bytes
                .get(i + 2)
                .and_then(|&b| from_hex(b))
                .ok_or(CryptoError::Backend(
                    "dispatch: malformed percent-encoding",
                ))?;
            let b = h * 16 + l;
            check_safe_byte(b)?;
            out.push(b);
            i += 3;
            continue;
        }
        check_safe_byte(bytes[i])?;
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out)
        .map_err(|_| CryptoError::Backend("dispatch: URI segment is not valid UTF-8"))
}

fn check_safe_byte(b: u8) -> Result<()> {
    if b < 0x20 || b == 0x7f {
        return Err(CryptoError::Backend(
            "dispatch: control character in URI",
        ));
    }
    Ok(())
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "software")]
    #[test]
    fn software_scheme_dispatches() {
        let s = AnySigner::from_uri("software://").unwrap();
        let kp = s.generate(Algorithm::Ed25519).unwrap();
        assert_eq!(kp.public.bytes.len(), 32);
    }

    #[test]
    fn unknown_scheme_errors() {
        assert!(AnySigner::from_uri("ftp://nope").is_err());
    }

    #[test]
    fn url_decode_rejects_crlf() {
        assert!(url_decode_safe("foo%0d%0aBar").is_err());
        assert!(url_decode_safe("foo%00bar").is_err());
        assert!(url_decode_safe("foo\nbar").is_err());
    }

    #[test]
    fn url_decode_accepts_printable_utf8() {
        assert_eq!(url_decode_safe("hello%20world").unwrap(), "hello world");
        // 'é' in UTF-8 is 0xc3 0xa9 — both bytes are > 0x20.
        assert_eq!(url_decode_safe("caf%c3%a9").unwrap(), "café");
    }

    #[test]
    fn url_decode_rejects_malformed_percent() {
        assert!(url_decode_safe("foo%ZZ").is_err());
        assert!(url_decode_safe("foo%X").is_err());
    }

    #[cfg(feature = "pkcs11")]
    #[test]
    fn pkcs11_rejects_path_traversal() {
        let r = AnySigner::from_uri("pkcs11:///opt/foo/../../etc/passwd?pin=1234");
        assert!(r.is_err());
    }

    #[cfg(feature = "pkcs11")]
    #[test]
    fn pkcs11_strict_policy_rejects_unlisted_module() {
        let policy =
            Policy::permissive().with_pkcs11_modules(vec!["/usr/lib/softhsm/libsofthsm2.so".into()]);
        let r = AnySigner::from_uri_with_policy("pkcs11:///opt/cloudhsm/lib.so?pin=1234", &policy);
        assert!(r.is_err());
    }

    #[cfg(feature = "pkcs11")]
    #[test]
    fn pkcs11_deny_all_blocks_everything() {
        let policy = Policy::deny_all_native_modules();
        let r = AnySigner::from_uri_with_policy(
            "pkcs11:///usr/lib/softhsm/libsofthsm2.so?pin=1234",
            &policy,
        );
        assert!(r.is_err());
    }
}
