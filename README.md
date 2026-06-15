# keystone

A Rust-core cryptography library exposing post-quantum and classical primitives behind a single algorithm-agnostic `Signer` / `Kem` / `Ecdh` surface. Designed to be consumed from Rust directly, JS/TS via WASM, Python via FFI, and Swift/Kotlin via UniFFI.

## Workspace layout

```
keystone/
└── crates/
    ├── keystone-core/             pure-Rust primitives + Signer/Kem/Ecdh traits
    │
    ├── keystone-pkcs11/           PKCS#11 (SoftHSM / CloudHSM / Luna / YubiHSM)
    ├── keystone-aws-kms/          AWS KMS Signer
    ├── keystone-gcp-kms/          GCP Cloud KMS Signer
    ├── keystone-azure-kv/         Azure Key Vault Signer
    ├── keystone-secure-mobile/    Bridge trait for iOS Secure Enclave / Android StrongBox
    ├── keystone-dispatch/         URI-scheme dispatcher (Sigstore-style)
    │
    ├── keystone-wasm/             wasm-bindgen (browser + Node)
    ├── keystone-napi/             NAPI-RS (Node native .node addon)
    ├── keystone-py/               PyO3 + maturin (Python wheels)
    └── keystone-uniffi/           UniFFI .udl → Swift + Kotlin + Python
```

## Consumer matrix

| Language / runtime  | Crate                             | Build / consume                                       |
|---------------------|-----------------------------------|-------------------------------------------------------|
| Rust                | `keystone-core` directly       | `cargo add keystone-core`                          |
| Browser / Node-WASM | `keystone-wasm`                | `wasm-pack build --target {web,nodejs,bundler}`       |
| Node native         | `keystone-napi`                | `napi build --release`                                |
| Python              | `keystone-py`                  | `maturin build --release` → `pip install` the wheel   |
| Swift / Kotlin      | `keystone-uniffi`              | `uniffi-bindgen generate src/keystone.udl --language {swift,kotlin}` |

## URI dispatch

`keystone-dispatch` parses URI schemes and returns the right Signer:

```rust
use keystone_dispatch::AnySigner;

let s = AnySigner::from_uri("software://")?;
let s = AnySigner::from_uri("pkcs11:///opt/cloudhsm/lib/libcloudhsm_pkcs11.so?pin=...")?;
let s = AnySigner::from_uri("awskms://arn:aws:kms:us-east-1:123:key/abc?region=us-east-1")?;
let s = AnySigner::from_uri("gcpkms://projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/V?token=...")?;
let s = AnySigner::from_uri("azurekms://my-vault.vault.azure.net/keys/alice/v1?token=...")?;
let s = AnySigner::from_uri("securemobile://wallet/key-uuid")?;
```

## Primitives shipped

### Post-quantum
- **ML-DSA-44 / ML-DSA-65 / ML-DSA-87** signatures (FIPS 204) — via [`ml-dsa`](https://crates.io/crates/ml-dsa)
- **ML-KEM-512 / ML-KEM-768 / ML-KEM-1024** key encapsulation (FIPS 203) — via [`ml-kem`](https://crates.io/crates/ml-kem)

### Classical
- **Ed25519** (RFC 8032) — via [`ed25519-dalek`](https://crates.io/crates/ed25519-dalek)
- **ECDSA over secp256k1** (Bitcoin / Ethereum curve) — via [`k256`](https://crates.io/crates/k256)
- **X25519 ECDH** (RFC 7748) — via [`x25519-dalek`](https://crates.io/crates/x25519-dalek)

### Symmetric / KDF / MAC / Hash
- **AES-256-GCM** (NIST SP 800-38D) — via [`aes-gcm`](https://crates.io/crates/aes-gcm)
- **ChaCha20-Poly1305** (RFC 8439) — via [`chacha20poly1305`](https://crates.io/crates/chacha20poly1305)
- **HKDF-SHA-256 / SHA-512** (RFC 5869) — via [`hkdf`](https://crates.io/crates/hkdf)
- **HMAC-SHA-256 / SHA-512** (RFC 2104) — via [`hmac`](https://crates.io/crates/hmac)
- **SHA-256 / SHA-512** — via [`sha2`](https://crates.io/crates/sha2)
- **SHA3-256 / SHA3-512** — via [`sha3`](https://crates.io/crates/sha3)

## Algorithm wire formats

Compact, spec-aligned. All sizes are exact bytes:

| Algorithm | Secret | Public | Signature / Ciphertext |
|-----------|--------|--------|-----------------------|
| ML-DSA-44 | 32 (seed) | 1312 | 2420 sig |
| ML-DSA-65 | 32 (seed) | 1952 | 3309 sig |
| ML-DSA-87 | 32 (seed) | 2592 | 4627 sig |
| ML-KEM-512 | 64 (seed) | 800 | 768 ct |
| ML-KEM-768 | 64 (seed) | 1184 | 1088 ct |
| ML-KEM-1024 | 64 (seed) | 1568 | 1568 ct |
| Ed25519 | 32 (seed) | 32 | 64 sig |
| ECDSA-secp256k1 | 32 (scalar) | 33 (SEC1 compressed) | 64 (compact r∥s, low-s) |
| X25519 | 32 (clamped scalar) | 32 | 32 (shared) |

ML-DSA and ML-KEM secrets are stored as the FIPS-spec seeds (32 B and 64 B) rather than the expanded key forms — keys are reconstituted on each call. This keeps wallet storage small at the cost of ~1 ms of expansion per op.

## Feature flags

```toml
[dependencies]
keystone-core = "0.1"
# default = ["std", "pq", "classical", "aead", "kdf", "mac", "hash"]

# Or pick fine-grained:
keystone-core = { version = "0.1", default-features = false, features = [
    "std", "alloc", "pq-mldsa", "pq-mlkem", "kdf-hkdf", "hash-sha2"
] }
```

Group flags: `pq`, `classical`, `aead`, `kdf`, `mac`, `hash`.
Per-primitive flags: `pq-mldsa`, `pq-mlkem`, `classic-ed25519`, `classic-x25519`, `classic-secp256k1`, `aead-aes-gcm`, `aead-chacha20`, `kdf-hkdf`, `mac-hmac`, `hash-sha2`, `hash-sha3`.

## Quick start

```rust
use keystone_core::{Algorithm, providers::SoftwareSigner};
use keystone_core::signer::{Signer, Verifier};

let signer = SoftwareSigner;
let kp = signer.generate(Algorithm::MlDsa65)?;
let sig = signer.sign(&kp.secret, b"hello PQ")?;
signer.verify(&kp.public, b"hello PQ", &sig)?;
```

```rust
use keystone_core::{Algorithm, providers::SoftwareKem};
use keystone_core::kem::Kem;

let kem = SoftwareKem;
let kp = kem.generate(Algorithm::MlKem768)?;
let encap = kem.encapsulate(&kp.public)?;
let shared = kem.decapsulate(&kp.secret, &encap.ciphertext)?;
assert_eq!(shared.bytes, encap.shared_secret.bytes);
```

## Security

See [SECURITY.md](./SECURITY.md). Short version: **none of the post-quantum implementations have been independently audited as of mid-2026**, including ours. We recommend hybrid (classical + PQ) mode for any new deployment.

## License

Apache-2.0.
