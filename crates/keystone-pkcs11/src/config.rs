//! Config + key spec types for the PKCS#11 provider.

use core::fmt;
use zeroize::Zeroizing;

/// Connection-level config for the PKCS#11 module.
#[derive(Clone)]
pub struct Pkcs11Config {
    /// Filesystem path to the PKCS#11 `.so` / `.dylib` / `.dll`.
    pub module_path: String,
    /// User PIN (CKU_USER). Wiped from memory on drop.
    pub user_pin: Zeroizing<String>,
    /// Slot index into `C_GetSlotList`. `None` defaults to slot 0.
    pub slot_index: Option<usize>,
}

impl Pkcs11Config {
    /// Construct a config with the given module path and PIN.
    pub fn new(module_path: impl Into<String>, user_pin: impl Into<String>) -> Self {
        Self {
            module_path: module_path.into(),
            user_pin: Zeroizing::new(user_pin.into()),
            slot_index: None,
        }
    }

    /// Override the slot index.
    #[must_use]
    pub fn with_slot(mut self, slot: usize) -> Self {
        self.slot_index = Some(slot);
        self
    }
}

impl fmt::Debug for Pkcs11Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs11Config")
            .field("module_path", &self.module_path)
            .field("user_pin", &"<redacted>")
            .field("slot_index", &self.slot_index)
            .finish()
    }
}

/// Identifies a specific key inside the loaded token.
#[derive(Debug, Clone)]
pub struct Pkcs11KeySpec {
    /// CKA_LABEL value.
    pub label: String,
}
