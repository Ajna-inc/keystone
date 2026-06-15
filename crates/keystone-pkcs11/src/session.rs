//! PKCS#11 session helpers.

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;

use keystone_core::error::{CryptoError, Result};

use crate::config::Pkcs11Config;

/// Open a fresh logged-in R/W session against the configured slot.
pub(crate) fn open_session(pkcs11: &Pkcs11, cfg: &Pkcs11Config) -> Result<Session> {
    let slots = pkcs11
        .get_slots_with_token()
        .map_err(|_| CryptoError::Backend("pkcs11: C_GetSlotList failed"))?;
    if slots.is_empty() {
        return Err(CryptoError::Backend("pkcs11: no slots with token present"));
    }
    let slot = slots
        .get(cfg.slot_index.unwrap_or(0))
        .copied()
        .ok_or(CryptoError::Backend("pkcs11: slot index out of range"))?;

    let session = pkcs11
        .open_rw_session(slot)
        .map_err(|_| CryptoError::Backend("pkcs11: C_OpenSession failed"))?;
    {
        let pin_box: Box<str> = cfg.user_pin.as_str().into();
        session
            .login(UserType::User, Some(&AuthPin::new(pin_box)))
            .map_err(|_| CryptoError::Backend("pkcs11: C_Login failed (bad PIN?)"))?;
    }

    Ok(session)
}

/// Load the PKCS#11 module and call `C_Initialize` exactly once.
pub(crate) fn load_module(cfg: &Pkcs11Config) -> Result<Pkcs11> {
    let pkcs11 = Pkcs11::new(&cfg.module_path)
        .map_err(|_| CryptoError::Backend("pkcs11: failed to load module"))?;
    pkcs11
        .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .map_err(|_| CryptoError::Backend("pkcs11: C_Initialize failed"))?;
    Ok(pkcs11)
}
