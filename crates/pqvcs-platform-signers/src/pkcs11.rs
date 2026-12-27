//! Native PKCS#11 HSM / smart-card adapter backed by `cryptoki`.
//!
//! Loads a PKCS#11 shared library (`module_path` or `PQVCS_PKCS11_MODULE`),
//! locates the requested slot/token, logs in with the user PIN when supplied,
//! and opens either:
//! - A `CKO_DATA` object storing an Ordinality `pqvcs-sk-v1:` key protected by
//!   the token PIN (works with SoftHSM2 and any PKCS#11 2.40+ token), or
//! - A native `CKO_PRIVATE_KEY` (`CKK_ML_DSA`, PKCS#11 3.2+) with a companion
//!   `CKO_PUBLIC_KEY`, delegating `sign()` directly to `C_Sign` on the token
//!   without ever exporting private key material.

use std::fmt;
use std::path::Path;
use std::sync::Mutex;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::dsa::{HedgeType, SignAdditionalContext};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use pqvcs_kernel::crypto::{KeyId, KeyPair, PublicKey, SecretKey, SigAlgorithm, Signature};
use pqvcs_kernel::{KernelError, SigError};
use thiserror::Error;
use zeroize::Zeroizing;

/// Errors returned by the native PKCS#11 adapter.
#[derive(Debug, Error)]
pub enum Pkcs11Error {
    /// Failed to load or initialize the PKCS#11 module shared library.
    #[error("PKCS#11 module '{path}' failed to load/initialize: {reason}")]
    ModuleLoad {
        /// Path to the PKCS#11 module.
        path: String,
        /// Underlying reason.
        reason: String,
    },
    /// No matching slot or token was found.
    #[error("PKCS#11 slot/token not found: {0}")]
    SlotNotFound(String),
    /// Failed to open a session or log in to the token.
    #[error("PKCS#11 session/login failed: {0}")]
    Session(String),
    /// Requested key object was not found or could not be decoded.
    #[error("PKCS#11 object '{object}' error: {reason}")]
    Object {
        /// Object label.
        object: String,
        /// Underlying reason.
        reason: String,
    },
}

/// Parameters for opening a native PKCS#11 signing handle.
#[derive(Debug, Clone)]
pub struct Pkcs11OpenOptions<'a> {
    /// Path to the PKCS#11 shared library (`.so`, `.dylib`, or `.dll`).
    pub module_path: &'a Path,
    /// Optional numeric slot ID (decimal or `0x`-prefixed hex).
    pub slot_id: Option<&'a str>,
    /// Optional token label.
    pub token: Option<&'a str>,
    /// Key or data object label (`CKA_LABEL`).
    pub object: &'a str,
    /// Optional user PIN for token login.
    pub pin: Option<&'a str>,
}

/// Active native PKCS#11 signing handle.
pub struct NativePkcs11Handle {
    inner: NativePkcs11Inner,
}

enum NativePkcs11Inner {
    /// Token-stored `pqvcs-sk-v1:` key loaded from a `CKO_DATA` object on the HSM.
    TokenKeyPair { pair: KeyPair },
    /// Native PKCS#11 hardware private key signed directly via `C_Sign`.
    HardwareKey {
        /// Kept alive so the PKCS#11 module remains loaded while `session` is open.
        _ctx: Pkcs11,
        session: Mutex<Session>,
        private_handle: ObjectHandle,
        public: PublicKey,
    },
}

impl fmt::Debug for NativePkcs11Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            NativePkcs11Inner::TokenKeyPair { pair } => f
                .debug_struct("NativePkcs11Handle::TokenKeyPair")
                .field("key_id", &pair.key_id())
                .finish(),
            NativePkcs11Inner::HardwareKey { public, .. } => f
                .debug_struct("NativePkcs11Handle::HardwareKey")
                .field("key_id", &public.key_id())
                .finish(),
        }
    }
}

impl NativePkcs11Handle {
    /// Returns the public key associated with this PKCS#11 handle.
    pub fn public_key(&self) -> &PublicKey {
        match &self.inner {
            NativePkcs11Inner::TokenKeyPair { pair } => pair.public(),
            NativePkcs11Inner::HardwareKey { public, .. } => public,
        }
    }

    /// Signs `message` using this PKCS#11 handle.
    pub fn sign(&self, message: &[u8]) -> Result<Signature, KernelError> {
        match &self.inner {
            NativePkcs11Inner::TokenKeyPair { pair } => pair.sign(message),
            NativePkcs11Inner::HardwareKey {
                session,
                private_handle,
                public,
                ..
            } => {
                let guard = session
                    .lock()
                    .map_err(|_| KernelError::InvalidParams("PKCS#11 session lock poisoned"))?;
                let sig_bytes = guard
                    .sign(
                        &Mechanism::MlDsa(SignAdditionalContext::new(HedgeType::Preferred, None)),
                        *private_handle,
                        message,
                    )
                    .map_err(|_| KernelError::from(SigError::Malformed))?;
                Ok(Signature::new(public.alg(), sig_bytes))
            }
        }
    }
}

fn parse_slot_id(raw: &str) -> Result<u64, Pkcs11Error> {
    let trimmed = raw.trim();
    let parsed = if let Some(hex_str) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex_str, 16)
    } else {
        trimmed.parse::<u64>()
    };
    parsed.map_err(|_| Pkcs11Error::SlotNotFound(format!("invalid slot-id '{raw}'")))
}

fn select_slot(
    ctx: &Pkcs11,
    slot_id: Option<&str>,
    token: Option<&str>,
) -> Result<Slot, Pkcs11Error> {
    let slots = ctx
        .get_slots_with_token()
        .map_err(|e| Pkcs11Error::SlotNotFound(format!("failed to enumerate slots: {e}")))?;
    if slots.is_empty() {
        return Err(Pkcs11Error::SlotNotFound(
            "no initialized PKCS#11 tokens found".to_owned(),
        ));
    }
    let want_id = slot_id.map(parse_slot_id).transpose()?;
    for slot in slots {
        if let Some(id) = want_id
            && slot.id() != id
        {
            continue;
        }
        if let Some(want_label) = token {
            let info = ctx
                .get_token_info(slot)
                .map_err(|e| Pkcs11Error::SlotNotFound(format!("get_token_info failed: {e}")))?;
            if info.label().trim() != want_label.trim() {
                continue;
            }
        }
        return Ok(slot);
    }
    Err(Pkcs11Error::SlotNotFound(format!(
        "no PKCS#11 slot matched slot_id={slot_id:?}, token={token:?}"
    )))
}

fn open_ro_session(opts: &Pkcs11OpenOptions<'_>) -> Result<(Pkcs11, Session), Pkcs11Error> {
    let ctx = Pkcs11::new(opts.module_path).map_err(|e| Pkcs11Error::ModuleLoad {
        path: opts.module_path.display().to_string(),
        reason: e.to_string(),
    })?;
    ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .map_err(|e| Pkcs11Error::ModuleLoad {
            path: opts.module_path.display().to_string(),
            reason: e.to_string(),
        })?;

    let slot = select_slot(&ctx, opts.slot_id, opts.token)?;
    let session = ctx
        .open_ro_session(slot)
        .map_err(|e| Pkcs11Error::Session(format!("open_ro_session failed: {e}")))?;

    if let Some(pin) = opts.pin.filter(|p| !p.is_empty()) {
        let auth_pin = AuthPin::new(pin.to_owned().into());
        session
            .login(UserType::User, Some(&auth_pin))
            .map_err(|e| Pkcs11Error::Session(format!("user PIN login failed: {e}")))?;
    }

    Ok((ctx, session))
}

/// Opens a native PKCS#11 signing handle using `cryptoki`.
pub fn open_native_pkcs11(opts: &Pkcs11OpenOptions<'_>) -> Result<NativePkcs11Handle, Pkcs11Error> {
    let (ctx, session) = open_ro_session(opts)?;

    let label_bytes = opts.object.as_bytes().to_vec();

    // 1. Check for a token-stored `CKO_DATA` object carrying a `pqvcs-sk-v1:` key.
    let data_template = [
        Attribute::Class(ObjectClass::DATA),
        Attribute::Label(label_bytes.clone()),
    ];
    let data_handles = session
        .find_objects(&data_template)
        .map_err(|e| Pkcs11Error::Object {
            object: opts.object.to_owned(),
            reason: format!("find_objects(DATA) failed: {e}"),
        })?;
    if let Some(&handle) = data_handles.first() {
        let attrs = session
            .get_attributes(handle, &[AttributeType::Value])
            .map_err(|e| Pkcs11Error::Object {
                object: opts.object.to_owned(),
                reason: format!("get_attributes(Value) failed: {e}"),
            })?;
        for attr in attrs {
            if let Attribute::Value(raw) = attr {
                let raw = Zeroizing::new(raw);
                let text = std::str::from_utf8(&raw).map_err(|_| Pkcs11Error::Object {
                    object: opts.object.to_owned(),
                    reason: "token DATA object is not valid UTF-8".to_owned(),
                })?;
                let (secret, pair) =
                    SecretKey::from_text_with_key_pair(text).map_err(|e| Pkcs11Error::Object {
                        object: opts.object.to_owned(),
                        reason: format!("invalid pqvcs secret key in token DATA object: {e}"),
                    })?;
                drop(secret);
                return Ok(NativePkcs11Handle {
                    inner: NativePkcs11Inner::TokenKeyPair { pair },
                });
            }
        }
    }

    // 2. Check for a native PKCS#11 v3.2 ML-DSA private key + public key pair.
    let priv_template = [
        Attribute::Class(ObjectClass::PRIVATE_KEY),
        Attribute::KeyType(KeyType::ML_DSA),
        Attribute::Label(label_bytes.clone()),
    ];
    let priv_handles = session
        .find_objects(&priv_template)
        .map_err(|e| Pkcs11Error::Object {
            object: opts.object.to_owned(),
            reason: format!("find_objects(PRIVATE_KEY) failed: {e}"),
        })?;
    if let Some(&private_handle) = priv_handles.first() {
        let pub_template = [
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::KeyType(KeyType::ML_DSA),
            Attribute::Label(label_bytes),
        ];
        let pub_handles = session
            .find_objects(&pub_template)
            .map_err(|e| Pkcs11Error::Object {
                object: opts.object.to_owned(),
                reason: format!("find_objects(PUBLIC_KEY) failed: {e}"),
            })?;
        let pub_handle = pub_handles
            .first()
            .copied()
            .ok_or_else(|| Pkcs11Error::Object {
                object: opts.object.to_owned(),
                reason: "matching ML-DSA PUBLIC_KEY object not found on token".to_owned(),
            })?;
        let pub_attrs = session
            .get_attributes(pub_handle, &[AttributeType::Value])
            .map_err(|e| Pkcs11Error::Object {
                object: opts.object.to_owned(),
                reason: format!("get_attributes(PUBLIC_KEY Value) failed: {e}"),
            })?;
        for attr in pub_attrs {
            if let Attribute::Value(pk_bytes) = attr {
                let public =
                    PublicKey::from_encoded(SigAlgorithm::MlDsa87, &pk_bytes).map_err(|e| {
                        Pkcs11Error::Object {
                            object: opts.object.to_owned(),
                            reason: format!("invalid ML-DSA-87 public key on token: {e}"),
                        }
                    })?;
                return Ok(NativePkcs11Handle {
                    inner: NativePkcs11Inner::HardwareKey {
                        _ctx: ctx,
                        session: Mutex::new(session),
                        private_handle,
                        public,
                    },
                });
            }
        }
    }

    Err(Pkcs11Error::Object {
        object: opts.object.to_owned(),
        reason: "no matching pqvcs key object found on PKCS#11 token".to_owned(),
    })
}

/// Loads only `(KeyId, SigAlgorithm)` metadata from a native PKCS#11 token
/// without expanding `CKO_DATA` keypairs or keeping a signing session open.
pub fn load_native_pkcs11_metadata(
    opts: &Pkcs11OpenOptions<'_>,
) -> Result<(KeyId, SigAlgorithm), Pkcs11Error> {
    let (_ctx, session) = open_ro_session(opts)?;

    let label_bytes = opts.object.as_bytes().to_vec();

    // 1. Check for a token-stored `CKO_DATA` object carrying a `pqvcs-sk-v1:` key.
    let data_template = [
        Attribute::Class(ObjectClass::DATA),
        Attribute::Label(label_bytes.clone()),
    ];
    let data_handles = session
        .find_objects(&data_template)
        .map_err(|e| Pkcs11Error::Object {
            object: opts.object.to_owned(),
            reason: format!("find_objects(DATA) failed: {e}"),
        })?;
    if let Some(&handle) = data_handles.first() {
        let attrs = session
            .get_attributes(handle, &[AttributeType::Value])
            .map_err(|e| Pkcs11Error::Object {
                object: opts.object.to_owned(),
                reason: format!("get_attributes(Value) failed: {e}"),
            })?;
        for attr in attrs {
            if let Attribute::Value(raw) = attr {
                let raw = Zeroizing::new(raw);
                let text = std::str::from_utf8(&raw).map_err(|_| Pkcs11Error::Object {
                    object: opts.object.to_owned(),
                    reason: "token DATA object is not valid UTF-8".to_owned(),
                })?;
                return SecretKey::metadata_from_text(text).map_err(|e| Pkcs11Error::Object {
                    object: opts.object.to_owned(),
                    reason: format!("invalid pqvcs secret key in token DATA object: {e}"),
                });
            }
        }
    }

    // 2. Check for a native PKCS#11 v3.2 ML-DSA public key object.
    let pub_template = [
        Attribute::Class(ObjectClass::PUBLIC_KEY),
        Attribute::KeyType(KeyType::ML_DSA),
        Attribute::Label(label_bytes),
    ];
    let pub_handles = session
        .find_objects(&pub_template)
        .map_err(|e| Pkcs11Error::Object {
            object: opts.object.to_owned(),
            reason: format!("find_objects(PUBLIC_KEY) failed: {e}"),
        })?;
    if let Some(&pub_handle) = pub_handles.first() {
        let pub_attrs = session
            .get_attributes(pub_handle, &[AttributeType::Value])
            .map_err(|e| Pkcs11Error::Object {
                object: opts.object.to_owned(),
                reason: format!("get_attributes(PUBLIC_KEY Value) failed: {e}"),
            })?;
        for attr in pub_attrs {
            if let Attribute::Value(pk_bytes) = attr {
                let public =
                    PublicKey::from_encoded(SigAlgorithm::MlDsa87, &pk_bytes).map_err(|e| {
                        Pkcs11Error::Object {
                            object: opts.object.to_owned(),
                            reason: format!("invalid ML-DSA-87 public key on token: {e}"),
                        }
                    })?;
                return Ok((public.key_id(), public.alg()));
            }
        }
    }

    Err(Pkcs11Error::Object {
        object: opts.object.to_owned(),
        reason: "no matching pqvcs key object found on PKCS#11 token".to_owned(),
    })
}

/// Stores a `CKO_DATA` object on a PKCS#11 token (used for provisioning
/// SoftHSM2 tokens and integration tests).
pub fn store_data_object(opts: &Pkcs11OpenOptions<'_>, value: &[u8]) -> Result<(), Pkcs11Error> {
    let ctx = Pkcs11::new(opts.module_path).map_err(|e| Pkcs11Error::ModuleLoad {
        path: opts.module_path.display().to_string(),
        reason: e.to_string(),
    })?;
    ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .map_err(|e| Pkcs11Error::ModuleLoad {
            path: opts.module_path.display().to_string(),
            reason: e.to_string(),
        })?;
    let slot = select_slot(&ctx, opts.slot_id, opts.token)?;
    let session = ctx
        .open_rw_session(slot)
        .map_err(|e| Pkcs11Error::Session(format!("open_rw_session failed: {e}")))?;
    if let Some(pin) = opts.pin.filter(|p| !p.is_empty()) {
        let auth_pin = AuthPin::new(pin.to_owned().into());
        session
            .login(UserType::User, Some(&auth_pin))
            .map_err(|e| Pkcs11Error::Session(format!("user PIN login failed: {e}")))?;
    }
    let template = [
        Attribute::Class(ObjectClass::DATA),
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Application(b"pqvcs-sign".to_vec()),
        Attribute::Label(opts.object.as_bytes().to_vec()),
        Attribute::Value(value.to_vec()),
    ];
    session
        .create_object(&template)
        .map_err(|e| Pkcs11Error::Object {
            object: opts.object.to_owned(),
            reason: format!("create_object(DATA) failed: {e}"),
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_slot_id_accepts_decimal_and_hex() {
        assert_eq!(parse_slot_id("0").unwrap(), 0);
        assert_eq!(parse_slot_id("42").unwrap(), 42);
        assert_eq!(parse_slot_id("0x1a").unwrap(), 0x1a);
        assert!(parse_slot_id("not-a-slot").is_err());
    }
}
