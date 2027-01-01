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

use std::collections::HashMap;
use std::fmt;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, OnceLock, PoisonError};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as CryptokiError, RvError};
use cryptoki::mechanism::dsa::{HedgeType, SignAdditionalContext};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::{Limit, Slot};
use cryptoki::types::AuthPin;
use pqvcs_kernel::crypto::{KeyId, KeyPair, PublicKey, SecretKey, SigAlgorithm, Signature};
use pqvcs_kernel::{KernelError, SigError};
use zeroize::Zeroizing;

/// Upper bound on pooled read-only sessions when the token reports
/// `Limit::Infinite` or `Limit::Unavailable`.
const DEFAULT_MAX_POOL_SIZE: usize = 16;

/// Process-wide cache of initialized PKCS#11 modules keyed by canonical path.
static MODULE_CACHE: OnceLock<Mutex<HashMap<PathBuf, Pkcs11>>> = OnceLock::new();

/// Errors returned by the native PKCS#11 adapter.
#[derive(Debug)]
pub enum Pkcs11Error {
    /// Failed to load or initialize the PKCS#11 module shared library.
    ModuleLoad {
        /// Path to the PKCS#11 module.
        path: String,
        /// Underlying reason.
        reason: String,
    },
    /// No matching slot or token was found.
    SlotNotFound(String),
    /// Failed to open a session or log in to the token.
    Session(String),
    /// Requested key object was not found or could not be decoded.
    Object {
        /// Object label.
        object: String,
        /// Underlying reason.
        reason: String,
    },
}

impl fmt::Display for Pkcs11Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ModuleLoad { path, reason } => {
                write!(
                    f,
                    "PKCS#11 module '{path}' failed to load/initialize: {reason}"
                )
            }
            Self::SlotNotFound(msg) => write!(f, "PKCS#11 slot/token not found: {msg}"),
            Self::Session(msg) => write!(f, "PKCS#11 session/login failed: {msg}"),
            Self::Object { object, reason } => {
                write!(f, "PKCS#11 object '{object}' error: {reason}")
            }
        }
    }
}

impl std::error::Error for Pkcs11Error {}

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

struct PooledSession {
    session: Session,
    private_handle: ObjectHandle,
}

trait SessionOpener<S> {
    fn open(&self) -> Result<S, Pkcs11Error>;
}

struct HardwareSessionOpener {
    ctx: Pkcs11,
    slot: Slot,
    object_label: String,
    pin: Option<Zeroizing<String>>,
}

impl HardwareSessionOpener {
    fn open_session(&self) -> Result<PooledSession, Pkcs11Error> {
        let session = self
            .ctx
            .open_ro_session(self.slot)
            .map_err(|e| Pkcs11Error::Session(format!("open_ro_session failed: {e}")))?;
        login_user_session(&session, self.pin.as_deref().map(String::as_str))?;
        let private_handle = find_private_key_handle(&session, &self.object_label)?;
        Ok(PooledSession {
            session,
            private_handle,
        })
    }
}

impl SessionOpener<PooledSession> for HardwareSessionOpener {
    fn open(&self) -> Result<PooledSession, Pkcs11Error> {
        self.open_session()
    }
}

struct PoolState<S> {
    idle: Vec<S>,
    live: usize,
}

struct SessionPool<S, O> {
    state: Mutex<PoolState<S>>,
    available: Condvar,
    max_sessions: usize,
    opener: O,
}

impl<S, O> SessionPool<S, O> {
    fn new(initial: Vec<S>, max_sessions: usize, opener: O) -> Self {
        let max_sessions = max_sessions.max(initial.len()).max(1);
        let live = initial.len();
        Self {
            state: Mutex::new(PoolState {
                idle: initial,
                live,
            }),
            available: Condvar::new(),
            max_sessions,
            opener,
        }
    }

    #[cfg(test)]
    fn idle_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .idle
            .len()
    }

    #[cfg(test)]
    fn live_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .live
    }
}

impl<S, O: SessionOpener<S>> SessionPool<S, O> {
    fn lease(&self) -> Result<SessionLease<'_, S, O>, KernelError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| KernelError::InvalidParams("PKCS#11 session pool lock poisoned"))?;
        loop {
            if let Some(entry) = guard.idle.pop() {
                return Ok(SessionLease {
                    pool: self,
                    entry: Some(entry),
                    discarded: false,
                });
            }
            if guard.live < self.max_sessions {
                guard.live = guard.live.saturating_add(1);
                drop(guard);
                let mut reservation = OpenReservation {
                    pool: self,
                    active: true,
                };
                let entry = self
                    .opener
                    .open()
                    .map_err(|_| KernelError::from(SigError::Malformed))?;
                reservation.active = false;
                return Ok(SessionLease {
                    pool: self,
                    entry: Some(entry),
                    discarded: false,
                });
            }
            guard = self
                .available
                .wait(guard)
                .map_err(|_| KernelError::InvalidParams("PKCS#11 session pool lock poisoned"))?;
        }
    }
}

struct OpenReservation<'a, S, O> {
    pool: &'a SessionPool<S, O>,
    active: bool,
}

impl<S, O> Drop for OpenReservation<'_, S, O> {
    fn drop(&mut self) {
        if self.active {
            let mut guard = self
                .pool
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.live = guard.live.saturating_sub(1);
            self.pool.available.notify_one();
        }
    }
}

struct SessionLease<'a, S, O> {
    pool: &'a SessionPool<S, O>,
    entry: Option<S>,
    discarded: bool,
}

impl<S, O> SessionLease<'_, S, O> {
    fn as_ref(&self) -> Option<&S> {
        self.entry.as_ref()
    }

    fn discard(&mut self) {
        self.discarded = true;
    }
}

impl<S, O> Drop for SessionLease<'_, S, O> {
    fn drop(&mut self) {
        let entry = self.entry.take();
        let mut guard = self
            .pool
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.discarded {
            guard.live = guard.live.saturating_sub(1);
            self.pool.available.notify_one();
            drop(guard);
            // Drop the discarded session outside the pool mutex so C_CloseSession
            // does not block other threads (and never calls C_Logout).
            drop(entry);
        } else if let Some(entry) = entry {
            guard.idle.push(entry);
            self.pool.available.notify_one();
        }
    }
}

fn compute_session_pool_size(max_sessions: Limit, parallelism: usize) -> usize {
    let target = parallelism.clamp(1, DEFAULT_MAX_POOL_SIZE);
    match max_sessions {
        Limit::Max(0) | Limit::Max(1) => 1,
        Limit::Max(n) => {
            // Reserve 1 session of headroom for administrative or concurrent operations.
            let usable = usize::try_from(n.saturating_sub(1))
                .unwrap_or(usize::MAX)
                .max(1);
            usable.min(target)
        }
        Limit::Infinite | Limit::Unavailable => target,
    }
}

fn is_fatal_session_error(err: &CryptokiError) -> bool {
    matches!(
        err,
        CryptokiError::Pkcs11(
            RvError::SessionClosed
                | RvError::SessionHandleInvalid
                | RvError::DeviceRemoved
                | RvError::TokenNotPresent,
            _
        )
    )
}

fn canonical_module_key(module_path: &Path) -> PathBuf {
    std::fs::canonicalize(module_path).unwrap_or_else(|_| module_path.to_path_buf())
}

fn get_or_init_cached<T, E, F>(
    cache: &Mutex<HashMap<PathBuf, T>>,
    module_path: &Path,
    init: F,
) -> Result<T, E>
where
    T: Clone,
    F: FnOnce(&Path) -> Result<T, E>,
{
    let key = canonical_module_key(module_path);
    let mut guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(existing) = guard.get(&key) {
        return Ok(existing.clone());
    }
    let value = init(module_path)?;
    guard.insert(key, value.clone());
    Ok(value)
}

fn get_or_init_module(module_path: &Path) -> Result<Pkcs11, Pkcs11Error> {
    let cache = MODULE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    get_or_init_cached(cache, module_path, |path| {
        let ctx = Pkcs11::new(path).map_err(|e| Pkcs11Error::ModuleLoad {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
        match ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
            Ok(()) | Err(CryptokiError::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => Ok(ctx),
            Err(e) => Err(Pkcs11Error::ModuleLoad {
                path: path.display().to_string(),
                reason: e.to_string(),
            }),
        }
    })
}

fn login_user_session(session: &Session, pin: Option<&str>) -> Result<(), Pkcs11Error> {
    if let Some(pin) = pin.filter(|p| !p.is_empty()) {
        let auth_pin = AuthPin::new(pin.to_owned().into());
        match session.login(UserType::User, Some(&auth_pin)) {
            Ok(()) | Err(CryptokiError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {}
            Err(e) => {
                return Err(Pkcs11Error::Session(format!("user PIN login failed: {e}")));
            }
        }
    }
    Ok(())
}

fn find_private_key_handle(
    session: &Session,
    object_label: &str,
) -> Result<ObjectHandle, Pkcs11Error> {
    let priv_template = [
        Attribute::Class(ObjectClass::PRIVATE_KEY),
        Attribute::KeyType(KeyType::ML_DSA),
        Attribute::Label(object_label.as_bytes().to_vec()),
    ];
    let priv_handles = session
        .find_objects(&priv_template)
        .map_err(|e| Pkcs11Error::Object {
            object: object_label.to_owned(),
            reason: format!("find_objects(PRIVATE_KEY) failed: {e}"),
        })?;
    priv_handles
        .first()
        .copied()
        .ok_or_else(|| Pkcs11Error::Object {
            object: object_label.to_owned(),
            reason: "matching ML-DSA PRIVATE_KEY object not found on token".to_owned(),
        })
}

enum NativePkcs11Inner {
    /// Token-stored `pqvcs-sk-v1:` key loaded from a `CKO_DATA` object on the HSM.
    TokenKeyPair { pair: KeyPair },
    /// Native PKCS#11 hardware private key signed directly via `C_Sign`.
    HardwareKey {
        /// Kept alive so the PKCS#11 module remains loaded while pooled sessions are open.
        _ctx: Pkcs11,
        pool: SessionPool<PooledSession, HardwareSessionOpener>,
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
            NativePkcs11Inner::HardwareKey { pool, public, .. } => {
                let mut lease = pool.lease()?;
                let Some(pooled) = lease.as_ref() else {
                    return Err(KernelError::from(SigError::Malformed));
                };
                match pooled.session.sign(
                    &Mechanism::MlDsa(SignAdditionalContext::new(HedgeType::Preferred, None)),
                    pooled.private_handle,
                    message,
                ) {
                    Ok(sig_bytes) => Ok(Signature::new(public.alg(), sig_bytes)),
                    Err(err) => {
                        if is_fatal_session_error(&err) {
                            lease.discard();
                        }
                        Err(KernelError::from(SigError::Malformed))
                    }
                }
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

fn open_ro_session(opts: &Pkcs11OpenOptions<'_>) -> Result<(Pkcs11, Slot, Session), Pkcs11Error> {
    let ctx = get_or_init_module(opts.module_path)?;

    let slot = select_slot(&ctx, opts.slot_id, opts.token)?;
    let session = ctx
        .open_ro_session(slot)
        .map_err(|e| Pkcs11Error::Session(format!("open_ro_session failed: {e}")))?;

    login_user_session(&session, opts.pin)?;

    Ok((ctx, slot, session))
}

/// Opens a native PKCS#11 signing handle using `cryptoki`.
pub fn open_native_pkcs11(opts: &Pkcs11OpenOptions<'_>) -> Result<NativePkcs11Handle, Pkcs11Error> {
    let (ctx, slot, session) = open_ro_session(opts)?;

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
                let token_info = ctx
                    .get_token_info(slot)
                    .map_err(|e| Pkcs11Error::Session(format!("get_token_info failed: {e}")))?;
                let parallelism = std::thread::available_parallelism()
                    .map(NonZeroUsize::get)
                    .unwrap_or(1);
                let target_pool_size =
                    compute_session_pool_size(token_info.max_session_count(), parallelism);

                let opener = HardwareSessionOpener {
                    ctx: ctx.clone(),
                    slot,
                    object_label: opts.object.to_owned(),
                    pin: opts
                        .pin
                        .filter(|p| !p.is_empty())
                        .map(|p| Zeroizing::new(p.to_owned())),
                };

                let mut initial_sessions = Vec::with_capacity(target_pool_size);
                initial_sessions.push(PooledSession {
                    session,
                    private_handle,
                });

                for _ in 1..target_pool_size {
                    match ctx.open_ro_session(slot) {
                        Ok(extra_session) => {
                            login_user_session(
                                &extra_session,
                                opener.pin.as_deref().map(String::as_str),
                            )?;
                            let extra_handle =
                                find_private_key_handle(&extra_session, opts.object)?;
                            initial_sessions.push(PooledSession {
                                session: extra_session,
                                private_handle: extra_handle,
                            });
                        }
                        Err(CryptokiError::Pkcs11(RvError::SessionCount, _)) => break,
                        Err(e) => {
                            return Err(Pkcs11Error::Session(format!(
                                "open_ro_session failed: {e}"
                            )));
                        }
                    }
                }

                let effective_pool_size = initial_sessions.len().max(1);
                let pool = SessionPool::new(initial_sessions, effective_pool_size, opener);

                return Ok(NativePkcs11Handle {
                    inner: NativePkcs11Inner::HardwareKey {
                        _ctx: ctx,
                        pool,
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
    let (_ctx, _slot, session) = open_ro_session(opts)?;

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
    let ctx = get_or_init_module(opts.module_path)?;
    let slot = select_slot(&ctx, opts.slot_id, opts.token)?;
    let session = ctx
        .open_rw_session(slot)
        .map_err(|e| Pkcs11Error::Session(format!("open_rw_session failed: {e}")))?;
    login_user_session(&session, opts.pin)?;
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
mod pool_tests;

#[cfg(test)]
mod tests {
    use super::parse_slot_id;

    #[test]
    fn parse_slot_id_accepts_decimal_and_hex() {
        assert_eq!(parse_slot_id("0").unwrap(), 0);
        assert_eq!(parse_slot_id("42").unwrap(), 42);
        assert_eq!(parse_slot_id("0x1a").unwrap(), 0x1a);
        assert!(parse_slot_id("not-a-slot").is_err());
    }
}
