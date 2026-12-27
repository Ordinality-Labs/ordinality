//! Pluggable [`SignerBackend`] trait and hardware/KMS/keychain signer backends.
//!
//! Signing commands operate through [`SignerBackend`] so private key material
//! does not need to live in a raw [`KeyPair`] inside `pqvcs-sign`:
//! - [`SoftwareSigner`]: wraps an in-memory [`KeyPair`] (file, environment, or laptop key).
//! - [`OsKeychainSigner`]: resolves keys via `keychain://<service>/<account>` using
//!   OS keychain tools (`security` on macOS, `secret-tool` on Linux) or a configured
//!   private vault directory (`PQVCS_KEYCHAIN_STORE_DIR`) / helper (`PQVCS_KEYCHAIN_HELPER`).
//! - [`Pkcs11Signer`]: parses RFC 7512 `pkcs11:` URIs and delegates signing to an
//!   out-of-process PKCS#11 helper (`PQVCS_PKCS11_HELPER`) or local token store
//!   (`PQVCS_PKCS11_TOKEN_DIR`) without requiring `unsafe` FFI in the trust crate.
//! - [`CloudKmsSigner`]: parses `kms://`, `awskms://`, `gcpkms://`, and `azurekms://`
//!   URIs and delegates signing to an external KMS helper (`PQVCS_KMS_HELPER`) or
//!   local mock KMS directory (`PQVCS_KMS_MOCK_DIR`). HTTPS KMS endpoints are
//!   handled in `pqvcs-sign` so `pqvcs-keystore` remains network-free.

use std::ffi::OsString;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use pqvcs_kernel::crypto::{
    KeyId, KeyPair, Profile, PublicKey, SecretKey, SigAlgorithm, Signature,
};
use pqvcs_kernel::{KernelError, SigError};
use zeroize::Zeroizing;

use crate::error::KeyStoreError;
use crate::file::read_private_key_file;

/// Environment variable for a local OS-keychain vault directory (headless/CI/testing).
const KEYCHAIN_STORE_DIR_VAR: &str = "PQVCS_KEYCHAIN_STORE_DIR";
/// Environment variable for an external OS-keychain signing helper executable.
const KEYCHAIN_HELPER_VAR: &str = "PQVCS_KEYCHAIN_HELPER";
/// Environment variable for an external PKCS#11 signing helper executable.
const PKCS11_HELPER_VAR: &str = "PQVCS_PKCS11_HELPER";
/// Environment variable for a default PKCS#11 shared library path when `module-path` is omitted from the URI.
const PKCS11_MODULE_VAR: &str = "PQVCS_PKCS11_MODULE";
/// Environment variable for the PKCS#11 user PIN.
const PKCS11_PIN_VAR: &str = "PQVCS_PKCS11_PIN";
/// Environment variable for a local PKCS#11 token store directory (testing/mock HSM).
const PKCS11_TOKEN_DIR_VAR: &str = "PQVCS_PKCS11_TOKEN_DIR";
/// Environment variable for an external cloud KMS signing helper executable.
const KMS_HELPER_VAR: &str = "PQVCS_KMS_HELPER";
/// Environment variable for a local mock cloud KMS directory (testing).
const KMS_MOCK_DIR_VAR: &str = "PQVCS_KMS_MOCK_DIR";

/// Maximum helper stdout size in bytes (64 KiB).
const MAX_HELPER_OUTPUT_LEN: usize = 64 * 1024;

/// Which signer backend produced a signature or owns a key handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignerBackendKind {
    /// Local software key (`--key-file`, `PQVCS_SIGNING_KEY`, or laptop key).
    Software,
    /// Operating-system keychain (`keychain://...`).
    OsKeychain,
    /// PKCS#11 hardware security module or smart card (`pkcs11:...`).
    Pkcs11,
    /// Cloud KMS provider (`kms://`, `awskms://`, `gcpkms://`, `azurekms://`).
    CloudKms,
}

impl SignerBackendKind {
    /// Stable lowercase wire/CLI name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Software => "software",
            Self::OsKeychain => "os-keychain",
            Self::Pkcs11 => "pkcs11",
            Self::CloudKms => "cloud-kms",
        }
    }
}

impl fmt::Display for SignerBackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Pluggable signing backend that signs canonical payloads without exposing
/// private key bytes to callers.
pub trait SignerBackend: fmt::Debug + Send + Sync {
    /// The backend category.
    fn kind(&self) -> SignerBackendKind;

    /// A safe human-readable description of the key handle or source.
    fn describe(&self) -> String;

    /// The signer's public key.
    fn public_key(&self) -> &PublicKey;

    /// The signer's Key_ID.
    fn key_id(&self) -> KeyId {
        self.public_key().key_id()
    }

    /// The signer's profile (`default` or `strict`).
    fn profile(&self) -> Profile {
        self.public_key().profile()
    }

    /// The signer's signature algorithm.
    fn alg(&self) -> SigAlgorithm {
        self.public_key().alg()
    }

    /// Signs `message` using this backend.
    fn sign(&self, message: &[u8]) -> Result<Signature, KernelError>;
}

mod uri;
pub use uri::KeyUri;

/// Software-backed [`SignerBackend`] wrapping an in-memory [`KeyPair`].
#[derive(Debug)]
pub struct SoftwareSigner {
    pair: KeyPair,
    description: String,
}

impl SoftwareSigner {
    /// Creates a software signer from `pair` and a safe source description.
    pub fn new(pair: KeyPair, description: impl Into<String>) -> Self {
        Self {
            pair,
            description: description.into(),
        }
    }
}

impl SignerBackend for KeyPair {
    fn kind(&self) -> SignerBackendKind {
        SignerBackendKind::Software
    }

    fn describe(&self) -> String {
        "in-memory software key".to_owned()
    }

    fn public_key(&self) -> &PublicKey {
        self.public()
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, KernelError> {
        KeyPair::sign(self, message)
    }
}

impl SignerBackend for SoftwareSigner {
    fn kind(&self) -> SignerBackendKind {
        SignerBackendKind::Software
    }

    fn describe(&self) -> String {
        self.description.clone()
    }

    fn public_key(&self) -> &PublicKey {
        self.pair.public()
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, KernelError> {
        self.pair.sign(message)
    }
}

/// Internal strategy for a non-file signer backend.
enum BackendImpl {
    /// External executable helper protocol:
    /// - `<helper> public-key --uri <uri>` -> `<alg_id>\n<hex_public_key>\n`
    /// - `<helper> sign --uri <uri>` (raw message on stdin) -> `<hex_signature>\n`
    Helper {
        program: PathBuf,
        uri: String,
        public: PublicKey,
    },
    /// Local vault / token / mock-KMS key pair loaded from a private backend directory.
    LocalVault { pair: KeyPair },
    /// Native PKCS#11 HSM / smart-card handle backed by `pqvcs-platform-signers`.
    NativePkcs11(pqvcs_platform_signers::pkcs11::NativePkcs11Handle),
}

impl fmt::Debug for BackendImpl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Helper {
                program,
                uri,
                public,
            } => f
                .debug_struct("Helper")
                .field("program", program)
                .field("uri", uri)
                .field("key_id", &public.key_id())
                .finish(),
            Self::LocalVault { pair } => f
                .debug_struct("LocalVault")
                .field("key_id", &pair.key_id())
                .finish(),
            Self::NativePkcs11(handle) => fmt::Debug::fmt(handle, f),
        }
    }
}

impl BackendImpl {
    fn public_key(&self) -> &PublicKey {
        match self {
            Self::Helper { public, .. } => public,
            Self::LocalVault { pair } => pair.public(),
            Self::NativePkcs11(handle) => handle.public_key(),
        }
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, KernelError> {
        match self {
            Self::LocalVault { pair } => pair.sign(message),
            Self::NativePkcs11(handle) => handle.sign(message),
            Self::Helper {
                program,
                uri,
                public,
            } => {
                let mut child = Command::new(program)
                    .args(["sign", "--uri", uri])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|_| {
                        KernelError::InvalidParams("signer helper could not be started")
                    })?;
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(message).map_err(|_| {
                        KernelError::InvalidParams("signer helper stdin write failed")
                    })?;
                }
                let output = child
                    .wait_with_output()
                    .map_err(|_| KernelError::InvalidParams("signer helper wait failed"))?;
                if !output.status.success() || output.stdout.len() > MAX_HELPER_OUTPUT_LEN {
                    return Err(SigError::Malformed.into());
                }
                let text = std::str::from_utf8(&output.stdout)
                    .map_err(|_| KernelError::from(SigError::Malformed))?;
                let sig_bytes = decode_hex_strict(text.trim())
                    .ok_or_else(|| KernelError::from(SigError::Malformed))?;
                Ok(Signature::new(public.alg(), sig_bytes))
            }
        }
    }
}

fn open_helper(
    backend: &'static str,
    program: PathBuf,
    uri: &str,
) -> Result<BackendImpl, KeyStoreError> {
    let output = Command::new(&program)
        .args(["public-key", "--uri", uri])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| KeyStoreError::Backend {
            backend,
            reason: format!("failed to run helper '{}': {e}", program.display()),
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(KeyStoreError::Backend {
            backend,
            reason: format!("helper public-key failed: {}", stderr.trim()),
        });
    }
    if output.stdout.len() > MAX_HELPER_OUTPUT_LEN {
        return Err(KeyStoreError::Backend {
            backend,
            reason: "helper public-key output exceeded 64 KiB".to_owned(),
        });
    }
    let text = std::str::from_utf8(&output.stdout).map_err(|_| KeyStoreError::Backend {
        backend,
        reason: "helper public-key output is not UTF-8".to_owned(),
    })?;
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let alg_str = lines.next().ok_or_else(|| KeyStoreError::Backend {
        backend,
        reason: "helper public-key output missing algorithm line".to_owned(),
    })?;
    let pk_hex = lines.next().ok_or_else(|| KeyStoreError::Backend {
        backend,
        reason: "helper public-key output missing public key hex line".to_owned(),
    })?;
    let alg = SigAlgorithm::from_id(alg_str.as_bytes()).ok_or_else(|| KeyStoreError::Backend {
        backend,
        reason: format!("helper returned unsupported algorithm '{alg_str}'"),
    })?;
    let pk_bytes = decode_hex_strict(pk_hex).ok_or_else(|| KeyStoreError::Backend {
        backend,
        reason: "helper returned invalid hex for public key".to_owned(),
    })?;
    let public = PublicKey::from_encoded(alg, &pk_bytes).map_err(|_| KeyStoreError::Backend {
        backend,
        reason: "helper returned invalid encoded public key".to_owned(),
    })?;
    Ok(BackendImpl::Helper {
        program,
        uri: uri.to_owned(),
        public,
    })
}

fn helper_metadata(
    backend: &'static str,
    program: PathBuf,
    uri: &str,
) -> Result<(KeyId, SigAlgorithm), KeyStoreError> {
    let inner = open_helper(backend, program, uri)?;
    let public = inner.public_key();
    Ok((public.key_id(), public.alg()))
}

fn load_vault_key_file_with<T>(
    backend: &'static str,
    path: &Path,
    decode: impl FnOnce(&str) -> Result<T, KernelError>,
) -> Result<T, KeyStoreError> {
    let bytes = read_private_key_file(path)?.ok_or_else(|| KeyStoreError::Backend {
        backend,
        reason: format!("vault entry {} is larger than 512 bytes", path.display()),
    })?;
    let text = std::str::from_utf8(&bytes).map_err(|_| KeyStoreError::Backend {
        backend,
        reason: format!("vault entry {} is not valid UTF-8", path.display()),
    })?;
    Ok(decode(text)?)
}

fn load_vault_key_file(backend: &'static str, path: &Path) -> Result<KeyPair, KeyStoreError> {
    load_vault_key_file_with(backend, path, |text| {
        let (secret, pair) = SecretKey::from_text_with_key_pair(text)?;
        drop(secret);
        Ok(pair)
    })
}

fn load_vault_key_metadata(
    backend: &'static str,
    path: &Path,
) -> Result<(KeyId, SigAlgorithm), KeyStoreError> {
    load_vault_key_file_with(backend, path, SecretKey::metadata_from_text)
}

fn decode_hex_strict(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || s.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let hi = hex_nibble(*bytes.get(i)?)?;
        let lo = hex_nibble(*bytes.get(i.saturating_add(1))?)?;
        out.push((hi << 4) | lo);
        i = i.saturating_add(2);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

/// Operating-system keychain [`SignerBackend`].
#[derive(Debug)]
pub struct OsKeychainSigner {
    uri: String,
    inner: BackendImpl,
}

impl OsKeychainSigner {
    /// Opens an OS keychain signer for `keychain://<service>/<account>`.
    pub fn open(
        service: &str,
        account: &str,
        uri: &str,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, KeyStoreError> {
        if let Some(helper) = env(KEYCHAIN_HELPER_VAR).filter(|v| !v.is_empty()) {
            let inner = open_helper("os-keychain", PathBuf::from(helper), uri)?;
            return Ok(Self {
                uri: uri.to_owned(),
                inner,
            });
        }
        if let Some(dir) = env(KEYCHAIN_STORE_DIR_VAR).filter(|v| !v.is_empty()) {
            let entry_path = PathBuf::from(dir).join(service).join(account);
            let pair = load_vault_key_file("os-keychain", &entry_path)?;
            return Ok(Self {
                uri: uri.to_owned(),
                inner: BackendImpl::LocalVault { pair },
            });
        }
        // Native OS keychain lookup via platform CLI tools (zero unsafe code).
        let secret_text = lookup_native_os_keychain(service, account)?;
        let (secret, pair) = SecretKey::from_text_with_key_pair(&secret_text)?;
        drop(secret);
        Ok(Self {
            uri: uri.to_owned(),
            inner: BackendImpl::LocalVault { pair },
        })
    }

    /// Loads `(KeyId, SigAlgorithm)` metadata for `keychain://<service>/<account>`
    /// without expanding cryptographic keypairs for local vault or native OS
    /// keychain entries.
    pub fn load_metadata(
        service: &str,
        account: &str,
        uri: &str,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<(KeyId, SigAlgorithm), KeyStoreError> {
        if let Some(helper) = env(KEYCHAIN_HELPER_VAR).filter(|v| !v.is_empty()) {
            return helper_metadata("os-keychain", PathBuf::from(helper), uri);
        }
        if let Some(dir) = env(KEYCHAIN_STORE_DIR_VAR).filter(|v| !v.is_empty()) {
            let entry_path = PathBuf::from(dir).join(service).join(account);
            return load_vault_key_metadata("os-keychain", &entry_path);
        }
        let secret_text = lookup_native_os_keychain(service, account)?;
        Ok(SecretKey::metadata_from_text(&secret_text)?)
    }
}

impl SignerBackend for OsKeychainSigner {
    fn kind(&self) -> SignerBackendKind {
        SignerBackendKind::OsKeychain
    }

    fn describe(&self) -> String {
        format!("os-keychain {}", self.uri)
    }

    fn public_key(&self) -> &PublicKey {
        self.inner.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, KernelError> {
        self.inner.sign(message)
    }
}

fn lookup_native_os_keychain(
    service: &str,
    account: &str,
) -> Result<Zeroizing<String>, KeyStoreError> {
    #[cfg(windows)]
    {
        pqvcs_platform_signers::win_cred::read_generic_credential(service, account)
            .map_err(|e| KeyStoreError::Backend {
                backend: "os-keychain",
                reason: format!(
                    "Windows Credential Manager lookup failed for '{service}/{account}' ({e}); store the key under target '{service}/{account}' or set {KEYCHAIN_HELPER_VAR} / {KEYCHAIN_STORE_DIR_VAR}"
                ),
            })
    }

    #[cfg(not(windows))]
    {
        #[cfg(target_os = "macos")]
        let output = Command::new("security")
            .args(["find-generic-password", "-s", service, "-a", account, "-w"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output();

        #[cfg(all(unix, not(target_os = "macos")))]
        let output = Command::new("secret-tool")
            .args(["lookup", "service", service, "account", account])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output();

        #[cfg(not(unix))]
        let output: Result<std::process::Output, std::io::Error> = Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "set PQVCS_KEYCHAIN_HELPER or PQVCS_KEYCHAIN_STORE_DIR on this platform",
        ));

        let output = output.map_err(|e| KeyStoreError::Backend {
            backend: "os-keychain",
            reason: format!(
                "OS keychain lookup failed for '{service}/{account}' ({e}); configure OS keychain or set {KEYCHAIN_HELPER_VAR} / {KEYCHAIN_STORE_DIR_VAR}"
            ),
        })?;
        if !output.status.success() {
            return Err(KeyStoreError::Backend {
                backend: "os-keychain",
                reason: format!("keychain entry '{service}/{account}' not found"),
            });
        }
        let text = Zeroizing::new(String::from_utf8(output.stdout).map_err(|_| {
            KeyStoreError::Backend {
                backend: "os-keychain",
                reason: "OS keychain entry is not valid UTF-8".to_owned(),
            }
        })?);
        Ok(Zeroizing::new(text.trim().to_owned()))
    }
}

fn extract_pkcs11_pin_from_uri(uri: &str) -> Option<Zeroizing<String>> {
    let (_, query) = uri.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k.trim() == "pin-value"
            && !v.is_empty()
        {
            return Some(Zeroizing::new(v.to_owned()));
        }
    }
    None
}

fn resolve_pkcs11_module_and_pin(
    module_path: Option<&str>,
    uri: &str,
    env: &impl Fn(&str) -> Option<OsString>,
) -> Result<(PathBuf, Option<Zeroizing<String>>), KeyStoreError> {
    let resolved_module = module_path.map(PathBuf::from).or_else(|| {
        env(PKCS11_MODULE_VAR)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let Some(module) = resolved_module else {
        return Err(KeyStoreError::Backend {
            backend: "pkcs11",
            reason: format!(
                "no PKCS#11 module configured for '{uri}'; pass module-path=<PATH> in the pkcs11: URI or set {PKCS11_MODULE_VAR} (or {PKCS11_HELPER_VAR} / {PKCS11_TOKEN_DIR_VAR})"
            ),
        });
    };
    let env_pin = env(PKCS11_PIN_VAR)
        .filter(|v| !v.is_empty())
        .and_then(|v| v.into_string().ok())
        .map(Zeroizing::new);
    let uri_pin = extract_pkcs11_pin_from_uri(uri);
    Ok((module, env_pin.or(uri_pin)))
}

/// PKCS#11 HSM / smart-card [`SignerBackend`].
#[derive(Debug)]
pub struct Pkcs11Signer {
    uri: String,
    inner: BackendImpl,
}

impl Pkcs11Signer {
    /// Opens a PKCS#11 signer for an RFC 7512 `pkcs11:` URI.
    pub fn open(
        token: Option<&str>,
        object: &str,
        uri: &str,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, KeyStoreError> {
        Self::open_with_options(token, object, None, None, uri, env)
    }

    /// Opens a PKCS#11 signer with explicit `slot_id` and `module_path` attributes
    /// from [`KeyUri::Pkcs11`], loading the PKCS#11 shared library natively via
    /// `pqvcs-platform-signers` when neither `PQVCS_PKCS11_HELPER` nor
    /// `PQVCS_PKCS11_TOKEN_DIR` is configured.
    pub fn open_with_options(
        token: Option<&str>,
        object: &str,
        slot_id: Option<&str>,
        module_path: Option<&str>,
        uri: &str,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, KeyStoreError> {
        if let Some(helper) = env(PKCS11_HELPER_VAR).filter(|v| !v.is_empty()) {
            let inner = open_helper("pkcs11", PathBuf::from(helper), uri)?;
            return Ok(Self {
                uri: uri.to_owned(),
                inner,
            });
        }
        if let Some(dir) = env(PKCS11_TOKEN_DIR_VAR).filter(|v| !v.is_empty()) {
            let token_dir = token.unwrap_or("default");
            let entry_path = PathBuf::from(dir).join(token_dir).join(object);
            let pair = load_vault_key_file("pkcs11", &entry_path)?;
            return Ok(Self {
                uri: uri.to_owned(),
                inner: BackendImpl::LocalVault { pair },
            });
        }
        let (module, pin) = resolve_pkcs11_module_and_pin(module_path, uri, &env)?;
        let opts = pqvcs_platform_signers::pkcs11::Pkcs11OpenOptions {
            module_path: &module,
            slot_id,
            token,
            object,
            pin: pin.as_deref().map(String::as_str),
        };
        let handle = pqvcs_platform_signers::pkcs11::open_native_pkcs11(&opts).map_err(
            |e: pqvcs_platform_signers::pkcs11::Pkcs11Error| KeyStoreError::Backend {
                backend: "pkcs11",
                reason: e.to_string(),
            },
        )?;
        Ok(Self {
            uri: uri.to_owned(),
            inner: BackendImpl::NativePkcs11(handle),
        })
    }

    /// Loads `(KeyId, SigAlgorithm)` metadata for an RFC 7512 `pkcs11:` URI
    /// without expanding cryptographic keypairs or keeping a signing session open.
    pub fn load_metadata(
        token: Option<&str>,
        object: &str,
        uri: &str,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<(KeyId, SigAlgorithm), KeyStoreError> {
        Self::load_metadata_with_options(token, object, None, None, uri, env)
    }

    /// Loads `(KeyId, SigAlgorithm)` metadata for a PKCS#11 key with explicit
    /// `slot_id` and `module_path` attributes without expanding keypairs or
    /// keeping a signing session open.
    pub fn load_metadata_with_options(
        token: Option<&str>,
        object: &str,
        slot_id: Option<&str>,
        module_path: Option<&str>,
        uri: &str,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<(KeyId, SigAlgorithm), KeyStoreError> {
        if let Some(helper) = env(PKCS11_HELPER_VAR).filter(|v| !v.is_empty()) {
            return helper_metadata("pkcs11", PathBuf::from(helper), uri);
        }
        if let Some(dir) = env(PKCS11_TOKEN_DIR_VAR).filter(|v| !v.is_empty()) {
            let token_dir = token.unwrap_or("default");
            let entry_path = PathBuf::from(dir).join(token_dir).join(object);
            return load_vault_key_metadata("pkcs11", &entry_path);
        }
        let (module, pin) = resolve_pkcs11_module_and_pin(module_path, uri, &env)?;
        let opts = pqvcs_platform_signers::pkcs11::Pkcs11OpenOptions {
            module_path: &module,
            slot_id,
            token,
            object,
            pin: pin.as_deref().map(String::as_str),
        };
        pqvcs_platform_signers::pkcs11::load_native_pkcs11_metadata(&opts).map_err(
            |e: pqvcs_platform_signers::pkcs11::Pkcs11Error| KeyStoreError::Backend {
                backend: "pkcs11",
                reason: e.to_string(),
            },
        )
    }
}

impl SignerBackend for Pkcs11Signer {
    fn kind(&self) -> SignerBackendKind {
        SignerBackendKind::Pkcs11
    }

    fn describe(&self) -> String {
        format!("pkcs11 {}", self.uri)
    }

    fn public_key(&self) -> &PublicKey {
        self.inner.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, KernelError> {
        self.inner.sign(message)
    }
}

/// Cloud KMS [`SignerBackend`] (external helper or local mock KMS store;
/// HTTPS KMS endpoints are constructed in `pqvcs-sign`).
#[derive(Debug)]
pub struct CloudKmsSigner {
    uri: String,
    inner: BackendImpl,
}

impl CloudKmsSigner {
    /// Opens a cloud KMS signer for `kms://<provider>/<key-id>` (or `awskms://`,
    /// `gcpkms://`, `azurekms://`).
    pub fn open(
        provider: &str,
        key_id: &str,
        uri: &str,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, KeyStoreError> {
        if let Some(helper) = env(KMS_HELPER_VAR).filter(|v| !v.is_empty()) {
            let inner = open_helper("cloud-kms", PathBuf::from(helper), uri)?;
            return Ok(Self {
                uri: uri.to_owned(),
                inner,
            });
        }
        if let Some(dir) = env(KMS_MOCK_DIR_VAR).filter(|v| !v.is_empty()) {
            let safe_id = key_id.replace('/', "_");
            let entry_path = PathBuf::from(dir).join(provider).join(safe_id);
            let pair = load_vault_key_file("cloud-kms", &entry_path)?;
            return Ok(Self {
                uri: uri.to_owned(),
                inner: BackendImpl::LocalVault { pair },
            });
        }
        Err(KeyStoreError::Backend {
            backend: "cloud-kms",
            reason: format!(
                "no cloud KMS provider configured for '{uri}'; set PQVCS_KMS_ENDPOINT, {KMS_HELPER_VAR}, or {KMS_MOCK_DIR_VAR}"
            ),
        })
    }

    /// Loads `(KeyId, SigAlgorithm)` metadata for `kms://<provider>/<key-id>`
    /// (or `awskms://`, `gcpkms://`, `azurekms://`) without expanding keypairs
    /// when reading from `PQVCS_KMS_MOCK_DIR`.
    pub fn load_metadata(
        provider: &str,
        key_id: &str,
        uri: &str,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<(KeyId, SigAlgorithm), KeyStoreError> {
        if let Some(helper) = env(KMS_HELPER_VAR).filter(|v| !v.is_empty()) {
            return helper_metadata("cloud-kms", PathBuf::from(helper), uri);
        }
        if let Some(dir) = env(KMS_MOCK_DIR_VAR).filter(|v| !v.is_empty()) {
            let safe_id = key_id.replace('/', "_");
            let entry_path = PathBuf::from(dir).join(provider).join(safe_id);
            return load_vault_key_metadata("cloud-kms", &entry_path);
        }
        Err(KeyStoreError::Backend {
            backend: "cloud-kms",
            reason: format!(
                "no cloud KMS provider configured for '{uri}'; set PQVCS_KMS_ENDPOINT, {KMS_HELPER_VAR}, or {KMS_MOCK_DIR_VAR}"
            ),
        })
    }
}

impl SignerBackend for CloudKmsSigner {
    fn kind(&self) -> SignerBackendKind {
        SignerBackendKind::CloudKms
    }

    fn describe(&self) -> String {
        format!("cloud-kms {}", self.uri)
    }

    fn public_key(&self) -> &PublicKey {
        self.inner.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, KernelError> {
        self.inner.sign(message)
    }
}

#[cfg(test)]
mod tests;
