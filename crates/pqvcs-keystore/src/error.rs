//! The key store's error type.
//!
//! No variant holds key material, and no message echoes a key file's content
//! (Requirement 7.9). Messages name the entry or the path concerned.

use std::error::Error;
use std::fmt;
use std::path::PathBuf;

use pqvcs_kernel::KernelError;

use crate::file::DEVICE_KEY_DIR_VAR;

/// Why a key file was refused: it grants group or others access (Unix).
pub const PERMISSIONS: &str = "is accessible by group or others; allow only its owner \
                               (chmod 600 for a key file, chmod 700 for its directory)";

/// Why a key file was refused: its owner is not the current user (Unix).
pub const WRONG_OWNER: &str = "is owned by a different user than the current user";

/// Why a stored key entry was refused: it exists but doesn't load. The
/// on-ramp's message for its laptop key (on-ramp Requirement 3.5).
pub const DAMAGED: &str = "this key file is damaged or incomplete. If no release was ever signed \
                           with it, delete it and run again; otherwise restore it from a backup";

/// Why a new key file was refused: hard links failed and no rename that
/// refuses to replace a file is available (issue #30).
pub const NO_ATOMIC_CREATE: &str = "can't be created safely: this volume has no hard links and \
                                    no rename that refuses to replace a file; use a key directory \
                                    on another volume";

/// Why a key store operation failed.
#[derive(Debug)]
pub enum KeyStoreError {
    /// No `ORD_KEY_DIR` (or legacy `PQVCS_KEY_DIR`), and no `LOCALAPPDATA` on
    /// Windows or `XDG_DATA_HOME`/`HOME` elsewhere.
    NoLocation,
    /// A stored entry exists but can't be read.
    Unreadable {
        /// The entry's name.
        entry: String,
        /// The underlying error.
        source: std::io::Error,
    },
    /// A stored entry doesn't parse, is too long, or its Key_ID doesn't match
    /// its private key. Never echoes the content.
    Damaged {
        /// The entry's name.
        entry: String,
    },
    /// A key file or its directory grants group or others access (Unix).
    Permissions {
        /// The file or directory concerned.
        path: PathBuf,
    },
    /// A key file or its directory is owned by another user (Unix).
    WrongOwner {
        /// The file or directory concerned.
        path: PathBuf,
    },
    /// A kernel operation failed: key generation, or
    /// [`KernelError::ContextUnavailable`] for an RFC-bound key in an
    /// Interim_Build.
    Kernel(KernelError),
    /// An I/O error on a named path.
    Io {
        /// The path concerned.
        path: PathBuf,
        /// The underlying error.
        source: std::io::Error,
    },
    /// A new entry can't be put in place without risking an existing key:
    /// hard links failed and no rename that refuses to replace is available
    /// (issue #30). Nothing was changed.
    NoAtomicCreate {
        /// The entry's name.
        entry: String,
        /// The key directory.
        dir: PathBuf,
        /// Why the no-replace rename failed.
        source: std::io::Error,
    },
    /// The entry was linked or renamed into place, or a later confirmation of
    /// that publication was attempted, but a required directory flush failed.
    /// The key file may be present; a retry must load it rather than generate
    /// a replacement. Nothing reports durable creation here.
    PublicationUncertain {
        /// The entry's name.
        entry: String,
        /// The key directory.
        dir: PathBuf,
        /// Why the directory synchronization failed.
        source: std::io::Error,
    },
    /// A pluggable signer backend (OS keychain, PKCS#11 HSM, or cloud KMS)
    /// failed to parse a URI, locate a key handle, or sign a payload.
    Backend {
        /// The backend kind name (e.g. `os-keychain`, `pkcs11`, `cloud-kms`).
        backend: &'static str,
        /// Safe error description (never includes secret key material).
        reason: String,
    },
    /// An encrypted key backup file is malformed, unsupported, or cannot be
    /// constructed (never echoes secret key material or passphrases).
    BackupInvalid {
        /// Safe description of what was wrong with the backup format or input.
        reason: String,
    },
    /// Decrypting an encrypted key backup failed because the passphrase is
    /// wrong or the backup file was tampered with.
    BackupDecrypt,
}

impl fmt::Display for KeyStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoLocation => write!(
                f,
                "no place for device keys was found; set {DEVICE_KEY_DIR_VAR} to a directory"
            ),
            Self::Unreadable { entry, source } => {
                write!(f, "key entry {entry} can't be read: {source}")
            }
            Self::Damaged { entry } => write!(f, "key entry {entry}: {DAMAGED}"),
            Self::Permissions { path } => write!(f, "{}: {PERMISSIONS}", path.display()),
            Self::WrongOwner { path } => write!(f, "{}: {WRONG_OWNER}", path.display()),
            Self::Kernel(err) => write!(f, "{err}"),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::NoAtomicCreate { entry, dir, source } => write!(
                f,
                "key entry {entry} in {}: {NO_ATOMIC_CREATE} ({source})",
                dir.display()
            ),
            Self::PublicationUncertain { entry, dir, source } => write!(
                f,
                "key entry {entry} in {} was published, but its directory could not be synchronized; durability is uncertain ({source})",
                dir.display()
            ),
            Self::Backend { backend, reason } => write!(f, "{backend} signer backend: {reason}"),
            Self::BackupInvalid { reason } => write!(f, "invalid key backup: {reason}"),
            Self::BackupDecrypt => f.write_str(
                "could not decrypt key backup: wrong passphrase or tampered backup file",
            ),
        }
    }
}

impl Error for KeyStoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Kernel(err) => Some(err),
            Self::Unreadable { source, .. }
            | Self::Io { source, .. }
            | Self::NoAtomicCreate { source, .. }
            | Self::PublicationUncertain { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<KernelError> for KeyStoreError {
    fn from(err: KernelError) -> Self {
        Self::Kernel(err)
    }
}
