//! The key store's error type.
//!
//! No variant holds key material, and no message echoes a key file's content
//! (Requirement 7.9). Messages name the entry or the path concerned.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use pqvcs_kernel::KernelError;

/// Why a key file was refused: it grants group or others access (Unix).
pub const PERMISSIONS: &str = "is accessible by group or others; allow only its owner \
                               (chmod 600 for a key file, chmod 700 for its directory)";

/// Why a key file was refused: its owner is not the current user (Unix).
pub const WRONG_OWNER: &str = "is owned by a different user than the current user";

/// Why a stored key entry was refused: it exists but doesn't load.
pub const DAMAGED: &str = "this key file is damaged or incomplete. If you have a backup, restore \
                           it; otherwise delete it only if you no longer need its key identity \
                           and run again";

/// Why a new key file was refused: hard links failed and no rename that
/// refuses to replace a file is available (issue #30).
pub const NO_ATOMIC_CREATE: &str = "can't be created safely: this volume has no hard links and \
                                    no rename that refuses to replace a file; use a key directory \
                                    on another volume";

/// Why a key store operation failed.
#[derive(thiserror::Error, Debug)]
pub enum KeyStoreError {
    /// No `PQVCS_KEY_DIR`, and no `LOCALAPPDATA` on Windows or
    /// `XDG_DATA_HOME`/`HOME` elsewhere.
    #[error("no place for device keys was found; set PQVCS_KEY_DIR to a directory")]
    NoLocation,
    /// A stored entry exists but can't be read.
    #[error(
        "key entry {} ({}) can't be read: {source}",
        escape_bytes(entry.as_bytes()),
        escape_path(path)
    )]
    Unreadable {
        /// The entry's name.
        entry: String,
        /// The key file path concerned.
        path: PathBuf,
        /// The underlying error.
        source: std::io::Error,
    },
    /// A stored entry doesn't parse, is too long, or its Key_ID doesn't match
    /// its private key. Never echoes the content.
    #[error(
        "key entry {} ({}): {DAMAGED}",
        escape_bytes(entry.as_bytes()),
        escape_path(path)
    )]
    Damaged {
        /// The entry's name.
        entry: String,
        /// The key file path concerned.
        path: PathBuf,
    },
    /// A key file or its directory grants group or others access (Unix).
    #[error("{}: {PERMISSIONS}", path.display())]
    Permissions {
        /// The file or directory concerned.
        path: PathBuf,
    },
    /// A key file or its directory is owned by another user (Unix).
    #[error("{}: {WRONG_OWNER}", path.display())]
    WrongOwner {
        /// The file or directory concerned.
        path: PathBuf,
    },
    /// A kernel operation failed: key generation, or
    /// [`KernelError::ContextUnavailable`] for an RFC-bound key in an
    /// Interim_Build.
    #[error("{0}")]
    Kernel(#[from] KernelError),
    /// An I/O error on a named path.
    #[error("{}: {source}", path.display())]
    Io {
        /// The path concerned.
        path: PathBuf,
        /// The underlying error.
        source: std::io::Error,
    },
    /// A new entry can't be put in place without risking an existing key:
    /// hard links failed and no rename that refuses to replace is available
    /// (issue #30). Nothing was changed.
    #[error("key entry {entry} in {}: {NO_ATOMIC_CREATE} ({source})", dir.display())]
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
    #[error(
        "key entry {entry} in {} was published, but its directory could not be synchronized; durability is uncertain ({source})",
        dir.display()
    )]
    PublicationUncertain {
        /// The entry's name.
        entry: String,
        /// The key directory.
        dir: PathBuf,
        /// Why the directory synchronization failed.
        source: std::io::Error,
    },
}

fn is_unsafe_display_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{001f}'
            | '\u{007f}'..='\u{009f}'
            | '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn push_hex_bytes(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        // Writing to a String never fails.
        let _ = write!(out, "\\x{b:02x}");
    }
}

/// Escapes control bytes, bidirectional controls, line/paragraph separators,
/// backslashes, and invalid UTF-8 bytes so untrusted paths cannot inject
/// terminal escape sequences (Requirement 18.3).
fn escape_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut utf8_buf = [0u8; 4];
    for chunk in bytes.utf8_chunks() {
        for ch in chunk.valid().chars() {
            if ch == '\\' {
                out.push_str("\\\\");
            } else if is_unsafe_display_char(ch) {
                push_hex_bytes(&mut out, ch.encode_utf8(&mut utf8_buf).as_bytes());
            } else {
                out.push(ch);
            }
        }
        push_hex_bytes(&mut out, chunk.invalid());
    }
    out
}

fn escape_path(path: &Path) -> String {
    escape_bytes(path.as_os_str().as_encoded_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damaged_displays_escaped_path_and_context_neutral_guidance() {
        let err = KeyStoreError::Damaged {
            entry: "device-key-default".to_owned(),
            path: PathBuf::from("/tmp/keys\x1b[31m\n/device-key-default"),
        };
        let shown = err.to_string();
        assert!(
            shown.contains("/tmp/keys\\x1b[31m\\x0a/device-key-default"),
            "{shown}"
        );
        assert!(shown.contains("damaged or incomplete"), "{shown}");
        assert!(!shown.contains("release"), "{shown}");
        assert!(!shown.contains(['\x1b', '\n']), "{shown}");
    }

    #[test]
    fn unreadable_displays_escaped_path_and_source() {
        let err = KeyStoreError::Unreadable {
            entry: "device-key-default".to_owned(),
            path: PathBuf::from("/tmp/keys\x1b[31m\n/device-key-default"),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, "expected a regular file"),
        };
        let shown = err.to_string();
        assert!(
            shown.contains("/tmp/keys\\x1b[31m\\x0a/device-key-default"),
            "{shown}"
        );
        assert!(shown.contains("expected a regular file"), "{shown}");
        assert!(!shown.contains(['\x1b', '\n']), "{shown}");
    }
}
