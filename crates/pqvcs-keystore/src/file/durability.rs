//! Per-entry durability confirmation marker helpers for [`KeyStore`].

#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::fs::{self, File};
#[cfg(unix)]
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::path::Path;

#[cfg(unix)]
use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::crypto::KeyId;

use super::KeyStore;
#[cfg(unix)]
use super::{
    check_private_unix, create_private, create_temp, io_error, open_private_dir, rename_no_replace,
    require_regular_file, sync_dir_and_parents,
};
use crate::error::KeyStoreError;

/// Magic header for a per-entry durability confirmation marker.
#[cfg(unix)]
const DURABILITY_MARKER_HEADER: &str = "pqvcs-keystore-durable-v1\n";
/// Exact length in bytes of a formatted durability confirmation marker:
/// header (26 bytes) + hex-encoded 48-byte `Key_ID` (96 bytes) + newline (1 byte).
#[cfg(unix)]
pub(super) const DURABILITY_MARKER_LEN: usize = DURABILITY_MARKER_HEADER
    .len()
    .saturating_add(KeyId::LEN.saturating_mul(2))
    .saturating_add(1);
/// Largest durability confirmation marker read. The format is the header plus
/// the hex-encoded `Key_ID` and a newline (123 bytes).
#[cfg(unix)]
pub(super) const MAX_DURABILITY_MARKER_LEN: usize = 256;
/// Stack buffer capacity for bounded durability marker reads (one byte past
/// [`MAX_DURABILITY_MARKER_LEN`] to detect oversized files).
#[cfg(unix)]
const DURABILITY_MARKER_READ_BUF_LEN: usize = MAX_DURABILITY_MARKER_LEN.saturating_add(1);

#[cfg(unix)]
#[derive(Debug)]
pub(super) struct MarkerBuf {
    bytes: [u8; DURABILITY_MARKER_READ_BUF_LEN],
    len: usize,
}

#[cfg(unix)]
impl MarkerBuf {
    pub(super) fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&self.bytes)
    }
}

/// The per-entry durability confirmation file name for `entry`.
pub fn durability_marker_name(entry: &str) -> String {
    format!("{entry}.durable")
}

impl KeyStore {
    /// Establishes the directory barriers for `entry` with an already-known
    /// `key_id` without re-reading or re-deriving the key file. On Unix, skips
    /// `sync_dir_and_parents` when a valid private confirmation marker
    /// matching `key_id` is already present; otherwise flushes the key
    /// directory after its ancestry and records confirmation only after the
    /// flush succeeds, returning [`KeyStoreError::PublicationUncertain`] if
    /// the flush fails. On non-Unix targets (where directory `fsync` is not
    /// performed), this is a no-op.
    pub fn confirm_durability_for(&self, entry: &str, key_id: KeyId) -> Result<(), KeyStoreError> {
        #[cfg(not(unix))]
        {
            let _ = (entry, key_id);
            Ok(())
        }
        #[cfg(unix)]
        {
            if self.is_durability_confirmed(entry, key_id) {
                return Ok(());
            }
            self.flush_and_record_durability(None, entry, key_id)
        }
    }

    /// Like [`Self::confirm_durability_for`], reusing an already-open,
    /// already-verified key directory handle and effective UID on Unix to avoid
    /// opening the directory or querying `geteuid()` a second time on warm loads.
    #[cfg(unix)]
    pub(super) fn confirm_durability_for_in_dir(
        &self,
        dir_file: &File,
        expected_uid: u32,
        entry: &str,
        key_id: KeyId,
    ) -> Result<(), KeyStoreError> {
        if self.is_durability_confirmed_in_dir(dir_file, expected_uid, entry, key_id) {
            return Ok(());
        }
        self.flush_and_record_durability(Some((dir_file, expected_uid)), entry, key_id)
    }

    #[cfg(unix)]
    fn flush_and_record_durability(
        &self,
        dir_file: Option<(&File, u32)>,
        entry: &str,
        key_id: KeyId,
    ) -> Result<(), KeyStoreError> {
        sync_dir_and_parents(&self.dir).map_err(|(_path, source)| {
            KeyStoreError::PublicationUncertain {
                entry: entry.to_owned(),
                dir: self.dir.clone(),
                source,
            }
        })?;
        self.record_durability_confirmation_in_dir(dir_file, entry, key_id);
        Ok(())
    }

    /// Whether `entry` has a valid, private durability confirmation marker
    /// matching `key_id`. Any missing, unreadable, non-private, symlinked, or
    /// mismatched marker conservatively returns `false` on Unix. On non-Unix
    /// targets, returns `true` without touching the filesystem.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) fn is_durability_confirmed(&self, entry: &str, key_id: KeyId) -> bool {
        #[cfg(not(unix))]
        {
            let _ = (entry, key_id);
            true
        }
        #[cfg(unix)]
        {
            let marker_name = durability_marker_name(entry);
            let marker_path = self.dir.join(&marker_name);
            let Ok(Some(marker)) = read_private_marker(&self.dir, &marker_name, &marker_path)
            else {
                return false;
            };
            marker.as_slice() == format_durability_marker(key_id).as_slice()
        }
    }

    #[cfg(unix)]
    pub(super) fn is_durability_confirmed_in_dir(
        &self,
        dir_file: &File,
        expected_uid: u32,
        entry: &str,
        key_id: KeyId,
    ) -> bool {
        let marker_name = durability_marker_name(entry);
        let marker_path = self.dir.join(&marker_name);
        let Ok(Some(marker)) =
            read_private_marker_in_dir(dir_file, expected_uid, &marker_name, &marker_path)
        else {
            return false;
        };
        marker.as_slice() == format_durability_marker(key_id).as_slice()
    }

    /// Persists the durability confirmation marker for `entry` after the key
    /// directory and ancestry barriers have succeeded on Unix. Never overwrites
    /// or deletes a rival file that does not carry our marker header. On
    /// non-Unix targets, this is a no-op.
    pub(super) fn record_durability_confirmation(&self, entry: &str, key_id: KeyId) {
        #[cfg(not(unix))]
        {
            let _ = (entry, key_id);
        }
        #[cfg(unix)]
        {
            self.record_durability_confirmation_in_dir(None, entry, key_id);
        }
    }

    #[cfg(unix)]
    fn record_durability_confirmation_in_dir(
        &self,
        dir_file: Option<(&File, u32)>,
        entry: &str,
        key_id: KeyId,
    ) {
        let marker_name = durability_marker_name(entry);
        let marker_path = self.dir.join(&marker_name);
        let expected = format_durability_marker(key_id);

        let replace_stale = match fs::symlink_metadata(&marker_path) {
            Ok(_) => {
                let existing = match dir_file {
                    Some((dir_file, expected_uid)) => read_private_marker_in_dir(
                        dir_file,
                        expected_uid,
                        &marker_name,
                        &marker_path,
                    ),
                    None => read_private_marker(&self.dir, &marker_name, &marker_path),
                };
                match existing {
                    Ok(Some(existing)) if existing.as_slice() == expected.as_slice() => return,
                    Ok(Some(existing))
                        if existing
                            .as_slice()
                            .starts_with(DURABILITY_MARKER_HEADER.as_bytes()) =>
                    {
                        true
                    }
                    // Rival file, symlink, wrong permissions, or unreadable: never touch it.
                    _ => return,
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(_) => return,
        };

        let (tmp, file) = create_temp(&self.dir, OsStr::new(&marker_name), create_private);
        let Ok(mut file) = file else {
            return;
        };
        let written = file.write_all(&expected).and_then(|()| file.sync_all());
        drop(file);
        if written.is_ok() {
            if replace_stale {
                let _ = rename_with_retry(&tmp, &marker_path);
            } else {
                match self.hard_link(&tmp, &marker_path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(_) => {
                        let _ = rename_no_replace(&tmp, &marker_path);
                    }
                }
            }
        }
        let _ = fs::remove_file(&tmp);
    }
}

#[cfg(unix)]
pub(super) fn format_durability_marker(key_id: KeyId) -> [u8; DURABILITY_MARKER_LEN] {
    const HEX: [u8; 16] = *b"0123456789abcdef";

    let mut out = [0u8; DURABILITY_MARKER_LEN];
    let mut dst = out.iter_mut();
    for (&src, slot) in DURABILITY_MARKER_HEADER.as_bytes().iter().zip(&mut dst) {
        *slot = src;
    }
    for &byte in key_id.as_bytes() {
        if let (Some(hi_slot), Some(&hi_ch)) = (dst.next(), HEX.get(usize::from(byte >> 4))) {
            *hi_slot = hi_ch;
        }
        if let (Some(lo_slot), Some(&lo_ch)) = (dst.next(), HEX.get(usize::from(byte & 0x0f))) {
            *lo_slot = lo_ch;
        }
    }
    if let Some(last) = dst.next() {
        *last = b'\n';
    }
    out
}

#[cfg(unix)]
fn read_private_marker(
    dir: &Path,
    marker_name: &str,
    path: &Path,
) -> Result<Option<MarkerBuf>, KeyStoreError> {
    let expected_uid = rustix::process::geteuid().as_raw();
    let dir_file = open_private_dir(dir, expected_uid)?;
    read_private_marker_in_dir(&dir_file, expected_uid, marker_name, path)
}

#[cfg(unix)]
pub(super) fn read_private_marker_in_dir(
    dir_file: &File,
    expected_uid: u32,
    marker_name: &str,
    path: &Path,
) -> Result<Option<MarkerBuf>, KeyStoreError> {
    use rustix::fs::{openat, Mode, OFlags};

    let file = File::from(
        openat(
            dir_file,
            marker_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|source| io_error(path, source.into()))?,
    );
    let metadata = file.metadata().map_err(|source| io_error(path, source))?;
    let (mut file, meta) =
        require_regular_file(file, metadata).map_err(|source| io_error(path, source))?;
    check_private_unix(path, &meta, expected_uid)?;
    read_bounded_from_file(&mut file).map_err(|source| io_error(path, source))
}

#[cfg(unix)]
fn read_bounded_from_file(file: &mut File) -> io::Result<Option<MarkerBuf>> {
    let mut bytes = [0u8; DURABILITY_MARKER_READ_BUF_LEN];
    let mut filled = 0usize;
    while let Some(rest) = bytes.get_mut(filled..).filter(|r| !r.is_empty()) {
        match file.read(rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if filled > MAX_DURABILITY_MARKER_LEN {
        return Ok(None);
    }
    Ok(Some(MarkerBuf { bytes, len: filled }))
}
