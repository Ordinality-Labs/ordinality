//! Key files (M2 Requirements 7.2 to 7.7, 17).
//!
//! **The on-ramp's rules** (on-ramp Requirements 3.2 to 3.5, 3.10): the
//! directory is created with mode 0700 and files with mode 0600 on Unix, and
//! both are refused when group- or world-accessible, symlinked, or owned by
//! someone other than the process effective user (`geteuid()`). A new key file
//! is a `create_new` temporary
//! file, flushed with `sync_all` and hard-linked into place, so an existing
//! file is never replaced; `AlreadyExists` from the link means another run
//! won the race, and its key is loaded. After a successful link or rename the
//! key directory is flushed. A directory-open or directory-flush error there is
//! [`KeyStoreError::PublicationUncertain`]: publication happened, durability is
//! uncertain. A retry must load the published key rather than generate a
//! replacement. After a key's directory and ancestry barriers succeed, the
//! store records a per-entry durability confirmation file (`<entry>.durable`)
//! bound to that key's `Key_ID`. Subsequent loads of an already-confirmed key
//! skip repeated ancestor directory `fsync` barriers; unconfirmed keys (such
//! as after an earlier uncertain publication or an externally created key)
//! still run the full barrier and record confirmation only after it succeeds.
//! Where hard links fail, the complete
//! temporary file is renamed into place with a rename that refuses to replace
//! (`renameat2(RENAME_NOREPLACE)` on Linux and Android, `renameatx_np(RENAME_EXCL)`
//! on Apple systems), so a reader never sees a partial key and `AlreadyExists`
//! again means a lost race. Where no such rename exists (Windows, other
//! Unixes) or the filesystem refuses it, creation fails and nothing is
//! changed. Key directory creation flushes every parent directory on Unix,
//! including on retries after a partial creation attempt. No call ever
//! rewrites, renames or deletes an existing
//! entry or rival file, and the store makes no file other than the entry, its
//! per-entry durability confirmation marker, and its own
//! temporary file. Windows has no portable directory fsync, so durability
//! there remains the platform's best effort.
//!
//! **Locations**: [`KeyStore::locate`] holds the on-ramp's lookup order for a
//! variable and a directory name. The Device_Key_Dir is
//! [`KeyStore::device_default`]: `PQVCS_KEY_DIR`; else `%LOCALAPPDATA%\pqvcs`
//! on Windows; else `$XDG_DATA_HOME/pqvcs`, or `$HOME/.local/share/pqvcs`
//! when `XDG_DATA_HOME` is unset or empty (Requirement 7.2). It is never the
//! on-ramp's `pqvcs-sign` directory (Requirement 17.4).
//!
//! **Memory** (on-ramp Requirement 2.11): key files are read into a
//! `Zeroizing` buffer of fixed size, so no copy of the key text is left
//! uncleared by this module.
//!
//! shortcut: key files are plaintext, protected by file permissions and disk
//! encryption; upgrade with an opt-in OS keystore (E18) or hardware-backed
//! keys (Phase 2).

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile, SecretKey, SecretText, SigAlgorithm};
use pqvcs_kernel::KernelError;
use zeroize::Zeroizing;

use crate::error::KeyStoreError;

/// Which half of a directory synchronization fails in a test.
#[cfg(feature = "test-hooks")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirSyncFault {
    /// Opening the directory fails.
    Open,
    /// Flushing an opened directory fails.
    Flush,
}

#[cfg(feature = "test-hooks")]
mod dir_sync_faults {
    use super::DirSyncFault;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::path::PathBuf;

    thread_local! {
        static FAULTS: RefCell<VecDeque<(PathBuf, DirSyncFault)>> =
            const { RefCell::new(VecDeque::new()) };
    }

    pub(super) fn push(dir: PathBuf, fault: DirSyncFault) {
        FAULTS.with(|faults| faults.borrow_mut().push_back((dir, fault)));
    }

    #[cfg(unix)]
    pub(super) fn take(dir: &std::path::Path) -> Option<DirSyncFault> {
        FAULTS.with(|faults| {
            let mut faults = faults.borrow_mut();
            let index = faults.iter().position(|(target, _)| target == dir)?;
            faults.remove(index).map(|(_, fault)| fault)
        })
    }
}

/// Test hook (feature `test-hooks`, never in a normal build): the next
/// synchronization of exactly `dir` on this thread fails at the selected
/// point. These are simulated operating-system failures in disposable
/// fixtures, not physical power-loss evidence.
#[cfg(feature = "test-hooks")]
pub fn fail_next_dir_sync_for_test(dir: impl Into<PathBuf>, fault: DirSyncFault) {
    dir_sync_faults::push(dir.into(), fault);
}

/// The environment variable that overrides the Device_Key_Dir on every platform.
pub const DEVICE_KEY_DIR_VAR: &str = "PQVCS_KEY_DIR";
/// The Device_Key_Dir's name under the per-user data directory.
pub const DEVICE_KEY_DIR_NAME: &str = "pqvcs";
/// Largest key file accepted. The longest current Secret_Key_Text is an
/// interim composite key: 448 text bytes, or 450 with `\r\n`; the RFC-bound
/// composite vector is 428 bytes with `\r\n`. The 512-byte cap accepts both
/// with headroom while refusing arbitrary large reads.
pub const MAX_KEY_FILE_LEN: usize = 512;
/// Magic header for a per-entry durability confirmation marker.
const DURABILITY_MARKER_HEADER: &str = "pqvcs-keystore-durable-v1\n";
/// Largest durability confirmation marker read. The format is the header plus
/// the hex-encoded `Key_ID` and a newline (under 160 bytes).
const MAX_DURABILITY_MARKER_LEN: usize = 256;

/// The per-entry durability confirmation file name for `entry`.
pub fn durability_marker_name(entry: &str) -> String {
    format!("{entry}.durable")
}

/// The Device_Key entry name for an algorithm binding (Requirement 7.5).
pub fn device_entry_name(alg: SigAlgorithm) -> &'static str {
    match alg {
        SigAlgorithm::CompositeMlDsa87EcdsaP384 => "device-key-default",
        SigAlgorithm::InterimMlDsa87EcdsaP384 => "device-key-default-interim",
        SigAlgorithm::MlDsa87 => "device-key-strict",
    }
}

/// Whether [`KeyStore::load_or_create`] created the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Created {
    /// This call created the entry.
    New,
    /// The entry already existed, or another run created it first.
    Existing,
}

/// A directory of key files, one file per entry.
#[derive(Debug, Clone)]
pub struct KeyStore {
    dir: PathBuf,
    /// Test hook: every hard link fails, so the fallback runs.
    #[cfg(feature = "test-hooks")]
    no_hard_links: bool,
    /// Test hook: these bytes are written to the entry, as another tool
    /// would, just before the fallback publish.
    #[cfg(feature = "test-hooks")]
    rival: Option<std::sync::Arc<[u8]>>,
}

/// What [`KeyStore::write_new`] did.
enum Written {
    /// The new key is in place.
    Created,
    /// Another run created the key first; its key is the one to use.
    LostRace,
}

impl KeyStore {
    /// The key store at an explicit directory: the on-ramp's, or a test's.
    pub fn file(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            #[cfg(feature = "test-hooks")]
            no_hard_links: false,
            #[cfg(feature = "test-hooks")]
            rival: None,
        }
    }

    /// Test hook (feature `test-hooks`, never in a normal build): this store
    /// acts as if the filesystem had no hard links.
    #[cfg(feature = "test-hooks")]
    pub fn without_hard_links(mut self) -> Self {
        self.no_hard_links = true;
        self
    }

    /// Test hook (feature `test-hooks`, never in a normal build): just before
    /// the fallback publish, another tool creates the entry holding `bytes`,
    /// as `pqvcs-sign keygen --out <entry>` would.
    #[cfg(feature = "test-hooks")]
    pub fn with_rival_before_publish(mut self, bytes: &[u8]) -> Self {
        self.rival = Some(bytes.into());
        self
    }

    /// The Device_Key_Dir from the environment (Requirement 7.2).
    pub fn device_default() -> Result<Self, KeyStoreError> {
        Self::locate(DEVICE_KEY_DIR_VAR, DEVICE_KEY_DIR_NAME, |name| {
            std::env::var_os(name)
        })
        .ok_or(KeyStoreError::NoLocation)
    }

    /// The on-ramp's lookup order, reading variables through `env`: `var`;
    /// else `%LOCALAPPDATA%\<dir_name>` on Windows; else
    /// `$XDG_DATA_HOME/<dir_name>`, or `$HOME/.local/share/<dir_name>`. An
    /// empty variable counts as unset. `None` when nothing is set.
    pub fn locate(
        var: &str,
        dir_name: &str,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Option<Self> {
        let non_empty = |name: &str| env(name).filter(|v| !v.is_empty());
        if let Some(dir) = non_empty(var) {
            return Some(Self::file(dir));
        }
        #[cfg(windows)]
        if let Some(base) = non_empty("LOCALAPPDATA") {
            return Some(Self::file(PathBuf::from(base).join(dir_name)));
        }
        #[cfg(not(windows))]
        {
            if let Some(base) = non_empty("XDG_DATA_HOME") {
                return Some(Self::file(PathBuf::from(base).join(dir_name)));
            }
            if let Some(home) = non_empty("HOME") {
                return Some(Self::file(
                    PathBuf::from(home)
                        .join(".local")
                        .join("share")
                        .join(dir_name),
                ));
            }
        }
        None
    }

    /// The directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The directory, for display. Never secret.
    pub fn describe(&self) -> String {
        self.dir.display().to_string()
    }

    /// The file that holds `entry`.
    pub fn path(&self, entry: &str) -> PathBuf {
        self.dir.join(entry)
    }

    /// The durability confirmation marker file for `entry`.
    pub fn durability_marker_path(&self, entry: &str) -> PathBuf {
        self.dir.join(durability_marker_name(entry))
    }

    /// Loads `entry`, or `None` if it doesn't exist. Checks the directory's
    /// and the file's permissions first on Unix. Never changes the file.
    pub fn load(&self, entry: &str) -> Result<Option<SecretKey>, KeyStoreError> {
        match fs::symlink_metadata(self.path(entry)) {
            Ok(_) => self.load_existing(entry).map(Some),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(unreadable(entry, source)),
        }
    }

    /// Establishes the directory barriers for an existing `entry` before it
    /// is used as a durable key. Skips directory and ancestry `fsync` barriers
    /// when `entry` already has a valid durability confirmation matching its
    /// `Key_ID`; otherwise flushes the key directory after its ancestry and
    /// records confirmation only after the flush succeeds.
    pub fn confirm_durability(&self, entry: &str) -> Result<(), KeyStoreError> {
        if let Ok(key) = self.load_existing(entry) {
            return self.confirm_durability_for(entry, key.key_id());
        }
        sync_dir_and_parents(&self.dir).map_err(|(_path, source)| {
            KeyStoreError::PublicationUncertain {
                entry: entry.to_owned(),
                dir: self.dir.clone(),
                source,
            }
        })
    }

    /// Confirms durability for `entry` with known `key_id`, skipping
    /// `sync_dir_and_parents` when a matching confirmation marker is already
    /// present and valid.
    fn confirm_durability_for(&self, entry: &str, key_id: KeyId) -> Result<(), KeyStoreError> {
        if self.is_durability_confirmed(entry, key_id) {
            return Ok(());
        }
        sync_dir_and_parents(&self.dir).map_err(|(_path, source)| {
            KeyStoreError::PublicationUncertain {
                entry: entry.to_owned(),
                dir: self.dir.clone(),
                source,
            }
        })?;
        self.record_durability_confirmation(entry, key_id);
        Ok(())
    }

    /// Whether `entry` has a valid, private durability confirmation marker
    /// matching `key_id`. Any missing, unreadable, non-private, symlinked, or
    /// mismatched marker conservatively returns `false`.
    fn is_durability_confirmed(&self, entry: &str, key_id: KeyId) -> bool {
        let marker_name = durability_marker_name(entry);
        let marker_path = self.dir.join(&marker_name);
        let Ok(Some(bytes)) = read_private_marker(&self.dir, &marker_name, &marker_path) else {
            return false;
        };
        bytes == format_durability_marker(key_id).as_bytes()
    }

    /// Persists the durability confirmation marker for `entry` after the key
    /// directory and ancestry barriers have succeeded. Never overwrites or
    /// deletes a rival file that does not carry our marker header.
    fn record_durability_confirmation(&self, entry: &str, key_id: KeyId) {
        let marker_name = durability_marker_name(entry);
        let marker_path = self.dir.join(&marker_name);
        let expected = format_durability_marker(key_id);

        let replace_stale = match fs::symlink_metadata(&marker_path) {
            Ok(_) => match read_private_marker(&self.dir, &marker_name, &marker_path) {
                Ok(Some(existing)) if existing == expected.as_bytes() => return,
                Ok(Some(existing)) if existing.starts_with(DURABILITY_MARKER_HEADER.as_bytes()) => {
                    true
                }
                // Rival file, symlink, wrong permissions, or unreadable: never touch it.
                _ => return,
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(_) => return,
        };

        let (tmp, file) = create_temp(&self.dir, OsStr::new(&marker_name), create_private);
        let Ok(mut file) = file else {
            return;
        };
        let written = file
            .write_all(expected.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        if written.is_ok() {
            if replace_stale {
                let _ = fs::rename(&tmp, &marker_path);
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

    /// Loads `entry`, or creates it with a new `profile` key if it doesn't
    /// exist (Requirements 7.1, 7.3, 7.6). When two runs create it at once,
    /// both return the one key that was kept. Existing keys with a valid
    /// durability confirmation skip repeated directory and ancestry flushes;
    /// newly created, lost-race, or unconfirmed keys flush first and record
    /// confirmation only after the barrier succeeds.
    pub fn load_or_create(
        &self,
        entry: &str,
        profile: Profile,
    ) -> Result<(SecretKey, Created), KeyStoreError> {
        if let Some(key) = self.load(entry)? {
            self.confirm_durability_for(entry, key.key_id())?;
            return Ok((key, Created::Existing));
        }
        self.create_dir()?;
        let (_pair, secret) = KeyPair::generate_exportable(profile)?;
        let text = secret.to_text()?;
        match self.write_new(entry, &text)? {
            Written::Created => {
                self.record_durability_confirmation(entry, secret.key_id());
                Ok((secret, Created::New))
            }
            Written::LostRace => {
                let key = self.load_existing(entry)?;
                self.confirm_durability_for(entry, key.key_id())?;
                Ok((key, Created::Existing))
            }
        }
    }

    /// Loads an entry that exists (Requirements 7.4, 7.7).
    fn load_existing(&self, entry: &str) -> Result<SecretKey, KeyStoreError> {
        let path = self.path(entry);
        let damaged = || KeyStoreError::Damaged {
            entry: entry.to_owned(),
        };
        let bytes = read_private_entry(&self.dir, entry, &path)?.ok_or_else(damaged)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| damaged())?;
        match SecretKey::from_text(text) {
            Ok(key) => Ok(key),
            // An RFC-bound key in an Interim_Build is not damage.
            Err(KernelError::ContextUnavailable) => Err(KernelError::ContextUnavailable.into()),
            Err(_) => Err(damaged()),
        }
    }

    /// Creates the directory, mode 0700 on Unix, checks it is private, and
    /// flushes every parent directory. The chain is synced even when the key
    /// directory already exists: it may have been left visible by an earlier
    /// attempt whose parent flush failed, so existence alone is not evidence
    /// that the directory names are durable.
    fn create_dir(&self) -> Result<(), KeyStoreError> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&self.dir)
            .map_err(|source| io_error(&self.dir, source))?;
        check_private_dir(&self.dir)?;
        sync_parent_dirs(&self.dir).map_err(|(path, source)| io_error(&path, source))?;
        Ok(())
    }

    /// Puts a new key file in place without ever replacing one: a
    /// `create_new` temporary file ([`create_temp`]), `sync_all`, then a hard
    /// link, which fails if the key file exists. The entry only ever appears
    /// complete.
    fn write_new(&self, entry: &str, text: &SecretText) -> Result<Written, KeyStoreError> {
        let path = self.path(entry);
        let (tmp, file) = create_temp(&self.dir, OsStr::new(entry), create_private);
        let mut file = file.map_err(|source| io_error(&tmp, source))?;
        let written = write_key(&mut file, text);
        drop(file);
        let published = match written {
            Ok(()) => self.publish(entry, &tmp, &path),
            Err(source) => Err(io_error(&tmp, source)),
        };
        // The name is this process's own (PID and nonce); after a rename it
        // is already gone.
        let _ = fs::remove_file(&tmp);
        published
    }

    /// Moves the complete temporary file `tmp` to `path` unless `path` exists.
    fn publish(&self, entry: &str, tmp: &Path, path: &Path) -> Result<Written, KeyStoreError> {
        match self.hard_link(tmp, path) {
            Ok(()) => self.finish_publication(entry),
            // Only this error means another run won the race.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(Written::LostRace),
            // No hard links here.
            Err(_) => self.publish_no_replace(entry, tmp, path),
        }
    }

    /// Reports durable creation only after the directory entry is flushed.
    /// Once the link or rename has succeeded, a flush failure means the key
    /// file exists but its durability is uncertain; it must not be retried by
    /// generating another key.
    fn finish_publication(&self, entry: &str) -> Result<Written, KeyStoreError> {
        sync_dir(&self.dir).map_err(|source| KeyStoreError::PublicationUncertain {
            entry: entry.to_owned(),
            dir: self.dir.clone(),
            source,
        })?;
        Ok(Written::Created)
    }

    fn hard_link(&self, tmp: &Path, path: &Path) -> io::Result<()> {
        #[cfg(feature = "test-hooks")]
        if self.no_hard_links {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "hard links turned off by a test",
            ));
        }
        fs::hard_link(tmp, path)
    }

    /// The publish where hard links fail (Requirement 7.6, issue #30): a
    /// rename that refuses to replace an existing entry, so a key that any
    /// tool put there first, `pqvcs-sign keygen --out` included, is kept and
    /// its `AlreadyExists` means a lost race. The rename is atomic, so readers
    /// never see a partial key. Takes no lock and makes no other file.
    fn publish_no_replace(
        &self,
        entry: &str,
        tmp: &Path,
        path: &Path,
    ) -> Result<Written, KeyStoreError> {
        #[cfg(feature = "test-hooks")]
        if let Some(bytes) = &self.rival {
            let mut file = create_private(path).map_err(|source| io_error(path, source))?;
            file.write_all(bytes)
                .and_then(|()| file.sync_all())
                .map_err(|source| io_error(path, source))?;
        }
        match rename_no_replace(tmp, path) {
            Ok(()) => self.finish_publication(entry),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(Written::LostRace),
            Err(source) if unsupported_rename_error(&source) => {
                Err(KeyStoreError::NoAtomicCreate {
                    entry: entry.to_owned(),
                    dir: self.dir.clone(),
                    source,
                })
            }
            Err(source) => Err(io_error(path, source)),
        }
    }

    /// Test hook (feature `test-hooks`, never in a normal build): runs the
    /// no-replace publish path on caller-supplied paths. `Ok(())` discards
    /// whether the entry was created or already existed; tests use it for
    /// failure mapping.
    #[cfg(feature = "test-hooks")]
    pub fn publish_no_replace_error_for_test(
        &self,
        entry: &str,
        tmp: &Path,
        path: &Path,
    ) -> Result<(), KeyStoreError> {
        self.publish_no_replace(entry, tmp, path).map(|_| ())
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn unsupported_rename_error(error: &io::Error) -> bool {
    use rustix::io::Errno;

    error.kind() == io::ErrorKind::Unsupported
        || error.raw_os_error().is_some_and(|raw| {
            [Errno::INVAL, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS]
                .iter()
                .any(|errno| errno.raw_os_error() == raw)
        })
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn unsupported_rename_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::Unsupported
}

/// Test hook (feature `test-hooks`, never in a normal build): exposes the
/// unsupported-rename classifier so integration tests can pin the mapping.
#[cfg(feature = "test-hooks")]
pub fn unsupported_rename_error_for_test(error: &io::Error) -> bool {
    unsupported_rename_error(error)
}

/// Renames `from` to `to`, failing with `AlreadyExists` if `to` exists, in
/// one atomic step.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    use rustix::fs::{renameat_with, RenameFlags, CWD};
    renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE).map_err(io::Error::from)
}

/// No rename that refuses to replace is reachable without `unsafe` here:
/// std's rename replaces on every platform, so this fails and changes
/// nothing.
// shortcut: on Windows `MoveFileExW` without `MOVEFILE_REPLACE_EXISTING`
// would do, but calling it needs `unsafe` FFI; NTFS and ReFS have hard
// links, so only FAT and exFAT volumes reach this. Upgrade if std gains a
// no-replace rename.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn rename_no_replace(_from: &Path, _to: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "this platform has no rename that refuses to replace a file",
    ))
}
/// The parents of `dir`, deepest first. A relative component outside the
/// current directory is represented by `.`.
fn parent_dirs(dir: &Path) -> Vec<PathBuf> {
    let mut parents = Vec::new();
    let mut current = dir;
    while let Some(parent) = current.parent() {
        if parent.as_os_str().is_empty() {
            parents.push(PathBuf::from("."));
            break;
        }
        if parent == current {
            break;
        }
        parents.push(parent.to_path_buf());
        current = parent;
    }
    parents
}

/// Flushes every parent of `dir`, shallow first. The error names the exact
/// directory whose barrier failed.
fn sync_parent_dirs(dir: &Path) -> Result<(), (PathBuf, io::Error)> {
    let mut parents = parent_dirs(dir);
    parents.reverse();
    for parent in parents {
        sync_dir(&parent).map_err(|source| (parent.clone(), source))?;
    }
    Ok(())
}

/// Flushes `dir`'s ancestry and then `dir` itself. The ancestry makes the
/// directory name durable; flushing `dir` makes the key-file entry durable.
fn sync_dir_and_parents(dir: &Path) -> Result<(), (PathBuf, io::Error)> {
    sync_parent_dirs(dir)?;
    sync_dir(dir).map_err(|source| (dir.to_path_buf(), source))
}

fn io_error(path: &Path, source: io::Error) -> KeyStoreError {
    KeyStoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn unreadable(entry: &str, source: io::Error) -> KeyStoreError {
    KeyStoreError::Unreadable {
        entry: entry.to_owned(),
        source,
    }
}

/// Opens a regular file without following symlinks and returns both the open
/// handle and its `fstat` metadata.
#[cfg(unix)]
fn open_regular_nofollow(path: &Path) -> io::Result<(File, fs::Metadata)> {
    use rustix::fs::{open, Mode, OFlags};

    let file = File::from(open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    require_regular_file(file, metadata)
}

#[cfg(windows)]
fn open_regular_nofollow(path: &Path) -> io::Result<(File, fs::Metadata)> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ));
    }
    Ok((file, metadata))
}

#[cfg(not(any(unix, windows)))]
fn open_regular_nofollow(path: &Path) -> io::Result<(File, fs::Metadata)> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    require_regular_file(file, metadata)
}

#[cfg(not(windows))]
fn require_regular_file(file: File, metadata: fs::Metadata) -> io::Result<(File, fs::Metadata)> {
    if metadata.is_file() {
        Ok((file, metadata))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ))
    }
}

/// Opens a key directory without following symlinks on Unix, checks its
/// `fstat` permissions and ownership, and returns the open directory handle.
#[cfg(unix)]
fn open_private_dir(dir: &Path) -> Result<File, KeyStoreError> {
    use rustix::fs::{open, Mode, OFlags};

    let dir_file = File::from(
        open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|source| io_error(dir, source.into()))?,
    );
    let meta = dir_file
        .metadata()
        .map_err(|source| io_error(dir, source))?;
    check_private(dir, &meta)?;
    Ok(dir_file)
}

/// Checks that `dir` is a real (non-symlink) directory private to the current
/// user on Unix.
#[cfg(unix)]
fn check_private_dir(dir: &Path) -> Result<(), KeyStoreError> {
    open_private_dir(dir).map(|_| ())
}

#[cfg(windows)]
fn check_private_dir(dir: &Path) -> Result<(), KeyStoreError> {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let meta = fs::symlink_metadata(dir).map_err(|source| io_error(dir, source))?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io_error(
            dir,
            io::Error::new(io::ErrorKind::InvalidData, "expected a directory"),
        ));
    }
    check_private(dir, &meta)
}

#[cfg(not(any(unix, windows)))]
fn check_private_dir(dir: &Path) -> Result<(), KeyStoreError> {
    let meta = fs::symlink_metadata(dir).map_err(|source| io_error(dir, source))?;
    if !meta.is_dir() {
        return Err(io_error(
            dir,
            io::Error::new(io::ErrorKind::InvalidData, "expected a directory"),
        ));
    }
    check_private(dir, &meta)
}

/// Opens `dir` and `entry` without following symlinks, checks `fstat`
/// permissions and ownership on both descriptors, and reads the entry from the
/// opened file handle.
#[cfg(unix)]
fn read_private_entry(
    dir: &Path,
    entry: &str,
    path: &Path,
) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
    use rustix::fs::{openat, Mode, OFlags};

    let dir_file = open_private_dir(dir)?;
    let file = File::from(
        openat(
            &dir_file,
            entry,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|source| unreadable(entry, source.into()))?,
    );
    let metadata = file
        .metadata()
        .map_err(|source| unreadable(entry, source))?;
    let (mut file, meta) =
        require_regular_file(file, metadata).map_err(|source| unreadable(entry, source))?;
    check_private(path, &meta)?;
    read_key_from_file(&mut file).map_err(|source| unreadable(entry, source))
}

#[cfg(not(unix))]
fn read_private_entry(
    dir: &Path,
    entry: &str,
    path: &Path,
) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
    check_private_dir(dir)?;
    read_private_key_file(path).map_err(|err| match err {
        KeyStoreError::Io { source, .. } => unreadable(entry, source),
        other => other,
    })
}

fn format_durability_marker(key_id: KeyId) -> String {
    use std::fmt::Write as _;

    let bytes = key_id.as_bytes();
    let mut out = String::with_capacity(
        DURABILITY_MARKER_HEADER
            .len()
            .saturating_add(bytes.len().saturating_mul(2))
            .saturating_add(1),
    );
    out.push_str(DURABILITY_MARKER_HEADER);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out.push('\n');
    out
}

#[cfg(unix)]
fn read_private_marker(
    dir: &Path,
    marker_name: &str,
    path: &Path,
) -> Result<Option<Vec<u8>>, KeyStoreError> {
    use rustix::fs::{openat, Mode, OFlags};

    let dir_file = open_private_dir(dir)?;
    let file = File::from(
        openat(
            &dir_file,
            marker_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|source| io_error(path, source.into()))?,
    );
    let metadata = file.metadata().map_err(|source| io_error(path, source))?;
    let (mut file, meta) =
        require_regular_file(file, metadata).map_err(|source| io_error(path, source))?;
    check_private(path, &meta)?;
    read_bounded_from_file(&mut file, MAX_DURABILITY_MARKER_LEN)
        .map_err(|source| io_error(path, source))
}

#[cfg(not(unix))]
fn read_private_marker(
    dir: &Path,
    _marker_name: &str,
    path: &Path,
) -> Result<Option<Vec<u8>>, KeyStoreError> {
    check_private_dir(dir)?;
    let (mut file, meta) = open_regular_nofollow(path).map_err(|source| io_error(path, source))?;
    check_private(path, &meta)?;
    read_bounded_from_file(&mut file, MAX_DURABILITY_MARKER_LEN)
        .map_err(|source| io_error(path, source))
}

fn read_bounded_from_file(file: &mut File, max_len: usize) -> io::Result<Option<Vec<u8>>> {
    let cap = max_len.saturating_add(1);
    let mut buf = vec![0u8; cap];
    let mut filled = 0usize;
    while let Some(rest) = buf.get_mut(filled..).filter(|r| !r.is_empty()) {
        match file.read(rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if filled > max_len {
        return Ok(None);
    }
    buf.truncate(filled);
    Ok(Some(buf))
}

fn read_key_from_file(file: &mut File) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let cap = MAX_KEY_FILE_LEN.saturating_add(1);
    let mut buf = Zeroizing::new(vec![0u8; cap]);
    let mut filled = 0usize;
    while let Some(rest) = buf.get_mut(filled..).filter(|r| !r.is_empty()) {
        match file.read(rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if filled > MAX_KEY_FILE_LEN {
        return Ok(None);
    }
    buf.truncate(filled);
    Ok(Some(buf))
}

/// Opens a key file without following symlinks, checks via `fstat` that it is
/// a regular file private to the current user on Unix, and reads up to
/// [`MAX_KEY_FILE_LEN`] bytes from that same descriptor into a cleared-on-drop
/// buffer. Returns `Ok(None)` if the file is longer than [`MAX_KEY_FILE_LEN`].
pub fn read_private_key_file(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
    let (mut file, meta) = open_regular_nofollow(path).map_err(|source| io_error(path, source))?;
    check_private(path, &meta)?;
    read_key_from_file(&mut file).map_err(|source| io_error(path, source))
}

/// Reads a key file into a cleared-on-drop buffer of fixed size without
/// following symlinks. `None` if the file is longer than [`MAX_KEY_FILE_LEN`].
pub fn read_key_file(path: &Path) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let (mut file, _meta) = open_regular_nofollow(path)?;
    read_key_from_file(&mut file)
}

/// Writes the key text and a newline from the text's own buffer, then
/// flushes the file to disk.
pub fn write_key(file: &mut File, text: &SecretText) -> io::Result<()> {
    file.write_all(text.as_str().as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()
}

/// Opens a new file that must not exist, mode 0600 on Unix.
pub fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Creates `<dir>/<prefix>.tmp-<pid>-<nonce>` with `open`, which must refuse
/// an existing file (`create_new`). While the name is taken, for example by a
/// file left by an earlier process with the same PID, tries the next
/// [`nonce`], as `FsStore` in `pqvcs-kernel` does, up to 1,000 names in all.
/// Returns the last name tried with the result, so an error can name the file.
pub fn create_temp(
    dir: &Path,
    prefix: &OsStr,
    open: impl Fn(&Path) -> io::Result<File>,
) -> (PathBuf, io::Result<File>) {
    let mut attempts: u32 = 0;
    loop {
        let mut name = prefix.to_os_string();
        name.push(format!(".tmp-{}-{}", std::process::id(), nonce()));
        let path = dir.join(name);
        attempts = attempts.saturating_add(1);
        match open(&path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < MAX_TEMP_ATTEMPTS => {}
            result => return (path, result),
        }
    }
}

const MAX_TEMP_ATTEMPTS: u32 = 1_000;

/// Smallest [`nonce`]: every nonce has 19 or 20 decimal digits.
const NONCE_MIN: u128 = 1_000_000_000_000_000_000;
/// The span the process's start time is folded into: `NONCE_MIN + span +
/// u64::MAX` is below `10^20`, so no nonce has more than 20 digits.
const NONCE_START_SPAN: u128 = 8_000_000_000_000_000_000;

/// A value that makes temporary names unique together with the process ID:
/// no two calls in one process return the same value. It is a base fixed at
/// the first call plus a process-wide counter, added without wrapping, so
/// distinct counter values give distinct nonces. The base comes from the Unix
/// time in nanoseconds, so a later process that reuses a PID starts somewhere
/// else. Always 19 or 20 decimal digits.
pub fn nonce() -> u128 {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::LazyLock;
    static BASE: LazyLock<u128> = LazyLock::new(|| {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        NONCE_MIN.saturating_add(t.checked_rem(NONCE_START_SPAN).unwrap_or(0))
    });
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let base = *BASE;
    base.saturating_add(u128::from(COUNTER.fetch_add(1, Ordering::Relaxed)))
}

/// Flushes a directory entry to disk on Unix. Both opening the directory and
/// flushing it are part of the durability barrier, so both errors are
/// returned rather than discarded.
// shortcut: no directory fsync on Windows, as in M1's object store; a power
// cut right after creation could lose a key that has signed nothing yet.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        #[cfg(feature = "test-hooks")]
        let fault = dir_sync_faults::take(dir);
        #[cfg(feature = "test-hooks")]
        if fault == Some(DirSyncFault::Open) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "injected directory open failure",
            ));
        }
        let dir_file = File::open(dir)?;
        #[cfg(feature = "test-hooks")]
        if fault == Some(DirSyncFault::Flush) {
            return Err(io::Error::other("injected directory flush failure"));
        }
        dir_file.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// On Unix, refuses a key file or key directory that grants group or others
/// any access (as OpenSSH does), or whose owner differs from the process
/// effective UID (`geteuid()`). Does nothing elsewhere: on Windows the file
/// inherits the ACL of `%LOCALAPPDATA%`.
#[cfg(unix)]
pub fn check_private(path: &Path, meta: &fs::Metadata) -> Result<(), KeyStoreError> {
    check_private_unix(path, meta, rustix::process::geteuid().as_raw())
}

/// See the Unix version: on Windows the file inherits the ACL of
/// `%LOCALAPPDATA%`, so there is nothing to check.
#[cfg(not(unix))]
pub fn check_private(_path: &Path, _meta: &fs::Metadata) -> Result<(), KeyStoreError> {
    Ok(())
}

/// [`check_private`] with `expected_uid` passed in, so tests can verify
/// mismatched ownership without changing process credentials.
#[cfg(unix)]
fn check_private_unix(
    path: &Path,
    meta: &fs::Metadata,
    expected_uid: u32,
) -> Result<(), KeyStoreError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(KeyStoreError::Permissions {
            path: path.to_path_buf(),
        });
    }
    if meta.uid() != expected_uid {
        return Err(KeyStoreError::WrongOwner {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// A private file of this user's under a fresh mode-0700 directory.
    fn own_private_file(name: &str) -> (PathBuf, fs::Metadata) {
        let dir = std::env::temp_dir().join(format!("pqks-owner-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("k");
        drop(create_private(&path).unwrap());
        let meta = fs::metadata(&path).unwrap();
        (dir, meta)
    }

    #[test]
    fn owner_check_uses_effective_uid() {
        let (dir, meta) = own_private_file("euid");
        let path = dir.join("k");
        let euid = rustix::process::geteuid().as_raw();
        assert_eq!(meta.uid(), euid);
        check_private(&path, &meta).unwrap();
        check_private_unix(&path, &meta, euid).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn owner_check_refuses_a_file_owned_by_another_user() {
        let (dir, meta) = own_private_file("wrong");
        let path = dir.join("k");
        let other_uid = meta.uid().wrapping_add(1);
        let r = check_private_unix(&path, &meta, other_uid);
        assert!(
            matches!(&r, Err(KeyStoreError::WrongOwner { path: p }) if *p == path),
            "{r:?}"
        );
        let msg = r.unwrap_err().to_string();
        assert!(!msg.contains("HOME"), "{msg}");
        assert!(!msg.contains("home directory"), "{msg}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn symlinked_key_file_is_refused() {
        let (dir, _) = own_private_file("symlink-file");
        let real = dir.join("k");
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let err = read_private_key_file(&link).unwrap_err();
        assert!(
            matches!(&err, KeyStoreError::Io { path: p, .. } if *p == link),
            "{err:?}"
        );
        assert!(read_key_file(&link).is_err());

        let store = KeyStore::file(&dir);
        let load_err = store.load("link").unwrap_err();
        assert!(
            matches!(&load_err, KeyStoreError::Unreadable { entry, .. } if entry == "link"),
            "{load_err:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dangling_symlink_key_file_is_refused() {
        let (dir, _) = own_private_file("dangling-symlink");
        let link = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join("missing"), &link).unwrap();

        let store = KeyStore::file(&dir);
        let load_err = store.load("dangling").unwrap_err();
        assert!(
            matches!(&load_err, KeyStoreError::Unreadable { entry, .. } if entry == "dangling"),
            "{load_err:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn symlinked_key_directory_is_refused() {
        let base = std::env::temp_dir().join(format!("pqks-symlink-dir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let real_dir = base.join("real");
        let link_dir = base.join("link");
        let real_store = KeyStore::file(&real_dir);
        real_store.load_or_create("k", Profile::Strict).unwrap();
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let symlink_store = KeyStore::file(&link_dir);
        let load_err = symlink_store.load("k").unwrap_err();
        assert!(
            matches!(&load_err, KeyStoreError::Io { path: p, .. } if *p == link_dir),
            "{load_err:?}"
        );
        let create_err = symlink_store
            .load_or_create("new-key", Profile::Strict)
            .unwrap_err();
        assert!(
            matches!(&create_err, KeyStoreError::Io { path: p, .. } if *p == link_dir),
            "{create_err:?}"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn non_regular_key_files_are_refused() {
        let (dir, _) = own_private_file("non-regular");
        let subdir = dir.join("subdir");
        fs::create_dir(&subdir).unwrap();
        fs::set_permissions(&subdir, fs::Permissions::from_mode(0o700)).unwrap();

        let dir_err = read_private_key_file(&subdir).unwrap_err();
        assert!(
            matches!(&dir_err, KeyStoreError::Io { path: p, source } if *p == subdir && source.kind() == io::ErrorKind::InvalidData),
            "{dir_err:?}"
        );

        let store = KeyStore::file(&dir);
        let store_dir_err = store.load("subdir").unwrap_err();
        assert!(
            matches!(&store_dir_err, KeyStoreError::Unreadable { entry, source } if entry == "subdir" && source.kind() == io::ErrorKind::InvalidData),
            "{store_dir_err:?}"
        );

        let fifo = dir.join("pipe");
        let status = std::process::Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&fifo)
            .status();
        if status.is_ok_and(|s| s.success()) {
            let fifo_err = read_private_key_file(&fifo).unwrap_err();
            assert!(
                matches!(&fifo_err, KeyStoreError::Io { path: p, source } if *p == fifo && source.kind() == io::ErrorKind::InvalidData),
                "{fifo_err:?}"
            );
            let store_fifo_err = store.load("pipe").unwrap_err();
            assert!(
                matches!(&store_fifo_err, KeyStoreError::Unreadable { entry, source } if entry == "pipe" && source.kind() == io::ErrorKind::InvalidData),
                "{store_fifo_err:?}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
