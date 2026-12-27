//! Advisory loose-object hint file (`.ord/loose-hint`) and dedicated
//! non-blocking auto-pack lock (`.ord/auto-pack.lock`).
//!
//! The hint file lets `ord save` skip full 256-shard loose-object scans when
//! estimated loose object count and byte volume remain below auto-pack
//! thresholds. It is strictly advisory: if missing, unreadable, or corrupt,
//! callers fall back to a single-shard (`00`) sample, and the background
//! auto-pack worker always checks the true loose-object inventory before
//! packing.

use std::fs::{File, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use pqvcs_kernel::store::FsStore;

use crate::error::CliError;
use crate::repo::lock::open_or_create_lock_file_current_owner;
use crate::repo::{open_file_nofollow, parse_size, FileAccess};

/// Advisory loose-object hint file inside `.ord`.
pub const LOOSE_HINT_FILE: &str = "loose-hint";
/// Dedicated non-blocking lock file inside `.ord` serializing background auto-pack workers.
pub const AUTO_PACK_LOCK_FILE: &str = "auto-pack.lock";

/// Strict byte cap when reading `.ord/loose-hint` to prevent memory abuse.
const MAX_LOOSE_HINT_LEN: u64 = 256;
/// Pre-sized buffer capacity for reading `loose-hint` (`MAX_LOOSE_HINT_LEN + 1`).
const LOOSE_HINT_READ_CAP: usize = 257;
const _: () = assert!(LOOSE_HINT_READ_CAP as u64 == MAX_LOOSE_HINT_LEN.saturating_add(1));

/// Advisory estimate of loose objects and total loose bytes in `.ord/objects`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LooseObjectHint {
    /// Estimated count of loose object files.
    pub objects: u64,
    /// Estimated total bytes across loose object files.
    pub bytes: u64,
}

/// Reads and parses `.ord/loose-hint` without following symlinks and with a
/// strict [`MAX_LOOSE_HINT_LEN`] byte cap. Returns `None` when absent,
/// unreadable, or malformed.
pub fn read_loose_hint(repo_dir: &Path) -> Option<LooseObjectHint> {
    let hint_path = repo_dir.join(LOOSE_HINT_FILE);
    let Ok((file, _)) = open_file_nofollow(&hint_path, FileAccess::Read) else {
        return None;
    };
    let mut bytes = Vec::with_capacity(LOOSE_HINT_READ_CAP);
    if file
        .take(MAX_LOOSE_HINT_LEN.saturating_add(1))
        .read_to_end(&mut bytes)
        .is_err()
    {
        return None;
    }
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_LOOSE_HINT_LEN) {
        return None;
    }
    parse_loose_hint(&bytes)
}

fn parse_loose_hint(bytes: &[u8]) -> Option<LooseObjectHint> {
    let text = std::str::from_utf8(bytes).ok()?;
    let body = text.strip_suffix('\n').unwrap_or(text);
    let mut lines = body.split('\n');
    if lines.next()? != "v1" {
        return None;
    }
    let mut objects = None;
    let mut total_bytes = None;
    for line in lines {
        let (key, value) = line.split_once(" = ")?;
        let repeated = match key {
            "objects" => objects.replace(parse_size(value)?).is_some(),
            "bytes" => total_bytes.replace(parse_size(value)?).is_some(),
            _ => return None,
        };
        if repeated {
            return None;
        }
    }
    Some(LooseObjectHint {
        objects: objects?,
        bytes: total_bytes?,
    })
}

/// Overwrites `.ord/loose-hint` in place (best-effort) without following
/// symlinks or leaving temporary files behind.
pub fn write_loose_hint(repo_dir: &Path, hint: LooseObjectHint) {
    let hint_path = repo_dir.join(LOOSE_HINT_FILE);
    let payload = format!("v1\nobjects = {}\nbytes = {}\n", hint.objects, hint.bytes);
    let Ok(len) = u64::try_from(payload.len()) else {
        return;
    };
    if len > MAX_LOOSE_HINT_LEN {
        return;
    }
    let mut file = match open_file_nofollow(&hint_path, FileAccess::ReadWrite) {
        Ok((file, _)) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => match File::create_new(&hint_path) {
            Ok(created) => created,
            Err(ce) if ce.kind() == io::ErrorKind::AlreadyExists => {
                match open_file_nofollow(&hint_path, FileAccess::ReadWrite) {
                    Ok((file, _)) => file,
                    Err(_) => return,
                }
            }
            Err(_) => return,
        },
        Err(_) => return,
    };
    if file.seek(SeekFrom::Start(0)).is_err()
        || file.write_all(payload.as_bytes()).is_err()
        || file.set_len(len).is_err()
    {
        let _ = file.set_len(0);
    }
}

/// Updates `.ord/loose-hint` after `ord save` flushes newly staged loose
/// objects, falling back to a single-shard (`00`) sample when the hint file is
/// absent or unreadable.
pub fn record_loose_writes(
    repo_dir: &Path,
    store: &FsStore,
    added_objects: u64,
    added_bytes: u64,
) -> LooseObjectHint {
    let base = read_loose_hint(repo_dir).unwrap_or_else(|| {
        let (objects, bytes) = store.sample_loose_shard().unwrap_or((0, 0));
        LooseObjectHint { objects, bytes }
    });
    let updated = LooseObjectHint {
        objects: base.objects.saturating_add(added_objects),
        bytes: base.bytes.saturating_add(added_bytes),
    };
    write_loose_hint(repo_dir, updated);
    updated
}

/// Subtracts removed loose objects and bytes from `.ord/loose-hint`
/// (saturating at zero), preserving any newly written objects recorded by
/// concurrent foreground saves while compaction was running.
pub fn subtract_loose_removed(repo_dir: &Path, removed_objects: u64, removed_bytes: u64) {
    let current = read_loose_hint(repo_dir).unwrap_or_default();
    let updated = LooseObjectHint {
        objects: current.objects.saturating_sub(removed_objects),
        bytes: current.bytes.saturating_sub(removed_bytes),
    };
    write_loose_hint(repo_dir, updated);
}

/// Resets `.ord/loose-hint` to exact observed `(objects, bytes)` counts.
pub fn reset_loose_hint(repo_dir: &Path, objects: u64, bytes: u64) {
    write_loose_hint(repo_dir, LooseObjectHint { objects, bytes });
}

/// Attempts to acquire an exclusive, non-blocking lock on `.ord/auto-pack.lock`.
///
/// Returns `Ok(Some(file))` when acquired, or `Ok(None)` if another auto-pack
/// worker already holds the lock (`WouldBlock`).
pub fn try_acquire_auto_pack_lock(repo_dir: &Path) -> Result<Option<File>, CliError> {
    let lock_path = repo_dir.join(AUTO_PACK_LOCK_FILE);
    let file = open_or_create_lock_file_current_owner(repo_dir, &lock_path, FileAccess::ReadWrite)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(CliError::io(&lock_path, e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::object::Blob;
    use pqvcs_kernel::store::ObjectStore;

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        let pid = std::process::id();
        let rand = getrandom::u64().unwrap_or(0);
        p.push(format!("ord-loose-hint-{label}-{pid}-{rand:x}"));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn hint_round_trips_and_handles_corrupt_or_missing() {
        let dir = temp_dir("roundtrip");
        assert_eq!(read_loose_hint(&dir), None);

        let h = LooseObjectHint {
            objects: 42,
            bytes: 123_456,
        };
        write_loose_hint(&dir, h);
        assert_eq!(read_loose_hint(&dir), Some(h));

        subtract_loose_removed(&dir, 10, 23_456);
        assert_eq!(
            read_loose_hint(&dir),
            Some(LooseObjectHint {
                objects: 32,
                bytes: 100_000,
            })
        );

        reset_loose_hint(&dir, 0, 0);
        assert_eq!(
            read_loose_hint(&dir),
            Some(LooseObjectHint {
                objects: 0,
                bytes: 0,
            })
        );

        // Corrupt content yields None so callers fall back to single-shard sample.
        std::fs::write(dir.join(LOOSE_HINT_FILE), b"corrupt\n").unwrap();
        assert_eq!(read_loose_hint(&dir), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_loose_writes_accumulates_and_falls_back_on_missing() {
        let dir = temp_dir("accumulate");
        let store = FsStore::new(&dir, HashAlgorithm::Sha384);
        let blob = Blob {
            content: b"sample".to_vec(),
        }
        .encode()
        .unwrap();
        let _ = store.put(&blob).unwrap();

        let h1 = record_loose_writes(&dir, &store, 5, 1024);
        assert!(h1.objects >= 5);
        assert!(h1.bytes >= 1024);

        let h2 = record_loose_writes(&dir, &store, 3, 512);
        assert_eq!(h2.objects, h1.objects.saturating_add(3));
        assert_eq!(h2.bytes, h1.bytes.saturating_add(512));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_pack_lock_is_exclusive_and_non_blocking() {
        let dir = temp_dir("lock");
        let first = try_acquire_auto_pack_lock(&dir)
            .unwrap()
            .expect("first acquire should succeed");
        let second = try_acquire_auto_pack_lock(&dir).unwrap();
        assert!(
            second.is_none(),
            "second acquire must return None while first lock is held"
        );
        drop(first);
        let third = try_acquire_auto_pack_lock(&dir)
            .unwrap()
            .expect("acquire after drop should succeed");
        drop(third);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
