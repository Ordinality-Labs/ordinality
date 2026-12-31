//! FD-anchored directory listing, surviving-directory verification, and
//! abandoned-temp cleanup for [`Ctx`].

use std::collections::BTreeSet;
#[cfg(not(unix))]
use std::fs;
use std::io;

#[cfg(not(unix))]
use pqvcs_cli_core::helpers::os_bytes;
#[cfg(unix)]
use rustix::fs::{statat, unlinkat, AtFlags, FileType};
#[cfg(unix)]
use rustix::io::Errno;

#[cfg(unix)]
use super::dir_cache::{abs_path_or_root, DirLookup, DirRead};
#[cfg(unix)]
use super::path_helpers::ancestors;
#[cfg(any(unix, test))]
use super::path_helpers::split_last;
use super::path_helpers::{abs_path, os_name};
#[cfg(not(unix))]
use super::path_helpers::{is_dir_link, is_real_dir, remove_entry};
use super::{CliError, Ctx, EmptyDirs, Listing};

impl<'a> Ctx<'a> {
    /// Notes `rel` (`b""` for the working-copy root) if it and every ancestor
    /// along it are still real directories on disk (never following a symlink).
    #[cfg(any(unix, test))]
    pub(super) fn note_surviving_dir(&mut self, rel: &[u8]) -> Result<(), CliError> {
        let root = self.root().to_path_buf();
        if rel.is_empty() {
            self.dirty_dirs.insert(root);
            return Ok(());
        }
        #[cfg(unix)]
        {
            match self.dir_cache.resolve(&root, rel)? {
                DirLookup::Dir(_) => {
                    if let Some(abs) = abs_path(&root, rel) {
                        self.dirty_dirs.insert(abs);
                    }
                }
                #[cfg(not(target_os = "linux"))]
                DirLookup::SearchOnly => {
                    if let Some(abs) = abs_path(&root, rel) {
                        self.dirty_dirs.insert(abs);
                    }
                }
                DirLookup::Unnameable | DirLookup::Absent | DirLookup::Blocked(_) => {}
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let mut cur = root;
            for comp in rel.split(|&b| b == b'/') {
                let Some(os) = os_name(comp) else {
                    return Ok(());
                };
                cur.push(os);
                match fs::symlink_metadata(&cur) {
                    Ok(metadata) if is_real_dir(&metadata) => {}
                    Ok(_) => return Ok(()),
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) =>
                    {
                        return Ok(());
                    }
                    Err(e) => return Err(CliError::io(cur.as_path(), e)),
                }
            }
            self.dirty_dirs.insert(cur);
            Ok(())
        }
    }

    /// Notes the working-copy root and every surviving real ancestor directory
    /// of `rel`. Legacy fallback on resume when a marker predates persisted
    /// planned dirty directories.
    #[cfg(any(unix, test))]
    pub(super) fn note_surviving_ancestors(&mut self, rel: &[u8]) -> Result<(), CliError> {
        let (parent, _) = split_last(rel);
        let root = self.root().to_path_buf();
        self.dirty_dirs.insert(root.clone());
        if parent.is_empty() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            // Fast path: if the full parent chain resolves as real directories
            // (or hits cached FDs), record every prefix in one lookup.
            let blocked_at = match self.dir_cache.resolve(&root, parent)? {
                DirLookup::Dir(_) => {
                    let mut cur = root;
                    for comp in parent.split(|&b| b == b'/') {
                        let Some(os) = os_name(comp) else {
                            break;
                        };
                        cur.push(os);
                        self.dirty_dirs.insert(cur.clone());
                    }
                    return Ok(());
                }
                #[cfg(not(target_os = "linux"))]
                DirLookup::SearchOnly => {
                    let mut cur = root;
                    for comp in parent.split(|&b| b == b'/') {
                        let Some(os) = os_name(comp) else {
                            break;
                        };
                        cur.push(os);
                        self.dirty_dirs.insert(cur.clone());
                    }
                    return Ok(());
                }
                DirLookup::Blocked(blocker) => Some(blocker),
                DirLookup::Unnameable | DirLookup::Absent => None,
            };
            for anc in ancestors(parent) {
                if blocked_at.as_deref() == Some(anc) {
                    break;
                }
                match self.dir_cache.resolve(&root, anc)? {
                    DirLookup::Dir(_) => {
                        if let Some(abs) = abs_path(&root, anc) {
                            self.dirty_dirs.insert(abs);
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    DirLookup::SearchOnly => {
                        if let Some(abs) = abs_path(&root, anc) {
                            self.dirty_dirs.insert(abs);
                        }
                    }
                    DirLookup::Unnameable | DirLookup::Absent | DirLookup::Blocked(_) => break,
                }
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let mut cur = root;
            for comp in parent.split(|&b| b == b'/') {
                let Some(os) = os_name(comp) else {
                    break;
                };
                cur.push(os);
                match fs::symlink_metadata(&cur) {
                    Ok(metadata) if is_real_dir(&metadata) => {
                        self.dirty_dirs.insert(cur.clone());
                    }
                    Ok(_) => break,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) =>
                    {
                        break;
                    }
                    Err(e) => return Err(CliError::io(cur.as_path(), e)),
                }
            }
            Ok(())
        }
    }

    /// Returns the cached directory listing for `parent`, reading it from disk
    /// at most once and keeping it indexed by `self.folding.key` (`Ok(None)`
    /// when `parent` is unreadable, e.g. a search-only `0o100`/`0o300` dir).
    pub(super) fn ensure_listing(&mut self, parent: &[u8]) -> Result<Option<&Listing>, CliError> {
        if !self.listings.contains_key(parent) {
            #[cfg(unix)]
            let listed = {
                let root = self.root().to_path_buf();
                let abs = abs_path_or_root(&root, parent);
                match self.dir_cache.read_dir(&root, parent)? {
                    DirRead::Open { dir, .. } => {
                        #[cfg(test)]
                        {
                            self.listing_reads += 1;
                        }
                        let mut names = Listing::new();
                        for entry_res in dir {
                            let entry = entry_res
                                .map_err(|e| CliError::io(abs.as_path(), io::Error::from(e)))?;
                            let raw = entry.file_name().to_bytes();
                            if raw != b"." && raw != b".." {
                                let name = raw.to_vec();
                                names.entry(self.folding.key(&name)).or_default().push(name);
                            }
                        }
                        Some(names)
                    }
                    DirRead::Unreadable => {
                        #[cfg(test)]
                        {
                            self.listing_reads += 1;
                        }
                        None
                    }
                    DirRead::Absent | DirRead::Blocked(_) => {
                        #[cfg(test)]
                        {
                            self.listing_reads += 1;
                        }
                        Some(Listing::new())
                    }
                    DirRead::Unnameable => Some(Listing::new()),
                }
            };
            #[cfg(not(unix))]
            let listed = {
                let root = self.root();
                let abs = if parent.is_empty() {
                    Some(root.to_path_buf())
                } else {
                    abs_path(root, parent)
                };
                let (mut names, mut readable) = (Listing::new(), true);
                if let Some(abs) = abs {
                    #[cfg(test)]
                    {
                        self.listing_reads += 1;
                    }
                    match fs::read_dir(&abs) {
                        Ok(rd) => {
                            for e in rd {
                                let e = e.map_err(|e| CliError::io(abs.as_path(), e))?;
                                if let Some(n) = os_bytes(&e.file_name()) {
                                    names.entry(self.folding.key(&n)).or_default().push(n);
                                }
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => readable = false,
                        Err(e) => return Err(CliError::io(abs.as_path(), e)),
                    }
                }
                readable.then_some(names)
            };
            self.listings.insert(parent.to_vec(), listed);
        }
        Ok(self.listings.get(parent).and_then(Option::as_ref))
    }

    /// Removes abandoned temporary files/links owned by this checkout's
    /// marker nonce before recovery runs. `staging` holds the parents of the
    /// write plan's paths, the only directories a write stages into: a
    /// directory there that can't be read fails recovery. The root and the
    /// other target directories are cleaned as far as they can be read.
    pub(super) fn cleanup_abandoned_temps(
        &mut self,
        nonce: &str,
        staging: &BTreeSet<Vec<u8>>,
    ) -> Result<(), CliError> {
        let tag = format!(".ord-tmp-{nonce}-");
        let root = self.root().to_path_buf();
        let to_dirs =
            self.cache
                .collect_dirs_not_under(&self.to_root, EmptyDirs::Omit, &self.to_unmat)?;
        let dirs: BTreeSet<Vec<u8>> = std::iter::once(Vec::new())
            .chain(to_dirs)
            .chain(staging.iter().cloned())
            .collect();
        'dirs: for dir in dirs {
            let strict = staging.contains(&dir);
            #[cfg(unix)]
            {
                let (dir_fd, rd) = match self.dir_cache.read_dir(&root, &dir) {
                    Ok(DirRead::Open { fd, dir: rd }) => (fd, rd),
                    Ok(DirRead::Absent | DirRead::Blocked(_) | DirRead::Unnameable) => {
                        continue 'dirs;
                    }
                    Ok(DirRead::Unreadable) if strict => {
                        return Err(CliError::io(
                            abs_path_or_root(&root, &dir),
                            io::Error::from(Errno::ACCESS),
                        ));
                    }
                    Ok(DirRead::Unreadable) => continue 'dirs,
                    Err(e) if strict => return Err(e),
                    Err(_) => continue 'dirs,
                };
                for entry_res in rd {
                    let entry = match entry_res {
                        Ok(entry) => entry,
                        Err(e) if strict => {
                            return Err(CliError::io(
                                abs_path_or_root(&root, &dir),
                                io::Error::from(e),
                            ));
                        }
                        Err(_) => continue 'dirs,
                    };
                    let entry_name = entry.file_name();
                    let raw = entry_name.to_bytes();
                    if raw == b"." || raw == b".." {
                        continue;
                    }
                    let lossy = String::from_utf8_lossy(raw);
                    let Some((prefix, seq)) = lossy.rsplit_once(&tag) else {
                        continue;
                    };
                    if !prefix.starts_with('.')
                        || seq.is_empty()
                        || !seq.bytes().all(|b| b.is_ascii_digit())
                    {
                        continue;
                    }
                    if let Ok(st) = statat(&dir_fd, entry_name, AtFlags::SYMLINK_NOFOLLOW) {
                        #[allow(clippy::unnecessary_cast)]
                        let ft = FileType::from_raw_mode(st.st_mode as _);
                        if ft != FileType::Directory {
                            let _ = unlinkat(&dir_fd, entry_name, AtFlags::empty());
                        }
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let mut cur = root.to_path_buf();
                if !dir.is_empty() {
                    for comp in dir.split(|&b| b == b'/') {
                        let Some(os) = os_name(comp) else {
                            continue 'dirs;
                        };
                        cur.push(os);
                        match fs::symlink_metadata(&cur) {
                            Ok(m) if is_real_dir(&m) => {}
                            Ok(_) => continue 'dirs,
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                                ) =>
                            {
                                continue 'dirs;
                            }
                            Err(e) if strict => return Err(CliError::io(cur.as_path(), e)),
                            Err(_) => continue 'dirs,
                        }
                    }
                }
                let rd = match fs::read_dir(&cur) {
                    Ok(rd) => rd,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) =>
                    {
                        continue;
                    }
                    Err(e) if strict => return Err(CliError::io(cur.as_path(), e)),
                    Err(_) => continue,
                };
                for entry in rd {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(e) if strict => return Err(CliError::io(cur.as_path(), e)),
                        Err(_) => continue 'dirs,
                    };
                    let name = entry.file_name();
                    let lossy = name.to_string_lossy();
                    let Some((prefix, seq)) = lossy.rsplit_once(&tag) else {
                        continue;
                    };
                    if !prefix.starts_with('.')
                        || seq.is_empty()
                        || !seq.bytes().all(|b| b.is_ascii_digit())
                    {
                        continue;
                    }
                    let entry_path = entry.path();
                    if let Ok(m) = fs::symlink_metadata(&entry_path)
                        && !is_real_dir(&m)
                    {
                        let _ = remove_entry(&entry_path, is_dir_link(&m));
                    }
                }
            }
        }
        Ok(())
    }
}
