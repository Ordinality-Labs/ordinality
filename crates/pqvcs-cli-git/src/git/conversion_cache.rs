//! Local conversion-environment fingerprint cache under `.ord/git/conversion-cache`.
//!
//! Records the external Git conversion environment (`filter.*`, `core.autocrlf`,
//! `core.eol`, `core.ignorecase`, `.git/info/attributes`, and `core.attributesFile`)
//! under which each exported or imported Git commit was converted. When a child
//! commit's first parent matches the current fingerprint, delegated `.gitattributes`
//! rules (`filter`, `ident`, `working-tree-encoding`) can safely reuse unchanged
//! subtrees and blobs instead of re-converting the whole repository.
//!
//! This file is a purely derived local cache with no format stability guarantee;
//! missing, corrupt, oversized, or cross-repository cache files fail closed to
//! an empty cache.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::attributes::AttributesLoader;
use super::config::{AutoCrlf, Eol, GitConfig};
use super::MAX_CONVERSION_CACHE_BYTES;
use pqvcs_cli_core::repo::{flush_dir, LockMode, Repo};
use pqvcs_cli_core::CliError;

/// Magic header and draft format version for `.ord/git/conversion-cache`.
const CACHE_MAGIC: &[u8; 8] = b"ORDCONV\x02";
/// Domain tag for the SHA-384 attributes/config environment fingerprint.
const ENV_FINGERPRINT_DOMAIN: &[u8; 10] = b"ORDCONVEN\x01";
/// Domain tag for the SHA-384 filter commands/scripts fingerprint.
const FILTER_FINGERPRINT_DOMAIN: &[u8; 10] = b"ORDCONVFL\x01";
/// Fixed SHA-384 digest length in bytes.
const DIGEST_LEN: usize = 48;
/// Encoded size of [`ConversionFingerprint`] in bytes (two SHA-384 digests).
const FINGERPRINT_LEN: usize = DIGEST_LEN * 2;
/// Maximum size of a referenced filter script hashed into the fingerprint.
const MAX_FILTER_SCRIPT_BYTES: u64 = 1024 * 1024;
const TEMP_TRIES: u32 = 16;

/// Deterministic cryptographic fingerprint of the external Git conversion
/// environment for a session, split into the attribute/EOL environment digest
/// and the filter command/script digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConversionFingerprint {
    attrs_env: [u8; DIGEST_LEN],
    filters: [u8; DIGEST_LEN],
}

impl ConversionFingerprint {
    /// Computes the conversion fingerprint from `cfg`, any regular files
    /// referenced by `cfg.filters` commands relative to `repo_root`, and the
    /// raw disk bytes of `core.attributesFile` (`global_attrs`) and
    /// `.git/info/attributes` (`info_attrs`).
    pub(crate) fn compute(
        repo_root: &Path,
        cfg: &GitConfig,
        global_attrs: &[u8],
        info_attrs: &[u8],
    ) -> Self {
        let mut env_buf = Vec::with_capacity(
            ENV_FINGERPRINT_DOMAIN
                .len()
                .saturating_add(24)
                .saturating_add(global_attrs.len())
                .saturating_add(info_attrs.len()),
        );
        env_buf.extend_from_slice(ENV_FINGERPRINT_DOMAIN);
        env_buf.push(match cfg.autocrlf {
            AutoCrlf::False => 0,
            AutoCrlf::True => 1,
            AutoCrlf::Input => 2,
        });
        env_buf.push(match cfg.eol {
            Eol::Native => 0,
            Eol::Lf => 1,
            Eol::Crlf => 2,
        });
        env_buf.push(u8::from(cfg.ignorecase));
        push_bytes(&mut env_buf, global_attrs);
        push_bytes(&mut env_buf, info_attrs);

        let mut filter_buf = Vec::with_capacity(FILTER_FINGERPRINT_DOMAIN.len().saturating_add(16));
        filter_buf.extend_from_slice(FILTER_FINGERPRINT_DOMAIN);
        push_len(&mut filter_buf, cfg.filters.len());
        for (key, value) in &cfg.filters {
            push_bytes(&mut filter_buf, key);
            push_bytes(&mut filter_buf, value);
            hash_filter_command_files(&mut filter_buf, repo_root, value);
        }

        let env_digest = HashAlgorithm::Sha384.digest(&env_buf);
        let filter_digest = HashAlgorithm::Sha384.digest(&filter_buf);
        let mut attrs_env = [0u8; DIGEST_LEN];
        let mut filters = [0u8; DIGEST_LEN];
        attrs_env.copy_from_slice(&env_digest);
        filters.copy_from_slice(&filter_digest);
        Self { attrs_env, filters }
    }
}

/// Relationship between a parent commit's recorded conversion environment and
/// the current session's conversion environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConversionMatch {
    /// Both the external attribute/EOL environment and filter definitions match.
    Matches,
    /// External attribute/EOL settings match, but filter commands or scripts changed.
    FiltersChanged,
    /// External attribute files or EOL/case settings changed.
    EnvChanged,
    /// No valid cache entry exists for the parent commit.
    Unknown,
}

/// Session-scoped view of `.ord/git/conversion-cache` bound to the current
/// session's [`ConversionFingerprint`].
pub(crate) struct ConversionCache {
    current: ConversionFingerprint,
    entries: HashMap<GitId, ConversionFingerprint>,
    dirty: bool,
}

impl ConversionCache {
    /// Loads `.ord/git/conversion-cache` (failing closed to an empty map on any
    /// missing, corrupt, oversized, or cross-repo file) and computes the current
    /// session's [`ConversionFingerprint`] using `attrs_loader`.
    pub(crate) fn load(
        repo: &Repo,
        cfg: &GitConfig,
        attrs_loader: &mut AttributesLoader,
    ) -> Result<Self, CliError> {
        let (global_attrs, info_attrs) = attrs_loader.disk_attrs()?;
        let current = ConversionFingerprint::compute(repo.root(), cfg, global_attrs, info_attrs);
        let entries = read_cache(repo).unwrap_or_default();
        Ok(Self {
            current,
            entries,
            dirty: false,
        })
    }

    /// Compares `parent`'s cached conversion fingerprint with the current
    /// session's fingerprint.
    pub(crate) fn parent_match(&self, parent: Option<&GitId>) -> ConversionMatch {
        match parent.and_then(|id| self.entries.get(id)) {
            Some(fp) if fp == &self.current => ConversionMatch::Matches,
            Some(fp) if fp.attrs_env == self.current.attrs_env => ConversionMatch::FiltersChanged,
            Some(_) => ConversionMatch::EnvChanged,
            None => ConversionMatch::Unknown,
        }
    }

    /// Records that `commit` was exported or imported under the current
    /// session's conversion fingerprint.
    pub(crate) fn record(&mut self, commit: GitId) {
        if self.entries.insert(commit, self.current) != Some(self.current) {
            self.dirty = true;
        }
    }

    /// Atomically persists updated entries to `.ord/git/conversion-cache` when
    /// the cache is dirty and `repo` holds [`LockMode::Write`].
    pub(crate) fn save(&self, repo: &Repo) -> Result<(), CliError> {
        if !self.dirty || repo.lock_mode() != LockMode::Write {
            return Ok(());
        }
        let Some(encoded) = encode_cache(repo, &self.entries) else {
            return Ok(());
        };
        let encoded_len = u64::try_from(encoded.len()).unwrap_or(u64::MAX);
        if encoded_len > MAX_CONVERSION_CACHE_BYTES {
            return Ok(());
        }
        write_cache_atomic(repo, &encoded)
    }
}

fn cache_path(repo: &Repo) -> PathBuf {
    repo.dir().join("git").join("conversion-cache")
}

fn read_cache(repo: &Repo) -> Option<HashMap<GitId, ConversionFingerprint>> {
    let path = cache_path(repo);
    let BoundedFile::Bytes(bytes) = read_bounded(&path, MAX_CONVERSION_CACHE_BYTES).ok()? else {
        return None;
    };
    parse_cache(repo, &bytes)
}

fn encode_cache(repo: &Repo, entries: &HashMap<GitId, ConversionFingerprint>) -> Option<Vec<u8>> {
    let count = u32::try_from(entries.len()).ok()?;
    let mut out = Vec::with_capacity(
        CACHE_MAGIC
            .len()
            .saturating_add(16)
            .saturating_add(4)
            .saturating_add(entries.len().saturating_mul(1 + 32 + FINGERPRINT_LEN))
            .saturating_add(repo.config().hash.len()),
    );
    out.extend_from_slice(CACHE_MAGIC);
    out.extend_from_slice(&repo.config().repository);
    out.extend_from_slice(&count.to_le_bytes());
    for (git_id, fp) in entries {
        encode_git_id(&mut out, git_id);
        out.extend_from_slice(&fp.attrs_env);
        out.extend_from_slice(&fp.filters);
    }
    let digest = repo.config().hash.digest(&out);
    out.extend_from_slice(&digest);
    Some(out)
}

fn parse_cache(repo: &Repo, bytes: &[u8]) -> Option<HashMap<GitId, ConversionFingerprint>> {
    let digest_len = repo.config().hash.len();
    let min_len = CACHE_MAGIC
        .len()
        .checked_add(16)?
        .checked_add(4)?
        .checked_add(digest_len)?;
    if bytes.len() < min_len {
        return None;
    }
    let split_at = bytes.len().checked_sub(digest_len)?;
    let (payload, expected_digest) = bytes.split_at_checked(split_at)?;
    if repo.config().hash.digest(payload).as_slice() != expected_digest {
        return None;
    }

    let mut cursor = payload;
    if take_bytes(&mut cursor, CACHE_MAGIC.len())? != CACHE_MAGIC {
        return None;
    }
    if take_bytes(&mut cursor, 16)? != repo.config().repository {
        return None;
    }
    let count = usize::try_from(take_u32(&mut cursor)?).ok()?;
    let mut entries = HashMap::with_capacity(count.min(4096));
    for _ in 0..count {
        let git_id = decode_git_id(&mut cursor)?;
        let env_bytes = take_bytes(&mut cursor, DIGEST_LEN)?;
        let filter_bytes = take_bytes(&mut cursor, DIGEST_LEN)?;
        let mut attrs_env = [0u8; DIGEST_LEN];
        let mut filters = [0u8; DIGEST_LEN];
        attrs_env.copy_from_slice(env_bytes);
        filters.copy_from_slice(filter_bytes);
        if entries
            .insert(git_id, ConversionFingerprint { attrs_env, filters })
            .is_some()
        {
            return None;
        }
    }
    if !cursor.is_empty() {
        return None;
    }
    Some(entries)
}

fn write_cache_atomic(repo: &Repo, bytes: &[u8]) -> Result<(), CliError> {
    let target = cache_path(repo);
    let bridge_dir = target
        .parent()
        .ok_or(CliError::GitData("conversion cache path has no parent"))?
        .to_path_buf();
    fs::create_dir_all(&bridge_dir).map_err(|e| io_err(&bridge_dir, e))?;
    let (temp, mut file) = make_temp_file(&bridge_dir)?;
    let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(source) = write_res {
        let _ = fs::remove_file(&temp);
        return Err(io_err(&temp, source));
    }
    if let Err(source) = fs::rename(&temp, &target) {
        let _ = fs::remove_file(&temp);
        return Err(io_err(&target, source));
    }
    flush_dir(&bridge_dir)
}

fn make_temp_file(dir: &Path) -> Result<(PathBuf, File), CliError> {
    for _ in 0..TEMP_TRIES {
        let random = ChangeId::random()?;
        let path = dir.join(format!("conversion-cache.tmp-{}", hex::encode(random.0)));
        match File::create_new(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io_err(&path, e)),
        }
    }
    Err(io_err(
        dir,
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no free temporary conversion cache file name",
        ),
    ))
}

fn hash_filter_command_files(buf: &mut Vec<u8>, repo_root: &Path, command: &[u8]) {
    for raw_token in command.split(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')) {
        let token = strip_matching_quotes(raw_token);
        if token.is_empty() || token.starts_with(b"-") || token == b"%f" || token.contains(&0) {
            continue;
        }
        let Some(path) = token_to_path(token) else {
            continue;
        };
        let candidate = if path.is_absolute() {
            path
        } else {
            repo_root.join(path)
        };
        match read_bounded(&candidate, MAX_FILTER_SCRIPT_BYTES) {
            Ok(BoundedFile::Bytes(bytes)) => {
                buf.push(1);
                push_bytes(buf, token);
                push_bytes(buf, &bytes);
            }
            Ok(BoundedFile::TooLarge) => {
                buf.push(2);
                push_bytes(buf, token);
                if let Ok(meta) = fs::metadata(&candidate) {
                    buf.extend_from_slice(&meta.len().to_le_bytes());
                    if let Ok(modified) = meta.modified() {
                        if let Ok(dur) = modified.duration_since(std::time::UNIX_EPOCH) {
                            buf.extend_from_slice(&dur.as_secs().to_le_bytes());
                            buf.extend_from_slice(&dur.subsec_nanos().to_le_bytes());
                        }
                    }
                }
            }
            Ok(BoundedFile::NotFound | BoundedFile::NotRegular) | Err(_) => {
                buf.push(0);
            }
        }
    }
}

fn strip_matching_quotes(token: &[u8]) -> &[u8] {
    if token.len() >= 2
        && ((token.first() == Some(&b'\'') && token.last() == Some(&b'\''))
            || (token.first() == Some(&b'"') && token.last() == Some(&b'"')))
    {
        token.get(1..token.len().saturating_sub(1)).unwrap_or(token)
    } else {
        token
    }
}

fn token_to_path(bytes: &[u8]) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes).ok().map(PathBuf::from)
    }
}

fn push_len(out: &mut Vec<u8>, len: usize) {
    let encoded = u64::try_from(len).unwrap_or(u64::MAX);
    out.extend_from_slice(&encoded.to_le_bytes());
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    push_len(out, bytes.len());
    out.extend_from_slice(bytes);
}

fn encode_git_id(out: &mut Vec<u8>, id: &GitId) {
    let tag = match id.format() {
        ObjectFormat::Sha1 => 0u8,
        ObjectFormat::Sha256 => 1u8,
    };
    out.push(tag);
    out.extend_from_slice(id.bytes());
}

fn decode_git_id(cursor: &mut &[u8]) -> Option<GitId> {
    let tag = *take_bytes(cursor, 1)?.first()?;
    let (format, len) = match tag {
        0 => (ObjectFormat::Sha1, 20),
        1 => (ObjectFormat::Sha256, 32),
        _ => return None,
    };
    let raw = take_bytes(cursor, len)?;
    GitId::new(format, raw).ok()
}

fn take_bytes<'a>(cursor: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, tail) = cursor.split_at_checked(len)?;
    *cursor = tail;
    Some(head)
}

fn take_u32(cursor: &mut &[u8]) -> Option<u32> {
    let bytes = take_bytes(cursor, 4)?;
    Some(u32::from_le_bytes([
        *bytes.first()?,
        *bytes.get(1)?,
        *bytes.get(2)?,
        *bytes.get(3)?,
    ]))
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::git::config::RefStorage;
    use pqvcs_cli_core::ops::test_support::fixture;

    fn sample_config() -> GitConfig {
        GitConfig {
            autocrlf: AutoCrlf::False,
            eol: Eol::Lf,
            symlinks: true,
            ignorecase: false,
            name: None,
            email: None,
            editor: None,
            excludes_file: None,
            attributes_file: None,
            object_format: ObjectFormat::Sha1,
            ref_storage: RefStorage::Files,
            sparse_checkout: false,
            worktree: None,
            bare: false,
            filters: BTreeMap::new(),
        }
    }

    fn git_id(byte: u8) -> GitId {
        GitId::new(ObjectFormat::Sha1, &[byte; 20]).unwrap()
    }

    #[test]
    fn fingerprint_changes_when_any_conversion_input_changes() {
        let f = fixture();
        let root = f.repo.root();
        let base_cfg = sample_config();
        let base = ConversionFingerprint::compute(root, &base_cfg, b"", b"");
        assert_eq!(
            base,
            ConversionFingerprint::compute(root, &base_cfg, b"", b"")
        );

        let mut cfg_autocrlf = base_cfg.clone();
        cfg_autocrlf.autocrlf = AutoCrlf::True;
        assert_ne!(
            base,
            ConversionFingerprint::compute(root, &cfg_autocrlf, b"", b"")
        );

        let mut cfg_eol = base_cfg.clone();
        cfg_eol.eol = Eol::Crlf;
        assert_ne!(
            base,
            ConversionFingerprint::compute(root, &cfg_eol, b"", b"")
        );

        let mut cfg_icase = base_cfg.clone();
        cfg_icase.ignorecase = true;
        assert_ne!(
            base,
            ConversionFingerprint::compute(root, &cfg_icase, b"", b"")
        );

        let mut cfg_filter = base_cfg.clone();
        cfg_filter
            .filters
            .insert(b"filter.demo.clean".to_vec(), b"cat".to_vec());
        let with_filter = ConversionFingerprint::compute(root, &cfg_filter, b"", b"");
        assert_ne!(base, with_filter);

        let mut cfg_filter2 = cfg_filter.clone();
        cfg_filter2
            .filters
            .insert(b"filter.demo.clean".to_vec(), b"rev".to_vec());
        assert_ne!(
            with_filter,
            ConversionFingerprint::compute(root, &cfg_filter2, b"", b"")
        );

        // Editing a referenced filter script file on disk also changes the fingerprint.
        fs::create_dir_all(root.join("tools")).unwrap();
        fs::write(root.join("tools/f.sh"), b"cat\n").unwrap();
        let mut cfg_script = base_cfg.clone();
        cfg_script
            .filters
            .insert(b"filter.demo.clean".to_vec(), b"sh tools/f.sh".to_vec());
        let fp_script_v1 = ConversionFingerprint::compute(root, &cfg_script, b"", b"");
        fs::write(root.join("tools/f.sh"), b"tr a-z A-Z\n").unwrap();
        let fp_script_v2 = ConversionFingerprint::compute(root, &cfg_script, b"", b"");
        assert_ne!(fp_script_v1, fp_script_v2);

        let with_global =
            ConversionFingerprint::compute(root, &base_cfg, b"*.bin filter=demo\n", b"");
        let with_info =
            ConversionFingerprint::compute(root, &base_cfg, b"", b"*.bin filter=demo\n");
        assert_ne!(base, with_global);
        assert_ne!(base, with_info);
        assert_ne!(with_global, with_info);
    }

    #[test]
    fn cache_round_trips_and_fails_closed_on_corruption() {
        let f = fixture();
        let cfg = sample_config();
        let commit = git_id(7);

        let mut loader = AttributesLoader::new(&f.repo, &cfg);
        let mut cache = ConversionCache::load(&f.repo, &cfg, &mut loader).unwrap();
        assert_eq!(cache.parent_match(Some(&commit)), ConversionMatch::Unknown);
        cache.record(commit.clone());
        assert_eq!(cache.parent_match(Some(&commit)), ConversionMatch::Matches);
        cache.save(&f.repo).unwrap();

        let path = cache_path(&f.repo);
        assert!(path.is_file());

        // Matching config hits cache.
        let mut loader = AttributesLoader::new(&f.repo, &cfg);
        let loaded = ConversionCache::load(&f.repo, &cfg, &mut loader).unwrap();
        assert_eq!(loaded.parent_match(Some(&commit)), ConversionMatch::Matches);

        // Changed filter config reports FiltersChanged.
        let mut changed_cfg = cfg.clone();
        changed_cfg
            .filters
            .insert(b"filter.x.smudge".to_vec(), b"cat".to_vec());
        let mut loader = AttributesLoader::new(&f.repo, &changed_cfg);
        let missed = ConversionCache::load(&f.repo, &changed_cfg, &mut loader).unwrap();
        assert_eq!(
            missed.parent_match(Some(&commit)),
            ConversionMatch::FiltersChanged
        );

        // Changed EOL config reports EnvChanged.
        let mut eol_cfg = cfg.clone();
        eol_cfg.eol = Eol::Crlf;
        let mut loader = AttributesLoader::new(&f.repo, &eol_cfg);
        let env_missed = ConversionCache::load(&f.repo, &eol_cfg, &mut loader).unwrap();
        assert_eq!(
            env_missed.parent_match(Some(&commit)),
            ConversionMatch::EnvChanged
        );

        // Corrupt bytes fail closed to Unknown without erroring.
        let good = fs::read(&path).unwrap();
        let mut flipped = good.clone();
        flipped[0] ^= 0xff;
        fs::write(&path, &flipped).unwrap();
        let mut loader = AttributesLoader::new(&f.repo, &cfg);
        let corrupt = ConversionCache::load(&f.repo, &cfg, &mut loader).unwrap();
        assert_eq!(
            corrupt.parent_match(Some(&commit)),
            ConversionMatch::Unknown
        );

        // Truncated file fails closed to Unknown without erroring.
        fs::write(&path, &good[..good.len() / 2]).unwrap();
        let mut loader = AttributesLoader::new(&f.repo, &cfg);
        let truncated = ConversionCache::load(&f.repo, &cfg, &mut loader).unwrap();
        assert_eq!(
            truncated.parent_match(Some(&commit)),
            ConversionMatch::Unknown
        );

        // Oversized file fails closed to Unknown without erroring.
        File::create(&path)
            .unwrap()
            .set_len(MAX_CONVERSION_CACHE_BYTES + 1)
            .unwrap();
        let mut loader = AttributesLoader::new(&f.repo, &cfg);
        let oversized = ConversionCache::load(&f.repo, &cfg, &mut loader).unwrap();
        assert_eq!(
            oversized.parent_match(Some(&commit)),
            ConversionMatch::Unknown
        );

        // Read-only lock mode never writes conversion-cache.
        fs::remove_file(&path).unwrap();
        let root = f.repo.root().to_path_buf();
        drop(f.repo);
        let ro_repo = Repo::open(&root, LockMode::Read).unwrap();
        let mut loader = AttributesLoader::new(&ro_repo, &cfg);
        let mut ro_cache = ConversionCache::load(&ro_repo, &cfg, &mut loader).unwrap();
        ro_cache.record(commit);
        ro_cache.save(&ro_repo).unwrap();
        assert!(!path.exists());
    }
}
