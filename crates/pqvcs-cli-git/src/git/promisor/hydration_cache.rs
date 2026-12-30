//! Local persistent cache mapping `(GitPromisorRef ObjectId, smudge_context_hash)`
//! to the materialized Ordinality `Blob` / `FileManifest` `ObjectId` in
//! `.ord/git/promisor-hydration`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::super::atomic_write::{atomic_write_with_retry, WriteDurability};
use super::super::attributes::{CrlfAttr, PathAttrs, Text};
use super::super::config::{AutoCrlf, Eol, GitConfig};
use super::super::MAX_PROMISOR_HYDRATION_CACHE_BYTES;

const CACHE_FILE_NAME: &str = "promisor-hydration";
const CACHE_FORMAT_VERSION: &str = "1";
const MAX_CACHE_ENTRIES: usize = 200_000;

/// 48-byte SHA-384 fingerprint of the smudge context used to materialize a
/// `GitPromisorRef` leaf into an Ordinality `Blob` or `FileManifest`.
pub(crate) type SmudgeContextHash = [u8; 48];

/// Computes the deterministic smudge-context fingerprint for `kind`, `path`,
/// `path_attrs`, `cfg`, and `hash_alg`.
///
/// Returns `None` when `path_attrs` selects a filter driver explicitly marked
/// non-deterministic in `cfg.non_deterministic_filters`, so callers avoid
/// caching or trusting a cached mapping for non-deterministic filters.
pub(crate) fn smudge_context_hash(
    kind: EntryKind,
    path: &[u8],
    path_attrs: Option<&PathAttrs>,
    cfg: &GitConfig,
    hash_alg: HashAlgorithm,
) -> Option<SmudgeContextHash> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(b"ord-promisor-smudge-ctx-v1\0");
    buf.extend_from_slice(hash_alg.name().as_bytes());
    buf.push(0);

    match kind {
        EntryKind::Symlink => {
            buf.extend_from_slice(b"symlink\0");
        }
        EntryKind::File | EntryKind::Executable => {
            buf.extend_from_slice(b"file\0");
            buf.push(match cfg.autocrlf {
                AutoCrlf::False => 0,
                AutoCrlf::True => 1,
                AutoCrlf::Input => 2,
            });
            buf.push(encode_eol(cfg.eol));

            if let Some(attrs) = path_attrs {
                buf.push(match attrs.text {
                    Text::Unspecified => 0,
                    Text::Set => 1,
                    Text::Unset => 2,
                    Text::Auto => 3,
                });
                buf.push(match attrs.eol {
                    None => 0,
                    Some(eol) => encode_eol(eol).saturating_add(1),
                });
                buf.push(match attrs.crlf {
                    None => 0,
                    Some(CrlfAttr::Set) => 1,
                    Some(CrlfAttr::Unset) => 2,
                    Some(CrlfAttr::Input) => 3,
                });
                buf.push(u8::from(attrs.ident));
                match &attrs.encoding {
                    None => buf.push(0),
                    Some(enc) => {
                        buf.push(1);
                        push_len_prefixed(&mut buf, enc);
                    }
                }
                match &attrs.filter {
                    None => buf.push(0),
                    Some(driver) => {
                        if cfg.non_deterministic_filters.contains(driver) {
                            return None;
                        }
                        buf.push(1);
                        push_len_prefixed(&mut buf, driver);
                        for suffix in [
                            b"smudge".as_slice(),
                            b"process".as_slice(),
                            b"clean".as_slice(),
                        ] {
                            let mut key = Vec::with_capacity(
                                b"filter."
                                    .len()
                                    .saturating_add(driver.len())
                                    .saturating_add(1)
                                    .saturating_add(suffix.len()),
                            );
                            key.extend_from_slice(b"filter.");
                            key.extend_from_slice(driver);
                            key.push(b'.');
                            key.extend_from_slice(suffix);
                            match cfg.filters.get(&key) {
                                None => buf.push(0),
                                Some(cmd) => {
                                    buf.push(1);
                                    push_len_prefixed(&mut buf, cmd);
                                }
                            }
                        }
                    }
                }
                if attrs.filter.is_some() || attrs.ident {
                    push_len_prefixed(&mut buf, path);
                }
            }
        }
        EntryKind::Directory | EntryKind::Conflict | EntryKind::Submodule => {
            return None;
        }
    }

    let digest = HashAlgorithm::Sha384.digest(&buf);
    let mut out = [0u8; 48];
    if digest.len() == 48 {
        out.copy_from_slice(&digest);
        Some(out)
    } else {
        None
    }
}

fn encode_eol(eol: Eol) -> u8 {
    match eol {
        Eol::Native => 0,
        Eol::Lf => 1,
        Eol::Crlf => 2,
    }
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
}

/// In-memory view of `.ord/git/promisor-hydration`.
#[derive(Debug, Default, Clone)]
pub(crate) struct HydrationCache {
    entries: BTreeMap<(String, SmudgeContextHash), ObjectId>,
}

impl HydrationCache {
    pub(crate) fn path(repo: &Repo) -> PathBuf {
        repo.dir().join("git").join(CACHE_FILE_NAME)
    }

    /// Loads `.ord/git/promisor-hydration` if present and well-formed.
    ///
    /// Missing, oversized, or corrupted cache files degrade safely to an empty
    /// cache so callers fall back to local Git inspection.
    pub(crate) fn load(repo: &Repo) -> Self {
        let path = Self::path(repo);
        let bytes = match read_bounded(&path, MAX_PROMISOR_HYDRATION_CACHE_BYTES) {
            Ok(BoundedFile::Bytes(bytes)) => bytes,
            Ok(BoundedFile::NotFound | BoundedFile::NotRegular | BoundedFile::TooLarge) => {
                return Self::default();
            }
            Err(_) => return Self::default(),
        };
        Self::parse(&bytes).unwrap_or_default()
    }

    pub(crate) fn get(
        &self,
        promisor_target: &ObjectId,
        context: &SmudgeContextHash,
    ) -> Option<&ObjectId> {
        self.entries.get(&(promisor_target.render(), *context))
    }

    /// Merges `updates` into the on-disk `.ord/git/promisor-hydration` cache
    /// and atomically writes it back.
    pub(crate) fn merge_and_save(
        repo: &Repo,
        updates: &[(ObjectId, SmudgeContextHash, ObjectId)],
    ) -> Result<(), CliError> {
        if updates.is_empty() {
            return Ok(());
        }
        let mut cache = Self::load(repo);
        let mut changed = false;
        for (promisor_id, ctx, hydrated_id) in updates {
            let key = (promisor_id.render(), *ctx);
            if cache.entries.get(&key) != Some(hydrated_id) {
                cache.entries.insert(key, hydrated_id.clone());
                changed = true;
            }
        }
        if !changed {
            return Ok(());
        }
        while cache.entries.len() > MAX_CACHE_ENTRIES {
            let Some(first_key) = cache.entries.keys().next().cloned() else {
                break;
            };
            cache.entries.remove(&first_key);
        }
        let rendered = cache.render();
        atomic_write_with_retry(
            &Self::path(repo),
            rendered.as_bytes(),
            WriteDurability::NONE,
        )
    }

    pub(crate) fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("format = ");
        out.push_str(CACHE_FORMAT_VERSION);
        out.push('\n');
        for ((promisor_id, ctx), hydrated_id) in &self.entries {
            out.push_str("entry = ");
            out.push_str(promisor_id);
            out.push(' ');
            out.push_str(&hex::encode(ctx));
            out.push(' ');
            out.push_str(&hydrated_id.render());
            out.push('\n');
        }
        out.push_str("end = 1\n");
        out
    }

    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?;
        let body = text.strip_suffix('\n')?;
        let mut saw_format = false;
        let mut saw_end = false;
        let mut entries = BTreeMap::new();

        for line in body.split('\n') {
            if saw_end {
                return None;
            }
            let (key, value) = line.split_once(" = ")?;
            match key {
                "format" => {
                    if saw_format || value != CACHE_FORMAT_VERSION {
                        return None;
                    }
                    saw_format = true;
                }
                "entry" => {
                    let mut parts = value.split(' ');
                    let promisor_str = parts.next()?;
                    let ctx_hex = parts.next()?;
                    let hydrated_str = parts.next()?;
                    if parts.next().is_some() {
                        return None;
                    }
                    let promisor_id = ObjectId::parse(promisor_str).ok()?;
                    let ctx_bytes = hex::decode(ctx_hex).ok()?;
                    if ctx_bytes.len() != 48 {
                        return None;
                    }
                    let mut ctx = [0u8; 48];
                    ctx.copy_from_slice(&ctx_bytes);
                    let hydrated_id = ObjectId::parse(hydrated_str).ok()?;
                    entries.insert((promisor_id.render(), ctx), hydrated_id);
                }
                "end" => {
                    if value != "1" {
                        return None;
                    }
                    saw_end = true;
                }
                _ => return None,
            }
        }
        if !saw_format || !saw_end {
            return None;
        }
        Some(Self { entries })
    }
}
