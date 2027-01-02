//! Scoped read-only `.ord/wc-state` loading for path-scoped scans.
//!
//! Decodes only records matching `path_scope` (plus any `Unmaterialized`
//! ancestor directory records) without allocating full-repository `WcRecords`,
//! while preserving exact handling of `Normal`, `Unmaterialized`, `Pending`,
//! `SymlinkAsFile`, and `ConflictWritten` records and active journal deltas.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use pqvcs_kernel::encoding::{Canonical, Decoder};
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::DecodeError;

use crate::error::CliError;
use crate::repo::Repo;
use crate::wc::portable::NameFolding;

use super::framing::decode_wc_state_bytes;
use super::journal::{decode_base_tree_stats, replay_journal_filtered};
use super::{
    check_path, decode_opt_id, decode_state, invalid, journal_path_for, path as state_path, Entry,
    WcRecord, WcRecords, WcState, MIN_RECORD_LEN,
};

#[derive(Default)]
struct ScopeNode {
    in_scope: bool,
    children: BTreeMap<Vec<u8>, ScopeNode>,
}

impl ScopeNode {
    fn from_scopes(path_scope: &[Vec<u8>], folding: NameFolding) -> Self {
        let mut root = Self::default();
        let fold = folding.any();
        for scope in path_scope {
            if scope.is_empty() {
                root.in_scope = true;
                root.children.clear();
                continue;
            }
            let mut node = &mut root;
            for comp in scope.split(|&b| b == b'/') {
                if node.in_scope {
                    break;
                }
                let key = if fold {
                    folding.key(comp)
                } else {
                    comp.to_vec()
                };
                node = node.children.entry(key).or_default();
            }
            node.in_scope = true;
            node.children.clear();
        }
        root
    }

    fn matches(&self, path: &[u8], code: u64, folding: NameFolding, key_buf: &mut Vec<u8>) -> bool {
        if self.in_scope {
            return true;
        }
        if path.is_empty() {
            return code == 2 && !self.children.is_empty();
        }
        let fold = folding.any();
        let mut node = self;
        for comp in path.split(|&b| b == b'/') {
            let key = if fold {
                folding.key_into(comp, key_buf);
                key_buf.as_slice()
            } else {
                comp
            };
            let Some(child) = node.children.get(key) else {
                return false;
            };
            if child.in_scope {
                return true;
            }
            node = child;
        }
        code == 2 && !node.children.is_empty()
    }
}

fn skip_opt_id(d: &mut Decoder<'_>) -> Result<(), DecodeError> {
    let name = d.bytes()?;
    if !name.is_empty() {
        let _ = d.bytes()?;
    }
    Ok(())
}

impl WcState {
    /// Reads `.ord/wc-state` (replaying any active `.ord/wc-state.journal`)
    /// retaining only records inside `path_scope` (respecting `folding`),
    /// returning `None` when the base file does not yet exist on disk.
    ///
    /// Intended for read-only scoped scans that never persist `WcState`.
    pub fn load_scoped_optional(
        repo: &Repo,
        path_scope: &[Vec<u8>],
        folding: NameFolding,
    ) -> Result<Option<Self>, CliError> {
        Self::load_scoped_from_optional(&state_path(repo), path_scope, folding)
    }

    /// [`load_scoped_optional`](Self::load_scoped_optional) from an explicit
    /// `.ord/wc-state` file path.
    pub fn load_scoped_from_optional(
        file: &Path,
        path_scope: &[Vec<u8>],
        folding: NameFolding,
    ) -> Result<Option<Self>, CliError> {
        if path_scope.is_empty() || path_scope.iter().any(Vec::is_empty) {
            return Self::load_from_optional(file);
        }
        #[cfg(any(test, debug_assertions))]
        super::note_load();
        let disk_bytes = match fs::read(file) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(CliError::io(file, e)),
        };
        let canonical = decode_wc_state_bytes(&disk_bytes).map_err(|e| e.into_cli_error(file))?;
        let scope_trie = ScopeNode::from_scopes(path_scope, folding);
        let mut key_buf = Vec::new();
        let mut state =
            decode_scoped(&canonical, &scope_trie, folding, &mut key_buf).map_err(|e| {
                CliError::corrupt_local_metadata(file, format!("corrupt wc-state: {e}"))
            })?;
        let jpath = journal_path_for(file);
        match fs::read(&jpath) {
            Ok(jbytes) => {
                let base_len = disk_bytes.len() as u64;
                let base_written_ms = state.written_ms;
                let base_crc32c = pqvcs_kernel::crc32c(&disk_bytes);
                replay_journal_filtered(
                    &mut state,
                    base_len,
                    base_written_ms,
                    base_crc32c,
                    &jbytes,
                    |path, code| scope_trie.matches(path, code, folding, &mut key_buf),
                )
                .map_err(|e| {
                    CliError::corrupt_local_metadata(
                        jpath,
                        format!("corrupt wc-state journal: {e}"),
                    )
                })?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(CliError::io(jpath, e)),
        }
        Ok(Some(state))
    }
}

fn decode_scoped(
    bytes: &[u8],
    scope_trie: &ScopeNode,
    folding: NameFolding,
    key_buf: &mut Vec<u8>,
) -> Result<WcState, DecodeError> {
    let mut d = Decoder::new(bytes, WcState::TAG)?;
    let written_ms = d.u64()?;
    let count = d.list_len(MIN_RECORD_LEN)?;
    let mut records = WcRecords::new();
    let mut kept_indices: Vec<usize> = Vec::new();
    let mut prev_path: Option<&[u8]> = None;
    let mut order_ok = true;

    for idx in 0..count {
        let path = d.bytes()?;
        if let Some(prev) = prev_path
            && prev >= path
        {
            order_ok = false;
        }
        prev_path = Some(path);
        let code = d.u64()?;
        if scope_trie.matches(path, code, folding, key_buf) {
            check_path(path)?;
            let kind = d.u64()?;
            let target = decode_opt_id(&mut d)?;
            let disk = decode_opt_id(&mut d)?;
            let size = d.u64()?;
            let mtime_ns = d.u64()?;
            let reason = d.bytes()?.to_vec();
            let entry = match (EntryKind::from_code(kind), target) {
                (Some(kind), Some(target)) => Some(Entry { kind, target }),
                (None, None) if kind == 0 => None,
                _ => return Err(invalid("wc-state entry")),
            };
            let state = decode_state(code, entry, disk, reason)?;
            if !records.push_decoded(
                path,
                WcRecord {
                    state,
                    size,
                    mtime_ns,
                    fingerprint: None,
                },
            ) {
                order_ok = false;
            }
            kept_indices.push(idx);
        } else {
            let _kind = d.u64()?;
            skip_opt_id(&mut d)?;
            skip_opt_id(&mut d)?;
            let _size = d.u64()?;
            let _mtime_ns = d.u64()?;
            let _reason = d.bytes()?;
        }
    }

    let mut base_tree = None;
    let mut summary_flags = 0u64;
    let mut base_tree_stats = None;
    if !d.is_empty() {
        let fp_count = d.list_len(Decoder::MIN_U64_LEN)?;
        if fp_count != count {
            return Err(invalid("wc-state fingerprints"));
        }
        let mut any_some = false;
        let mut kept_pos = 0usize;
        let mut values = records.values_mut();
        for idx in 0..fp_count {
            let is_kept = kept_indices.get(kept_pos).copied() == Some(idx);
            let fp = match d.u64()? {
                0 => None,
                1 => {
                    let dev = d.u64()?;
                    let ino = d.u64()?;
                    let ctime_ns = d.u64()?;
                    let mode = u32::try_from(d.u64()?)
                        .map_err(|_| invalid("wc-state fingerprint mode"))?;
                    any_some = true;
                    is_kept.then_some(super::WcFingerprint::Unix {
                        dev,
                        ino,
                        ctime_ns,
                        mode,
                    })
                }
                2 => {
                    let volume_serial = u32::try_from(d.u64()?)
                        .map_err(|_| invalid("wc-state fingerprint volume_serial"))?;
                    let file_index = d.u64()?;
                    let creation_time_ns = d.u64()?;
                    let file_attributes = u32::try_from(d.u64()?)
                        .map_err(|_| invalid("wc-state fingerprint file_attributes"))?;
                    any_some = true;
                    is_kept.then_some(super::WcFingerprint::Windows {
                        volume_serial,
                        file_index,
                        creation_time_ns,
                        file_attributes,
                    })
                }
                _ => return Err(invalid("wc-state fingerprint")),
            };
            if is_kept {
                if let Some(rec) = values.next() {
                    rec.fingerprint = fp;
                }
                kept_pos = kept_pos.saturating_add(1);
            }
        }
        if !d.is_empty() {
            let Some(tree_id) = decode_opt_id(&mut d)? else {
                return Err(invalid("wc-state base_tree"));
            };
            let flags = d.u64()?;
            if flags & !WcState::KNOWN_SUMMARY_FLAGS != 0 {
                return Err(invalid("wc-state summary_flags"));
            }
            base_tree = Some(tree_id);
            summary_flags = flags;
            if !d.is_empty() {
                base_tree_stats = Some(decode_base_tree_stats(&mut d)?);
            }
        } else if !any_some {
            return Err(invalid("wc-state fingerprints"));
        }
    }
    d.finish()?;
    if !order_ok {
        return Err(invalid("wc-state path order"));
    }
    let mut out = WcState::from_parts(written_ms, records);
    out.set_base_tree_with_stats(base_tree, summary_flags, base_tree_stats);
    Ok(out)
}

#[cfg(test)]
#[path = "scoped_tests.rs"]
mod tests;
