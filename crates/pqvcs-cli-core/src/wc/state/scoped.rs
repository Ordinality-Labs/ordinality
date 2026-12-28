//! Scoped read-only `.ord/wc-state` loading for path-scoped scans.
//!
//! Decodes only records matching `path_scope` (plus any `Unmaterialized`
//! ancestor directory records) without allocating full-repository `WcRecords`,
//! while preserving exact handling of `Normal`, `Unmaterialized`, `Pending`,
//! `SymlinkAsFile`, and `ConflictWritten` records and active journal deltas.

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

fn path_under(path: &[u8], prefix: &[u8]) -> bool {
    prefix.is_empty()
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.first() == Some(&b'/'))
}

fn folded_path_key(folding: NameFolding, path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len());
    for (i, comp) in path.split(|&b| b == b'/').enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(&folding.key(comp));
    }
    out
}

fn matches_scoped_record(
    path: &[u8],
    code: u64,
    path_scope: &[Vec<u8>],
    scope_folded: &[Vec<u8>],
    folding: NameFolding,
) -> bool {
    if folding.any() {
        let folded = folded_path_key(folding, path);
        scope_folded
            .iter()
            .any(|scope| path_under(&folded, scope) || (code == 2 && path_under(scope, &folded)))
    } else {
        path_scope
            .iter()
            .any(|scope| path_under(path, scope) || (code == 2 && path_under(scope, path)))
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
        let scope_folded: Vec<Vec<u8>> = if folding.any() {
            path_scope
                .iter()
                .map(|p| folded_path_key(folding, p))
                .collect()
        } else {
            Vec::new()
        };
        let mut state =
            decode_scoped(&canonical, path_scope, &scope_folded, folding).map_err(|e| {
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
                    |path, code| {
                        matches_scoped_record(path, code, path_scope, &scope_folded, folding)
                    },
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
    path_scope: &[Vec<u8>],
    scope_folded: &[Vec<u8>],
    folding: NameFolding,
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
        if matches_scoped_record(path, code, path_scope, scope_folded, folding) {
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
