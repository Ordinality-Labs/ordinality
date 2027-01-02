//! Independent in-process Git index (DIRC v2/v3) and loose object/ref oracles
//! with clean real-`git` fallbacks for `prop_git_index`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use pqvcs_cli::git::index::dirc::{self, DircEntry, StatFields};
use pqvcs_cli::git::objects::pack::PackStore;
use pqvcs_cli::git::objects::zlib::read_loose_zlib;
use pqvcs_cli::git::objects::{parse_tree, LooseWriter};
use pqvcs_cli_test_support::git::git_ok;
use pqvcs_cli_test_support::OrdHarness;
use pqvcs_kernel::git::{
    git_index_checksum, parse_commit_body, GitId, GitObjectType, ObjectFormat,
};

pub(super) type TreeEntries = BTreeMap<String, (u32, [u8; 20])>;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct IndexState {
    pub(super) entries: TreeEntries,
    pub(super) skip_worktree: BTreeSet<String>,
}

const CE_EXTENDED: u16 = 0x4000;
const CE_STAGE_MASK: u16 = 0x3000;
const CE_NAMEMASK: u16 = 0x0fff;
const CE_INTENT_TO_ADD: u16 = 0x2000;
const CE_SKIP_WORKTREE: u16 = 0x4000;
const GIT_MODE_DIR: u32 = 0o040000;

pub(super) fn staged_diff_git(ord: &OrdHarness) -> Vec<u8> {
    git_ok(ord, &["diff", "--cached", "--raw", "-z", "--no-ext-diff"])
}

/// Reads the saved bits before sparse mode can hide them for files that
/// exist on disk (e.g. a Pending path) via real `git`.
pub(super) fn skip_paths_git(ord: &OrdHarness) -> BTreeSet<String> {
    let listing = git_ok(
        ord,
        &["-c", "core.sparseCheckout=false", "ls-files", "-t", "-z"],
    );
    listing
        .split(|&byte| byte == 0)
        .filter_map(|record| record.strip_prefix(b"S "))
        .map(|path| std::str::from_utf8(path).unwrap().to_owned())
        .collect()
}

pub(super) fn head_and_tree_git(ord: &OrdHarness) -> (String, String) {
    let out = git_ok(ord, &["rev-parse", "HEAD", "HEAD^{tree}"]);
    let text = std::str::from_utf8(&out).unwrap();
    let mut lines = text.lines();
    let head = lines.next().expect("HEAD oid").to_owned();
    let tree = lines.next().expect("HEAD^{tree} oid").to_owned();
    assert!(
        lines.next().is_none(),
        "unexpected rev-parse output: {text:?}"
    );
    assert_eq!(head.len(), 40, "unexpected HEAD oid: {head:?}");
    assert_eq!(tree.len(), 40, "unexpected HEAD^{{tree}} oid: {tree:?}");
    (head, tree)
}

fn decode_sha1_hex(hex_oid: &str) -> Option<[u8; 20]> {
    if hex_oid.len() != 40 {
        return None;
    }
    let decoded = hex::decode(hex_oid).ok()?;
    decoded.try_into().ok()
}

/// Independent test-only DIRC v2/v3 parser.
///
/// Returns `Ok(None)` when the index uses a format or mandatory extension not
/// handled in-process (e.g. DIRC v4, split-index `link`, sparse-directory
/// `sdir`) so callers can fall back to `git` cleanly. Returns `Err` on corrupt
/// index data, nonzero stage entries, or intent-to-add flags.
fn parse_dirc_v2_v3(bytes: &[u8]) -> Result<Option<IndexState>, String> {
    if bytes.len() < 12 + 20 {
        return Err(format!("index too short: {} bytes", bytes.len()));
    }
    let magic = &bytes[0..4];
    if magic != b"DIRC" {
        return Ok(None);
    }
    let version = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
    if !matches!(version, 2 | 3) {
        return Ok(None);
    }
    let body_len = bytes.len() - 20;
    let body = &bytes[..body_len];
    let trailing_checksum = &bytes[body_len..];
    let computed_checksum = git_index_checksum(ObjectFormat::Sha1, body);
    if computed_checksum.as_slice() != trailing_checksum {
        return Err("index trailing SHA-1 checksum mismatch".to_owned());
    }

    let entry_count = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let mut cursor = 12usize;
    let mut entries = TreeEntries::new();
    let mut skip_worktree = BTreeSet::new();

    for index in 0..entry_count {
        let entry_start = cursor;
        if entry_start + 62 > body_len {
            return Err(format!("truncated index entry {index}"));
        }
        let mode = u32::from_be_bytes(body[entry_start + 24..entry_start + 28].try_into().unwrap());
        if mode == GIT_MODE_DIR {
            return Ok(None);
        }
        let oid: [u8; 20] = body[entry_start + 40..entry_start + 60].try_into().unwrap();
        let flags =
            u16::from_be_bytes(body[entry_start + 60..entry_start + 62].try_into().unwrap());
        let stage = (flags & CE_STAGE_MASK) >> 12;
        if stage != 0 {
            return Err(format!("nonzero stage {stage} on index entry {index}"));
        }
        let extended = (flags & CE_EXTENDED) != 0;
        let (entry_header_len, ext_flags) = if extended {
            if version < 3 {
                return Err(format!(
                    "DIRC v{version} index entry {index} has extended flag set"
                ));
            }
            if entry_start + 64 > body_len {
                return Err(format!("truncated extended flags on index entry {index}"));
            }
            let ext =
                u16::from_be_bytes(body[entry_start + 62..entry_start + 64].try_into().unwrap());
            (64usize, ext)
        } else {
            (62usize, 0u16)
        };
        if (ext_flags & CE_INTENT_TO_ADD) != 0 {
            return Err(format!("intent-to-add flag set on index entry {index}"));
        }

        let name_start = entry_start + entry_header_len;
        let name_len_hint = (flags & CE_NAMEMASK) as usize;
        let name_len = if name_len_hint < CE_NAMEMASK as usize {
            if name_start + name_len_hint > body_len {
                return Err(format!("truncated path on index entry {index}"));
            }
            name_len_hint
        } else {
            body[name_start..]
                .iter()
                .position(|&byte| byte == 0)
                .ok_or_else(|| format!("unterminated long path on index entry {index}"))?
        };
        let name_bytes = &body[name_start..name_start + name_len];
        if name_bytes.contains(&0) {
            return Err(format!("interior NUL in path on index entry {index}"));
        }
        let unpadded = entry_header_len + name_len;
        let padded_len = (unpadded + 8) & !7;
        let entry_end = entry_start + padded_len;
        if entry_end > body_len {
            return Err(format!("truncated padding on index entry {index}"));
        }
        if !body[entry_start + unpadded..entry_end]
            .iter()
            .all(|&byte| byte == 0)
        {
            return Err(format!("nonzero NUL padding on index entry {index}"));
        }
        let path = std::str::from_utf8(name_bytes)
            .map_err(|err| format!("non-UTF-8 path on index entry {index}: {err}"))?
            .to_owned();
        if (ext_flags & CE_SKIP_WORKTREE) != 0 {
            skip_worktree.insert(path.clone());
        }
        if entries.insert(path.clone(), (mode, oid)).is_some() {
            return Err(format!("duplicate index entry path: {path}"));
        }
        cursor = entry_end;
    }

    while cursor < body_len {
        if cursor + 8 > body_len {
            return Err("truncated index extension header".to_owned());
        }
        let sig = &body[cursor..cursor + 4];
        let ext_len = u32::from_be_bytes(body[cursor + 4..cursor + 8].try_into().unwrap()) as usize;
        let ext_end = cursor
            .checked_add(8)
            .and_then(|pos| pos.checked_add(ext_len))
            .ok_or_else(|| "overflow in index extension length".to_owned())?;
        if ext_end > body_len {
            return Err("truncated index extension payload".to_owned());
        }
        // Mandatory extensions (e.g. `link` split-index, `sdir` sparse-directory)
        // start with a lowercase ASCII letter; fall back to `git` for them.
        if sig[0].is_ascii_lowercase() {
            return Ok(None);
        }
        cursor = ext_end;
    }

    Ok(Some(IndexState {
        entries,
        skip_worktree,
    }))
}

pub(super) fn read_index_in_process(ord: &OrdHarness) -> Result<Option<IndexState>, String> {
    let bytes = match fs::read(ord.work().join(".git/index")) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(None),
    };
    parse_dirc_v2_v3(&bytes)
}

fn read_index_git(ord: &OrdHarness) -> IndexState {
    let listing = git_ok(
        ord,
        &[
            "-c",
            "core.sparseCheckout=false",
            "ls-files",
            "--stage",
            "-t",
            "-z",
        ],
    );
    let mut entries = TreeEntries::new();
    let mut skip_worktree = BTreeSet::new();
    for record in listing.split(|&byte| byte == 0) {
        if record.is_empty() {
            continue;
        }
        let text = std::str::from_utf8(record).unwrap();
        let (meta, path) = text.split_once('\t').expect("ls-files --stage -t record");
        let mut parts = meta.split_whitespace();
        let tag = parts.next().expect("ls-files tag");
        let mode_str = parts.next().expect("ls-files mode");
        let oid_hex = parts.next().expect("ls-files oid");
        let stage_str = parts.next().expect("ls-files stage");
        assert!(parts.next().is_none(), "unexpected ls-files meta: {meta:?}");
        assert_eq!(stage_str, "0", "nonzero stage in index for {path}");
        let mode = u32::from_str_radix(mode_str, 8).expect("octal mode");
        let oid = decode_sha1_hex(oid_hex).expect("40-hex oid");
        if tag == "S" {
            skip_worktree.insert(path.to_owned());
        }
        assert!(
            entries.insert(path.to_owned(), (mode, oid)).is_none(),
            "duplicate index entry for {path}"
        );
    }
    IndexState {
        entries,
        skip_worktree,
    }
}

pub(super) fn read_index_state(ord: &OrdHarness) -> Result<IndexState, String> {
    match read_index_in_process(ord)? {
        Some(state) => Ok(state),
        None => Ok(read_index_git(ord)),
    }
}

fn resolve_ref_in_process(git_dir: &Path, mut target: String) -> Option<String> {
    for _ in 0..8 {
        if let Some(ref_name) = target.strip_prefix("ref:") {
            let ref_name = ref_name.trim();
            let loose_path = git_dir.join(ref_name);
            if let Ok(contents) = fs::read_to_string(&loose_path) {
                target = contents.trim().to_owned();
                continue;
            }
            let packed = fs::read_to_string(git_dir.join("packed-refs")).ok()?;
            for line in packed.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
                    continue;
                }
                if let Some((oid, name)) = line.split_once(' ')
                    && name == ref_name
                    && decode_sha1_hex(oid).is_some()
                {
                    return Some(oid.to_owned());
                }
            }
            return None;
        }
        return decode_sha1_hex(&target).map(|_| target);
    }
    None
}

fn read_loose_or_packed_object(
    git_dir: &Path,
    packs: &mut Option<PackStore>,
    oid_hex: &str,
) -> Option<(GitObjectType, Vec<u8>)> {
    if oid_hex.len() != 40 {
        return None;
    }
    let path = git_dir
        .join("objects")
        .join(&oid_hex[..2])
        .join(&oid_hex[2..]);
    if let Ok(obj) = read_loose_zlib(&path) {
        return Some(obj);
    }
    let raw = decode_sha1_hex(oid_hex)?;
    let id = GitId::new(ObjectFormat::Sha1, &raw).ok()?;
    packs.as_mut()?.read_object(&id)
}

fn read_tree_recursive(
    git_dir: &Path,
    packs: &mut Option<PackStore>,
    tree_oid_hex: &str,
    prefix: &str,
    out: &mut TreeEntries,
) -> Option<()> {
    let (ty, body) = read_loose_or_packed_object(git_dir, packs, tree_oid_hex)?;
    if ty != GitObjectType::Tree {
        return None;
    }
    let parsed = parse_tree(ObjectFormat::Sha1, &body).ok()?;
    for entry in parsed {
        let name = std::str::from_utf8(&entry.name).ok()?;
        let path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let mode = u32::try_from(entry.mode).ok()?;
        if mode == GIT_MODE_DIR {
            let sub_hex = hex::encode(entry.id.bytes());
            read_tree_recursive(git_dir, packs, &sub_hex, &path, out)?;
        } else {
            let oid: [u8; 20] = entry.id.bytes().try_into().ok()?;
            if out.insert(path, (mode, oid)).is_some() {
                return None;
            }
        }
    }
    Some(())
}

pub(super) fn read_head_and_tree_in_process(
    ord: &OrdHarness,
) -> Option<(String, String, TreeEntries)> {
    let git_dir = ord.work().join(".git");
    let head_raw = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let head_oid = resolve_ref_in_process(&git_dir, head_raw.trim().to_owned())?;
    let mut packs = PackStore::open(&git_dir.join("objects"), ObjectFormat::Sha1);
    let (ty, commit_body) = read_loose_or_packed_object(&git_dir, &mut packs, &head_oid)?;
    if ty != GitObjectType::Commit {
        return None;
    }
    let commit = parse_commit_body(ObjectFormat::Sha1, &commit_body).ok()?;
    let tree_oid = hex::encode(commit.tree.bytes());
    let mut entries = TreeEntries::new();
    read_tree_recursive(&git_dir, &mut packs, &tree_oid, "", &mut entries)?;
    Some((head_oid, tree_oid, entries))
}

fn read_head_and_tree_git(ord: &OrdHarness) -> (String, String, TreeEntries) {
    let (head, tree) = head_and_tree_git(ord);
    let listing = git_ok(ord, &["ls-tree", "-r", "-z", &tree]);
    let mut entries = TreeEntries::new();
    for record in listing.split(|&byte| byte == 0) {
        if record.is_empty() {
            continue;
        }
        let text = std::str::from_utf8(record).unwrap();
        let (meta, path) = text.split_once('\t').expect("ls-tree record");
        let mut parts = meta.split_whitespace();
        let mode_str = parts.next().expect("ls-tree mode");
        let _ty = parts.next().expect("ls-tree type");
        let oid_hex = parts.next().expect("ls-tree oid");
        assert!(parts.next().is_none(), "unexpected ls-tree meta: {meta:?}");
        let mode = u32::from_str_radix(mode_str, 8).expect("octal mode");
        let oid = decode_sha1_hex(oid_hex).expect("40-hex oid");
        assert!(
            entries.insert(path.to_owned(), (mode, oid)).is_none(),
            "duplicate tree entry for {path}"
        );
    }
    (head, tree, entries)
}

pub(super) fn head_and_tree_entries(ord: &OrdHarness) -> (String, String, TreeEntries) {
    read_head_and_tree_in_process(ord).unwrap_or_else(|| read_head_and_tree_git(ord))
}

fn stat_fields_for_metadata(meta: &fs::Metadata) -> StatFields {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        StatFields {
            ctime_sec: u32::try_from(meta.ctime()).unwrap_or(0),
            ctime_nsec: u32::try_from(meta.ctime_nsec()).unwrap_or(0),
            mtime_sec: u32::try_from(meta.mtime()).unwrap_or(0),
            mtime_nsec: u32::try_from(meta.mtime_nsec()).unwrap_or(0),
            dev: meta.dev() as u32,
            ino: meta.ino() as u32,
            uid: meta.uid(),
            gid: meta.gid(),
            file_size: meta.size() as u32,
        }
    }
    #[cfg(not(unix))]
    {
        meta.modified()
            .ok()
            .and_then(|mtime| dirc::stat_fields_from_mtime(mtime, meta.len()))
            .unwrap_or_default()
    }
}

/// Stages regular-file upserts and path removals into `.git/objects` and
/// `.git/index` in process while preserving all existing `skip_worktree` flags.
pub(super) fn stage_index_edits_in_process(
    ord: &OrdHarness,
    upserts: &[(&str, &[u8])],
    removals: &[&str],
) {
    let mut state = read_index_state(ord).expect("read existing index before staging");
    let work = ord.work();
    let git_dir = work.join(".git");
    let writer = LooseWriter::new(git_dir.join("objects"), ObjectFormat::Sha1);

    for &(path, bytes) in upserts {
        let id = writer
            .write(GitObjectType::Blob, bytes)
            .expect("write staged loose blob");
        let oid: [u8; 20] = id.bytes().try_into().expect("sha1 blob oid");
        state.entries.insert(path.to_owned(), (0o100644, oid));
        state.skip_worktree.remove(path);
    }
    writer.flush().expect("flush staged loose blobs");

    for &path in removals {
        state.entries.remove(path);
        state.skip_worktree.remove(path);
    }

    let mut dirc_entries = Vec::with_capacity(state.entries.len());
    for (path, (mode, oid)) in state.entries {
        let skip_worktree = state.skip_worktree.contains(&path);
        let stat = if skip_worktree {
            StatFields::default()
        } else {
            fs::symlink_metadata(work.join(&path))
                .ok()
                .map(|meta| stat_fields_for_metadata(&meta))
                .unwrap_or_default()
        };
        dirc_entries.push(DircEntry {
            stat,
            mode,
            oid: oid.to_vec(),
            skip_worktree,
            path: path.into_bytes(),
        });
    }

    let index_bytes =
        dirc::serialize_dirc(ObjectFormat::Sha1, &dirc_entries).expect("serialize staged index");
    fs::write(git_dir.join("index"), index_bytes).expect("write staged .git/index");
}
