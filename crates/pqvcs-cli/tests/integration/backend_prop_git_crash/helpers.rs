//! In-process Git loose-object and DIRC index helpers for `backend_prop_git_crash`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use pqvcs_cli::git::config::{parse_cache, render_cache, Cache, FileKey, GitConfig};
use pqvcs_cli::git::index::dirc::{
    compute_staged_tree, parse_dirc, serialize_dirc, DircEntry, DircEntryRef, StatFields,
};
use pqvcs_cli::git::objects::zlib::write_stored_zlib_unbuffered;
use pqvcs_cli::git::objects::{commit_body, tree_body, GitTreeEntry, NewCommit};
use pqvcs_cli::keys::Signer;
use pqvcs_cli_test_support::git::{git_ok, RepoTemplate};
use pqvcs_cli_test_support::{self as common, OrdHarness};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{default_composite_algorithm, Profile};
use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::history::ChangeId;
use pqvcs_keystore::{device_entry_name, KeyStore};

const FORMAT: ObjectFormat = ObjectFormat::Sha1;

pub(super) type RepositoryPayloads = BTreeSet<(Vec<u8>, Vec<u8>)>;

pub(super) struct StagedInput {
    pub(super) path: Vec<u8>,
    pub(super) bytes: Vec<u8>,
    pub(super) blob: String,
}

fn read_optional_bytes(path: &Path) -> Option<Vec<u8>> {
    match fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => panic!("failed to read {}: {err}", path.display()),
    }
}

pub(super) fn write_loose_object_unsynced(
    objects_dir: &Path,
    format: ObjectFormat,
    ty: GitObjectType,
    body: &[u8],
) -> io::Result<GitId> {
    let id = git_object_id(format, ty, body);
    let hex_id = hex::encode(id.bytes());
    let (shard, name) = hex_id.split_at(2);
    let shard_dir = objects_dir.join(shard);
    let target = shard_dir.join(name);
    if target.metadata().is_ok_and(|meta| meta.len() > 0) {
        return Ok(id);
    }
    fs::create_dir_all(&shard_dir)?;
    let header = format!("{} {}\0", ty.as_str(), body.len());
    let mut encoded = Vec::new();
    write_stored_zlib_unbuffered(&mut encoded, header.as_bytes(), body)?;
    fs::write(&target, &encoded)?;
    Ok(id)
}

pub(super) fn stage_rescue_input(ord: &OrdHarness, seed: u64) -> StagedInput {
    // A staged tree that is neither HEAD nor the ord working copy. It must
    // survive as a rescue if export resets the index, or remain staged when
    // Git interference makes recovery leave the index alone.
    let path = b"staged-rescue.txt".to_vec();
    let bytes = format!("staged bytes for seed {seed:#x}\n").into_bytes();
    let path_text = std::str::from_utf8(&path).unwrap();
    fs::write(ord.work().join(path_text), &bytes).unwrap();

    let blob_id = write_loose_object_unsynced(
        &ord.work().join(".git/objects"),
        FORMAT,
        GitObjectType::Blob,
        &bytes,
    )
    .unwrap();

    let index_path = ord.work().join(".git/index");
    let updated = match read_optional_bytes(&index_path) {
        None => Some(Vec::new()),
        Some(existing) => parse_dirc(FORMAT, &existing).and_then(|parsed| {
            compute_staged_tree(&parsed)?;
            Some(
                parsed
                    .entries
                    .into_iter()
                    .filter(|entry| entry.path.as_ref() != path.as_slice())
                    .map(|entry| DircEntry {
                        stat: entry.stat,
                        mode: entry.mode,
                        oid: entry.oid.to_vec(),
                        skip_worktree: false,
                        path: entry.path.into_owned(),
                    })
                    .collect::<Vec<_>>(),
            )
        }),
    };
    if let Some(mut entries) = updated {
        entries.push(DircEntry {
            stat: StatFields {
                file_size: u32::try_from(bytes.len()).unwrap(),
                ..StatFields::default()
            },
            mode: 0o100644,
            oid: blob_id.bytes().to_vec(),
            skip_worktree: false,
            path: path.clone(),
        });
        if let Some(index_bytes) = serialize_dirc(FORMAT, &entries) {
            fs::write(&index_path, index_bytes).unwrap();
        } else {
            git_ok(ord, &["add", "--", path_text]);
        }
    } else {
        git_ok(ord, &["add", "--", path_text]);
    }
    let blob = hex::encode(blob_id.bytes());
    StagedInput { path, bytes, blob }
}

#[derive(Default)]
struct IndexTreeNode {
    files: Vec<GitTreeEntry>,
    dirs: BTreeMap<Vec<u8>, IndexTreeNode>,
}

fn write_tree_node(node: IndexTreeNode, objects_dir: &Path) -> Option<GitId> {
    let mut entries = node.files;
    for (name, child) in node.dirs {
        let id = write_tree_node(child, objects_dir)?;
        entries.push(GitTreeEntry {
            mode: 0o040000,
            name,
            id,
        });
    }
    let body = tree_body(&entries).ok()?;
    write_loose_object_unsynced(objects_dir, FORMAT, GitObjectType::Tree, &body).ok()
}

fn write_index_tree(entries: &[DircEntryRef<'_>], objects_dir: &Path) -> Option<GitId> {
    if entries.is_empty() {
        return write_loose_object_unsynced(objects_dir, FORMAT, GitObjectType::Tree, &[]).ok();
    }
    let mut root = IndexTreeNode::default();
    for entry in entries {
        let id = GitId::new(FORMAT, entry.oid).ok()?;
        let mut parts: Vec<&[u8]> = Vec::new();
        for part in entry.path.split(|&b| b == b'/') {
            if part.is_empty() || part == b"." || part == b".." {
                return None;
            }
            parts.push(part);
        }
        let (leaf, dirs) = parts.split_last()?;
        let mut node = &mut root;
        for dir in dirs {
            node = node.dirs.entry((*dir).to_vec()).or_default();
        }
        node.files.push(GitTreeEntry {
            mode: u64::from(entry.mode),
            name: (*leaf).to_vec(),
            id,
        });
    }
    write_tree_node(root, objects_dir)
}

pub(super) fn commit_interference_in_process(ord: &OrdHarness, seed: u64) -> Option<()> {
    let git_dir = ord.work().join(".git");
    if git_dir.join("packed-refs").exists() {
        return None;
    }
    let head = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let head = head.trim();
    let (target_path, parents) = if let Some(ref_name) = head.strip_prefix("ref: ") {
        if !ref_name.starts_with("refs/") {
            return None;
        }
        let ref_path = git_dir.join(ref_name);
        let parents = match read_optional_bytes(&ref_path) {
            None => Vec::new(),
            Some(raw) => {
                let oid_hex = std::str::from_utf8(&raw).ok()?.trim();
                let oid = GitId::new(FORMAT, &hex::decode(oid_hex).ok()?).ok()?;
                vec![oid]
            }
        };
        (ref_path, parents)
    } else {
        let oid = GitId::new(FORMAT, &hex::decode(head).ok()?).ok()?;
        (git_dir.join("HEAD"), vec![oid])
    };

    let index_bytes = read_optional_bytes(&git_dir.join("index"));
    let parsed = match index_bytes.as_deref() {
        None => None,
        Some(bytes) => {
            let parsed = parse_dirc(FORMAT, bytes)?;
            compute_staged_tree(&parsed)?;
            Some(parsed)
        }
    };

    let objects_dir = git_dir.join("objects");
    let tree = match parsed.as_ref() {
        None => write_loose_object_unsynced(&objects_dir, FORMAT, GitObjectType::Tree, &[]).ok()?,
        Some(parsed) => write_index_tree(&parsed.entries, &objects_dir)?,
    };
    let commit_bytes = commit_body(&NewCommit {
        tree,
        parents,
        name: b"Ord Crash Author".to_vec(),
        email: b"author@ord.invalid".to_vec(),
        time_ms: SystemClock.now(),
        change_id: ChangeId::random().ok()?,
        message: format!("interference {seed:#x}\n").into_bytes(),
        ord_signer: None,
        ord_agent_run: None,
    })
    .ok()?;
    let commit_id =
        write_loose_object_unsynced(&objects_dir, FORMAT, GitObjectType::Commit, &commit_bytes)
            .ok()?;
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent).ok()?;
    }
    fs::write(target_path, format!("{}\n", hex::encode(commit_id.bytes()))).ok()?;
    Some(())
}

pub(super) fn assert_staged_input_preserved(
    ord: &OrdHarness,
    seed: u64,
    staged: &StagedInput,
    after_repo_payloads: &RepositoryPayloads,
) {
    if after_repo_payloads.contains(&(staged.path.clone(), staged.bytes.clone())) {
        return;
    }
    let index_bytes = read_optional_bytes(&ord.work().join(".git/index"));
    if let Some(bytes) = index_bytes.as_deref()
        && let Some(parsed) = parse_dirc(FORMAT, bytes)
    {
        let mut matches = parsed
            .entries
            .iter()
            .filter(|entry| entry.path.as_ref() == staged.path.as_slice());
        let still_staged = compute_staged_tree(&parsed).is_some()
            && matches!(
                (matches.next(), matches.next()),
                (Some(entry), None)
                    if entry.mode == 0o100644 && hex::encode(entry.oid) == staged.blob
            );
        assert!(
            still_staged,
            "seed {seed:#x}: staged bytes were neither rescued nor left in Git's index"
        );
        return;
    }
    if index_bytes.is_none() {
        panic!(
            "seed {seed:#x}: staged bytes were neither rescued nor left in Git's index (missing .git/index)"
        );
    }
    let path_text = std::str::from_utf8(&staged.path).unwrap();
    let index_entry =
        String::from_utf8(git_ok(ord, &["ls-files", "--stage", "--", path_text])).unwrap();
    let still_staged = index_entry
        == format!(
            "100644 {} 0\t{}\n",
            staged.blob,
            String::from_utf8_lossy(&staged.path)
        );
    assert!(
        still_staged,
        "seed {seed:#x}: staged bytes were neither rescued nor left in Git's index; index entry {index_entry:?}"
    );
}

pub(super) fn encode_git_config(config: &GitConfig) -> Vec<u8> {
    let cache = Cache {
        version: (0, 0, 0),
        binary: FileKey {
            path: PathBuf::from("git"),
            size: 0,
            mtime_ns: 0,
        },
        git_dir: PathBuf::from(".git"),
        head_state: None,
        files: Vec::new(),
        candidates: Vec::new(),
        home: None,
        xdg_config_home: None,
        git_config_nosystem: None,
        userprofile: None,
        ord_git: None,
        path: None,
        pathext: None,
        msystem: None,
        config: config.clone(),
    };
    render_cache(&cache).into_bytes()
}

pub(super) fn decode_git_config(bytes: &[u8]) -> GitConfig {
    parse_cache(bytes)
        .expect("cached crash template GitConfig metadata should parse")
        .config
}

pub(super) struct CrashTemplate {
    pub(super) template: RepoTemplate,
    pub(super) signer: Signer,
    pub(super) git_config: GitConfig,
}

pub(super) fn build_cached_crash_template(
    init: impl FnOnce(&OrdHarness, &Signer) -> GitConfig,
) -> CrashTemplate {
    let entry = device_entry_name(default_composite_algorithm());
    let (template, git_config) = RepoTemplate::cached_with_metadata(
        "backend-prop-git-crash",
        |ord| {
            let (key, _) = common::key_store(ord)
                .load_or_create_key_pair(entry, Profile::Default)
                .expect("create cached crash template device key");
            init(ord, &Signer::Device(key))
        },
        encode_git_config,
        decode_git_config,
    );
    let key = KeyStore::file(template.key_dir())
        .load_key_pair(entry)
        .expect("read cached crash template device key")
        .expect("cached crash template device key should exist");
    CrashTemplate {
        template,
        signer: Signer::Device(key),
        git_config,
    }
}
