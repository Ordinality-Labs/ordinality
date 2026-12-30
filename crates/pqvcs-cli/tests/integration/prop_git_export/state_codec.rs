//! Deterministic binary encoding for [`super::OracleState`] stored in the
//! run-scoped shared template cache.

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use pqvcs_cli_test_support::git::RepoTemplate;
use pqvcs_cli_test_support::OrdHarness;
use pqvcs_kernel::git::{ForeignEntry, GitId, HeadState, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::{build_synced_template_state, Observed, OracleState, Verified};

pub(super) struct ExportTemplates {
    unseeded: (RepoTemplate, OracleState),
    seeded: OnceLock<(RepoTemplate, OracleState)>,
}

impl ExportTemplates {
    pub(super) fn new() -> Self {
        let unseeded = RepoTemplate::cached_with_metadata(
            "prop-git-export-unseeded",
            |ord| build_synced_template_state(ord, false),
            encode_oracle_state,
            decode_oracle_state,
        );
        Self {
            unseeded,
            seeded: OnceLock::new(),
        }
    }

    pub(super) fn instantiate(&self, seeded: bool) -> (OrdHarness, OracleState) {
        let (template, state) = if seeded {
            self.seeded.get_or_init(|| {
                RepoTemplate::cached_with_metadata_sharing_keys(
                    "prop-git-export-seeded",
                    &self.unseeded.0,
                    |ord| build_synced_template_state(ord, true),
                    encode_oracle_state,
                    decode_oracle_state,
                )
            })
        } else {
            &self.unseeded
        };
        (template.instantiate("git-export"), state.clone())
    }
}

fn write_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn write_usize(out: &mut Vec<u8>, value: usize) {
    write_u32(out, u32::try_from(value).expect("length fits in u32"));
}

fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_usize(out, bytes.len());
    out.extend_from_slice(bytes);
}

fn write_str(out: &mut Vec<u8>, value: &str) {
    write_bytes(out, value.as_bytes());
}

fn write_git_id(out: &mut Vec<u8>, id: &GitId) {
    let tag: u8 = match id.format() {
        ObjectFormat::Sha1 => 1,
        ObjectFormat::Sha256 => 2,
    };
    out.push(tag);
    write_bytes(out, id.bytes());
}

fn write_object_id(out: &mut Vec<u8>, id: &ObjectId) {
    write_str(out, id.alg().name());
    write_bytes(out, id.digest());
}

fn write_foreign(out: &mut Vec<u8>, entry: &ForeignEntry) {
    write_bytes(out, &entry.path);
    write_u32(out, entry.mode);
    write_git_id(out, &entry.id);
}

pub(super) fn encode_oracle_state(state: &OracleState) -> Vec<u8> {
    let mut out = Vec::new();

    write_usize(&mut out, state.protected.len());
    for (name, id) in &state.protected {
        write_str(&mut out, name);
        write_git_id(&mut out, id);
    }

    match &state.observed {
        None => out.push(0),
        Some(obs) => {
            out.push(1);
            write_object_id(&mut out, &obs.revision);
            write_foreign(&mut out, &obs.foreign);
        }
    }

    match &state.head {
        HeadState::Unborn(name) => {
            out.push(0);
            write_bytes(&mut out, name);
        }
        HeadState::Attached(name) => {
            out.push(1);
            write_bytes(&mut out, name);
        }
        HeadState::Detached(id) => {
            out.push(2);
            write_git_id(&mut out, id);
        }
    }

    write_usize(&mut out, state.verified.len());
    for (obj_id, verified) in &state.verified {
        write_object_id(&mut out, obj_id);
        write_git_id(&mut out, &verified.id);
        write_object_id(&mut out, &verified.root.0);
        write_git_id(&mut out, &verified.root.1);
        write_usize(&mut out, verified.dirs.len());
        for (path, (tree_id, git_id)) in &verified.dirs {
            write_str(&mut out, path);
            write_object_id(&mut out, tree_id);
            write_git_id(&mut out, git_id);
        }
        write_usize(&mut out, verified.leaves.len());
        for (path, (mode, git_id)) in &verified.leaves {
            write_str(&mut out, path);
            write_u32(&mut out, *mode);
            write_git_id(&mut out, git_id);
        }
        write_usize(&mut out, verified.foreign.len());
        for entry in &verified.foreign {
            write_foreign(&mut out, entry);
        }
    }

    write_usize(&mut out, state.trees.len());
    for (git_id, body) in &state.trees {
        write_git_id(&mut out, git_id);
        write_bytes(&mut out, body);
    }

    out
}

fn read_u8(buf: &mut &[u8]) -> u8 {
    let (head, rest) = buf.split_at(1);
    *buf = rest;
    head[0]
}

fn read_u32(buf: &mut &[u8]) -> u32 {
    let (head, rest) = buf.split_at(4);
    *buf = rest;
    u32::from_le_bytes(head.try_into().unwrap())
}

fn read_usize(buf: &mut &[u8]) -> usize {
    usize::try_from(read_u32(buf)).unwrap()
}

fn read_bytes(buf: &mut &[u8]) -> Vec<u8> {
    let len = read_usize(buf);
    let (head, rest) = buf.split_at(len);
    *buf = rest;
    head.to_vec()
}

fn read_str(buf: &mut &[u8]) -> String {
    String::from_utf8(read_bytes(buf)).unwrap()
}

fn read_git_id(buf: &mut &[u8]) -> GitId {
    let format = match read_u8(buf) {
        1 => ObjectFormat::Sha1,
        2 => ObjectFormat::Sha256,
        tag => panic!("unknown GitId format tag {tag}"),
    };
    let bytes = read_bytes(buf);
    GitId::new(format, &bytes).unwrap()
}

fn read_object_id(buf: &mut &[u8]) -> ObjectId {
    let name = read_bytes(buf);
    let alg = HashAlgorithm::from_name(&name)
        .unwrap_or_else(|| panic!("unknown HashAlgorithm {:?}", String::from_utf8_lossy(&name)));
    let digest = read_bytes(buf);
    ObjectId::from_digest(alg, &digest).unwrap()
}

fn read_foreign(buf: &mut &[u8]) -> ForeignEntry {
    ForeignEntry {
        path: read_bytes(buf),
        mode: read_u32(buf),
        id: read_git_id(buf),
    }
}

pub(super) fn decode_oracle_state(mut buf: &[u8]) -> OracleState {
    let protected_len = read_usize(&mut buf);
    let mut protected = BTreeMap::new();
    for _ in 0..protected_len {
        let name = read_str(&mut buf);
        let id = read_git_id(&mut buf);
        protected.insert(name, id);
    }

    let observed = match read_u8(&mut buf) {
        0 => None,
        1 => Some(Observed {
            revision: read_object_id(&mut buf),
            foreign: read_foreign(&mut buf),
        }),
        tag => panic!("unknown Observed tag {tag}"),
    };

    let head = match read_u8(&mut buf) {
        0 => HeadState::Unborn(read_bytes(&mut buf)),
        1 => HeadState::Attached(read_bytes(&mut buf)),
        2 => HeadState::Detached(read_git_id(&mut buf)),
        tag => panic!("unknown HeadState tag {tag}"),
    };

    let verified_len = read_usize(&mut buf);
    let mut verified = HashMap::with_capacity(verified_len);
    for _ in 0..verified_len {
        let obj_id = read_object_id(&mut buf);
        let id = read_git_id(&mut buf);
        let root_obj = read_object_id(&mut buf);
        let root_git = read_git_id(&mut buf);
        let dirs_len = read_usize(&mut buf);
        let mut dirs = BTreeMap::new();
        for _ in 0..dirs_len {
            let path = read_str(&mut buf);
            let tree_id = read_object_id(&mut buf);
            let git_id = read_git_id(&mut buf);
            dirs.insert(path, (tree_id, git_id));
        }
        let leaves_len = read_usize(&mut buf);
        let mut leaves = BTreeMap::new();
        for _ in 0..leaves_len {
            let path = read_str(&mut buf);
            let mode = read_u32(&mut buf);
            let git_id = read_git_id(&mut buf);
            leaves.insert(path, (mode, git_id));
        }
        let foreign_len = read_usize(&mut buf);
        let mut foreign = Vec::with_capacity(foreign_len);
        for _ in 0..foreign_len {
            foreign.push(read_foreign(&mut buf));
        }
        verified.insert(
            obj_id,
            Verified {
                id,
                root: (root_obj, root_git),
                dirs,
                leaves,
                foreign,
            },
        );
    }

    let trees_len = read_usize(&mut buf);
    let mut trees = HashMap::with_capacity(trees_len);
    for _ in 0..trees_len {
        let git_id = read_git_id(&mut buf);
        let body = read_bytes(&mut buf);
        trees.insert(git_id, body);
    }

    assert!(buf.is_empty(), "trailing bytes in OracleState metadata");
    OracleState {
        protected,
        observed,
        head,
        verified,
        trees,
    }
}
