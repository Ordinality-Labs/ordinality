//! In-process loose-object commit and DIRC index builder for `prop_git_smudge`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use pqvcs_cli::git::attributes::{CrlfAttr, PathAttrs, Text};
use pqvcs_cli::git::config::{Eol, GitConfig, RefStorage};
use pqvcs_cli::git::convert::{clean, Cleaned};
use pqvcs_cli::git::index::dirc::{self, DircEntry, StatFields};
use pqvcs_cli::git::objects::{tree_body, GitTreeEntry, LooseWriter};
use pqvcs_cli_core::wc::portable::Normalization;
use pqvcs_cli_test_support::git::{write_loose_commit, AutoCrlfSpec, EolSpec};
use pqvcs_cli_test_support::OrdHarness;
use pqvcs_kernel::git::{GitId, GitObjectType, ObjectFormat};

use super::{AttrKind, Case, FORMAT};

pub(super) struct CommittedTree {
    pub(super) commit_hex: String,
    attrs_blob: GitId,
    file_blobs: Vec<(GitId, Vec<u8>)>,
}

fn conversion_config(autocrlf: AutoCrlfSpec, eol: EolSpec) -> GitConfig {
    GitConfig {
        autocrlf: autocrlf.convert(),
        eol: eol.convert(),
        symlinks: true,
        ignorecase: false,
        normalization: Normalization::None,
        name: None,
        email: None,
        editor: None,
        commit_template: None,
        excludes_file: None,
        attributes_file: None,
        attributes_file_exists: false,
        info_attributes_exists: false,
        object_format: ObjectFormat::Sha1,
        ref_storage: RefStorage::Files,
        sparse_checkout: false,
        sparse_checkout_cone: None,
        worktree: None,
        bare: false,
        filters: BTreeMap::new(),
        filter_required: BTreeSet::new(),
        non_deterministic_filters: BTreeSet::new(),
        lfs_storage: None,
        hooks_path: None,
        partial_clone_remote: None,
        partial_clone_filter: None,
        branch_remotes: BTreeMap::new(),
        branch_merges: BTreeMap::new(),
        local_tracking_branches: std::collections::BTreeSet::new(),
        remote_fetches: BTreeMap::new(),
        remote_urls: BTreeMap::new(),
        remote_push_urls: BTreeMap::new(),
        has_url_rewrites: false,
    }
}

fn non_delegated_path_attrs(attrs: AttrKind) -> PathAttrs {
    let plain = |text| PathAttrs {
        text,
        eol: None,
        crlf: None,
        filter: None,
        ident: false,
        encoding: None,
    };
    match attrs {
        AttrKind::None | AttrKind::Filter | AttrKind::Ident | AttrKind::Encoding => {
            plain(Text::Unspecified)
        }
        AttrKind::Text => plain(Text::Set),
        AttrKind::TextUnset | AttrKind::Binary => plain(Text::Unset),
        AttrKind::TextAuto | AttrKind::CrlfAuto | AttrKind::FilterAuto => plain(Text::Auto),
        AttrKind::EolLf => PathAttrs {
            eol: Some(Eol::Lf),
            ..plain(Text::Unspecified)
        },
        AttrKind::EolCrlf => PathAttrs {
            eol: Some(Eol::Crlf),
            ..plain(Text::Unspecified)
        },
        AttrKind::TextEolLf => PathAttrs {
            eol: Some(Eol::Lf),
            ..plain(Text::Set)
        },
        AttrKind::TextEolCrlf => PathAttrs {
            eol: Some(Eol::Crlf),
            ..plain(Text::Set)
        },
        AttrKind::AutoEolLf => PathAttrs {
            eol: Some(Eol::Lf),
            ..plain(Text::Auto)
        },
        AttrKind::AutoEolCrlf => PathAttrs {
            eol: Some(Eol::Crlf),
            ..plain(Text::Auto)
        },
        AttrKind::Crlf => PathAttrs {
            crlf: Some(CrlfAttr::Set),
            ..plain(Text::Unspecified)
        },
        AttrKind::CrlfUnset => PathAttrs {
            crlf: Some(CrlfAttr::Unset),
            ..plain(Text::Unspecified)
        },
        AttrKind::CrlfInput | AttrKind::TextInput => PathAttrs {
            crlf: Some(CrlfAttr::Input),
            ..plain(Text::Unspecified)
        },
    }
}

fn normalize_blob(
    attrs: AttrKind,
    cfg: &GitConfig,
    raw: &[u8],
    parent_blob: Option<&[u8]>,
) -> Vec<u8> {
    let path_attrs = non_delegated_path_attrs(attrs);
    let mut bytes = match clean(&path_attrs, cfg, raw, parent_blob).expect("in-process clean") {
        Cleaned::Bytes(cow) => cow.into_owned(),
        Cleaned::AskGit => unreachable!("non_delegated_path_attrs never delegates to Git"),
    };
    if attrs.uses_filter() {
        for byte in &mut bytes {
            *byte = byte.to_ascii_uppercase();
        }
    }
    bytes
}

enum TreeNode {
    Blob(GitId),
    Dir(BTreeMap<Vec<u8>, TreeNode>),
}

fn insert_tree_path(root: &mut BTreeMap<Vec<u8>, TreeNode>, path: &str, blob_id: &GitId) {
    let mut parts = path.split('/').peekable();
    let mut current = root;
    while let Some(part) = parts.next() {
        let name = part.as_bytes().to_vec();
        if parts.peek().is_none() {
            current.insert(name, TreeNode::Blob(blob_id.clone()));
        } else {
            let entry = current
                .entry(name)
                .or_insert_with(|| TreeNode::Dir(BTreeMap::new()));
            match entry {
                TreeNode::Dir(children) => current = children,
                TreeNode::Blob(_) => panic!("path collision at {path:?}"),
            }
        }
    }
}

fn write_tree_node(writer: &LooseWriter, entries: BTreeMap<Vec<u8>, TreeNode>) -> GitId {
    let mut git_entries = Vec::with_capacity(entries.len());
    for (name, node) in entries {
        let (mode, id) = match node {
            TreeNode::Blob(id) => (0o100644, id),
            TreeNode::Dir(children) => (0o040000, write_tree_node(writer, children)),
        };
        git_entries.push(GitTreeEntry { mode, name, id });
    }
    let body = tree_body(&git_entries).expect("encode loose tree body");
    writer
        .write(GitObjectType::Tree, &body)
        .expect("stage loose tree")
}

pub(super) fn commit_case_in_process(
    ord: &OrdHarness,
    case: &Case,
    attrs: AttrKind,
    parent: Option<&CommittedTree>,
    message: &str,
) -> CommittedTree {
    let git_dir = ord.work().join(".git");
    let writer = LooseWriter::new(git_dir.join("objects"), FORMAT);
    let cfg = conversion_config(case.autocrlf, case.core_eol);

    let attrs_blob = match parent {
        Some(base) if case.child_attrs == case.base_attrs => base.attrs_blob.clone(),
        _ => writer
            .write(GitObjectType::Blob, attrs.attributes().as_bytes())
            .expect("stage .gitattributes blob"),
    };

    let mut root = BTreeMap::new();
    let mut dirc_entries = Vec::with_capacity(case.files.len().saturating_add(1));

    insert_tree_path(&mut root, ".gitattributes", &attrs_blob);
    dirc_entries.push(DircEntry {
        stat: StatFields::default(),
        mode: 0o100644,
        oid: attrs_blob.bytes().to_vec(),
        skip_worktree: false,
        path: b".gitattributes".to_vec(),
    });

    let mut file_blobs = Vec::with_capacity(case.files.len());
    for (index, (file, changed)) in case.files.iter().zip(&case.modify).enumerate() {
        let (blob_id, blob_bytes) = if let Some(base) = parent {
            let (base_id, base_bytes) = base
                .file_blobs
                .get(index)
                .expect("base commit has matching file index");
            if !*changed {
                (base_id.clone(), base_bytes.clone())
            } else {
                let normalized = normalize_blob(attrs, &cfg, &file.changed, Some(base_bytes));
                let id = writer
                    .write(GitObjectType::Blob, &normalized)
                    .expect("stage child file blob");
                (id, normalized)
            }
        } else {
            let normalized = normalize_blob(attrs, &cfg, &file.base, None);
            let id = writer
                .write(GitObjectType::Blob, &normalized)
                .expect("stage base file blob");
            (id, normalized)
        };

        insert_tree_path(&mut root, &file.path, &blob_id);
        dirc_entries.push(DircEntry {
            stat: StatFields::default(),
            mode: 0o100644,
            oid: blob_id.bytes().to_vec(),
            skip_worktree: false,
            path: file.path.as_bytes().to_vec(),
        });
        file_blobs.push((blob_id, blob_bytes));
    }

    let root_tree_id = write_tree_node(&writer, root);
    let tree_hex = hex::encode(root_tree_id.bytes());
    let commit_hex = write_loose_commit(
        &writer,
        &tree_hex,
        parent.map(|base| base.commit_hex.as_str()),
        message,
    );
    writer.flush().expect("flush loose commit objects");

    let ref_path = git_dir.join("refs/heads/main");
    if let Some(parent_dir) = ref_path.parent() {
        fs::create_dir_all(parent_dir).expect("create refs/heads directory");
    }
    fs::write(ref_path, format!("{commit_hex}\n")).expect("write main branch ref");

    let index_bytes =
        dirc::serialize_dirc(FORMAT, &dirc_entries).expect("serialize matching DIRC index");
    fs::write(git_dir.join("index"), index_bytes).expect("write .git/index");

    CommittedTree {
        commit_hex,
        attrs_blob,
        file_blobs,
    }
}
