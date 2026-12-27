//! Checks that Section 9 (`## 9. Local bridge files`) of `docs/m3/format.md`
//! stays aligned with live `.ord/git/` cache formats emitted by `pqvcs-cli-git`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::test_support::{fixture, init, revision, view};
use pqvcs_cli_git::git::binary::test_support::TestDir;
use pqvcs_cli_git::git::config::{
    render_cache, AutoCrlf, Cache, CandidateFile, Eol, FileKey, GitConfig, RefStorage,
};
use pqvcs_cli_git::git::index::write_last_index_state;
use pqvcs_cli_git::git::mapping::{encode_cache, load};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    git_object_id, GitCommitRecord, GitObjectType, GitSyncRecord, HeadState, ObjectFormat, Origin,
};
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

const SECTION_9_HEADING: &str = "## 9. Local bridge files";

fn format_doc_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("docs/m3/format.md")
}

/// Splits a Markdown table row on unescaped `|` delimiters and trims each cell.
fn split_markdown_row(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    let inner = trimmed
        .strip_prefix('|')
        .unwrap_or(trimmed)
        .strip_suffix('|')
        .unwrap_or(trimmed);

    let mut cells = Vec::new();
    let mut current = String::new();
    let mut escaped = false;

    for ch in inner.chars() {
        if escaped {
            current.push('\\');
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '|' {
            cells.push(current.trim().to_owned());
            current.clear();
        } else {
            current.push(ch);
        }
    }
    if escaped {
        current.push('\\');
    }
    cells.push(current.trim().to_owned());
    cells
}

/// Extracts `file -> (layout, notes)` rows from Section 9 of `docs/m3/format.md`.
fn parse_section_9_table(doc: &str) -> BTreeMap<String, (String, String)> {
    let mut lines = doc.lines();
    let found = lines.any(|line| line.trim() == SECTION_9_HEADING);
    assert!(
        found,
        "missing `{SECTION_9_HEADING}` heading in docs/m3/format.md"
    );

    let mut rows = BTreeMap::new();
    let mut in_table = false;
    let mut saw_separator = false;

    for line in lines {
        let trimmed = line.trim();
        if trimmed.starts_with("## ") {
            break;
        }
        if !trimmed.starts_with('|') {
            if in_table {
                break;
            }
            continue;
        }
        if !in_table {
            in_table = true;
            continue;
        }
        if !saw_separator {
            saw_separator = true;
            continue;
        }
        let cells = split_markdown_row(trimmed);
        assert_eq!(
            cells.len(),
            3,
            "expected 3 columns in Section 9 table row: {trimmed}"
        );
        let file = cells
            .first()
            .expect("checked len")
            .trim_matches('`')
            .to_owned();
        let layout = cells.get(1).expect("checked len").clone();
        let notes = cells.get(2).expect("checked len").clone();
        let prev = rows.insert(file.clone(), (layout, notes));
        assert!(prev.is_none(), "duplicate Section 9 table row for `{file}`");
    }

    assert!(
        !rows.is_empty(),
        "Section 9 table in docs/m3/format.md contained no rows"
    );
    rows
}

/// Builds a populated `Cache` fixture so `render_cache` emits every single key,
/// including optional and repeated ones.
fn populated_config_cache() -> Cache {
    let mut filters = BTreeMap::new();
    filters.insert(
        b"filter.lfs.clean".to_vec(),
        b"git-lfs clean -- %f".to_vec(),
    );

    let mut filter_required = BTreeSet::new();
    filter_required.insert(b"lfs".to_vec());

    let mut non_deterministic_filters = BTreeSet::new();
    non_deterministic_filters.insert(b"custom".to_vec());

    Cache {
        version: (2, 47, 0),
        binary: FileKey {
            path: PathBuf::from("/usr/bin/git"),
            size: 1024,
            mtime_ns: 1_700_000_000_000_000_000,
        },
        files: vec![FileKey {
            path: PathBuf::from("/repo/.git/config"),
            size: 256,
            mtime_ns: 1_700_000_000_000_000_001,
        }],
        candidates: vec![CandidateFile {
            path: PathBuf::from("/home/user/.gitconfig"),
            key: None,
        }],
        home: Some(b"/home/user".to_vec()),
        xdg_config_home: Some(b"/home/user/.config".to_vec()),
        git_config_nosystem: Some(b"1".to_vec()),
        userprofile: None,
        ord_git: None,
        path: Some(b"/usr/bin".to_vec()),
        pathext: None,
        msystem: None,
        config: GitConfig {
            autocrlf: AutoCrlf::Input,
            eol: Eol::Lf,
            symlinks: true,
            ignorecase: false,
            name: Some(b"Test".to_vec()),
            email: Some(b"test@example.invalid".to_vec()),
            editor: Some(b"vi".to_vec()),
            excludes_file: Some(PathBuf::from("/home/user/.gitignore")),
            attributes_file: Some(PathBuf::from("/home/user/.gitattributes")),
            object_format: ObjectFormat::Sha1,
            ref_storage: RefStorage::Files,
            sparse_checkout: false,
            worktree: None,
            bare: false,
            filters,
            filter_required,
            non_deterministic_filters,
            lfs_storage: Some(PathBuf::from("/tmp/lfs")),
            hooks_path: Some(PathBuf::from("/repo/.githooks")),
        },
    }
}

/// Formats raw bytes as ASCII with `\xNN` escapes for non-printable bytes.
fn format_magic_doc_literal(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        if b.is_ascii_graphic() {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out
}

#[test]
fn m3_format_section_9_matches_live_local_bridge_files() {
    let doc_path = format_doc_path();
    let doc = fs::read_to_string(&doc_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", doc_path.display()));
    let rows = parse_section_9_table(&doc);

    // 1. All live `.ord/git/` bridge files must be documented in Section 9.
    for required_file in [
        ".ord/git/config",
        ".ord/git/export-pending",
        ".ord/git/config-cache",
        ".ord/git/mapping-cache",
        ".ord/git/last-index-state",
        ".ord/git/skip-worktree",
        ".ord/git/filter-state",
    ] {
        assert!(
            rows.contains_key(required_file),
            "docs/m3/format.md Section 9 is missing row for `{required_file}`"
        );
    }

    // 2. `.ord/git/config-cache`: verify every rendered key and format version.
    let (config_layout, config_notes) = rows
        .get(".ord/git/config-cache")
        .expect("checked `.ord/git/config-cache` exists");
    let rendered_config = render_cache(&populated_config_cache());
    let mut rendered_format_line = None;
    let mut rendered_keys = BTreeSet::new();
    for line in rendered_config.lines() {
        let (key, value) = line
            .split_once(" = ")
            .unwrap_or_else(|| panic!("unexpected config-cache line: {line}"));
        if key == "format" {
            rendered_format_line = Some(format!("format = {value}"));
        }
        rendered_keys.insert(key.to_owned());
    }
    let format_line = rendered_format_line.expect("render_cache must emit `format = <N>`");
    assert!(
        config_layout.contains(&format!("`{format_line}`")),
        "docs/m3/format.md `.ord/git/config-cache` must document `{format_line}`"
    );
    for key in &rendered_keys {
        let backticked_key = format!("`{key}`");
        let backticked_assign = format!("`{key} = ");
        assert!(
            config_layout.contains(&backticked_key) || config_layout.contains(&backticked_assign),
            "docs/m3/format.md `.ord/git/config-cache` is missing rendered key `{key}`"
        );
    }
    assert!(
        config_layout.contains("`end = 1`"),
        "docs/m3/format.md `.ord/git/config-cache` must document trailing `end = 1`"
    );
    assert!(
        config_notes.contains("crates/pqvcs-cli-git/src/git/config/cache_codec.rs"),
        "docs/m3/format.md `.ord/git/config-cache` notes should cite cache_codec.rs"
    );

    // 3. `.ord/git/mapping-cache`: verify live encoded magic and header/body fields.
    let (mapping_layout, mapping_notes) = rows
        .get(".ord/git/mapping-cache")
        .expect("checked `.ord/git/mapping-cache` exists");
    let mut f = fixture();
    let wc = init(&mut f);
    let rev = revision(&f.repo, ChangeId([9; 16]), None, b"parity");
    let body = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                 author Test <test@example.invalid> 0 +0000\n\
                 committer Test <test@example.invalid> 0 +0000\n\n\
                 parity\n"
        .to_vec();
    let git_id = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, &body);
    let commit =
        GitCommitRecord::new(git_id.clone(), body, rev.clone(), Origin::Observed, vec![]).unwrap();
    let commit_id = f.repo.store().put(&commit.encode().unwrap()).unwrap();
    let sync = GitSyncRecord::new(
        ObjectFormat::Sha1,
        HeadState::Detached(git_id),
        vec![],
        vec![commit_id],
        vec![rev.clone()],
    )
    .unwrap();
    let sync_id = f.repo.store().put(&sync.encode().unwrap()).unwrap();
    let v = view(&wc, Some(&rev));
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::GIT_IMPORT,
        &v,
        std::slice::from_ref(&sync_id),
        None,
    )
    .unwrap();
    let mapping = load(&f.repo, &f.idx).unwrap();
    let encoded_mapping = encode_cache(&f.repo, 1, &sync_id, &mapping).unwrap();
    let magic_bytes = encoded_mapping
        .get(..8)
        .expect("encoded mapping-cache must have 8-byte magic");
    let magic_literal = format_magic_doc_literal(magic_bytes);
    assert!(
        mapping_layout.contains(&format!("`{magic_literal}`")),
        "docs/m3/format.md `.ord/git/mapping-cache` must document magic `{magic_literal}`"
    );
    for token in [
        "`sync_count`",
        "`last_sync_id`",
        "`GitSyncRecord`",
        "`header_digest`",
        "`body_digest`",
    ] {
        assert!(
            mapping_layout.contains(token),
            "docs/m3/format.md `.ord/git/mapping-cache` must document {token}"
        );
    }
    assert!(
        mapping_notes.contains("crates/pqvcs-cli-git/src/git/mapping.rs"),
        "docs/m3/format.md `.ord/git/mapping-cache` notes should cite mapping.rs"
    );

    // 4. `.ord/git/last-index-state`: verify live written keys.
    let (index_state_layout, index_state_notes) = rows
        .get(".ord/git/last-index-state")
        .expect("checked `.ord/git/last-index-state` exists");
    let dir = TestDir::new("format-doc-parity");
    let index_state_path = dir.path().join("last-index-state");
    let empty_tree = git_object_id(ObjectFormat::Sha1, GitObjectType::Tree, b"");
    write_last_index_state(&index_state_path, b"DIRC\0\0\0\x02", &empty_tree).unwrap();
    let written_index_state = fs::read_to_string(&index_state_path).unwrap();
    for line in written_index_state.lines() {
        let (key, value) = line
            .split_once(" = ")
            .unwrap_or_else(|| panic!("unexpected last-index-state line: {line}"));
        if key == "format" {
            let expected = format!("`format = {value}`");
            assert!(
                index_state_layout.contains(&expected),
                "docs/m3/format.md `.ord/git/last-index-state` must document {expected}"
            );
        } else {
            let backticked_key = format!("`{key}`");
            let backticked_assign = format!("`{key} = ");
            assert!(
                index_state_layout.contains(&backticked_key)
                    || index_state_layout.contains(&backticked_assign),
                "docs/m3/format.md `.ord/git/last-index-state` is missing key `{key}`"
            );
        }
    }
    assert!(
        index_state_notes.contains("crates/pqvcs-cli-git/src/git/index/state.rs"),
        "docs/m3/format.md `.ord/git/last-index-state` notes should cite index/state.rs"
    );

    // 5. `.ord/git/filter-state`: verify documented format version, entry, and end marker.
    let (filter_layout, filter_notes) = rows
        .get(".ord/git/filter-state")
        .expect("checked `.ord/git/filter-state` exists");
    for token in ["`format = 1`", "`entry = ", "`end = 1`"] {
        assert!(
            filter_layout.contains(token),
            "docs/m3/format.md `.ord/git/filter-state` must document {token}"
        );
    }
    assert!(
        filter_notes.contains("crates/pqvcs-cli-git/src/git/convert/filter_state.rs"),
        "docs/m3/format.md `.ord/git/filter-state` notes should cite filter_state.rs"
    );
}
