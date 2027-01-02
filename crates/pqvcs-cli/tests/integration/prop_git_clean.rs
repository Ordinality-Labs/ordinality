// Feature: m3-colocated-git, Property 5: Clean_Conversion matches git add
//!
//! Compares `git::convert::clean` with the blob real `git add` stores.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::fs;

use pqvcs_cli::git::attributes::{CrlfAttr, PathAttrs, Text};
use pqvcs_cli::git::config::{Eol, GitConfig, RefStorage};
use pqvcs_cli::git::convert::{clean, Cleaned};
use pqvcs_cli::git::index::dirc::{self, DircEntry, StatFields};
use pqvcs_cli::git::objects::{tree_body, GitTreeEntry, LooseWriter};
use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};
use proptest::prelude::*;
use proptest::test_runner::{RngSeed, TestRunner};

use pqvcs_cli_test_support::git::{
    append_git_config, format_git_filter_command, git, init_git_on_branch, test_git_shim,
    RepoTemplate,
};
use pqvcs_cli_test_support::git::{git_stdin, AutoCrlfSpec, EolSpec};
use pqvcs_cli_test_support::{assert_checked_action, OrdHarness};

const CASES: u32 = 100;
const FILES_PER_CASE: usize = 4;
const PARENT_BLOB: &[u8] = b"parent one\r\nparent two\r\n";

#[derive(Clone, Copy, PartialEq, Eq)]
enum AttrKind {
    None,
    Text,
    TextUnset,
    TextAuto,
    EolLf,
    EolCrlf,
    TextEolLf,
    TextEolCrlf,
    AutoEolLf,
    AutoEolCrlf,
    Crlf,
    CrlfUnset,
    CrlfInput,
    CrlfAuto,
    TextInput,
    Binary,
    Filter,
    FilterAuto,
    Ident,
    Encoding,
}

impl fmt::Debug for AttrKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.attributes())
    }
}

impl AttrKind {
    fn attributes(self) -> &'static str {
        match self {
            Self::None => "# no conversion attributes\n",
            Self::Text => "* text\n",
            Self::TextUnset => "* -text\n",
            Self::TextAuto => "* text=auto\n",
            Self::EolLf => "* eol=lf\n",
            Self::EolCrlf => "* eol=crlf\n",
            Self::TextEolLf => "* text eol=lf\n",
            Self::TextEolCrlf => "* text eol=crlf\n",
            Self::AutoEolLf => "* text=auto eol=lf\n",
            Self::AutoEolCrlf => "* text=auto eol=crlf\n",
            Self::Crlf => "* crlf\n",
            Self::CrlfUnset => "* -crlf\n",
            Self::CrlfInput => "* crlf=input\n",
            Self::CrlfAuto => "* crlf=auto\n",
            Self::TextInput => "* text=input\n",
            Self::Binary => "* binary\n",
            Self::Filter => "* filter=proptest\n",
            Self::FilterAuto => "* filter=proptest text=auto\n",
            Self::Ident => "* ident\n",
            Self::Encoding => "* working-tree-encoding=UTF-8\n",
        }
    }

    fn path_attrs(self) -> PathAttrs {
        let plain = |text| PathAttrs {
            text,
            eol: None,
            crlf: None,
            filter: None,
            ident: false,
            encoding: None,
        };
        match self {
            Self::None => plain(Text::Unspecified),
            Self::Text => plain(Text::Set),
            Self::TextUnset => plain(Text::Unset),
            Self::TextAuto => plain(Text::Auto),
            Self::EolLf => PathAttrs {
                eol: Some(Eol::Lf),
                ..plain(Text::Unspecified)
            },
            Self::EolCrlf => PathAttrs {
                eol: Some(Eol::Crlf),
                ..plain(Text::Unspecified)
            },
            Self::TextEolLf => PathAttrs {
                eol: Some(Eol::Lf),
                ..plain(Text::Set)
            },
            Self::TextEolCrlf => PathAttrs {
                eol: Some(Eol::Crlf),
                ..plain(Text::Set)
            },
            Self::AutoEolLf => PathAttrs {
                eol: Some(Eol::Lf),
                ..plain(Text::Auto)
            },
            Self::AutoEolCrlf => PathAttrs {
                eol: Some(Eol::Crlf),
                ..plain(Text::Auto)
            },
            Self::Crlf => PathAttrs {
                crlf: Some(CrlfAttr::Set),
                ..plain(Text::Unspecified)
            },
            Self::CrlfUnset => PathAttrs {
                crlf: Some(CrlfAttr::Unset),
                ..plain(Text::Unspecified)
            },
            Self::CrlfInput => PathAttrs {
                crlf: Some(CrlfAttr::Input),
                ..plain(Text::Unspecified)
            },
            Self::CrlfAuto => plain(Text::Auto),
            Self::TextInput => PathAttrs {
                crlf: Some(CrlfAttr::Input),
                ..plain(Text::Unspecified)
            },
            Self::Binary => plain(Text::Unset),
            Self::Filter => PathAttrs {
                filter: Some(b"test".to_vec()),
                ..plain(Text::Unspecified)
            },
            Self::FilterAuto => PathAttrs {
                filter: Some(b"test".to_vec()),
                ..plain(Text::Auto)
            },
            Self::Ident => PathAttrs {
                ident: true,
                ..plain(Text::Unspecified)
            },
            Self::Encoding => PathAttrs {
                encoding: Some(b"UTF-16".to_vec()),
                ..plain(Text::Unspecified)
            },
        }
    }

    fn uses_filter(self) -> bool {
        matches!(self, Self::Filter | Self::FilterAuto)
    }
}

#[derive(Clone, Copy, Debug)]
enum Flavor {
    CrlfText,
    MixedText,
    LoneCr,
    Nul,
    BinaryControls,
    RandomBytes,
    Empty,
}

struct FileCase {
    path: String,
    bytes: Vec<u8>,
}

impl fmt::Debug for FileCase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FileCase {{ path: {:?}, bytes: 0x{} ({} bytes) }}",
            self.path,
            hex::encode(&self.bytes),
            self.bytes.len()
        )
    }
}

#[derive(Debug)]
struct CaseInput {
    attrs: AttrKind,
    autocrlf: AutoCrlfSpec,
    core_eol: EolSpec,
    files: Vec<FileCase>,
    crlf_parent: bool,
}

fn text_bytes(noise: &[u8], mixed: bool) -> Vec<u8> {
    let printable: Vec<u8> = noise.iter().map(|byte| 32 + byte % 95).collect();
    let mut out = Vec::new();
    for (index, chunk) in printable.chunks(9).enumerate() {
        out.extend_from_slice(chunk);
        if !mixed || index % 2 == 0 {
            out.extend_from_slice(b"\r\n");
        } else {
            out.push(b'\n');
        }
    }
    out
}

fn flavor_bytes(flavor: Flavor, noise: Vec<u8>) -> Vec<u8> {
    match flavor {
        Flavor::CrlfText => text_bytes(&noise, false),
        Flavor::MixedText => text_bytes(&noise, true),
        Flavor::LoneCr => {
            let mut out = b"lone\rtext\r\n".to_vec();
            out.extend_from_slice(&text_bytes(&noise, true));
            out
        }
        Flavor::Nul => {
            let mut out = text_bytes(&noise, false);
            let middle = out.len() / 2;
            out.insert(middle, 0);
            out
        }
        Flavor::BinaryControls => {
            let mut out: Vec<u8> = noise.iter().map(|byte| 1 + byte % 7).collect();
            out.extend_from_slice(b"\r\n");
            out
        }
        Flavor::RandomBytes => {
            let mut out = noise;
            if !out.windows(2).any(|pair| pair == b"\r\n") {
                out.extend_from_slice(b"\r\n");
            }
            out
        }
        Flavor::Empty => Vec::new(),
    }
}

fn file_case() -> impl Strategy<Value = FileCase> {
    const DIRS: &[&str] = &["", "src", "docs", "dir é", "deep/nested", "space dir/inner"];
    const NAMES: &[&str] = &[
        "alpha",
        "file name",
        "x_y",
        "é",
        "data",
        ".hidden",
        "README",
    ];
    const FLAVORS: &[Flavor] = &[
        Flavor::CrlfText,
        Flavor::MixedText,
        Flavor::LoneCr,
        Flavor::Nul,
        Flavor::BinaryControls,
        Flavor::RandomBytes,
        Flavor::Empty,
    ];
    (
        prop::sample::select(DIRS.to_vec()),
        prop::sample::select(NAMES.to_vec()),
        prop::sample::select(FLAVORS.to_vec()),
        prop::collection::vec(any::<u8>(), 24..96),
    )
        .prop_map(|(dir, name, flavor, noise)| {
            let path = if dir.is_empty() {
                name.to_string()
            } else {
                format!("{dir}/{name}")
            };
            FileCase {
                path,
                bytes: flavor_bytes(flavor, noise),
            }
        })
}

fn attr_kind(include_git_delegation: bool) -> impl Strategy<Value = AttrKind> {
    let mut kinds = vec![
        AttrKind::None,
        AttrKind::Text,
        AttrKind::TextUnset,
        AttrKind::TextAuto,
        AttrKind::EolLf,
        AttrKind::EolCrlf,
        AttrKind::TextEolLf,
        AttrKind::TextEolCrlf,
        AttrKind::AutoEolLf,
        AttrKind::AutoEolCrlf,
        AttrKind::Crlf,
        AttrKind::CrlfUnset,
        AttrKind::CrlfInput,
        AttrKind::CrlfAuto,
        AttrKind::TextInput,
        AttrKind::Binary,
    ];
    if include_git_delegation {
        kinds.extend([
            AttrKind::Filter,
            AttrKind::FilterAuto,
            AttrKind::Ident,
            AttrKind::Encoding,
        ]);
    }
    prop::sample::select(kinds)
}

fn case_input(crlf_parent: bool) -> impl Strategy<Value = CaseInput> {
    (
        attr_kind(!crlf_parent),
        prop::sample::select(vec![
            AutoCrlfSpec::False,
            AutoCrlfSpec::True,
            AutoCrlfSpec::Input,
        ]),
        prop::sample::select(vec![EolSpec::Native, EolSpec::Lf, EolSpec::Crlf]),
        prop::collection::vec(file_case(), FILES_PER_CASE..=FILES_PER_CASE),
    )
        .prop_map(move |(attrs, autocrlf, core_eol, mut files)| {
            for (index, file) in files.iter_mut().enumerate() {
                file.path = format!("{}-{index}.bin", file.path);
            }
            CaseInput {
                attrs,
                autocrlf,
                core_eol,
                files,
                crlf_parent,
            }
        })
}

fn conversion_config(autocrlf: AutoCrlfSpec, eol: EolSpec) -> GitConfig {
    GitConfig {
        autocrlf: autocrlf.convert(),
        eol: eol.convert(),
        symlinks: true,
        ignorecase: false,
        normalization: pqvcs_cli_core::wc::portable::Normalization::None,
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
        filters: std::collections::BTreeMap::new(),
        filter_required: std::collections::BTreeSet::new(),
        non_deterministic_filters: std::collections::BTreeSet::new(),
        lfs_storage: None,
        hooks_path: None,
        partial_clone_remote: None,
        partial_clone_filter: None,
        branch_remotes: std::collections::BTreeMap::new(),
        branch_merges: std::collections::BTreeMap::new(),
        local_tracking_branches: std::collections::BTreeSet::new(),
        remote_fetches: std::collections::BTreeMap::new(),
        remote_urls: std::collections::BTreeMap::new(),
        remote_push_urls: std::collections::BTreeMap::new(),
        has_url_rewrites: false,
    }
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
    let body = tree_body(&git_entries).expect("encode CRLF parent tree");
    writer
        .write(GitObjectType::Tree, &body)
        .expect("stage CRLF parent tree")
}

fn install_crlf_parent(ord: &OrdHarness, files: &[FileCase], parent_blob_id: &GitId) {
    let writer = LooseWriter::new(ord.work().join(".git/objects"), ObjectFormat::Sha1);
    let mut root = BTreeMap::new();
    for file in files {
        insert_tree_path(&mut root, &file.path, parent_blob_id);
    }
    let root_tree_id = write_tree_node(&writer, root);
    let commit_body = format!(
        "tree {}\nauthor Ord Test Author <author@ord.invalid> 1700000000 +0000\ncommitter Ord Test Committer <committer@ord.invalid> 1700000000 +0000\n\nCRLF parent\n",
        hex::encode(root_tree_id.bytes()),
    );
    let commit_id = writer
        .write(GitObjectType::Commit, commit_body.as_bytes())
        .expect("stage CRLF parent commit");
    writer.flush().expect("flush CRLF parent objects");

    let ref_path = ord.work().join(".git/refs/heads/main");
    if let Some(parent) = ref_path.parent() {
        fs::create_dir_all(parent).expect("create refs/heads directory");
    }
    fs::write(ref_path, format!("{}\n", hex::encode(commit_id.bytes())))
        .expect("write CRLF parent ref");

    let dirc_entries: Vec<DircEntry> = files
        .iter()
        .map(|file| DircEntry {
            stat: StatFields::default(),
            mode: 0o100644,
            oid: parent_blob_id.bytes().to_vec(),
            skip_worktree: false,
            path: file.path.as_bytes().to_vec(),
        })
        .collect();
    let index_bytes = dirc::serialize_dirc(ObjectFormat::Sha1, &dirc_entries)
        .expect("serialize CRLF parent index");
    fs::write(ord.work().join(".git/index"), index_bytes).expect("write CRLF parent index");
}

fn write_worktree_files(ord: &OrdHarness, files: &[FileCase]) {
    for file in files {
        let path = ord.work().join(&file.path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create test file directory");
        }
        fs::write(path, &file.bytes).expect("write test file bytes");
    }
}

fn add_and_list(ord: &OrdHarness, files: &[FileCase]) -> BTreeMap<Vec<u8>, String> {
    let mut args = vec![OsString::from("add"), OsString::from("--")];
    args.extend(files.iter().map(|file| OsString::from(&file.path)));
    let add = git(ord, args);
    assert_checked_action(&add, "git add generated files");

    if let Ok(index_bytes) = fs::read(ord.work().join(".git/index"))
        && let Some(parsed) = dirc::parse_dirc(ObjectFormat::Sha1, &index_bytes)
    {
        return parsed
            .entries
            .into_iter()
            .map(|entry| (entry.path.to_vec(), hex::encode(entry.oid)))
            .collect();
    }

    let listed = git(ord, ["ls-files", "-s"]);
    assert_checked_action(&listed, "git ls-files -s");
    let mut entries = BTreeMap::new();
    for line in listed.stdout.split(|&byte| byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        let tab = line
            .iter()
            .position(|&byte| byte == b'\t')
            .expect("ls-files line has a tab");
        let metadata = &line[..tab];
        let path = &line[tab + 1..];
        let mut fields = metadata.split(|&byte| byte == b' ');
        let _mode = fields.next().expect("ls-files mode");
        let id = fields.next().expect("ls-files object ID");
        entries.insert(
            path.to_vec(),
            std::str::from_utf8(id)
                .expect("object ID is ASCII")
                .to_string(),
        );
    }
    entries
}

fn cat_file(ord: &OrdHarness, id: &str) -> Vec<u8> {
    let output = git(ord, ["cat-file", "blob", id]);
    assert_checked_action(&output, "git cat-file blob");
    output.stdout
}

fn hash_with_git(ord: &OrdHarness, path: &str, bytes: &[u8]) -> String {
    let output = git_stdin(
        ord,
        [
            OsString::from("hash-object"),
            OsString::from("-w"),
            OsString::from("--stdin"),
            OsString::from(format!("--path={path}")),
        ],
        bytes,
    );
    assert_checked_action(&output, "git hash-object --path");
    String::from_utf8(output.stdout.trim_ascii_end().to_vec()).expect("object ID is UTF-8")
}

fn compare_file(
    ord: &OrdHarness,
    entries: &BTreeMap<Vec<u8>, String>,
    case: &CaseInput,
    file: &FileCase,
    attrs: &PathAttrs,
    cfg: &GitConfig,
) -> Result<(), TestCaseError> {
    let actual_id = entries
        .get(file.path.as_bytes())
        .expect("every generated path is in the index");
    let parent = case.crlf_parent.then_some(PARENT_BLOB);
    let cleaned = clean(attrs, cfg, &file.bytes, parent).expect("clean conversion");
    let (expected_id, expected_bytes) = match cleaned {
        Cleaned::Bytes(bytes) => {
            let id = git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, &bytes);
            (hex::encode(id.bytes()), Some(bytes.into_owned()))
        }
        Cleaned::AskGit => (hash_with_git(ord, &file.path, &file.bytes), None),
    };

    if *actual_id != expected_id {
        let expected_bytes = expected_bytes.unwrap_or_else(|| cat_file(ord, &expected_id));
        let actual_bytes = cat_file(ord, actual_id);
        prop_assert_eq!(
            actual_bytes,
            expected_bytes,
            "blob bytes differ for {:?} with attributes {:?}, core.autocrlf {:?}, core.eol {:?}, CRLF parent {}",
            file,
            case.attrs,
            case.autocrlf,
            case.core_eol,
            case.crlf_parent
        );
        prop_assert_eq!(
            actual_id,
            &expected_id,
            "blob IDs differ although cat-file bytes agree for {:?}",
            file
        );
    }
    Ok(())
}

fn run_case(
    case: &CaseInput,
    template: &RepoTemplate,
    filter_process: &str,
    parent_blob_id: &GitId,
) -> Result<(), TestCaseError> {
    let ord = template.instantiate("git-clean-prop");
    let mut config = format!(
        "\n[core]\n\tautocrlf = {}\n\teol = {}\n\tquotepath = false\n",
        case.autocrlf.git(),
        case.core_eol.git(),
    );
    if case.attrs.uses_filter() {
        config.push_str(&format!(
            "\n[filter \"proptest\"]\n\tprocess = {filter_process}\n\trequired = true\n"
        ));
    }
    append_git_config(&ord, &config);

    fs::write(ord.work().join(".gitattributes"), case.attrs.attributes())
        .expect("write .gitattributes");
    if case.crlf_parent {
        install_crlf_parent(&ord, &case.files, parent_blob_id);
    }
    write_worktree_files(&ord, &case.files);
    let entries = add_and_list(&ord, &case.files);
    prop_assert_eq!(
        entries.len(),
        case.files.len(),
        "git ls-files -s entries for {:?}",
        case
    );

    let attrs = case.attrs.path_attrs();
    let cfg = conversion_config(case.autocrlf, case.core_eol);
    for file in &case.files {
        compare_file(&ord, &entries, case, file, &attrs, &cfg)?;
    }
    Ok(())
}

const CLEAN_SHARD_SEEDS: [u64; 8] = [
    0x9b41_27ce_6a08_d5f3,
    0x306d_c8a1_5fe9_47b2,
    0xd758_02ac_49b6_e130,
    0x68e3_b195_0cd7_82af,
    0x42a9_f60b_813e_c57d,
    0xb51c_7842_d09a_3ef6,
    0x1e84_53d7_a6c0_9b25,
    0x8c70_e91f_34b2_60d8,
];
const CLEAN_PARENT_SEED: u64 = 0xa5a5_3c3c_9696_0f0f;

fn clean_config(cases: u32, seed: u64) -> ProptestConfig {
    let mut config = ProptestConfig::with_cases(cases);
    config.rng_seed = RngSeed::Fixed(seed);
    config
}

fn run_clean_cases(
    template: &RepoTemplate,
    filter_process: &str,
    parent_blob_id: &GitId,
    crlf_parent: bool,
    cases: u32,
    seed: u64,
) {
    if cases == 0 {
        return;
    }
    let mut runner = TestRunner::new(clean_config(cases, seed));
    runner
        .run(&case_input(crlf_parent), |case| {
            run_case(&case, template, filter_process, parent_blob_id)
        })
        .unwrap();
}

fn clean_conversion_matches_git_add_shard(shard: usize) {
    let cases = u32::try_from(
        pqvcs_cli_test_support::shard_indices_with_offset(
            pqvcs_cli_test_support::cases(CASES),
            shard,
            CLEAN_SHARD_SEEDS.len(),
            pqvcs_cli_test_support::shard_offset("prop_git_clean"),
        )
        .len(),
    )
    .expect("shard case count fits in u32");
    if cases == 0 {
        return;
    }
    let filter_process = format_git_filter_command(&test_git_shim("filter_process"));
    let parent_blob_id = git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, PARENT_BLOB);
    let template = RepoTemplate::cached("prop-git-clean", |ord| {
        init_git_on_branch(ord, "main");
        let writer = LooseWriter::new(ord.work().join(".git/objects"), ObjectFormat::Sha1);
        let written = writer
            .write(GitObjectType::Blob, PARENT_BLOB)
            .expect("stage PARENT_BLOB in template");
        assert_eq!(written, parent_blob_id);
        writer.flush().expect("flush PARENT_BLOB in template");
    });
    let parent_cases = cases / 2;
    let plain_cases = cases - parent_cases;
    let seed = CLEAN_SHARD_SEEDS[shard];
    run_clean_cases(
        &template,
        &filter_process,
        &parent_blob_id,
        false,
        plain_cases,
        seed,
    );
    run_clean_cases(
        &template,
        &filter_process,
        &parent_blob_id,
        true,
        parent_cases,
        seed ^ CLEAN_PARENT_SEED,
    );
}

// Feature: m3-colocated-git, Property 5: Clean_Conversion matches git add
#[test]
fn clean_conversion_matches_git_add_shard_0() {
    clean_conversion_matches_git_add_shard(0);
}

#[test]
fn clean_conversion_matches_git_add_shard_1() {
    clean_conversion_matches_git_add_shard(1);
}

#[test]
fn clean_conversion_matches_git_add_shard_2() {
    clean_conversion_matches_git_add_shard(2);
}

#[test]
fn clean_conversion_matches_git_add_shard_3() {
    clean_conversion_matches_git_add_shard(3);
}

#[test]
fn clean_conversion_matches_git_add_shard_4() {
    clean_conversion_matches_git_add_shard(4);
}

#[test]
fn clean_conversion_matches_git_add_shard_5() {
    clean_conversion_matches_git_add_shard(5);
}

#[test]
fn clean_conversion_matches_git_add_shard_6() {
    clean_conversion_matches_git_add_shard(6);
}

#[test]
fn clean_conversion_matches_git_add_shard_7() {
    clean_conversion_matches_git_add_shard(7);
}
