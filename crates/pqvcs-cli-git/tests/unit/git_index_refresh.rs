use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_kernel::git::ObjectFormat;

use pqvcs_cli_git::git::attributes::take_disk_attribute_reads;
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config::{AutoCrlf, Eol, GitConfig, RefStorage};
use pqvcs_cli_git::git::index::refresh::{refresh_zeroed_entries, TargetedRefresh};
use pqvcs_cli_git::git::MAX_ATTRIBUTES_FILE_BYTES;

struct Scratch {
    root: PathBuf,
    home: PathBuf,
    work: PathBuf,
}

impl Scratch {
    fn new(name: &str) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = pqvcs_cli_core::test_tmp::temp_root()
            .join(format!("ord-refresh-{name}-{}-{stamp}", std::process::id()));
        let home = root.join("home");
        let work = root.join("work");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&work).unwrap();
        Self { root, home, work }
    }

    fn git_dir(&self) -> PathBuf {
        self.work.join(".git")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run_git(scratch: &Scratch, args: &[&str]) -> Output {
    let mut command = Command::new("git");
    command
        .current_dir(&scratch.work)
        .args(args)
        .env("HOME", &scratch.home)
        .env("USERPROFILE", &scratch.home)
        .env("XDG_CONFIG_HOME", scratch.home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("LC_ALL", "C")
        .env("GIT_AUTHOR_NAME", "Refresh Test")
        .env("GIT_AUTHOR_EMAIL", "refresh@ord.invalid")
        .env("GIT_COMMITTER_NAME", "Refresh Test")
        .env("GIT_COMMITTER_EMAIL", "refresh@ord.invalid");
    for variable in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_DEFAULT_HASH",
        "GIT_TEMPLATE_DIR",
    ] {
        command.env_remove(variable);
    }
    command.output().unwrap()
}

fn git_ok(scratch: &Scratch, args: &[&str]) -> Output {
    let out = run_git(scratch, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
    out
}

fn init_scratch(name: &str) -> Option<(Scratch, Git)> {
    let scratch = Scratch::new(name);
    let init = run_git(&scratch, &["init", "--quiet", "--template=", "-b", "main"]);
    if !init.status.success() {
        return None;
    }
    git_ok(&scratch, &["config", "--local", "core.autocrlf", "false"]);
    let git = Git::find(&scratch.work).ok()?;
    Some((scratch, git))
}

fn commit_bytes(scratch: &Scratch, rel: &str, bytes: &[u8]) {
    let target = scratch.work.join(rel);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&target, bytes).unwrap();
    git_ok(scratch, &["add", "--", rel]);
    git_ok(scratch, &["commit", "-q", "-m", "commit"]);
}

fn head_hex(scratch: &Scratch) -> String {
    let out = git_ok(scratch, &["rev-parse", "HEAD"]);
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn make_cfg(autocrlf: AutoCrlf) -> GitConfig {
    GitConfig {
        autocrlf,
        eol: Eol::Native,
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
        filters: std::collections::BTreeMap::new(),
        lfs_storage: None,
        hooks_path: None,
    }
}

/// Resets the index to `base_rev`, then runs `read-tree --reset <target_rev>`
/// so entries differing between `base_rev` and `target_rev` have zeroed stats.
fn prepare_zeroed_index(scratch: &Scratch, base_rev: &str, target_rev: &str) -> Vec<u8> {
    git_ok(scratch, &["read-tree", "--reset", base_rev]);
    git_ok(scratch, &["read-tree", "--reset", target_rev]);
    fs::read(scratch.git_dir().join("index")).unwrap()
}

fn write_index_and_status(scratch: &Scratch, buf: &[u8]) -> String {
    fs::write(scratch.git_dir().join("index"), buf).unwrap();
    let out = git_ok(scratch, &["status", "--porcelain", "--untracked-files=no"]);
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn empty_zeroed_returns_unchanged_without_reading_attributes() {
    let Some((scratch, git)) = init_scratch("empty-zeroed") else {
        return;
    };
    commit_bytes(&scratch, ".gitattributes", b"*.txt filter=custom\n");
    commit_bytes(&scratch, "a.txt", b"hello\n");
    let mut buf = fs::read(scratch.git_dir().join("index")).unwrap();
    let mut cfg = make_cfg(AutoCrlf::True);
    cfg.attributes_file = Some(PathBuf::from("~/would-trigger-fallback"));

    let _ = take_disk_attribute_reads();
    let outcome = refresh_zeroed_entries(&git, &cfg, &mut buf);
    assert_eq!(outcome, TargetedRefresh::Unchanged);
    assert_eq!(
        take_disk_attribute_reads(),
        0,
        "empty zeroed list must not read any attribute files"
    );
}

#[test]
fn autocrlf_true_and_input_refresh_crlf_working_tree_in_process() {
    let Some((scratch, git)) = init_scratch("autocrlf") else {
        return;
    };
    commit_bytes(&scratch, "a.txt", b"one\n");
    let first = head_hex(&scratch);

    for (git_val, cfg_val) in [("true", AutoCrlf::True), ("input", AutoCrlf::Input)] {
        git_ok(&scratch, &["config", "--local", "core.autocrlf", git_val]);
        // Write CRLF in working tree; Git stores LF in index/blob.
        commit_bytes(&scratch, "a.txt", format!("two-{git_val}\r\n").as_bytes());
        let second = head_hex(&scratch);
        let mut buf = prepare_zeroed_index(&scratch, &first, &second);
        let cfg = make_cfg(cfg_val);

        let outcome = refresh_zeroed_entries(&git, &cfg, &mut buf);
        assert_eq!(outcome, TargetedRefresh::Updated, "autocrlf={git_val}");
        let status = write_index_and_status(&scratch, &buf);
        assert!(
            status.is_empty(),
            "expected clean status for autocrlf={git_val}, got: {status}"
        );
    }

    // Dirty working-tree edit must remain zeroed and reported as modified.
    let head = head_hex(&scratch);
    let mut buf = prepare_zeroed_index(&scratch, &first, &head);
    fs::write(scratch.work.join("a.txt"), b"dirty\r\n").unwrap();
    let outcome = refresh_zeroed_entries(&git, &make_cfg(AutoCrlf::True), &mut buf);
    assert_eq!(outcome, TargetedRefresh::Unchanged);
    let status = write_index_and_status(&scratch, &buf);
    assert!(
        status.contains(" M a.txt"),
        "expected dirty a.txt, got: {status}"
    );
}

#[test]
fn gitattributes_text_binary_nested_info_and_global_refresh_in_process() {
    let Some((scratch, git)) = init_scratch("attrs-matrix") else {
        return;
    };
    commit_bytes(&scratch, "base.txt", b"base\n");
    let first = head_hex(&scratch);

    // Set up global attributes file, root .gitattributes, nested .gitattributes,
    // and $GIT_DIR/info/attributes.
    let global_path = scratch.root.join("global-attrs");
    fs::write(&global_path, b"*.glob text\n").unwrap();
    git_ok(
        &scratch,
        &[
            "config",
            "--local",
            "core.attributesFile",
            global_path.to_str().unwrap(),
        ],
    );
    fs::create_dir_all(scratch.git_dir().join("info")).unwrap();
    fs::write(
        scratch.git_dir().join("info/attributes"),
        b"sub/info.txt text\n",
    )
    .unwrap();

    commit_bytes(
        &scratch,
        ".gitattributes",
        b"*.txt text\n*.bin binary\n*.eol eol=crlf\n*.leg crlf\n*.other filter=custom\n",
    );
    commit_bytes(&scratch, "sub/.gitattributes", b"*.txt -text\n");

    // Add files with CRLF content; text/eol/leg/glob/info normalize to LF in Git,
    // while binary and sub/*.txt (-text) stay raw CRLF in Git.
    commit_bytes(&scratch, "root.txt", b"hello\r\n");
    commit_bytes(&scratch, "data.bin", b"raw\r\n");
    commit_bytes(&scratch, "line.eol", b"crlf\r\n");
    commit_bytes(&scratch, "old.leg", b"legacy\r\n");
    commit_bytes(&scratch, "from.glob", b"global\r\n");
    commit_bytes(&scratch, "sub/raw.txt", b"sub-binary\r\n");
    commit_bytes(&scratch, "sub/info.txt", b"info-text\r\n");
    let second = head_hex(&scratch);

    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let mut cfg = make_cfg(AutoCrlf::False);
    cfg.attributes_file = Some(global_path);

    let outcome = refresh_zeroed_entries(&git, &cfg, &mut buf);
    assert_eq!(outcome, TargetedRefresh::Updated);
    let status = write_index_and_status(&scratch, &buf);
    assert!(status.is_empty(), "expected clean status, got: {status}");
}

#[test]
fn legacy_crlf_blob_auto_vs_explicit_text() {
    let Some((scratch, git)) = init_scratch("legacy-crlf") else {
        return;
    };
    commit_bytes(&scratch, "a.txt", b"initial\n");
    let first = head_hex(&scratch);

    // Commit raw CRLF bytes with autocrlf=false so the index blob contains CRLF.
    commit_bytes(&scratch, "a.txt", b"legacy\r\n");
    let second = head_hex(&scratch);

    // Case 1: core.autocrlf=true (Treatment::Auto) accepts legacy CRLF blob.
    git_ok(&scratch, &["config", "--local", "core.autocrlf", "true"]);
    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(&git, &make_cfg(AutoCrlf::True), &mut buf);
    assert_eq!(outcome, TargetedRefresh::Updated);
    let status = write_index_and_status(&scratch, &buf);
    assert!(
        status.is_empty(),
        "autocrlf=true should treat legacy CRLF blob as clean: {status}"
    );

    // Case 2: core.autocrlf=false + `*.txt text=auto` accepts legacy CRLF blob.
    git_ok(&scratch, &["config", "--local", "core.autocrlf", "false"]);
    fs::write(scratch.work.join(".gitattributes"), b"*.txt text=auto\n").unwrap();
    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(&git, &make_cfg(AutoCrlf::False), &mut buf);
    assert_eq!(outcome, TargetedRefresh::Updated);
    let status = write_index_and_status(&scratch, &buf);
    assert!(
        status.is_empty(),
        "text=auto should treat legacy CRLF blob as clean: {status}"
    );

    // Case 3: explicit `*.txt text` must NOT mark legacy CRLF blob stat-clean.
    fs::write(scratch.work.join(".gitattributes"), b"*.txt text\n").unwrap();
    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(&git, &make_cfg(AutoCrlf::False), &mut buf);
    assert_eq!(outcome, TargetedRefresh::Unchanged);
    let status = write_index_and_status(&scratch, &buf);
    assert!(
        status.contains(" M a.txt"),
        "explicit text must report legacy CRLF blob as modified: {status}"
    );
}

#[test]
fn fallback_guardrails_delegated_expansion_oversized_and_missing_tracked_attrs() {
    let Some((scratch, git)) = init_scratch("fallback-guardrails") else {
        return;
    };
    commit_bytes(&scratch, "a.txt", b"one\n");
    let first = head_hex(&scratch);
    commit_bytes(&scratch, "a.txt", b"two\n");
    let second = head_hex(&scratch);

    // 1. Delegated attributes: filter, ident, working-tree-encoding.
    for rule in [
        b"*.txt filter=custom\n".as_slice(),
        b"*.txt ident\n".as_slice(),
        b"*.txt working-tree-encoding=UTF-16\n".as_slice(),
    ] {
        fs::write(scratch.work.join(".gitattributes"), rule).unwrap();
        let mut buf = prepare_zeroed_index(&scratch, &first, &second);
        let outcome = refresh_zeroed_entries(&git, &make_cfg(AutoCrlf::False), &mut buf);
        assert_eq!(
            outcome,
            TargetedRefresh::FallbackToGit,
            "rule {:?} must fall back",
            String::from_utf8_lossy(rule)
        );
    }
    fs::remove_file(scratch.work.join(".gitattributes")).unwrap();

    // 2. core.attributesFile with `~` or `%(prefix)/` expansion.
    for path in ["~/gitattributes", "%(prefix)/etc/gitattributes"] {
        let mut cfg = make_cfg(AutoCrlf::False);
        cfg.attributes_file = Some(PathBuf::from(path));
        let mut buf = prepare_zeroed_index(&scratch, &first, &second);
        let outcome = refresh_zeroed_entries(&git, &cfg, &mut buf);
        assert_eq!(
            outcome,
            TargetedRefresh::FallbackToGit,
            "core.attributesFile={path} must fall back"
        );
    }

    // 3. Oversized .gitattributes (> MAX_ATTRIBUTES_FILE_BYTES).
    let oversized = scratch.work.join(".gitattributes");
    fs::File::create(&oversized)
        .unwrap()
        .set_len(MAX_ATTRIBUTES_FILE_BYTES + 1)
        .unwrap();
    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(&git, &make_cfg(AutoCrlf::False), &mut buf);
    assert_eq!(outcome, TargetedRefresh::FallbackToGit);
    fs::remove_file(&oversized).unwrap();

    // 4. Tracked .gitattributes in ancestor directory missing from working tree.
    commit_bytes(&scratch, "sub/.gitattributes", b"*.txt text\n");
    let with_sub_attr = head_hex(&scratch);
    commit_bytes(&scratch, "sub/child.txt", b"child\n");
    let with_child = head_hex(&scratch);
    commit_bytes(&scratch, "other/sibling.txt", b"sibling\n");
    let with_sibling = head_hex(&scratch);

    fs::remove_file(scratch.work.join("sub/.gitattributes")).unwrap();
    // Zeroed entry under `sub/` sees missing tracked `sub/.gitattributes` -> fallback.
    let mut buf = prepare_zeroed_index(&scratch, &with_sub_attr, &with_child);
    let outcome = refresh_zeroed_entries(&git, &make_cfg(AutoCrlf::False), &mut buf);
    assert_eq!(
        outcome,
        TargetedRefresh::FallbackToGit,
        "missing tracked ancestor .gitattributes must fall back"
    );
    // Zeroed entry under `other/` does not have `sub` as ancestor -> refreshes in process.
    // First refresh `sub/child.txt` so only `other/sibling.txt` is zeroed.
    fs::write(scratch.work.join("sub/.gitattributes"), b"*.txt text\n").unwrap();
    git_ok(&scratch, &["read-tree", "--reset", &with_child]);
    git_ok(&scratch, &["update-index", "-q", "--refresh"]);
    fs::remove_file(scratch.work.join("sub/.gitattributes")).unwrap();
    git_ok(&scratch, &["read-tree", "--reset", &with_sibling]);
    let mut buf = fs::read(scratch.git_dir().join("index")).unwrap();
    let outcome = refresh_zeroed_entries(&git, &make_cfg(AutoCrlf::False), &mut buf);
    assert_eq!(
        outcome,
        TargetedRefresh::Updated,
        "missing tracked .gitattributes in unrelated directory should not force fallback"
    );
    // Restore file before split-index check.
    fs::write(scratch.work.join("sub/.gitattributes"), b"*.txt text\n").unwrap();

    // 5. Split-index ("link" extension) still falls back.
    git_ok(&scratch, &["update-index", "--split-index"]);
    let mut buf = fs::read(scratch.git_dir().join("index")).unwrap();
    assert_eq!(
        refresh_zeroed_entries(&git, &make_cfg(AutoCrlf::False), &mut buf),
        TargetedRefresh::FallbackToGit,
        "split-index must still fall back"
    );
}
