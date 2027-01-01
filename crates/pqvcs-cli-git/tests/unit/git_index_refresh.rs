use std::process::{Command, Output};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fs, path::PathBuf};

use pqvcs_cli_git::git::attributes::take_disk_attribute_reads;
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config::{AutoCrlf, Eol, GitConfig, RefStorage};
use pqvcs_cli_git::git::{
    index::refresh::{refresh_zeroed_entries, stat_fields_from_mtime, TargetedRefresh},
    MAX_ATTRIBUTES_FILE_BYTES,
};
use pqvcs_kernel::git::ObjectFormat;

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
    let outcome = refresh_zeroed_entries(&git, &cfg, &mut buf, SystemTime::now());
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

        let outcome = refresh_zeroed_entries(&git, &cfg, &mut buf, SystemTime::now());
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
    let outcome =
        refresh_zeroed_entries(&git, &make_cfg(AutoCrlf::True), &mut buf, SystemTime::now());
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

    let outcome = refresh_zeroed_entries(&git, &cfg, &mut buf, SystemTime::now());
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
    let outcome =
        refresh_zeroed_entries(&git, &make_cfg(AutoCrlf::True), &mut buf, SystemTime::now());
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
    let outcome = refresh_zeroed_entries(
        &git,
        &make_cfg(AutoCrlf::False),
        &mut buf,
        SystemTime::now(),
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    let status = write_index_and_status(&scratch, &buf);
    assert!(
        status.is_empty(),
        "text=auto should treat legacy CRLF blob as clean: {status}"
    );

    // Case 3: explicit `*.txt text` must NOT mark legacy CRLF blob stat-clean.
    fs::write(scratch.work.join(".gitattributes"), b"*.txt text\n").unwrap();
    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(
        &git,
        &make_cfg(AutoCrlf::False),
        &mut buf,
        SystemTime::now(),
    );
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

    // 1. Delegated attributes:
    //    - `filter` and `ident` verify only the zeroed path via targeted
    //      `git hash-object` and update stat fields in place.
    //    - invalid `working-tree-encoding=UTF-16` on UTF-8 content fails
    //      `git hash-object` and falls back to Git.
    for rule in [
        b"*.txt filter=custom\n".as_slice(),
        b"*.txt ident\n".as_slice(),
    ] {
        fs::write(scratch.work.join(".gitattributes"), rule).unwrap();
        let mut buf = prepare_zeroed_index(&scratch, &first, &second);
        let outcome = refresh_zeroed_entries(
            &git,
            &make_cfg(AutoCrlf::False),
            &mut buf,
            SystemTime::now(),
        );
        assert_eq!(
            outcome,
            TargetedRefresh::Updated,
            "rule {:?} should refresh zeroed entry via targeted hash-object",
            String::from_utf8_lossy(rule)
        );
        let status = write_index_and_status(&scratch, &buf);
        assert!(
            status.trim().is_empty(),
            "expected clean status after targeted refresh for {:?}, got: {status}",
            String::from_utf8_lossy(rule)
        );
    }
    // A failing required filter must fall back to Git.
    let status = Command::new("git")
        .args(["config", "filter.broken.clean", "exit 1"])
        .current_dir(&scratch.work)
        .status()
        .unwrap();
    assert!(status.success());
    let status = Command::new("git")
        .args(["config", "filter.broken.required", "true"])
        .current_dir(&scratch.work)
        .status()
        .unwrap();
    assert!(status.success());
    fs::write(
        scratch.work.join(".gitattributes"),
        b"*.txt filter=broken\n",
    )
    .unwrap();
    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(
        &git,
        &make_cfg(AutoCrlf::False),
        &mut buf,
        SystemTime::now(),
    );
    assert_eq!(
        outcome,
        TargetedRefresh::FallbackToGit,
        "failing required filter must fall back"
    );
    fs::remove_file(scratch.work.join(".gitattributes")).unwrap();

    // 2. core.attributesFile with `~` or `%(prefix)/` expansion.
    for path in ["~/gitattributes", "%(prefix)/etc/gitattributes"] {
        let mut cfg = make_cfg(AutoCrlf::False);
        cfg.attributes_file = Some(PathBuf::from(path));
        let mut buf = prepare_zeroed_index(&scratch, &first, &second);
        let outcome = refresh_zeroed_entries(&git, &cfg, &mut buf, SystemTime::now());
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
    let outcome = refresh_zeroed_entries(
        &git,
        &make_cfg(AutoCrlf::False),
        &mut buf,
        SystemTime::now(),
    );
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
    let outcome = refresh_zeroed_entries(
        &git,
        &make_cfg(AutoCrlf::False),
        &mut buf,
        SystemTime::now(),
    );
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
    let outcome = refresh_zeroed_entries(
        &git,
        &make_cfg(AutoCrlf::False),
        &mut buf,
        SystemTime::now(),
    );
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
        refresh_zeroed_entries(
            &git,
            &make_cfg(AutoCrlf::False),
            &mut buf,
            SystemTime::now()
        ),
        TargetedRefresh::FallbackToGit,
        "split-index must still fall back"
    );
}

fn set_mtime(path: &std::path::Path, time: SystemTime) {
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(time)
        .unwrap();
}

fn ls_files_debug(scratch: &Scratch) -> String {
    let out = git_ok(scratch, &["ls-files", "--debug"]);
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn racy_entries_smudge_size_and_detect_same_second_same_size_edits() {
    let Some((scratch, git)) = init_scratch("racy-smudge") else {
        return;
    };
    commit_bytes(&scratch, "a.txt", b"initial\n");
    let first = head_hex(&scratch);
    commit_bytes(&scratch, "a.txt", b"hello");
    let second = head_hex(&scratch);

    let file = scratch.work.join("a.txt");
    let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_100);
    set_mtime(&file, t0);

    // Same-second index write timestamp must smudge file_size to 0.
    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(&git, &make_cfg(AutoCrlf::False), &mut buf, t0);
    assert_eq!(outcome, TargetedRefresh::Updated);
    fs::write(scratch.git_dir().join("index"), &buf).unwrap();
    let debug = ls_files_debug(&scratch);
    assert!(
        debug.contains("size: 0\t"),
        "racy entry must be smudged to size 0: {debug}"
    );

    // A same-tick same-size edit must be detected by both git status and git diff.
    fs::write(&file, b"world").unwrap();
    set_mtime(&file, t0);
    let status = String::from_utf8(
        git_ok(&scratch, &["status", "--porcelain", "--untracked-files=no"]).stdout,
    )
    .unwrap();
    assert!(
        status.contains(" M a.txt"),
        "git status must detect same-second same-size edit: {status}"
    );
    let diff = String::from_utf8(git_ok(&scratch, &["diff"]).stdout).unwrap();
    assert!(
        diff.contains("-hello") && diff.contains("+world"),
        "git diff must report same-second same-size edit: {diff}"
    );

    // Future file mtime relative to index write timestamp must also smudge.
    fs::write(&file, b"hello").unwrap();
    set_mtime(&file, t0);
    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(
        &git,
        &make_cfg(AutoCrlf::False),
        &mut buf,
        t0 - Duration::from_secs(5),
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    fs::write(scratch.git_dir().join("index"), &buf).unwrap();
    let debug = ls_files_debug(&scratch);
    assert!(
        debug.contains("size: 0\t"),
        "future-mtime entry must be smudged to size 0: {debug}"
    );
    assert!(write_index_and_status(&scratch, &buf).is_empty());

    // Strictly older file mtime must keep its full file_size.
    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(
        &git,
        &make_cfg(AutoCrlf::False),
        &mut buf,
        t0 + Duration::from_secs(5),
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    fs::write(scratch.git_dir().join("index"), &buf).unwrap();
    let debug = ls_files_debug(&scratch);
    assert!(
        debug.contains("size: 5\t"),
        "non-racy entry must retain real file size: {debug}"
    );
    assert!(write_index_and_status(&scratch, &buf).is_empty());
}

#[cfg(unix)]
#[test]
fn racy_symlink_entry_is_smudged() {
    use std::os::unix::fs::symlink;

    let Some((scratch, git)) = init_scratch("racy-symlink") else {
        return;
    };
    commit_bytes(&scratch, "a.txt", b"base\n");
    let first = head_hex(&scratch);

    let link = scratch.work.join("link");
    symlink("target", &link).unwrap();
    git_ok(&scratch, &["add", "--", "link"]);
    git_ok(&scratch, &["commit", "-q", "-m", "symlink"]);
    let second = head_hex(&scratch);
    let link_mtime = fs::symlink_metadata(&link).unwrap().modified().unwrap();

    // Same-second index write time smudges the symlink's size to 0.
    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(&git, &make_cfg(AutoCrlf::False), &mut buf, link_mtime);
    assert_eq!(outcome, TargetedRefresh::Updated);
    fs::write(scratch.git_dir().join("index"), &buf).unwrap();
    let debug = ls_files_debug(&scratch);
    let link_section = debug.split("link\n").nth(1).unwrap();
    assert!(
        link_section.contains("size: 0\t"),
        "racy symlink must be smudged to size 0: {link_section}"
    );
    assert!(write_index_and_status(&scratch, &buf).is_empty());

    // Strictly later index write time preserves the symlink target length.
    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(
        &git,
        &make_cfg(AutoCrlf::False),
        &mut buf,
        link_mtime + Duration::from_secs(5),
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    fs::write(scratch.git_dir().join("index"), &buf).unwrap();
    let debug = ls_files_debug(&scratch);
    let link_section = debug.split("link\n").nth(1).unwrap();
    assert!(
        link_section.contains("size: 6\t"),
        "non-racy symlink must retain target length: {link_section}"
    );
    assert!(write_index_and_status(&scratch, &buf).is_empty());
}

#[test]
fn non_unix_stat_fields_match_mingw_lstat_ctime_and_smudge_racy() {
    let mtime = UNIX_EPOCH + Duration::new(1_700_000_123, 456_789_000);
    let mut stat = stat_fields_from_mtime(mtime, 42).unwrap();
    assert_eq!(stat.ctime_sec, 1_700_000_123);
    assert_eq!(stat.ctime_nsec, 456_789_000);
    assert_eq!(stat.mtime_sec, 1_700_000_123);
    assert_eq!(stat.mtime_nsec, 456_789_000);
    assert_eq!(stat.dev, 0);
    assert_eq!(stat.ino, 0);
    assert_eq!(stat.uid, 0);
    assert_eq!(stat.gid, 0);
    assert_eq!(stat.file_size, 42);

    stat.smudge_if_racy(1_700_000_124);
    assert_eq!(stat.file_size, 42);
    stat.smudge_if_racy(1_700_000_123);
    assert_eq!(stat.file_size, 0);

    let pre_epoch = UNIX_EPOCH - Duration::from_secs(1);
    assert!(stat_fields_from_mtime(pre_epoch, 42).is_none());
}

#[cfg(unix)]
#[test]
fn targeted_refresh_hashes_only_zeroed_filtered_entries_and_detects_dirty() {
    let Some((scratch, git)) = init_scratch("targeted-refresh-filtered") else {
        return;
    };
    let count_log = scratch.work.join(".git/refresh-clean-count.log");
    fs::create_dir_all(scratch.work.join("tools")).unwrap();
    fs::write(
        scratch.work.join("tools/clean.sh"),
        format!(
            "printf '1\\n' >> {}\ntr a-z A-Z\n",
            pqvcs_cli_git::git::binary::test_support::shell_quote(&count_log)
        ),
    )
    .unwrap();
    git_ok(
        &scratch,
        &["config", "filter.up.clean", "sh tools/clean.sh"],
    );
    git_ok(&scratch, &["config", "filter.up.required", "true"]);
    fs::write(scratch.work.join(".gitattributes"), b"*.up filter=up\n").unwrap();
    for i in 0..10 {
        fs::write(
            scratch.work.join(format!("f_{i:02}.up")),
            format!("initial {i}\n"),
        )
        .unwrap();
    }
    git_ok(&scratch, &["add", "."]);
    git_ok(&scratch, &["commit", "-q", "-m", "initial"]);
    let first = head_hex(&scratch);

    // Edit only f_00.up in commit 2.
    fs::write(scratch.work.join("f_00.up"), b"updated zero\n").unwrap();
    git_ok(&scratch, &["add", "f_00.up"]);
    git_ok(&scratch, &["commit", "-q", "-m", "edit one"]);
    let second = head_hex(&scratch);

    // Refresh zeroed index: only the 1 zeroed path (f_00.up) may invoke the clean filter.
    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    fs::write(&count_log, b"").unwrap();
    let outcome = refresh_zeroed_entries(
        &git,
        &make_cfg(AutoCrlf::False),
        &mut buf,
        SystemTime::now() + Duration::from_secs(5),
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    let invocations = fs::read_to_string(&count_log).unwrap().lines().count();
    assert_eq!(
        invocations, 1,
        "targeted refresh must invoke filter only for the 1 zeroed path, got {invocations}"
    );
    assert!(write_index_and_status(&scratch, &buf).is_empty());

    // Now dirty f_00.up in the working tree: targeted refresh must NOT stamp clean stats.
    let mut buf_dirty = prepare_zeroed_index(&scratch, &first, &second);
    fs::write(scratch.work.join("f_00.up"), b"dirty working tree\n").unwrap();
    let outcome = refresh_zeroed_entries(
        &git,
        &make_cfg(AutoCrlf::False),
        &mut buf_dirty,
        SystemTime::now() + Duration::from_secs(5),
    );
    assert_eq!(outcome, TargetedRefresh::Unchanged);
    let status = write_index_and_status(&scratch, &buf_dirty);
    assert!(
        status.contains(" M f_00.up"),
        "dirty filtered entry must remain modified in git status: {status}"
    );
}

#[test]
fn refresh_dirc_entries_updates_in_memory_and_falls_back_on_broken_filter() {
    use pqvcs_cli_git::git::index::dirc::{self, DircEntry, StatFields};
    use pqvcs_cli_git::git::index::refresh::refresh_dirc_entries;

    let Some((scratch, git)) = init_scratch("refresh-dirc-entries") else {
        return;
    };
    commit_bytes(&scratch, "clean.txt", b"clean\n");
    commit_bytes(&scratch, "dirty.txt", b"committed\n");
    fs::write(scratch.work.join("dirty.txt"), b"modified-in-wt\n").unwrap();

    let raw = fs::read(scratch.git_dir().join("index")).unwrap();
    let parsed = dirc::parse_dirc(ObjectFormat::Sha1, &raw).unwrap();
    let mut entries: Vec<DircEntry> = parsed
        .entries
        .iter()
        .map(|entry| DircEntry {
            stat: StatFields::default(),
            mode: entry.mode,
            oid: entry.oid.to_vec(),
            skip_worktree: false,
            path: entry.path.to_vec(),
        })
        .collect();

    let outcome = refresh_dirc_entries(
        &git,
        &make_cfg(AutoCrlf::False),
        &mut entries,
        SystemTime::now() + Duration::from_secs(5),
        None,
    );
    assert_eq!(outcome, TargetedRefresh::Updated);

    let clean_entry = entries.iter().find(|e| e.path == b"clean.txt").unwrap();
    let dirty_entry = entries.iter().find(|e| e.path == b"dirty.txt").unwrap();
    assert_ne!(
        clean_entry.stat,
        StatFields::default(),
        "matching working-tree file must have its in-memory stat populated"
    );
    assert_eq!(
        dirty_entry.stat,
        StatFields::default(),
        "dirty working-tree file must remain zeroed"
    );

    // Serialize once after in-memory refresh and verify Git sees clean.txt clean and dirty.txt modified.
    let serialized = dirc::serialize_dirc(ObjectFormat::Sha1, &entries).unwrap();
    let status = write_index_and_status(&scratch, &serialized);
    assert!(
        status.contains(" M dirty.txt") && !status.contains("clean.txt"),
        "unexpected status after single serialize: {status}"
    );

    // Failing required filter must return FallbackToGit without mutating entries.
    git_ok(&scratch, &["config", "filter.broken.clean", "exit 1"]);
    git_ok(&scratch, &["config", "filter.broken.required", "true"]);
    fs::write(
        scratch.work.join(".gitattributes"),
        b"*.txt filter=broken\n",
    )
    .unwrap();
    for entry in &mut entries {
        entry.stat = StatFields::default();
    }
    let fallback = refresh_dirc_entries(
        &git,
        &make_cfg(AutoCrlf::False),
        &mut entries,
        SystemTime::now() + Duration::from_secs(5),
        None,
    );
    assert_eq!(fallback, TargetedRefresh::FallbackToGit);
    assert!(
        entries.iter().all(|e| e.stat == StatFields::default()),
        "FallbackToGit must leave entries unmutated"
    );
}

#[cfg(unix)]
#[test]
fn symlink_ancestor_leaves_entry_zeroed_and_blocks_external_gitattributes() {
    use pqvcs_cli_git::git::index::dirc::{self, StatFields};
    use std::os::unix::fs::symlink;

    let Some((scratch, git)) = init_scratch("symlink-ancestor") else {
        return;
    };
    commit_bytes(&scratch, "base.txt", b"base\n");
    let first = head_hex(&scratch);
    commit_bytes(&scratch, "sub/a.txt", b"hello\n");
    let second = head_hex(&scratch);

    // Configure a broken required filter; only the external .gitattributes enables it.
    git_ok(&scratch, &["config", "filter.broken.clean", "exit 1"]);
    git_ok(&scratch, &["config", "filter.broken.required", "true"]);

    let outside = scratch.root.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("a.txt"), b"hello\n").unwrap();
    fs::write(outside.join(".gitattributes"), b"*.txt filter=broken\n").unwrap();

    fs::remove_dir_all(scratch.work.join("sub")).unwrap();
    symlink(&outside, scratch.work.join("sub")).unwrap();

    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(
        &git,
        &make_cfg(AutoCrlf::False),
        &mut buf,
        SystemTime::now() + Duration::from_secs(5),
    );
    assert_eq!(
        outcome,
        TargetedRefresh::Unchanged,
        "symlink ancestor must not read external .gitattributes or stamp external file"
    );
    let parsed = dirc::parse_dirc(ObjectFormat::Sha1, &buf).unwrap();
    let entry = parsed
        .entries
        .iter()
        .find(|e| e.path.as_ref() == b"sub/a.txt")
        .unwrap();
    assert_eq!(
        entry.stat,
        StatFields::default(),
        "tracked entry behind symlink ancestor must remain zeroed"
    );
    let status_in_process = write_index_and_status(&scratch, &buf);

    // Compare against native `git update-index -q --refresh`.
    let native_buf = prepare_zeroed_index(&scratch, &first, &second);
    fs::write(scratch.git_dir().join("index"), &native_buf).unwrap();
    let _ = run_git(&scratch, &["update-index", "-q", "--refresh"]);
    let status_native = String::from_utf8(
        git_ok(&scratch, &["status", "--porcelain", "--untracked-files=no"]).stdout,
    )
    .unwrap();
    assert_eq!(status_in_process, status_native);

    // When sub/.gitattributes is tracked and blocked by a symlink ancestor, fall back to Git.
    fs::remove_file(scratch.work.join("sub")).unwrap();
    fs::create_dir_all(scratch.work.join("sub")).unwrap();
    commit_bytes(&scratch, "sub/.gitattributes", b"*.txt text\n");
    commit_bytes(&scratch, "sub/b.txt", b"world\n");
    let third = head_hex(&scratch);

    fs::remove_dir_all(scratch.work.join("sub")).unwrap();
    symlink(&outside, scratch.work.join("sub")).unwrap();

    let mut buf = prepare_zeroed_index(&scratch, &second, &third);
    let outcome = refresh_zeroed_entries(
        &git,
        &make_cfg(AutoCrlf::False),
        &mut buf,
        SystemTime::now() + Duration::from_secs(5),
    );
    assert_eq!(
        outcome,
        TargetedRefresh::FallbackToGit,
        "tracked .gitattributes blocked by symlink ancestor must fall back to Git"
    );
}

#[test]
fn ignorecase_rejects_case_mismatched_sibling_and_falls_back_on_case_collision() {
    use pqvcs_cli_git::git::index::dirc::{self, DircEntry, StatFields};
    use pqvcs_cli_git::git::index::refresh::refresh_dirc_entries;

    let Some((scratch, git)) = init_scratch("ignorecase-exact") else {
        return;
    };
    git_ok(&scratch, &["config", "--local", "core.ignorecase", "true"]);
    commit_bytes(&scratch, "base.txt", b"base\n");
    let first = head_hex(&scratch);
    commit_bytes(&scratch, "Sub/Item.txt", b"hello\n");
    let second = head_hex(&scratch);

    // Replace `Sub/Item.txt` on disk with lowercase `sub/item.txt` while the index
    // tracks `Sub/Item.txt`.
    fs::remove_dir_all(scratch.work.join("Sub")).unwrap();
    fs::create_dir_all(scratch.work.join("sub")).unwrap();
    fs::write(scratch.work.join("sub/item.txt"), b"hello\n").unwrap();

    let mut cfg = make_cfg(AutoCrlf::False);
    cfg.ignorecase = true;

    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(
        &git,
        &cfg,
        &mut buf,
        SystemTime::now() + Duration::from_secs(5),
    );
    assert_eq!(
        outcome,
        TargetedRefresh::Unchanged,
        "core.ignorecase must not stamp stat metadata from differently cased sibling"
    );
    let parsed = dirc::parse_dirc(ObjectFormat::Sha1, &buf).unwrap();
    let entry = parsed
        .entries
        .iter()
        .find(|e| e.path.as_ref() == b"Sub/Item.txt")
        .unwrap();
    assert_eq!(entry.stat, StatFields::default());
    let status_in_process = write_index_and_status(&scratch, &buf);

    let native_buf = prepare_zeroed_index(&scratch, &first, &second);
    fs::write(scratch.git_dir().join("index"), &native_buf).unwrap();
    let _ = run_git(&scratch, &["update-index", "-q", "--refresh"]);
    let status_native = String::from_utf8(
        git_ok(&scratch, &["status", "--porcelain", "--untracked-files=no"]).stdout,
    )
    .unwrap();
    assert_eq!(status_in_process, status_native);

    // Case-colliding index entries under core.ignorecase must fall back to Git.
    let mut entries = vec![
        DircEntry {
            stat: StatFields::default(),
            mode: 0o100644,
            oid: entry.oid.to_vec(),
            skip_worktree: false,
            path: b"Case.txt".to_vec(),
        },
        DircEntry {
            stat: StatFields::default(),
            mode: 0o100644,
            oid: entry.oid.to_vec(),
            skip_worktree: false,
            path: b"case.txt".to_vec(),
        },
    ];
    let outcome_dirc = refresh_dirc_entries(
        &git,
        &cfg,
        &mut entries,
        SystemTime::now() + Duration::from_secs(5),
        None,
    );
    assert_eq!(outcome_dirc, TargetedRefresh::FallbackToGit);
    assert!(entries.iter().all(|e| e.stat == StatFields::default()));

    let mut serialized = dirc::serialize_dirc(ObjectFormat::Sha1, &entries).unwrap();
    let outcome_buf = refresh_zeroed_entries(
        &git,
        &cfg,
        &mut serialized,
        SystemTime::now() + Duration::from_secs(5),
    );
    assert_eq!(outcome_buf, TargetedRefresh::FallbackToGit);
}
