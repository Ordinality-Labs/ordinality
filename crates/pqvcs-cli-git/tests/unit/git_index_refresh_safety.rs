use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqvcs_cli_core::wc::portable::Normalization;
use pqvcs_kernel::git::ObjectFormat;

use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config::{AutoCrlf, Eol, GitConfig, RefStorage};
use pqvcs_cli_git::git::index::dirc::{self, StatFields};
use pqvcs_cli_git::git::index::refresh::{refresh_zeroed_entries, TargetedRefresh};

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
        let root = pqvcs_cli_core::test_tmp::temp_root().join(format!(
            "ord-refresh-safety-{name}-{}-{stamp}",
            std::process::id()
        ));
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
        .env("GIT_AUTHOR_NAME", "Refresh Safety Test")
        .env("GIT_AUTHOR_EMAIL", "refresh-safety@ord.invalid")
        .env("GIT_COMMITTER_NAME", "Refresh Safety Test")
        .env("GIT_COMMITTER_EMAIL", "refresh-safety@ord.invalid");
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

fn make_cfg() -> GitConfig {
    GitConfig {
        autocrlf: AutoCrlf::False,
        eol: Eol::Native,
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
        worktree: None,
        bare: false,
        filters: std::collections::BTreeMap::new(),
        filter_required: std::collections::BTreeSet::new(),
        non_deterministic_filters: std::collections::BTreeSet::new(),
        lfs_storage: None,
        hooks_path: None,
        partial_clone_remote: None,
        branch_remotes: std::collections::BTreeMap::new(),
        branch_merges: std::collections::BTreeMap::new(),
        remote_fetches: std::collections::BTreeMap::new(),
    }
}

fn prepare_zeroed_index(scratch: &Scratch, base_rev: &str, target_rev: &str) -> Vec<u8> {
    git_ok(scratch, &["read-tree", "--reset", base_rev]);
    git_ok(scratch, &["read-tree", "--reset", target_rev]);
    fs::read(scratch.git_dir().join("index")).unwrap()
}

#[cfg(unix)]
#[test]
fn delegated_entries_behind_symlink_ancestor_do_not_stamp_or_read_external() {
    use std::os::unix::fs::symlink;

    let Some((scratch, git)) = init_scratch("delegated-symlink-ancestor") else {
        return;
    };
    let count_log = scratch.work.join(".git/spy-filter.log");
    fs::create_dir_all(scratch.work.join("tools")).unwrap();
    fs::write(
        scratch.work.join("tools/spy.sh"),
        format!(
            "printf '1\\n' >> {}\ncat\n",
            pqvcs_cli_git::git::binary::test_support::shell_quote(&count_log)
        ),
    )
    .unwrap();
    git_ok(&scratch, &["config", "filter.spy.clean", "sh tools/spy.sh"]);
    git_ok(&scratch, &["config", "filter.spy.required", "true"]);

    commit_bytes(
        &scratch,
        ".gitattributes",
        b"*.flt filter=spy\n*.id ident\n*.enc working-tree-encoding=UTF-8\n",
    );
    let first = head_hex(&scratch);

    // Include both batch-safe paths and a quoted path (exercising the single-path branch).
    commit_bytes(&scratch, "dir/batch.flt", b"filtered\n");
    commit_bytes(&scratch, "dir/quote\"single.flt", b"single-filtered\n");
    commit_bytes(&scratch, "dir/file.id", b"$Id$\n");
    commit_bytes(&scratch, "dir/file.enc", b"encoded\n");
    let second = head_hex(&scratch);

    let outside = scratch.root.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("batch.flt"), b"filtered\n").unwrap();
    fs::write(outside.join("quote\"single.flt"), b"single-filtered\n").unwrap();
    fs::write(outside.join("file.id"), b"$Id$\n").unwrap();
    fs::write(outside.join("file.enc"), b"encoded\n").unwrap();

    fs::remove_dir_all(scratch.work.join("dir")).unwrap();
    symlink(&outside, scratch.work.join("dir")).unwrap();

    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    fs::write(&count_log, b"").unwrap();
    let outcome = refresh_zeroed_entries(
        &git,
        &make_cfg(),
        &mut buf,
        SystemTime::now() + Duration::from_secs(5),
    );
    assert_eq!(
        outcome,
        TargetedRefresh::Unchanged,
        "delegated entries behind symlink ancestor must not be stamped"
    );
    assert!(
        fs::read_to_string(&count_log).unwrap().is_empty(),
        "clean filter must never run on files behind a symlink ancestor"
    );
    let parsed = dirc::parse_dirc(ObjectFormat::Sha1, &buf).unwrap();
    for path in [
        b"dir/batch.flt".as_slice(),
        b"dir/quote\"single.flt".as_slice(),
        b"dir/file.id".as_slice(),
        b"dir/file.enc".as_slice(),
    ] {
        let entry = parsed.entries.iter().find(|e| e.path == path).unwrap();
        assert_eq!(
            entry.stat,
            StatFields::default(),
            "delegated entry {:?} behind symlink ancestor must stay zeroed",
            String::from_utf8_lossy(path)
        );
    }
}

#[cfg(windows)]
#[test]
fn windows_junction_ancestor_rejected_for_stat_refresh_and_attributes() {
    let Some((scratch, git)) = init_scratch("windows-junction") else {
        return;
    };
    commit_bytes(&scratch, "base.txt", b"base\n");
    let first = head_hex(&scratch);
    commit_bytes(&scratch, "sub/a.txt", b"hello\n");
    let second = head_hex(&scratch);

    git_ok(&scratch, &["config", "filter.broken.clean", "exit 1"]);
    git_ok(&scratch, &["config", "filter.broken.required", "true"]);

    let outside = scratch.root.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("a.txt"), b"hello\n").unwrap();
    fs::write(outside.join(".gitattributes"), b"*.txt filter=broken\n").unwrap();

    let sub = scratch.work.join("sub");
    fs::remove_dir_all(&sub).unwrap();
    let mklink = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&sub)
        .arg(&outside)
        .output()
        .unwrap();
    assert!(mklink.status.success(), "mklink /J failed: {mklink:?}");

    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(
        &git,
        &make_cfg(),
        &mut buf,
        SystemTime::now() + Duration::from_secs(5),
    );
    assert_eq!(
        outcome,
        TargetedRefresh::Unchanged,
        "junction ancestor must not load external .gitattributes or stamp external file"
    );
    let parsed = dirc::parse_dirc(ObjectFormat::Sha1, &buf).unwrap();
    let entry = parsed
        .entries
        .iter()
        .find(|e| e.path.as_ref() == b"sub/a.txt")
        .unwrap();
    assert_eq!(entry.stat, StatFields::default());

    // Tracked sub/.gitattributes behind a Windows junction must trigger FallbackToGit.
    fs::remove_dir(&sub).unwrap();
    fs::create_dir_all(&sub).unwrap();
    commit_bytes(&scratch, "sub/.gitattributes", b"*.txt text\n");
    commit_bytes(&scratch, "sub/b.txt", b"world\n");
    let third = head_hex(&scratch);

    fs::remove_dir_all(&sub).unwrap();
    let mklink = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&sub)
        .arg(&outside)
        .output()
        .unwrap();
    assert!(mklink.status.success(), "mklink /J failed: {mklink:?}");

    let mut buf = prepare_zeroed_index(&scratch, &second, &third);
    let outcome = refresh_zeroed_entries(
        &git,
        &make_cfg(),
        &mut buf,
        SystemTime::now() + Duration::from_secs(5),
    );
    assert_eq!(
        outcome,
        TargetedRefresh::FallbackToGit,
        "tracked .gitattributes blocked by Windows junction must fall back to Git"
    );
    let _ = fs::remove_dir(&sub);
}

#[test]
fn many_nested_directories_refresh_in_process_within_fd_cache_cap() {
    let Some((scratch, git)) = init_scratch("fd-cache-cap") else {
        return;
    };
    commit_bytes(&scratch, "base.txt", b"base\n");
    let first = head_hex(&scratch);

    // Create 80 nested directories (exceeding the 64-FD Unix cache cap).
    for i in 0..80 {
        let dir = scratch.work.join(format!("d{i:03}/sub"));
        fs::create_dir_all(&dir).unwrap();
        if i % 20 == 0 {
            fs::write(dir.join(".gitattributes"), b"*.txt text\n").unwrap();
        }
        fs::write(dir.join("file.txt"), format!("content-{i}\n")).unwrap();
    }
    git_ok(&scratch, &["add", "."]);
    git_ok(&scratch, &["commit", "-q", "-m", "many dirs"]);
    let second = head_hex(&scratch);

    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(
        &git,
        &make_cfg(),
        &mut buf,
        SystemTime::now() + Duration::from_secs(5),
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    fs::write(scratch.git_dir().join("index"), &buf).unwrap();
    let status = String::from_utf8(
        git_ok(&scratch, &["status", "--porcelain", "--untracked-files=no"]).stdout,
    )
    .unwrap();
    assert!(status.is_empty(), "expected clean status, got: {status}");
}
