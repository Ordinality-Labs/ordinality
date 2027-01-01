use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config::{self, AutoCrlf, Eol, GitConfig, RefStorage};
use pqvcs_cli_git::git::export::{export_with_config, ExportStatHints, VerifiedExportStat};
use pqvcs_cli_git::git::index::dirc::{self, DircEntry, StatFields};
use pqvcs_cli_git::git::index::refresh::{
    refresh_dirc_entries, take_regular_file_open_count, take_regular_file_stat_count,
    TargetedRefresh,
};
use pqvcs_cli_git::git::mapping;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::{encoding::Canonical, record::op_type, store::ObjectStore};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
            "ord-refresh-hints-{name}-{}-{stamp}",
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
        .env("GIT_AUTHOR_NAME", "Hint Test")
        .env("GIT_AUTHOR_EMAIL", "hint@ord.invalid")
        .env("GIT_COMMITTER_NAME", "Hint Test")
        .env("GIT_COMMITTER_EMAIL", "hint@ord.invalid");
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

fn make_cfg() -> GitConfig {
    GitConfig {
        autocrlf: AutoCrlf::False,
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
        filters: BTreeMap::new(),
        filter_required: BTreeSet::new(),
        non_deterministic_filters: BTreeSet::new(),
        lfs_storage: None,
        hooks_path: None,
        partial_clone_remote: None,
        partial_clone_filter: None,
        branch_remotes: BTreeMap::new(),
        branch_merges: BTreeMap::new(),
        local_tracking_branches: BTreeSet::new(),
        remote_fetches: BTreeMap::new(),
    }
}

fn write_index_and_status(scratch: &Scratch, buf: &[u8]) -> String {
    fs::write(scratch.git_dir().join("index"), buf).unwrap();
    let out = git_ok(scratch, &["status", "--porcelain"]);
    String::from_utf8(out.stdout).unwrap()
}

#[cfg(unix)]
fn stat_fields_from_path(path: &Path) -> StatFields {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path).unwrap();
    StatFields {
        ctime_sec: u32::try_from(meta.ctime()).unwrap(),
        ctime_nsec: u32::try_from(meta.ctime_nsec()).unwrap(),
        mtime_sec: u32::try_from(meta.mtime()).unwrap(),
        mtime_nsec: u32::try_from(meta.mtime_nsec()).unwrap(),
        dev: meta.dev() as u32,
        ino: meta.ino() as u32,
        uid: meta.uid(),
        gid: meta.gid(),
        file_size: meta.size() as u32,
    }
}

#[cfg(not(unix))]
fn stat_fields_from_path(path: &Path) -> StatFields {
    use pqvcs_cli_git::git::index::refresh::stat_fields_from_mtime;
    let meta = fs::symlink_metadata(path).unwrap();
    stat_fields_from_mtime(meta.modified().unwrap(), meta.len()).unwrap()
}

fn configure_counting_upper_filter(work: &Path, count_log: &Path, run_git_fn: impl Fn(&[&str])) {
    let log_str = count_log.to_string_lossy().replace('\\', "/");
    let clean_cmd = format!("sh -c 'echo x >> \"{log_str}\"; tr a-z A-Z'");
    run_git_fn(&["config", "filter.upper.clean", &clean_cmd]);
    run_git_fn(&["config", "filter.upper.smudge", "cat"]);
    fs::write(work.join(".gitattributes"), b"*.up filter=upper\n").unwrap();
}

fn count_invocations(count_log: &Path) -> usize {
    fs::read_to_string(count_log)
        .map(|s| s.lines().count())
        .unwrap_or(0)
}

fn zeroed_entries_from_index(git_dir: &Path) -> Vec<DircEntry> {
    let raw = fs::read(git_dir.join("index")).unwrap();
    let parsed = dirc::parse_dirc(ObjectFormat::Sha1, &raw).unwrap();
    parsed
        .entries
        .iter()
        .map(|entry| DircEntry {
            stat: StatFields::default(),
            mode: entry.mode,
            oid: entry.oid.to_vec(),
            skip_worktree: false,
            path: entry.path.to_vec(),
        })
        .collect()
}

#[test]
fn refresh_dirc_entries_reuses_export_hint_without_invoking_hash_object() {
    let Some((scratch, git)) = init_scratch("hint-skip-filter") else {
        return;
    };
    let count_log = scratch.root.join("filter-calls.log");
    configure_counting_upper_filter(&scratch.work, &count_log, |args| {
        git_ok(&scratch, args);
    });
    fs::write(scratch.work.join("f_00.up"), b"hello world\n").unwrap();
    git_ok(&scratch, &["add", ".gitattributes", "f_00.up"]);
    git_ok(&scratch, &["commit", "-q", "-m", "add filtered file"]);

    // Reset filter counter after commit so any invocation during refresh fails the test.
    fs::write(&count_log, b"").unwrap();

    let mut entries = zeroed_entries_from_index(&scratch.git_dir());
    let f_entry = entries.iter().find(|e| e.path == b"f_00.up").unwrap();
    let mut hints = HashMap::new();
    hints.insert(
        b"f_00.up".to_vec(),
        VerifiedExportStat {
            mode: f_entry.mode,
            oid: GitId::new(ObjectFormat::Sha1, &f_entry.oid).unwrap(),
            stat: stat_fields_from_path(&scratch.work.join("f_00.up")),
        },
    );

    let outcome = refresh_dirc_entries(
        &git,
        &make_cfg(),
        &mut entries,
        SystemTime::now() + Duration::from_secs(5),
        Some(&hints),
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    assert_eq!(
        count_invocations(&count_log),
        0,
        "refresh_dirc_entries must not invoke git hash-object / clean filter when export hint matches"
    );

    let f_entry = entries.iter().find(|e| e.path == b"f_00.up").unwrap();
    assert_ne!(f_entry.stat, StatFields::default());
    let serialized = dirc::serialize_dirc(ObjectFormat::Sha1, &entries).unwrap();
    let status = write_index_and_status(&scratch, &serialized);
    assert!(
        status.is_empty(),
        "working tree must be clean after hint-assisted refresh: {status}"
    );
}

#[test]
fn refresh_dirc_entries_invalidates_hint_on_concurrent_edit_and_runs_full_verification() {
    let Some((scratch, git)) = init_scratch("hint-concurrent-edit") else {
        return;
    };
    let count_log = scratch.root.join("filter-calls.log");
    configure_counting_upper_filter(&scratch.work, &count_log, |args| {
        git_ok(&scratch, args);
    });
    fs::write(scratch.work.join("f_00.up"), b"initial content\n").unwrap();
    git_ok(&scratch, &["add", ".gitattributes", "f_00.up"]);
    git_ok(&scratch, &["commit", "-q", "-m", "add filtered file"]);

    let mut entries = zeroed_entries_from_index(&scratch.git_dir());
    let f_entry = entries.iter().find(|e| e.path == b"f_00.up").unwrap();
    let mut hints = HashMap::new();
    hints.insert(
        b"f_00.up".to_vec(),
        VerifiedExportStat {
            mode: f_entry.mode,
            oid: GitId::new(ObjectFormat::Sha1, &f_entry.oid).unwrap(),
            stat: stat_fields_from_path(&scratch.work.join("f_00.up")),
        },
    );

    // Simulate a concurrent edit between export and index refresh.
    fs::write(
        scratch.work.join("f_00.up"),
        b"concurrent edit after export!\n",
    )
    .unwrap();
    fs::write(&count_log, b"").unwrap();

    let outcome = refresh_dirc_entries(
        &git,
        &make_cfg(),
        &mut entries,
        SystemTime::now() + Duration::from_secs(5),
        Some(&hints),
    );
    // `.gitattributes` was refreshed in process while `f_00.up` had to fall back to verification.
    assert_eq!(outcome, TargetedRefresh::Updated);
    assert_eq!(
        count_invocations(&count_log),
        1,
        "concurrent edit must invalidate export hint and trigger full clean-filter verification"
    );
    let f_entry = entries.iter().find(|e| e.path == b"f_00.up").unwrap();
    assert_eq!(
        f_entry.stat,
        StatFields::default(),
        "concurrently edited file must remain zeroed in index"
    );
    let serialized = dirc::serialize_dirc(ObjectFormat::Sha1, &entries).unwrap();
    let status = write_index_and_status(&scratch, &serialized);
    assert!(
        status.contains(" M f_00.up"),
        "git status must report the concurrent edit: {status}"
    );
}

#[test]
fn refresh_dirc_entries_smudges_racy_export_hint_to_zero_file_size() {
    let Some((scratch, git)) = init_scratch("hint-racy") else {
        return;
    };
    let count_log = scratch.root.join("filter-calls.log");
    configure_counting_upper_filter(&scratch.work, &count_log, |args| {
        git_ok(&scratch, args);
    });
    fs::write(scratch.work.join("f_00.up"), b"same-sec\n").unwrap();
    git_ok(&scratch, &["add", ".gitattributes", "f_00.up"]);
    git_ok(&scratch, &["commit", "-q", "-m", "add filtered file"]);

    fs::write(&count_log, b"").unwrap();
    let mut entries = zeroed_entries_from_index(&scratch.git_dir());
    let f_entry = entries.iter().find(|e| e.path == b"f_00.up").unwrap();
    let stat = stat_fields_from_path(&scratch.work.join("f_00.up"));
    assert_ne!(stat.file_size, 0);

    let mut hints = HashMap::new();
    hints.insert(
        b"f_00.up".to_vec(),
        VerifiedExportStat {
            mode: f_entry.mode,
            oid: GitId::new(ObjectFormat::Sha1, &f_entry.oid).unwrap(),
            stat,
        },
    );

    // index_write_time <= mtime_sec triggers racy-git smudging.
    let racy_write_time = UNIX_EPOCH + Duration::from_secs(u64::from(stat.mtime_sec));
    let outcome = refresh_dirc_entries(
        &git,
        &make_cfg(),
        &mut entries,
        racy_write_time,
        Some(&hints),
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    assert_eq!(
        count_invocations(&count_log),
        0,
        "racy hint must still be accepted without re-running clean filter"
    );
    let f_entry = entries.iter().find(|e| e.path == b"f_00.up").unwrap();
    assert_eq!(
        f_entry.stat.file_size, 0,
        "accepted hint modified at or after index_write_time must have file_size smudged to 0"
    );
    assert_eq!(f_entry.stat.mtime_sec, stat.mtime_sec);
}

#[test]
fn refresh_dirc_entries_rejects_hint_with_mismatched_mode_or_oid() {
    let Some((scratch, git)) = init_scratch("hint-mismatch") else {
        return;
    };
    let count_log = scratch.root.join("filter-calls.log");
    configure_counting_upper_filter(&scratch.work, &count_log, |args| {
        git_ok(&scratch, args);
    });
    fs::write(scratch.work.join("f_00.up"), b"hello\n").unwrap();
    git_ok(&scratch, &["add", ".gitattributes", "f_00.up"]);
    git_ok(&scratch, &["commit", "-q", "-m", "add filtered file"]);

    let base_entries = zeroed_entries_from_index(&scratch.git_dir());
    let f_entry = base_entries.iter().find(|e| e.path == b"f_00.up").unwrap();
    let stat = stat_fields_from_path(&scratch.work.join("f_00.up"));

    // 1. Mismatched mode
    let mut wrong_mode_hints = HashMap::new();
    wrong_mode_hints.insert(
        b"f_00.up".to_vec(),
        VerifiedExportStat {
            mode: 0o100755,
            oid: GitId::new(ObjectFormat::Sha1, &f_entry.oid).unwrap(),
            stat,
        },
    );
    fs::write(&count_log, b"").unwrap();
    let mut entries = base_entries.clone();
    let outcome = refresh_dirc_entries(
        &git,
        &make_cfg(),
        &mut entries,
        SystemTime::now() + Duration::from_secs(5),
        Some(&wrong_mode_hints),
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    assert_eq!(
        count_invocations(&count_log),
        1,
        "hint with mismatched mode must fall back to full verification"
    );

    // 2. Mismatched OID
    let mut wrong_oid_hints = HashMap::new();
    wrong_oid_hints.insert(
        b"f_00.up".to_vec(),
        VerifiedExportStat {
            mode: f_entry.mode,
            oid: GitId::new(ObjectFormat::Sha1, &[0xAB; 20]).unwrap(),
            stat,
        },
    );
    fs::write(&count_log, b"").unwrap();
    let mut entries = base_entries;
    let outcome = refresh_dirc_entries(
        &git,
        &make_cfg(),
        &mut entries,
        SystemTime::now() + Duration::from_secs(5),
        Some(&wrong_oid_hints),
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    assert_eq!(
        count_invocations(&count_log),
        1,
        "hint with mismatched OID must fall back to full verification"
    );
}

#[test]
fn export_with_config_populates_verified_stats_only_for_direct_clean_head_commit() {
    let mut env = EnvGuard::new();
    let mut fix = fixture();
    let home = fix.repo.dir().join("test-home");
    fs::create_dir(&home).unwrap();
    isolate_git_env(&mut env, &home);
    env.remove("ORD_GIT");
    init(&mut fix);

    let root = fix.repo.root().to_path_buf();
    let out = real_git(&root, &["init", "--template=", "-qb", "main"]);
    assert!(out.status.success(), "git init: {out:?}");
    let run_git = |args: &[&str]| {
        let out = real_git(&root, args);
        assert!(out.status.success(), "git {args:?}: {out:?}");
    };
    run_git(&["config", "user.name", "Export Hint Test"]);
    run_git(&["config", "user.email", "export-hint@ord.invalid"]);
    run_git(&["config", "core.autocrlf", "false"]);

    let count_log = fix.repo.dir().join("export-filter-calls.log");
    configure_counting_upper_filter(&root, &count_log, run_git);

    // Write 3 filtered files to the working tree matching the exported Ordinality tree.
    let files: [(&[u8], &[u8]); 3] = [
        (b"a.up", b"alpha\n"),
        (b"b.up", b"beta\n"),
        (b"c.up", b"gamma\n"),
    ];
    let mut tree_entries = vec![TreeEntry {
        name: b".gitattributes".to_vec(),
        kind: EntryKind::File,
        target: store_file(
            fix.repo.store(),
            fix.repo.config().hash,
            b"*.up filter=upper\n",
            &ChunkerParams::default(),
        )
        .unwrap(),
    }];
    for (name, bytes) in files {
        fs::write(root.join(std::str::from_utf8(name).unwrap()), bytes).unwrap();
        let target = store_file(
            fix.repo.store(),
            fix.repo.config().hash,
            bytes,
            &ChunkerParams::default(),
        )
        .unwrap();
        tree_entries.push(TreeEntry {
            name: name.to_vec(),
            kind: EntryKind::File,
            target,
        });
    }
    tree_entries.sort_by(|a, b| a.name.cmp(&b.name));
    let tree_id = fix
        .repo
        .store()
        .put(&Tree::new(tree_entries).unwrap().encode().unwrap())
        .unwrap();
    let rev = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: tree_id.clone(),
        description: b"direct clean commit".to_vec(),
        time: 1_700_000_000_000,
    };
    let rev_id = fix.repo.store().put(&rev.encode().unwrap()).unwrap();
    let wc = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![rev_id.clone()],
        predecessors: Vec::new(),
        tree: tree_id,
        description: Vec::new(),
        time: 1_700_000_000_001,
    };
    let wc_id = fix.repo.store().put(&wc.encode().unwrap()).unwrap();
    let view = View::new(wc_id.clone(), vec![(b"main".to_vec(), rev_id.clone())]).unwrap();
    record(
        &fix.repo,
        &mut fix.idx,
        &fix.device,
        op_type::SAVE,
        &view,
        &[rev_id, wc_id],
        None,
    )
    .unwrap();

    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &fix.repo).unwrap();
    let mapping = mapping::load(&fix.repo, &fix.idx).unwrap();
    fs::write(&count_log, b"").unwrap();

    let report = export_with_config(
        &fix.repo,
        &mut fix.idx,
        &fix.device,
        &mapping,
        &git,
        &cfg,
        None,
    )
    .unwrap();
    assert_eq!(
        count_invocations(&count_log),
        3,
        "export should run clean filter once per filtered file"
    );
    let head_commit = report
        .head_commit
        .as_ref()
        .expect("head_commit must be set");
    let hints: &ExportStatHints = report
        .verified_stats
        .as_ref()
        .expect("direct_clean export must populate verified_stats");
    assert_eq!(&hints.commit, head_commit);
    assert_eq!(hints.entries.len(), 3);

    // Feed the exported hints directly into refresh_dirc_entries: 0 additional filter calls.
    let mut dirc_entries: Vec<DircEntry> = hints
        .entries
        .iter()
        .map(|(path, hint)| DircEntry {
            stat: StatFields::default(),
            mode: hint.mode,
            oid: hint.oid.bytes().to_vec(),
            skip_worktree: false,
            path: path.clone(),
        })
        .collect();
    dirc_entries.sort_by(|a, b| a.path.cmp(&b.path));
    let outcome = refresh_dirc_entries(
        &git,
        &cfg,
        &mut dirc_entries,
        SystemTime::now() + Duration::from_secs(5),
        Some(&hints.entries),
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    assert_eq!(
        count_invocations(&count_log),
        3,
        "refresh_dirc_entries must reuse export hints with zero additional filter invocations"
    );
    assert!(dirc_entries.iter().all(|e| e.stat != StatFields::default()));

    // Now dirty a working-tree file so direct_clean is false: verified_stats must be None.
    fs::write(root.join("a.up"), b"dirty working tree\n").unwrap();
    let dirty_report = export_with_config(
        &fix.repo,
        &mut fix.idx,
        &fix.device,
        &mapping,
        &git,
        &cfg,
        None,
    )
    .unwrap();
    assert!(
        dirty_report.verified_stats.is_none(),
        "non-direct_clean export must never emit verified_stats hints"
    );
}

#[test]
fn refresh_dirc_entries_hint_verified_and_delegated_paths_do_not_open_regular_files() {
    let Some((scratch, git)) = init_scratch("stat-no-open") else {
        return;
    };
    let count_log = scratch.root.join("filter-calls.log");
    let log_str = count_log.to_string_lossy().replace('\\', "/");
    let clean_cmd = format!("sh -c 'echo x >> \"{log_str}\"; tr a-z A-Z'");
    git_ok(&scratch, &["config", "filter.upper.clean", &clean_cmd]);
    git_ok(&scratch, &["config", "filter.upper.smudge", "cat"]);
    fs::create_dir_all(scratch.git_dir().join("info")).unwrap();
    fs::write(
        scratch.git_dir().join("info/attributes"),
        b"*.up filter=upper\n",
    )
    .unwrap();

    fs::write(scratch.work.join("h1.up"), b"hint one\n").unwrap();
    fs::write(scratch.work.join("h2.up"), b"hint two\n").unwrap();
    fs::write(scratch.work.join("d1.up"), b"delegated one\n").unwrap();
    fs::write(scratch.work.join("p1.txt"), b"plain one\n").unwrap();
    fs::write(scratch.work.join("p2.txt"), b"plain two\n").unwrap();
    git_ok(
        &scratch,
        &["add", "h1.up", "h2.up", "d1.up", "p1.txt", "p2.txt"],
    );
    git_ok(&scratch, &["commit", "-q", "-m", "add test files"]);

    let mut cfg = make_cfg();
    cfg.info_attributes_exists = true;
    let all_zeroed = zeroed_entries_from_index(&scratch.git_dir());
    let find_entry = |name: &[u8]| all_zeroed.iter().find(|e| e.path == name).unwrap().clone();

    // 1. Hint-verified filtered files: 0 regular-file opens, 2 stat_regular_file calls.
    fs::write(&count_log, b"").unwrap();
    let mut hint_entries = vec![find_entry(b"h1.up"), find_entry(b"h2.up")];
    let mut hints = HashMap::new();
    for name in [b"h1.up".as_slice(), b"h2.up".as_slice()] {
        let entry = find_entry(name);
        let path_str = std::str::from_utf8(name).unwrap();
        hints.insert(
            name.to_vec(),
            VerifiedExportStat {
                mode: entry.mode,
                oid: GitId::new(ObjectFormat::Sha1, &entry.oid).unwrap(),
                stat: stat_fields_from_path(&scratch.work.join(path_str)),
            },
        );
    }
    let _ = take_regular_file_open_count();
    let _ = take_regular_file_stat_count();
    let outcome = refresh_dirc_entries(
        &git,
        &cfg,
        &mut hint_entries,
        SystemTime::now() + Duration::from_secs(5),
        Some(&hints),
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    assert_eq!(
        take_regular_file_open_count(),
        0,
        "hint-verified regular files must not open file descriptors"
    );
    assert_eq!(
        take_regular_file_stat_count(),
        2,
        "each hint-verified regular file must use one metadata-only stat"
    );
    assert_eq!(count_invocations(&count_log), 0);
    assert!(hint_entries.iter().all(|e| e.stat != StatFields::default()));

    // 2. Delegated regular file without export hint: 0 opens in main loop, 1 stat.
    fs::write(&count_log, b"").unwrap();
    let mut delegated_entries = vec![find_entry(b"d1.up")];
    let _ = take_regular_file_open_count();
    let _ = take_regular_file_stat_count();
    let outcome = refresh_dirc_entries(
        &git,
        &cfg,
        &mut delegated_entries,
        SystemTime::now() + Duration::from_secs(5),
        None,
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    assert_eq!(
        take_regular_file_open_count(),
        0,
        "delegated regular files must not open file descriptors during main refresh loop"
    );
    assert_eq!(
        take_regular_file_stat_count(),
        1,
        "delegated regular file must use one metadata-only stat"
    );
    assert_eq!(count_invocations(&count_log), 1);
    assert_ne!(delegated_entries[0].stat, StatFields::default());

    // 3. Plain zeroed regular files without hints: open directly with 0 extra stat_regular_file calls.
    let mut plain_entries = vec![find_entry(b"p1.txt"), find_entry(b"p2.txt")];
    let _ = take_regular_file_open_count();
    let _ = take_regular_file_stat_count();
    let outcome = refresh_dirc_entries(
        &git,
        &cfg,
        &mut plain_entries,
        SystemTime::now() + Duration::from_secs(5),
        None,
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    assert_eq!(
        take_regular_file_open_count(),
        2,
        "plain zeroed regular files must open directly"
    );
    assert_eq!(
        take_regular_file_stat_count(),
        0,
        "plain zeroed regular files must not issue an extra stat_regular_file call"
    );
    assert!(plain_entries
        .iter()
        .all(|e| e.stat != StatFields::default()));

    // 4. Non-delegated file with a stale export hint falls through to open + content verification.
    let mut stale_entries = vec![find_entry(b"p1.txt")];
    let mut stale_stat = stat_fields_from_path(&scratch.work.join("p1.txt"));
    stale_stat.mtime_sec = stale_stat.mtime_sec.wrapping_sub(1);
    let mut stale_hints = HashMap::new();
    stale_hints.insert(
        b"p1.txt".to_vec(),
        VerifiedExportStat {
            mode: stale_entries[0].mode,
            oid: GitId::new(ObjectFormat::Sha1, &stale_entries[0].oid).unwrap(),
            stat: stale_stat,
        },
    );
    let _ = take_regular_file_open_count();
    let _ = take_regular_file_stat_count();
    let outcome = refresh_dirc_entries(
        &git,
        &cfg,
        &mut stale_entries,
        SystemTime::now() + Duration::from_secs(5),
        Some(&stale_hints),
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    assert_eq!(take_regular_file_stat_count(), 1);
    assert_eq!(take_regular_file_open_count(), 1);
    assert_ne!(stale_entries[0].stat, StatFields::default());
}

#[test]
fn stat_regular_file_rejects_non_regular_blocked_ancestors_and_case_mismatches() {
    let Some((scratch, git)) = init_scratch("stat-safety") else {
        return;
    };
    fs::write(scratch.work.join("as_dir.txt"), b"dir target\n").unwrap();
    fs::write(scratch.work.join("CaseFile.txt"), b"case target\n").unwrap();
    fs::create_dir_all(scratch.work.join("sub")).unwrap();
    fs::write(scratch.work.join("sub/nested.txt"), b"nested\n").unwrap();
    #[cfg(unix)]
    {
        fs::write(scratch.work.join("as_sym.txt"), b"sym target\n").unwrap();
        fs::write(scratch.work.join("as_fifo.txt"), b"fifo target\n").unwrap();
        fs::write(scratch.work.join("exec.txt"), b"exec target\n").unwrap();
        git_ok(&scratch, &["add", "as_sym.txt", "as_fifo.txt", "exec.txt"]);
    }
    git_ok(
        &scratch,
        &["add", "as_dir.txt", "CaseFile.txt", "sub/nested.txt"],
    );
    git_ok(&scratch, &["commit", "-q", "-m", "initial"]);

    let all_zeroed = zeroed_entries_from_index(&scratch.git_dir());
    let find_entry = |name: &[u8]| all_zeroed.iter().find(|e| e.path == name).unwrap().clone();

    // 1. Directory replacing a hinted regular file must stay zeroed without opening.
    let dir_entry = find_entry(b"as_dir.txt");
    let dir_stat = stat_fields_from_path(&scratch.work.join("as_dir.txt"));
    fs::remove_file(scratch.work.join("as_dir.txt")).unwrap();
    fs::create_dir(scratch.work.join("as_dir.txt")).unwrap();
    let mut hints = HashMap::new();
    hints.insert(
        b"as_dir.txt".to_vec(),
        VerifiedExportStat {
            mode: dir_entry.mode,
            oid: GitId::new(ObjectFormat::Sha1, &dir_entry.oid).unwrap(),
            stat: dir_stat,
        },
    );
    let mut entries = vec![dir_entry];
    let _ = take_regular_file_open_count();
    let _ = take_regular_file_stat_count();
    let outcome = refresh_dirc_entries(
        &git,
        &make_cfg(),
        &mut entries,
        SystemTime::now() + Duration::from_secs(5),
        Some(&hints),
    );
    assert_eq!(outcome, TargetedRefresh::Unchanged);
    assert_eq!(take_regular_file_open_count(), 0);
    assert_eq!(take_regular_file_stat_count(), 1);
    assert_eq!(entries[0].stat, StatFields::default());

    // 2. Case-folded alias under core.ignorecase=true must be rejected by stat_regular_file.
    let case_entry = find_entry(b"CaseFile.txt");
    let case_stat = stat_fields_from_path(&scratch.work.join("CaseFile.txt"));
    let tmp_case = scratch.work.join("casefile_tmp.txt");
    pqvcs_kernel::atomic_rename::rename_with_retry(&scratch.work.join("CaseFile.txt"), &tmp_case)
        .unwrap();
    pqvcs_kernel::atomic_rename::rename_with_retry(&tmp_case, &scratch.work.join("casefile.txt"))
        .unwrap();
    let mut case_hints = HashMap::new();
    case_hints.insert(
        b"CaseFile.txt".to_vec(),
        VerifiedExportStat {
            mode: case_entry.mode,
            oid: GitId::new(ObjectFormat::Sha1, &case_entry.oid).unwrap(),
            stat: case_stat,
        },
    );
    let mut case_cfg = make_cfg();
    case_cfg.ignorecase = true;
    let mut entries = vec![case_entry];
    let _ = take_regular_file_open_count();
    let _ = take_regular_file_stat_count();
    let outcome = refresh_dirc_entries(
        &git,
        &case_cfg,
        &mut entries,
        SystemTime::now() + Duration::from_secs(5),
        Some(&case_hints),
    );
    assert_eq!(outcome, TargetedRefresh::Unchanged);
    assert_eq!(take_regular_file_open_count(), 0);
    assert_eq!(take_regular_file_stat_count(), 1);
    assert_eq!(entries[0].stat, StatFields::default());

    // 3. Unix-specific checks: symlink leaf, FIFO leaf, symlink ancestor, executable bit mismatch.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let sym_entry = find_entry(b"as_sym.txt");
        let sym_stat = stat_fields_from_path(&scratch.work.join("as_sym.txt"));
        fs::remove_file(scratch.work.join("as_sym.txt")).unwrap();
        let outside = scratch.root.join("outside.txt");
        fs::write(&outside, b"sym target\n").unwrap();
        symlink(&outside, scratch.work.join("as_sym.txt")).unwrap();

        let fifo_entry = find_entry(b"as_fifo.txt");
        let fifo_stat = stat_fields_from_path(&scratch.work.join("as_fifo.txt"));
        fs::remove_file(scratch.work.join("as_fifo.txt")).unwrap();
        pqvcs_cli_git::mkfifo_for_test(&scratch.work.join("as_fifo.txt"), "0644");

        let nested_entry = find_entry(b"sub/nested.txt");
        let nested_stat = stat_fields_from_path(&scratch.work.join("sub/nested.txt"));
        let outside_dir = scratch.root.join("outside_dir");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(outside_dir.join("nested.txt"), b"nested\n").unwrap();
        fs::remove_dir_all(scratch.work.join("sub")).unwrap();
        symlink(&outside_dir, scratch.work.join("sub")).unwrap();

        let mut exec_entry = find_entry(b"exec.txt");
        let exec_stat = stat_fields_from_path(&scratch.work.join("exec.txt"));
        // Index expects executable (0o100755), disk file is 0o644.
        exec_entry.mode = 0o100755;

        let mut unix_hints = HashMap::new();
        for (entry, stat) in [
            (&sym_entry, sym_stat),
            (&fifo_entry, fifo_stat),
            (&nested_entry, nested_stat),
            (&exec_entry, exec_stat),
        ] {
            unix_hints.insert(
                entry.path.clone(),
                VerifiedExportStat {
                    mode: entry.mode,
                    oid: GitId::new(ObjectFormat::Sha1, &entry.oid).unwrap(),
                    stat,
                },
            );
        }

        let mut entries = vec![sym_entry, fifo_entry, nested_entry, exec_entry];
        let _ = take_regular_file_open_count();
        let _ = take_regular_file_stat_count();
        let outcome = refresh_dirc_entries(
            &git,
            &make_cfg(),
            &mut entries,
            SystemTime::now() + Duration::from_secs(5),
            Some(&unix_hints),
        );
        assert_eq!(outcome, TargetedRefresh::Unchanged);
        assert_eq!(take_regular_file_open_count(), 0);
        assert_eq!(take_regular_file_stat_count(), 4);
        assert!(entries.iter().all(|e| e.stat == StatFields::default()));
    }
}
