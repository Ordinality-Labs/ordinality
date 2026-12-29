use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config::{self, AutoCrlf, Eol, GitConfig, RefStorage};
use pqvcs_cli_git::git::export::{export_with_config, ExportStatHints, VerifiedExportStat};
use pqvcs_cli_git::git::index::dirc::{self, DircEntry, StatFields};
use pqvcs_cli_git::git::index::refresh::{refresh_dirc_entries, TargetedRefresh};
use pqvcs_cli_git::git::mapping;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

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
        branch_remotes: BTreeMap::new(),
        branch_merges: BTreeMap::new(),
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
