use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config::{self, GitConfig};
use pqvcs_cli_git::git::export::{export_with_config, ExportStatHints};
use pqvcs_cli_git::git::index::dirc::{self, DircEntry, StatFields};
use pqvcs_cli_git::git::index::refresh::{refresh_dirc_entries, TargetedRefresh};
use pqvcs_cli_git::git::mapping;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{git_object_id, GitObjectType, ObjectFormat};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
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
            "ord-refresh-sharded-{name}-{}-{stamp}",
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
        .env("GIT_AUTHOR_NAME", "Sharded Test")
        .env("GIT_AUTHOR_EMAIL", "sharded@ord.invalid")
        .env("GIT_COMMITTER_NAME", "Sharded Test")
        .env("GIT_COMMITTER_EMAIL", "sharded@ord.invalid");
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

fn zeroed_entries_from_index(git_dir: &std::path::Path) -> Vec<DircEntry> {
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
fn partitioned_direct_clean_preserves_verified_stats_and_stages_only_differing_file() {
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
    let run_git_cmd = |args: &[&str]| {
        let out = real_git(&root, args);
        assert!(out.status.success(), "git {args:?}: {out:?}");
        out
    };
    run_git_cmd(&["config", "user.name", "Partition Test"]);
    run_git_cmd(&["config", "user.email", "partition@ord.invalid"]);
    run_git_cmd(&["config", "core.autocrlf", "false"]);
    run_git_cmd(&["config", "filter.upper.clean", "tr a-z A-Z"]);
    run_git_cmd(&["config", "filter.upper.smudge", "cat"]);
    run_git_cmd(&["config", "filter.upper.required", "true"]);

    // N = 40 (>= MIN_ITEMS_PER_CLEAN_WORKER * 2 = 32) exercises parallel byte checks
    // and parallel direct clean workers while 1 differing file goes through scratch.
    let file_count = 40_usize;
    let differing_idx = 17_usize;
    let attrs_bytes = b"*.up filter=upper\n";
    fs::write(root.join(".gitattributes"), attrs_bytes).unwrap();

    let mut tree_entries = vec![TreeEntry {
        name: b".gitattributes".to_vec(),
        kind: EntryKind::File,
        target: store_file(
            fix.repo.store(),
            fix.repo.config().hash,
            attrs_bytes,
            &ChunkerParams::default(),
        )
        .unwrap(),
    }];
    let mut expected_blobs: Vec<(String, Vec<u8>)> = Vec::with_capacity(file_count);
    for i in 0..file_count {
        let name = format!("file_{i:02}.up");
        let content = format!("payload line {i}\n").into_bytes();
        let expected_clean = content.to_ascii_uppercase();
        if i == differing_idx {
            fs::write(root.join(&name), b"modified working tree bytes\n").unwrap();
        } else {
            fs::write(root.join(&name), &content).unwrap();
        }
        let target = store_file(
            fix.repo.store(),
            fix.repo.config().hash,
            &content,
            &ChunkerParams::default(),
        )
        .unwrap();
        tree_entries.push(TreeEntry {
            name: name.as_bytes().to_vec(),
            kind: EntryKind::File,
            target,
        });
        expected_blobs.push((name, expected_clean));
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
        description: b"partitioned direct clean commit".to_vec(),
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

    #[cfg(all(debug_assertions, unix))]
    let _ = pqvcs_cli_git::git::convert::take_clean_scratch_writes();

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

    #[cfg(all(debug_assertions, unix))]
    assert_eq!(
        pqvcs_cli_git::git::convert::take_clean_scratch_writes(),
        1,
        "only the single differing filtered file should be staged to scratch disk"
    );

    let hints = report
        .verified_stats
        .as_ref()
        .expect("N - 1 matching files must retain verified_stats hints");
    let differing_name = format!("file_{differing_idx:02}.up");
    assert_eq!(
        hints.entries.len(),
        file_count.saturating_sub(1),
        "exactly N - 1 files must receive Some(StatFields)"
    );
    assert!(
        !hints.entries.contains_key(differing_name.as_bytes()),
        "differing file cleaned via scratch must not receive a VerifiedExportStat hint"
    );

    let head_commit = report
        .head_commit
        .as_ref()
        .expect("head_commit must be set");
    let commit_hex = hex::encode(head_commit.bytes());
    let ls_tree = run_git_cmd(&["ls-tree", "-r", &commit_hex]);
    let ls_text = String::from_utf8(ls_tree.stdout).unwrap();
    let mut exported_oids = std::collections::HashMap::new();
    for line in ls_text.lines() {
        let Some((meta, path)) = line.split_once('\t') else {
            continue;
        };
        let mut parts = meta.split_whitespace();
        let _mode = parts.next();
        let _kind = parts.next();
        if let Some(oid_hex) = parts.next() {
            exported_oids.insert(path.to_owned(), oid_hex.to_owned());
        }
    }
    for (name, expected_clean) in &expected_blobs {
        let expected_oid = git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, expected_clean);
        let expected_hex = hex::encode(expected_oid.bytes());
        assert_eq!(
            exported_oids.get(name),
            Some(&expected_hex),
            "exported blob OID mismatch for {name}"
        );
    }
}

#[test]
fn refresh_dirc_entries_shards_unhinted_delegated_entries_and_falls_back_on_worker_error() {
    let scratch = Scratch::new("sharded-delegated");
    let init = run_git(&scratch, &["init", "--quiet", "--template=", "-b", "main"]);
    if !init.status.success() {
        return;
    }
    git_ok(&scratch, &["config", "--local", "core.autocrlf", "false"]);
    git_ok(&scratch, &["config", "filter.upper.clean", "tr a-z A-Z"]);
    git_ok(&scratch, &["config", "filter.upper.smudge", "cat"]);
    git_ok(&scratch, &["config", "filter.upper.required", "true"]);

    fs::write(scratch.work.join(".gitattributes"), b"*.up filter=upper\n").unwrap();

    // N = 48 (>= MIN_ITEMS_PER_CLEAN_WORKER * 2 = 32) exercises sharded refresh workers.
    let file_count = 48_usize;
    for i in 0..file_count {
        let name = format!("item_{i:02}.up");
        fs::write(scratch.work.join(&name), format!("entry content {i}\n")).unwrap();
    }
    git_ok(&scratch, &["add", "."]);
    git_ok(&scratch, &["commit", "-q", "-m", "add 48 filtered files"]);

    let git = Git::find(&scratch.work).unwrap();
    let cfg = GitConfig::default();

    // 1. All 48 unhinted delegated entries refresh cleanly across parallel workers.
    let mut entries = zeroed_entries_from_index(&scratch.git_dir());
    let outcome = refresh_dirc_entries(
        &git,
        &cfg,
        &mut entries,
        SystemTime::now() + Duration::from_secs(5),
        None,
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    assert!(
        entries.iter().all(|e| e.stat != StatFields::default()),
        "every matching entry must have its stat fields populated"
    );
    let serialized = dirc::serialize_dirc(ObjectFormat::Sha1, &entries).unwrap();
    fs::write(scratch.git_dir().join("index"), &serialized).unwrap();
    let status = String::from_utf8(git_ok(&scratch, &["status", "--porcelain"]).stdout).unwrap();
    assert!(
        status.is_empty(),
        "working tree must be clean after sharded delegated refresh: {status}"
    );

    // 2. A failing required clean filter in any worker chunk triggers FallbackToGit.
    git_ok(
        &scratch,
        &[
            "config",
            "filter.upper.clean",
            "sh -c 'if [ \"$1\" = \"item_41.up\" ]; then exit 1; fi; tr a-z A-Z' _ %f",
        ],
    );
    let mut failing_entries = zeroed_entries_from_index(&scratch.git_dir());
    let fallback_outcome = refresh_dirc_entries(
        &git,
        &cfg,
        &mut failing_entries,
        SystemTime::now() + Duration::from_secs(5),
        None,
    );
    assert_eq!(
        fallback_outcome,
        TargetedRefresh::FallbackToGit,
        "a failing filter in any worker chunk must fall back to Git"
    );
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

    // Now dirty a single working-tree file: matching files (`b.up`, `c.up`) keep
    // their verified_stats hints while the differing file (`a.up`) is excluded.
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
    let dirty_hints = dirty_report
        .verified_stats
        .as_ref()
        .expect("matching filtered files must retain verified_stats hints");
    assert_eq!(dirty_hints.entries.len(), 2);
    assert!(!dirty_hints.entries.contains_key(b"a.up".as_slice()));
    assert!(dirty_hints.entries.contains_key(b"b.up".as_slice()));
    assert!(dirty_hints.entries.contains_key(b"c.up".as_slice()));

    // When working-tree `.gitattributes` differs, no file can use direct clean
    // and verified_stats must be None.
    fs::write(root.join(".gitattributes"), b"*.up -filter\n").unwrap();
    let attr_mismatch_report = export_with_config(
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
        attr_mismatch_report.verified_stats.is_none(),
        "attributes-mismatch export must never emit verified_stats hints"
    );
}
