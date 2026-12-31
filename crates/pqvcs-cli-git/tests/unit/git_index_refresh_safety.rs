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
        partial_clone_filter: None,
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

#[test]
fn ignorecase_scoped_collisions_absent_attributes_and_exact_case_verification() {
    use pqvcs_cli_git::git::index::dirc::DircEntry;
    use pqvcs_cli_git::git::index::refresh::refresh_dirc_entries;

    let Some((scratch, git)) = init_scratch("ignorecase-scoped") else {
        return;
    };
    git_ok(&scratch, &["config", "--local", "core.ignorecase", "true"]);
    commit_bytes(&scratch, "base.txt", b"base\n");
    let first = head_hex(&scratch);
    commit_bytes(&scratch, "Sub/Item.txt", b"hello\n");
    let second = head_hex(&scratch);

    let mut cfg = make_cfg();
    cfg.ignorecase = true;

    // Exact ancestor directory with case-mismatched leaf file must be rejected.
    fs::remove_file(scratch.work.join("Sub/Item.txt")).unwrap();
    fs::write(scratch.work.join("Sub/item.txt"), b"hello\n").unwrap();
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
        "core.ignorecase must reject case-mismatched leaf even when ancestor dir matches"
    );
    let parsed = dirc::parse_dirc(ObjectFormat::Sha1, &buf).unwrap();
    let leaf_entry = parsed
        .entries
        .iter()
        .find(|e| e.path.as_ref() == b"Sub/Item.txt")
        .unwrap();
    let item_oid = leaf_entry.oid.to_vec();
    assert_eq!(leaf_entry.stat, StatFields::default());

    // Exact-cased existing file with absent root and ancestor `.gitattributes`
    // probes must refresh cleanly under core.ignorecase.
    fs::remove_file(scratch.work.join("Sub/item.txt")).unwrap();
    fs::write(scratch.work.join("Sub/Item.txt"), b"hello\n").unwrap();
    assert!(!scratch.work.join(".gitattributes").exists());
    assert!(!scratch.work.join("Sub/.gitattributes").exists());
    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(
        &git,
        &cfg,
        &mut buf,
        SystemTime::now() + Duration::from_secs(5),
    );
    assert_eq!(
        outcome,
        TargetedRefresh::Updated,
        "exact-cased file with absent .gitattributes probes must refresh cleanly"
    );
    let parsed = dirc::parse_dirc(ObjectFormat::Sha1, &buf).unwrap();
    let refreshed_entry = parsed
        .entries
        .iter()
        .find(|e| e.path.as_ref() == b"Sub/Item.txt")
        .unwrap();
    assert_ne!(refreshed_entry.stat, StatFields::default());

    // Same-inode hard link whose sibling name differs only by ASCII case must
    // still verify exact casing without false rejection on case-sensitive Unix
    // filesystems. On case-insensitive Unix filesystems (such as default macOS
    // APFS), creating the case-flipped sibling returns AlreadyExists; skip only
    // this sub-check there so the remaining assertions still run.
    #[cfg(unix)]
    match fs::hard_link(
        scratch.work.join("Sub/Item.txt"),
        scratch.work.join("Sub/iTEM.TXT"),
    ) {
        Ok(()) => {
            let mut buf = prepare_zeroed_index(&scratch, &first, &second);
            let outcome = refresh_zeroed_entries(
                &git,
                &cfg,
                &mut buf,
                SystemTime::now() + Duration::from_secs(5),
            );
            assert_eq!(
                outcome,
                TargetedRefresh::Updated,
                "same-inode case-flipped hard link must fall through to exact verification"
            );
            let parsed = dirc::parse_dirc(ObjectFormat::Sha1, &buf).unwrap();
            let hardlink_entry = parsed
                .entries
                .iter()
                .find(|e| e.path.as_ref() == b"Sub/Item.txt")
                .unwrap();
            assert_ne!(hardlink_entry.stat, StatFields::default());
            fs::remove_file(scratch.work.join("Sub/iTEM.TXT")).unwrap();
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => panic!("unexpected hard_link error: {err}"),
    }

    // Cross-name hard links must verify both link names accurately against
    // cached directory entries on both Unix (including case-insensitive APFS)
    // and Windows (NTFS), while still rejecting case-mismatched aliases.
    fs::hard_link(
        scratch.work.join("Sub/Item.txt"),
        scratch.work.join("Sub/Alias.txt"),
    )
    .unwrap();
    let mut cross_name_entries = vec![
        DircEntry {
            stat: StatFields::default(),
            mode: 0o100644,
            oid: item_oid.clone(),
            skip_worktree: false,
            path: b"Sub/Item.txt".to_vec(),
        },
        DircEntry {
            stat: StatFields::default(),
            mode: 0o100644,
            oid: item_oid.clone(),
            skip_worktree: false,
            path: b"Sub/Alias.txt".to_vec(),
        },
    ];
    let outcome = refresh_dirc_entries(
        &git,
        &cfg,
        &mut cross_name_entries,
        SystemTime::now() + Duration::from_secs(5),
        None,
    );
    assert_eq!(
        outcome,
        TargetedRefresh::Updated,
        "both cross-name hardlink entries must refresh cleanly under core.ignorecase"
    );
    for entry in &cross_name_entries {
        assert_ne!(
            entry.stat,
            StatFields::default(),
            "cross-name hardlink entry {:?} must receive non-zero stat",
            String::from_utf8_lossy(&entry.path)
        );
    }

    let mut wrong_case_hardlink = vec![DircEntry {
        stat: StatFields::default(),
        mode: 0o100644,
        oid: item_oid.clone(),
        skip_worktree: false,
        path: b"Sub/alias.txt".to_vec(),
    }];
    let outcome = refresh_dirc_entries(
        &git,
        &cfg,
        &mut wrong_case_hardlink,
        SystemTime::now() + Duration::from_secs(5),
        None,
    );
    assert_eq!(
        outcome,
        TargetedRefresh::Unchanged,
        "case-mismatched hardlink alias must be rejected under core.ignorecase"
    );
    assert_eq!(wrong_case_hardlink[0].stat, StatFields::default());
    fs::remove_file(scratch.work.join("Sub/Alias.txt")).unwrap();

    // Non-alphabetic Win32 aliases (trailing dot, trailing space, and numeric
    // 8.3 short names) must be rejected while exact non-alphabetic entries
    // refresh cleanly.
    #[cfg(windows)]
    {
        fs::write(scratch.work.join("Sub/123"), b"hello\n").unwrap();
        let mut exact_digits = vec![DircEntry {
            stat: StatFields::default(),
            mode: 0o100644,
            oid: item_oid.clone(),
            skip_worktree: false,
            path: b"Sub/123".to_vec(),
        }];
        assert_eq!(
            refresh_dirc_entries(
                &git,
                &cfg,
                &mut exact_digits,
                SystemTime::now() + Duration::from_secs(5),
                None,
            ),
            TargetedRefresh::Updated,
            "exact non-alphabetic entry must refresh cleanly under core.ignorecase"
        );
        assert_ne!(exact_digits[0].stat, StatFields::default());

        let case_sensitive_cfg = make_cfg();
        for alias in [
            b"Sub/123.".as_slice(),
            b"Sub/123 ".as_slice(),
            b"Sub./123".as_slice(),
            b"Sub /123".as_slice(),
        ] {
            for (label, test_cfg) in [
                ("ignorecase=true", &cfg),
                ("ignorecase=false", &case_sensitive_cfg),
            ] {
                let mut entries = vec![DircEntry {
                    stat: StatFields::default(),
                    mode: 0o100644,
                    oid: item_oid.clone(),
                    skip_worktree: false,
                    path: alias.to_vec(),
                }];
                assert_eq!(
                    refresh_dirc_entries(
                        &git,
                        test_cfg,
                        &mut entries,
                        SystemTime::now() + Duration::from_secs(5),
                        None,
                    ),
                    TargetedRefresh::Unchanged,
                    "Win32 trailing dot/space alias {:?} must be rejected ({label})",
                    String::from_utf8_lossy(alias)
                );
                assert_eq!(entries[0].stat, StatFields::default());
            }
        }
        fs::remove_file(scratch.work.join("Sub/123")).unwrap();

        fs::write(scratch.work.join("Sub/1234567890"), b"hello\n").unwrap();
        let mut exact_long_digits = vec![DircEntry {
            stat: StatFields::default(),
            mode: 0o100644,
            oid: item_oid.clone(),
            skip_worktree: false,
            path: b"Sub/1234567890".to_vec(),
        }];
        assert_eq!(
            refresh_dirc_entries(
                &git,
                &cfg,
                &mut exact_long_digits,
                SystemTime::now() + Duration::from_secs(5),
                None,
            ),
            TargetedRefresh::Updated,
            "exact long non-alphabetic entry must refresh cleanly under core.ignorecase"
        );
        assert_ne!(exact_long_digits[0].stat, StatFields::default());

        if fs::symlink_metadata(scratch.work.join("Sub/123456~1")).is_ok() {
            let mut short_alias = vec![DircEntry {
                stat: StatFields::default(),
                mode: 0o100644,
                oid: item_oid.clone(),
                skip_worktree: false,
                path: b"Sub/123456~1".to_vec(),
            }];
            assert_eq!(
                refresh_dirc_entries(
                    &git,
                    &cfg,
                    &mut short_alias,
                    SystemTime::now() + Duration::from_secs(5),
                    None,
                ),
                TargetedRefresh::Unchanged,
                "numeric 8.3 short-name alias must be rejected under core.ignorecase"
            );
            assert_eq!(short_alias[0].stat, StatFields::default());
        }
        fs::remove_file(scratch.work.join("Sub/1234567890")).unwrap();
    }

    let non_zero_stat = StatFields {
        ctime_sec: 1,
        mtime_sec: 1,
        ..StatFields::default()
    };

    // Unchanged refresh (no zeroed entries) returns Unchanged immediately even
    // when non-zeroed entries collide in case.
    let mut unchanged_colliding = vec![
        DircEntry {
            stat: non_zero_stat,
            mode: 0o100644,
            oid: item_oid.clone(),
            skip_worktree: false,
            path: b"Case.txt".to_vec(),
        },
        DircEntry {
            stat: non_zero_stat,
            mode: 0o100644,
            oid: item_oid.clone(),
            skip_worktree: false,
            path: b"case.txt".to_vec(),
        },
    ];
    assert_eq!(
        refresh_dirc_entries(
            &git,
            &cfg,
            &mut unchanged_colliding,
            SystemTime::now() + Duration::from_secs(5),
            None,
        ),
        TargetedRefresh::Unchanged
    );
    let mut unchanged_buf = dirc::serialize_dirc(ObjectFormat::Sha1, &unchanged_colliding).unwrap();
    assert_eq!(
        refresh_zeroed_entries(
            &git,
            &cfg,
            &mut unchanged_buf,
            SystemTime::now() + Duration::from_secs(5),
        ),
        TargetedRefresh::Unchanged
    );

    // Case-colliding index entries under core.ignorecase must fall back to Git:
    // non-zeroed vs zeroed ASCII, non-ASCII, and tracked .gitattributes collisions.
    let collision_cases: Vec<(&str, Vec<DircEntry>)> = vec![
        (
            "non-zeroed vs zeroed ASCII",
            vec![
                DircEntry {
                    stat: non_zero_stat,
                    mode: 0o100644,
                    oid: item_oid.clone(),
                    skip_worktree: false,
                    path: b"Case.txt".to_vec(),
                },
                DircEntry {
                    stat: StatFields::default(),
                    mode: 0o100644,
                    oid: item_oid.clone(),
                    skip_worktree: false,
                    path: b"case.txt".to_vec(),
                },
            ],
        ),
        (
            "non-zeroed vs zeroed non-ASCII",
            vec![
                DircEntry {
                    stat: non_zero_stat,
                    mode: 0o100644,
                    oid: item_oid.clone(),
                    skip_worktree: false,
                    path: "Café.txt".as_bytes().to_vec(),
                },
                DircEntry {
                    stat: StatFields::default(),
                    mode: 0o100644,
                    oid: item_oid.clone(),
                    skip_worktree: false,
                    path: "café.txt".as_bytes().to_vec(),
                },
            ],
        ),
        (
            "tracked .gitattributes collision with unrelated zeroed entry",
            vec![
                DircEntry {
                    stat: non_zero_stat,
                    mode: 0o100644,
                    oid: item_oid.clone(),
                    skip_worktree: false,
                    path: b".GITATTRIBUTES".to_vec(),
                },
                DircEntry {
                    stat: non_zero_stat,
                    mode: 0o100644,
                    oid: item_oid.clone(),
                    skip_worktree: false,
                    path: b".gitattributes".to_vec(),
                },
                DircEntry {
                    stat: StatFields::default(),
                    mode: 0o100644,
                    oid: item_oid,
                    skip_worktree: false,
                    path: b"Sub/Item.txt".to_vec(),
                },
            ],
        ),
    ];

    for (label, mut entries) in collision_cases {
        let initial_stats: Vec<StatFields> = entries.iter().map(|e| e.stat).collect();
        let outcome_dirc = refresh_dirc_entries(
            &git,
            &cfg,
            &mut entries,
            SystemTime::now() + Duration::from_secs(5),
            None,
        );
        assert_eq!(
            outcome_dirc,
            TargetedRefresh::FallbackToGit,
            "refresh_dirc_entries must fall back for {label}"
        );
        assert_eq!(
            entries.iter().map(|e| e.stat).collect::<Vec<_>>(),
            initial_stats,
            "refresh_dirc_entries must leave stats unmutated for {label}"
        );

        let mut serialized = dirc::serialize_dirc(ObjectFormat::Sha1, &entries).unwrap();
        let outcome_buf = refresh_zeroed_entries(
            &git,
            &cfg,
            &mut serialized,
            SystemTime::now() + Duration::from_secs(5),
        );
        assert_eq!(
            outcome_buf,
            TargetedRefresh::FallbackToGit,
            "refresh_zeroed_entries must fall back for {label}"
        );
    }
}

#[test]
fn ignorecase_worktree_gitattributes_refresh_preserves_symlink_and_exact_stat_guards() {
    use pqvcs_cli_git::git::attributes::take_disk_attribute_reads;

    let Some((scratch, git)) = init_scratch("ignorecase-worktree-attrs") else {
        return;
    };
    git_ok(&scratch, &["config", "--local", "core.ignorecase", "true"]);
    commit_bytes(&scratch, "base.txt", b"base\n");
    let first = head_hex(&scratch);

    commit_bytes(&scratch, "Sub/.gitattributes", b"*.txt text\n");
    commit_bytes(&scratch, "Sub/crlf.txt", b"hello\r\n");
    let second = head_hex(&scratch);

    let mut cfg = make_cfg();
    cfg.ignorecase = true;

    // 1. Subdirectory `.gitattributes` applies under `core.ignorecase = true`
    //    and refreshes the CRLF working-tree file cleanly in process.
    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let _ = take_disk_attribute_reads();
    let outcome = refresh_zeroed_entries(
        &git,
        &cfg,
        &mut buf,
        SystemTime::now() + Duration::from_secs(5),
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    let reads = take_disk_attribute_reads();
    assert!(
        reads >= 2,
        "expected root + Sub/.gitattributes reads, got {reads}"
    );
    fs::write(scratch.git_dir().join("index"), &buf).unwrap();
    let status = String::from_utf8(
        git_ok(&scratch, &["status", "--porcelain", "--untracked-files=no"]).stdout,
    )
    .unwrap();
    assert!(status.is_empty(), "expected clean status, got: {status}");

    // 2. Exact-case regular-file stat verification stays intact when on-disk
    //    directory casing differs from the index path.
    fs::remove_dir_all(scratch.work.join("Sub")).unwrap();
    fs::create_dir_all(scratch.work.join("sub")).unwrap();
    fs::write(scratch.work.join("sub/.gitattributes"), b"*.txt text\n").unwrap();
    fs::write(scratch.work.join("sub/crlf.txt"), b"hello\r\n").unwrap();

    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(
        &git,
        &cfg,
        &mut buf,
        SystemTime::now() + Duration::from_secs(5),
    );
    // On case-sensitive FS, tracked `Sub/.gitattributes` is missing -> FallbackToGit.
    // On case-insensitive FS, attribute probe succeeds via `WorktreeResolver(_, false)`
    // while exact-case stat check leaves `Sub/crlf.txt` zeroed -> Unchanged.
    assert!(
        matches!(
            outcome,
            TargetedRefresh::Unchanged | TargetedRefresh::FallbackToGit
        ),
        "case-mismatched regular file must never be stamped: {outcome:?}"
    );
    let parsed = dirc::parse_dirc(ObjectFormat::Sha1, &buf).unwrap();
    let entry = parsed
        .entries
        .iter()
        .find(|e| e.path.as_ref() == b"Sub/crlf.txt")
        .unwrap();
    assert_eq!(entry.stat, StatFields::default());

    // 3. Symlink ancestor containment stays enforced for attribute probes under ignorecase.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = scratch.root.join("outside-ignorecase");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join(".gitattributes"), b"*.txt text\n").unwrap();
        fs::write(outside.join("crlf.txt"), b"hello\r\n").unwrap();

        fs::remove_dir_all(scratch.work.join("sub")).unwrap();
        symlink(&outside, scratch.work.join("Sub")).unwrap();

        let mut buf = prepare_zeroed_index(&scratch, &first, &second);
        let outcome = refresh_zeroed_entries(
            &git,
            &cfg,
            &mut buf,
            SystemTime::now() + Duration::from_secs(5),
        );
        assert_eq!(
            outcome,
            TargetedRefresh::FallbackToGit,
            "tracked .gitattributes behind symlink ancestor must still fall back under ignorecase"
        );
    }
}
