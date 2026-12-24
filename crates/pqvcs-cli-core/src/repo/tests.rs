use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

/// A temporary directory, removed on drop (no `tempfile` crate is pinned).
struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p =
            crate::test_tmp::temp_root().join(format!("pqvcs-cli-repo-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sample() -> Config {
    Config {
        format: 1,
        repository: [0xab; 16],
        hash: HashAlgorithm::Sha384,
        profile: Profile::Default,
        case_insensitive: false,
        normalization: Normalization::None,
        max_new_file_size: DEFAULT_MAX_NEW_FILE_SIZE,
        git_provenance_trailers: DEFAULT_GIT_PROVENANCE_TRAILERS,
        mergetool: None,
        pre_save_hook: None,
        allow_tracked_pre_save_hook: false,
        git_pre_commit_hook: false,
    }
}

#[cfg(windows)]
fn wrong_user_sid() -> crate::windows_owner::Sid {
    crate::windows_owner::parse_sid("S-1-1-0").unwrap()
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

#[test]
fn read_config_accepts_the_size_cap_and_refuses_one_byte_more() {
    let dir = TestDir::new();
    let path = dir.0.join("config");
    let base = sample().render();
    let zeros = usize::try_from(MAX_CONFIG_LEN).unwrap() - base.len();
    let padded = base.replace(
        "max_new_file_size = 1048576\n",
        &format!("max_new_file_size = {}1048576\n", "0".repeat(zeros)),
    );
    assert_eq!(padded.len(), usize::try_from(MAX_CONFIG_LEN).unwrap());
    fs::write(&path, &padded).unwrap();
    assert_eq!(read_config(&path).unwrap(), sample());

    fs::write(
        &path,
        padded.replace("max_new_file_size = 0", "max_new_file_size = 00"),
    )
    .unwrap();
    let result = read_config(&path);
    assert!(
        matches!(result, Err(CliError::Config { ref key, ref value }) if key == "config" && value == "too long"),
        "{result:?}"
    );
}

#[test]
fn windows_owner_rule_accepts_exact_user_or_enabled_admin_only() {
    use std::cell::Cell;

    let calls = Cell::new(0);
    let member = |value| {
        let calls = &calls;
        move || {
            calls.set(calls.get() + 1);
            Ok(value)
        }
    };

    assert!(owner_is_trusted(true, false, member(false)).unwrap());
    assert_eq!(calls.get(), 0, "exact-user ownership needs no token query");
    assert!(owner_is_trusted(false, true, member(true)).unwrap());
    assert_eq!(calls.get(), 1);
    assert!(!owner_is_trusted(false, true, member(false)).unwrap());
    assert_eq!(calls.get(), 2);
    assert!(!owner_is_trusted(false, false, member(true)).unwrap());
    assert_eq!(calls.get(), 2, "other owners need no token query");

    let error =
        owner_is_trusted(false, true, || Err(io::Error::other("token query failed"))).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
}

#[test]
fn cached_owner_check_evaluates_admin_membership_at_most_once() {
    use std::cell::Cell;

    let calls = Cell::new(0);
    let mut cache = LazyAdminCache::new();

    // User-owned and untrusted entries never query token membership.
    assert!(cache
        .is_trusted(&"user", &"user", || Ok("admins"), |_| unreachable!())
        .unwrap());
    assert!(!cache
        .is_trusted(&"other", &"user", || Ok("admins"), |_| unreachable!())
        .unwrap());
    assert_eq!(calls.get(), 0);

    // Multiple Administrators-owned entries (e.g. .ord, config, lock, oplog)
    // evaluate admin membership only once per checker instance and reuse the
    // cached Administrators SID.
    for _ in 0..4 {
        assert!(cache
            .is_trusted(
                &"admins",
                &"user",
                || unreachable!("administrators SID already cached"),
                |sid| {
                    assert_eq!(*sid, "admins");
                    calls.set(calls.get() + 1);
                    Ok(true)
                },
            )
            .unwrap());
    }
    assert_eq!(calls.get(), 1);
    assert!(!cache
        .is_trusted(&"other", &"user", || unreachable!(), |_| unreachable!())
        .unwrap());
    assert_eq!(calls.get(), 1);

    // Negative membership result is also cached per checker instance.
    let non_admin_calls = Cell::new(0);
    let mut non_admin = LazyAdminCache::new();
    for _ in 0..4 {
        assert!(!non_admin
            .is_trusted(
                &"admins",
                &"user",
                || Ok("admins"),
                |sid| {
                    assert_eq!(*sid, "admins");
                    non_admin_calls.set(non_admin_calls.get() + 1);
                    Ok(false)
                },
            )
            .unwrap());
    }
    assert_eq!(non_admin_calls.get(), 1);

    // Token probe errors are propagated and not cached.
    let err_calls = Cell::new(0);
    let mut failing = LazyAdminCache::new();
    for _ in 0..2 {
        assert_eq!(
            failing
                .is_trusted(
                    &"admins",
                    &"user",
                    || Ok("admins"),
                    |_| {
                        err_calls.set(err_calls.get() + 1);
                        Err(io::Error::other("token query failed"))
                    },
                )
                .unwrap_err()
                .kind(),
            io::ErrorKind::Other
        );
    }
    assert_eq!(err_calls.get(), 2);
}

#[cfg(unix)]
#[test]
fn discovery_refuses_a_parent_repository_owned_by_another_user() {
    let dir = TestDir::new();
    drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
    let inner = dir.0.join("inner");
    fs::create_dir(&inner).unwrap();
    let uid = rustix::process::geteuid().as_raw().wrapping_add(1);
    let result = Repo::open_checked(&inner, LockMode::Write, Duration::ZERO, |path, meta| {
        require_owner(path, meta, uid)
    });
    assert!(matches!(
        result,
        Err(CliError::Io { path, source })
            if path == dir.0.join(".ord") && source.kind() == io::ErrorKind::PermissionDenied
    ));
}

#[cfg(windows)]
#[test]
fn discovery_refuses_a_parent_repository_owned_by_another_user() {
    let dir = TestDir::new();
    drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
    let inner = dir.0.join("inner");
    fs::create_dir(&inner).unwrap();
    let wrong_user = wrong_user_sid();
    let mut checker = WindowsOwnerChecker::new(wrong_user);
    let result = Repo::open_checked(&inner, LockMode::Write, Duration::ZERO, |path, file| {
        checker.check_handle(path, file)
    });
    assert!(matches!(
        result,
        Err(CliError::Io { path, source })
            if path == dir.0.join(".ord") && source.kind() == io::ErrorKind::PermissionDenied
    ));
}

#[cfg(windows)]
#[test]
fn administrators_owned_metadata_is_accepted_only_for_admin_members() {
    let dir = TestDir::new();
    let sor = dir.0.join(".ord");
    fs::create_dir(&sor).unwrap();
    fs::write(sor.join("config"), sample().render()).unwrap();
    fs::write(sor.join("lock"), b"").unwrap();
    fs::write(sor.join("oplog"), b"").unwrap();

    let administrators = builtin_administrators_sid().unwrap();
    let paths = [
        sor.clone(),
        sor.join("config"),
        sor.join("lock"),
        sor.join("oplog"),
    ];
    for path in &paths {
        if let Err(error) = set_owner(path, administrators) {
            println!(
                "SKIP administrators ownership: cannot assign BUILTIN\\Administrators to {} without elevation: {error}",
                path.display()
            );
            return;
        }
    }
    for path in &paths {
        assert!(
            owner_sid_is(path, administrators).unwrap(),
            "{} is not Administrators-owned",
            path.display()
        );
    }

    let admin_member = current_token_is_admin_member().unwrap();
    let open = Repo::open(&dir.0, LockMode::Read);
    if admin_member {
        let repo = open.unwrap();
        assert_eq!(repo.root(), dir.0);
    } else {
        assert!(matches!(
            open,
            Err(CliError::Io { path, source })
                if path == sor && source.kind() == io::ErrorKind::PermissionDenied
        ));
    }
}

#[cfg(windows)]
#[test]
fn init_assigns_the_current_user_as_metadata_owner() {
    let dir = TestDir::new();
    drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
    let user = crate::windows_owner::current_process_sid().unwrap();
    for path in [
        ".ord",
        ".ord/config",
        ".ord/lock",
        ".ord/oplog",
        ".ord/objects",
        ".ord/signers",
        ".ord/runs",
    ] {
        assert!(owner_sid_is(&dir.0.join(path), user).unwrap(), "{path}");
    }
}

#[test]
fn lock_wait_defaults_to_30_seconds_and_the_test_variable_shortens_it() {
    assert_eq!(lock_wait(None), Duration::from_secs(30));
    assert_eq!(lock_wait(Some("x")), Duration::from_secs(30));
    assert_eq!(lock_wait(Some("1500")), Duration::from_millis(1500));
}

#[test]
fn a_sor_dir_created_before_the_rename_leaves_no_temporary_directory() {
    let dir = TestDir::new();
    let rival = dir.0.join(".ord");
    let r = Repo::init_with(&dir.0, HashAlgorithm::Sha384, Profile::Default, || {
        fs::create_dir(&rival).unwrap();
        fs::write(rival.join("theirs"), b"keep").unwrap();
    });
    assert!(matches!(r, Err(CliError::RepositoryExists(_))), "{r:?}");
    assert_eq!(fs::read(rival.join("theirs")).unwrap(), b"keep");
    let names: Vec<_> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, [std::ffi::OsString::from(".ord")]);
}

#[test]
fn an_empty_sor_dir_created_before_the_rename_is_not_replaced() {
    let dir = TestDir::new();
    let rival = dir.0.join(".ord");
    let r = Repo::init_with(&dir.0, HashAlgorithm::Sha384, Profile::Default, || {
        fs::create_dir(&rival).unwrap();
    });
    assert!(matches!(r, Err(CliError::RepositoryExists(_))), "{r:?}");
    assert!(rival.is_dir());
    assert_eq!(fs::read_dir(&rival).unwrap().count(), 0, "rival kept empty");
    let names: Vec<_> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, [std::ffi::OsString::from(".ord")]);
}

#[test]
fn init_does_not_publish_when_staged_validation_fails() {
    let dir = TestDir::new();
    let result = Repo::init_with(&dir.0, HashAlgorithm::Sha384, Profile::Default, || {
        let staging = fs::read_dir(&dir.0)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(".ord-init-")
            })
            .unwrap();
        fs::remove_file(staging.join("config")).unwrap();
    });
    assert!(matches!(
        result,
        Err(CliError::Io { path, source })
            if path.ends_with("config") && source.kind() == io::ErrorKind::NotFound
    ));
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
}

#[test]
fn open_refuses_an_unknown_config_value_without_waiting_for_the_lock() {
    let dir = TestDir::new();
    let held = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let config = dir.0.join(".ord/config");
    let text = fs::read_to_string(&config)
        .unwrap()
        .replace("sha384", "md5");
    fs::write(&config, text).unwrap();
    let started = Instant::now();
    let r = Repo::open_with(&dir.0, LockMode::Write, Duration::from_secs(20));
    assert!(
        matches!(r, Err(CliError::Config { ref value, .. }) if value == "md5"),
        "{r:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    drop(held);
}

#[test]
fn a_second_writer_gives_up_with_locked_and_readers_share() {
    let dir = TestDir::new();
    let writer = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let wait = Duration::from_millis(30);
    let started = Instant::now();
    assert!(matches!(
        Repo::open_with(&dir.0, LockMode::Write, wait),
        Err(CliError::Locked)
    ));
    assert!(started.elapsed() >= wait);
    assert!(matches!(
        Repo::open_with(&dir.0, LockMode::Read, wait),
        Err(CliError::Locked)
    ));
    drop(writer);

    let r1 = Repo::open_with(&dir.0, LockMode::Read, wait).unwrap();
    let r2 = Repo::open_with(&dir.0, LockMode::Read, wait).unwrap();
    assert!(matches!(
        Repo::open_with(&dir.0, LockMode::Write, wait),
        Err(CliError::Locked)
    ));
    drop((r1, r2));
    assert!(Repo::open_with(&dir.0, LockMode::Write, wait).is_ok());
}

#[test]
fn a_waiting_writer_gets_the_lock_when_the_holder_lets_go() {
    let dir = TestDir::new();
    let holder = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let root = dir.0.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let mut tx = Some(tx);
        let _hook = lock_would_block_hook::install(move || {
            if let Some(tx) = tx.take() {
                let _ = tx.send(());
            }
        });
        Repo::open_with(&root, LockMode::Write, Duration::from_secs(20)).map(|_| ())
    });
    rx.recv_timeout(Duration::from_secs(5))
        .expect("waiter should hit WouldBlock while holder holds the lock");
    drop(holder);
    waiter.join().unwrap().unwrap();
}

#[test]
fn write_config_replaces_atomically_flushes_dir_and_leaves_no_temp_files() {
    let dir = TestDir::new();
    let mut repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let _ = dir_flush_log::take();

    let mut updated = repo.config().clone();
    updated.max_new_file_size = 0;
    repo.write_config(updated.clone()).unwrap();

    assert_eq!(repo.config(), &updated);
    let flushed = dir_flush_log::take();
    assert!(
        flushed.iter().any(|path| path == repo.dir()),
        "expected flush_dir on .ord, got {flushed:?}"
    );

    let raw = fs::read(repo.dir().join("config")).unwrap();
    let parsed = Config::parse(&raw).unwrap();
    assert_eq!(parsed, updated);

    let temps: Vec<_> = fs::read_dir(repo.dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("config.tmp-"))
        .collect();
    assert!(temps.is_empty(), "leftover temp files: {temps:?}");
}

#[test]
fn with_store_batch_refuses_read_lock_without_running_closure() {
    let dir = TestDir::new();
    let writer = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    drop(writer);
    let reader = Repo::open(&dir.0, LockMode::Read).unwrap();
    let mut ran = false;
    let err = reader
        .with_store_batch(|_| {
            ran = true;
            Ok(())
        })
        .unwrap_err();
    assert!(!ran, "closure should not run under LockMode::Read");
    assert!(matches!(
        err,
        CliError::Kernel(pqvcs_kernel::KernelError::InvalidParams(_))
    ));
}

#[test]
fn with_store_batch_flushes_staged_objects_and_reads_own_writes() {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::store::ObjectStore;

    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();

    let (id1, id2, raw1, raw2) = repo
        .with_store_batch(|batch| {
            let id1 = store_file(
                batch,
                repo.config().hash,
                b"alpha",
                &ChunkerParams::default(),
            )?;
            let id2 = store_file(
                batch,
                repo.config().hash,
                b"beta",
                &ChunkerParams::default(),
            )?;
            // Read-your-own-writes inside the active batch before finish().
            assert!(batch.contains(&id1)?);
            let raw1 = batch.get(&id1)?;
            let raw2 = batch.get(&id2)?;
            Ok((id1, id2, raw1, raw2))
        })
        .unwrap();

    assert!(repo.store().contains(&id1).unwrap());
    assert!(repo.store().contains(&id2).unwrap());
    assert_eq!(repo.store().get(&id1).unwrap(), raw1);
    assert_eq!(repo.store().get(&id2).unwrap(), raw2);
}

#[test]
fn with_store_batch_cleans_up_staged_temps_on_error() {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::store::ObjectStore;

    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let mut staged_id = None;

    let err: Result<(), CliError> = repo.with_store_batch(|batch| {
        let id = store_file(
            batch,
            repo.config().hash,
            b"uncommitted",
            &ChunkerParams::default(),
        )?;
        staged_id = Some(id);
        Err(CliError::Kernel(pqvcs_kernel::KernelError::InvalidParams(
            "simulated failure",
        )))
    });
    assert!(err.is_err());
    let expected_id = staged_id.expect("blob should have been staged before error");
    assert!(!repo.store().contains(&expected_id).unwrap());

    // Verify no leftover temporary files remain anywhere under .ord/objects.
    let mut stack = vec![repo.dir().join("objects")];
    let mut leftovers = Vec::new();
    while let Some(path) = stack.pop() {
        for entry in fs::read_dir(&path).unwrap() {
            let entry = entry.unwrap();
            let entry_path = entry.path();
            if entry_path.is_dir() {
                stack.push(entry_path);
            } else {
                leftovers.push(entry_path);
            }
        }
    }
    assert!(
        leftovers.is_empty(),
        "expected no published or temp files after failed batch, found: {leftovers:?}"
    );
}

#[test]
fn normalize_cwd_borrows_clean_absolute_paths_and_normalizes_dot_and_relative_paths() {
    let dir = TestDir::new();
    let clean = std::path::absolute(&dir.0).unwrap().join("a").join("b");
    let normalized = normalize_cwd(&clean).unwrap();
    assert!(
        matches!(normalized, Cow::Borrowed(_)),
        "clean absolute path should borrow without calling std::path::absolute"
    );
    assert_eq!(normalized.as_ref(), clean.as_path());

    let with_parent = clean.join("..");
    let normalized_parent = normalize_cwd(&with_parent).unwrap();
    assert!(matches!(normalized_parent, Cow::Owned(_)));
    assert_eq!(
        normalized_parent.as_ref(),
        std::path::absolute(&with_parent).unwrap()
    );

    let with_interior_dot = clean.join(".").join("c");
    let normalized_interior_dot = normalize_cwd(&with_interior_dot).unwrap();
    assert!(matches!(normalized_interior_dot, Cow::Owned(_)));
    assert_eq!(
        normalized_interior_dot.as_ref(),
        std::path::absolute(&with_interior_dot).unwrap()
    );

    let with_trailing_dot = clean.join(".");
    let normalized_trailing_dot = normalize_cwd(&with_trailing_dot).unwrap();
    assert!(matches!(normalized_trailing_dot, Cow::Owned(_)));
    assert_eq!(
        normalized_trailing_dot.as_ref(),
        std::path::absolute(&with_trailing_dot).unwrap()
    );

    let relative = Path::new("relative/subdir");
    let normalized_rel = normalize_cwd(relative).unwrap();
    assert!(matches!(normalized_rel, Cow::Owned(_)));
    assert!(normalized_rel.is_absolute());
    assert_eq!(
        normalized_rel.as_ref(),
        std::path::absolute(relative).unwrap()
    );
}

#[test]
fn lazy_admin_cache_skips_admin_sid_for_user_and_reuses_it_across_paths() {
    use std::cell::Cell;

    let admin_sid_calls = Cell::new(0);
    let member_calls = Cell::new(0);
    let mut cache = LazyAdminCache::new();

    for _ in 0..4 {
        assert!(cache
            .is_trusted(
                &"user",
                &"user",
                || {
                    admin_sid_calls.set(admin_sid_calls.get() + 1);
                    Ok("admins")
                },
                |_| {
                    member_calls.set(member_calls.get() + 1);
                    Ok(true)
                },
            )
            .unwrap());
    }
    assert_eq!(
        admin_sid_calls.get(),
        0,
        "exact-user owner must not fetch BUILTIN\\Administrators"
    );
    assert_eq!(member_calls.get(), 0);

    for _ in 0..4 {
        assert!(cache
            .is_trusted(
                &"admins",
                &"user",
                || {
                    admin_sid_calls.set(admin_sid_calls.get() + 1);
                    Ok("admins")
                },
                |sid| {
                    assert_eq!(*sid, "admins");
                    member_calls.set(member_calls.get() + 1);
                    Ok(true)
                },
            )
            .unwrap());
    }
    assert_eq!(
        admin_sid_calls.get(),
        1,
        "BUILTIN\\Administrators SID must be fetched once and reused"
    );
    assert_eq!(
        member_calls.get(),
        1,
        "admin membership must be queried once and reused"
    );

    assert!(!cache
        .is_trusted(
            &"other",
            &"user",
            || {
                admin_sid_calls.set(admin_sid_calls.get() + 1);
                Ok("admins")
            },
            |_| {
                member_calls.set(member_calls.get() + 1);
                Ok(true)
            },
        )
        .unwrap());
    assert_eq!(admin_sid_calls.get(), 1);
    assert_eq!(member_calls.get(), 1);
}

#[cfg(unix)]
#[test]
fn open_succeeds_from_a_relative_path() {
    let dir = TestDir::new();
    drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
    let nested = dir.0.join("nested/dir");
    fs::create_dir_all(&nested).unwrap();

    let cwd = std::env::current_dir().unwrap();
    let depth = cwd
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();
    let mut relative = PathBuf::new();
    for _ in 0..depth {
        relative.push("..");
    }
    for comp in nested.components() {
        if let Component::Normal(part) = comp {
            relative.push(part);
        }
    }
    assert!(!relative.is_absolute());

    let repo = Repo::open(&relative, LockMode::Read).unwrap();
    assert_eq!(
        fs::canonicalize(repo.root()).unwrap(),
        fs::canonicalize(&dir.0).unwrap()
    );
}

#[cfg(unix)]
#[test]
fn open_rejects_symlinked_config_lock_and_oplog() {
    use std::os::unix::fs::symlink;

    for name in ["config", "lock", "oplog"] {
        let dir = TestDir::new();
        drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
        let ord = dir.0.join(".ord");
        let entry = ord.join(name);
        let target = dir.0.join(format!("real-{name}"));
        fs::rename(&entry, &target).unwrap();
        symlink(&target, &entry).unwrap();

        for mode in [LockMode::Read, LockMode::Write] {
            let result = Repo::open(&dir.0, mode);
            assert!(
                matches!(
                    &result,
                    Err(CliError::Io { path, source })
                        if path == &entry && source.kind() == io::ErrorKind::InvalidData
                ),
                "expected InvalidData for symlinked {name} ({mode:?}), got {result:?}"
            );
        }
    }
}

#[test]
fn discover_dir_nested_and_non_repo_skips_owner_check_when_absent() {
    let dir = TestDir::new();
    let nested_no_repo = dir.0.join("a/b/c/d/e/f/g/h");
    fs::create_dir_all(&nested_no_repo).unwrap();

    let mut owner_checks = 0usize;
    let found = Repo::discover_dir_checked(&nested_no_repo, |_, _| {
        owner_checks += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(found, None);
    assert_eq!(
        owner_checks, 0,
        "non-repo discovery must not invoke owner checks"
    );

    let mut open_owner_checks = 0usize;
    let opened = Repo::open_checked(&nested_no_repo, LockMode::Read, Duration::ZERO, |_, _| {
        open_owner_checks += 1;
        Ok(())
    });
    assert!(matches!(opened, Err(CliError::NoRepository)));
    assert_eq!(
        open_owner_checks, 0,
        "non-repo open must not invoke owner checks"
    );

    drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
    let discovered = Repo::discover_dir(&nested_no_repo).unwrap();
    assert_eq!(discovered, Some(dir.0.join(".ord")));
}

#[cfg(windows)]
#[test]
fn current_process_sid_is_cached_per_process() {
    let first = crate::windows_owner::current_process_sid().unwrap();
    let queries_after_first = crate::windows_owner::process_sid_query_count();
    let second = crate::windows_owner::current_process_sid().unwrap();
    let queries_after_second = crate::windows_owner::process_sid_query_count();

    assert!(std::ptr::eq(first, second));
    assert_eq!(first, second);
    assert_eq!(queries_after_first, 1);
    assert_eq!(queries_after_second, queries_after_first);
}

#[cfg(windows)]
#[test]
fn probe_repo_dir_skips_open_dir_handle_for_missing_file_and_reparse_point() {
    let dir = TestDir::new();

    // Missing path: must fail fast on metadata without calling open_dir_handle.
    let missing = dir.0.join(".ord");
    let mut missing_opens = 0usize;
    let res = probe_repo_dir_with(&missing, |path| {
        missing_opens += 1;
        open_dir_handle(path)
    });
    assert!(res.is_none());
    assert_eq!(missing_opens, 0);

    // Regular file named `.ord`: must skip open_dir_handle.
    fs::write(&missing, b"not a dir").unwrap();
    let mut file_opens = 0usize;
    let res = probe_repo_dir_with(&missing, |path| {
        file_opens += 1;
        open_dir_handle(path)
    });
    assert!(res.is_none());
    assert_eq!(file_opens, 0);
    fs::remove_file(&missing).unwrap();

    // Real directory named `.ord`: must open handle once.
    fs::create_dir(&missing).unwrap();
    let mut dir_opens = 0usize;
    let res = probe_repo_dir_with(&missing, |path| {
        dir_opens += 1;
        open_dir_handle(path)
    });
    assert!(res.is_some());
    assert_eq!(dir_opens, 1);

    // NTFS junction (reparse point): must skip open_dir_handle.
    let junction = dir.0.join("junction-ord");
    let status = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&missing)
        .output();
    if let Ok(output) = status {
        if output.status.success() {
            let mut junction_opens = 0usize;
            let res = probe_repo_dir_with(&junction, |path| {
                junction_opens += 1;
                open_dir_handle(path)
            });
            let _ = fs::remove_dir(&junction);
            assert!(res.is_none());
            assert_eq!(junction_opens, 0);
        }
    }
}

#[cfg(windows)]
#[test]
fn discover_dir_windows_checks_only_repo_dir_and_rejects_foreign_owner() {
    let dir = TestDir::new();
    drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
    let nested = dir.0.join("l1/l2/l3/l4/l5/l6/l7/l8");
    fs::create_dir_all(&nested).unwrap();

    // Scoped discovery on Windows verifies `.ord` only (no lock/oplog handles).
    let mut checker = WindowsOwnerChecker::current_process();
    let mut checked_paths = Vec::new();
    let found = Repo::discover_dir_checked(&nested, |path, file| {
        checked_paths.push(path.to_path_buf());
        checker.check_handle(path, file)
    })
    .unwrap();
    assert_eq!(found, Some(dir.0.join(".ord")));
    assert_eq!(checked_paths, vec![dir.0.join(".ord")]);

    // Foreign-owner `.ord` is still rejected with PermissionDenied.
    let mut foreign_checker = WindowsOwnerChecker::new(wrong_user_sid());
    let denied = Repo::discover_dir_checked(&nested, |path, file| {
        foreign_checker.check_handle(path, file)
    });
    assert!(matches!(
        denied,
        Err(CliError::Io { path, source })
            if path == dir.0.join(".ord") && source.kind() == io::ErrorKind::PermissionDenied
    ));
}

#[cfg(windows)]
#[test]
fn discover_dir_windows_ignores_reparse_point_repo_dir() {
    let real = TestDir::new();
    drop(Repo::init(&real.0, HashAlgorithm::Sha384, Profile::Default).unwrap());

    let fake = TestDir::new();
    let junction = fake.0.join(".ord");
    let output = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(real.0.join(".ord"))
        .output();
    let Ok(output) = output else {
        return;
    };
    if !output.status.success() {
        return;
    }

    let nested = fake.0.join("sub/dir");
    fs::create_dir_all(&nested).unwrap();
    let discovered = Repo::discover_dir(&nested).unwrap();
    let opened = Repo::open(&nested, LockMode::Read);
    let _ = fs::remove_dir(&junction);

    assert_eq!(discovered, None);
    assert!(matches!(opened, Err(CliError::NoRepository)));
}

#[test]
fn set_owner_uses_single_handle_and_falls_back_on_permission_denied() {
    let path = Path::new("repo-entry");

    // 1. Matching owner: opens one READ_CONTROL | WRITE_OWNER handle and skips write.
    let mut rw_opens = 0usize;
    let mut ro_opens = 0usize;
    let mut writes = 0usize;
    set_owner_with(
        path,
        &"user",
        |_| {
            rw_opens += 1;
            Ok(1u32)
        },
        |_| {
            ro_opens += 1;
            Ok(2u32)
        },
        |handle| {
            assert_eq!(*handle, 1);
            Ok(Some("user"))
        },
        |_, _| {
            writes += 1;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(rw_opens, 1);
    assert_eq!(ro_opens, 0);
    assert_eq!(writes, 0);

    // 2. Differing owner (e.g. elevated Administrators): reuses the same handle to set owner.
    let mut rw_opens = 0usize;
    let mut ro_opens = 0usize;
    let mut wrote_handle = None;
    set_owner_with(
        path,
        &"user",
        |_| {
            rw_opens += 1;
            Ok(7u32)
        },
        |_| {
            ro_opens += 1;
            Ok(8u32)
        },
        |handle| {
            assert_eq!(*handle, 7);
            Ok(Some("admins"))
        },
        |handle, target| {
            assert_eq!(*target, "user");
            wrote_handle = Some(*handle);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(rw_opens, 1);
    assert_eq!(ro_opens, 0);
    assert_eq!(wrote_handle, Some(7));

    // 3. Read-only DACL blocks WRITE_OWNER on an already-owned file: falls back to READ_CONTROL.
    let mut rw_opens = 0usize;
    let mut ro_opens = 0usize;
    let mut writes = 0usize;
    set_owner_with(
        path,
        &"user",
        |_| {
            rw_opens += 1;
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "WRITE_OWNER denied",
            ))
        },
        |_| {
            ro_opens += 1;
            Ok(9u32)
        },
        |handle| {
            assert_eq!(*handle, 9);
            Ok(Some("user"))
        },
        |_, _| {
            writes += 1;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(rw_opens, 1);
    assert_eq!(ro_opens, 1);
    assert_eq!(writes, 0);

    // 4. Read-only DACL blocks WRITE_OWNER and owner does NOT match: returns PermissionDenied.
    let mut ro_opens = 0usize;
    let err = set_owner_with(
        path,
        &"user",
        |_| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "WRITE_OWNER denied",
            ))
        },
        |_| {
            ro_opens += 1;
            Ok(10u32)
        },
        |_| Ok(Some("other")),
        |_, _| unreachable!(),
    )
    .unwrap_err();
    assert_eq!(ro_opens, 1);
    assert!(matches!(
        err,
        CliError::Io { path: err_path, source }
            if err_path == path && source.kind() == io::ErrorKind::PermissionDenied
    ));

    // 5. Non-PermissionDenied open error fails immediately without fallback.
    let mut ro_opens = 0usize;
    let err = set_owner_with(
        path,
        &"user",
        |_| Err(io::Error::new(io::ErrorKind::NotFound, "missing")),
        |_| {
            ro_opens += 1;
            Ok(11u32)
        },
        |_| unreachable!(),
        |_, _| unreachable!(),
    )
    .unwrap_err();
    assert_eq!(ro_opens, 0);
    assert!(matches!(
        err,
        CliError::Io { path: err_path, source }
            if err_path == path && source.kind() == io::ErrorKind::NotFound
    ));
}

#[cfg(windows)]
#[test]
fn builtin_administrators_sid_and_admin_membership_are_cached_per_process() {
    let first_sid = crate::windows_owner::builtin_administrators_sid().unwrap();
    let sid_queries_after_first = crate::windows_owner::builtin_admin_sid_query_count();
    let second_sid = crate::windows_owner::builtin_administrators_sid().unwrap();
    let sid_queries_after_second = crate::windows_owner::builtin_admin_sid_query_count();

    assert!(std::ptr::eq(first_sid, second_sid));
    assert_eq!(first_sid, second_sid);
    assert_eq!(sid_queries_after_first, 1);
    assert_eq!(sid_queries_after_second, sid_queries_after_first);

    let first_member = crate::windows_owner::current_token_is_admin_member().unwrap();
    let member_queries_after_first = crate::windows_owner::admin_member_query_count();
    let second_member = crate::windows_owner::current_token_is_admin_member().unwrap();
    let member_queries_after_second = crate::windows_owner::admin_member_query_count();

    assert_eq!(first_member, second_member);
    assert_eq!(member_queries_after_first, 1);
    assert_eq!(member_queries_after_second, member_queries_after_first);

    // Repeated WindowsOwnerChecker::check_handle calls reuse the cached
    // process SID and administrator membership state. Prime current_process_sid
    // as well so no parallel test can initialize any token cache mid-assertion.
    let _ = crate::windows_owner::current_process_sid().unwrap();
    let dir = TestDir::new();
    let file_path = dir.0.join("sample");
    fs::write(&file_path, b"ok").unwrap();
    let (file, _) = open_file_nofollow(&file_path, FileAccess::SecurityOnly).unwrap();
    let token_opens_before = crate::windows_owner::open_process_token_count();
    let token_info_before = crate::windows_owner::get_token_information_count();
    let mut checker = WindowsOwnerChecker::current_process();
    for _ in 0..4 {
        checker.check_handle(&file_path, &file).unwrap();
    }
    assert_eq!(
        crate::windows_owner::open_process_token_count(),
        token_opens_before
    );
    assert_eq!(
        crate::windows_owner::get_token_information_count(),
        token_info_before
    );
}

#[cfg(windows)]
#[test]
fn init_and_open_minimize_security_handle_opens_and_token_queries() {
    // Prime all process-wide token caches once so we can verify zero extra
    // Win32 token queries across Repo::init and Repo::open even when tests run
    // in parallel.
    let user = crate::windows_owner::current_process_sid().unwrap();
    let _ = crate::windows_owner::current_token_is_admin_member().unwrap();
    let token_opens_before = crate::windows_owner::open_process_token_count();
    let token_info_before = crate::windows_owner::get_token_information_count();

    let dir = TestDir::new();

    // Repo::init: 7 metadata entries in set_init_metadata_owner (1 handle each)
    // + 4 entries in validate_repo_owner = 11 dedicated security handle opens.
    security_handle_log::reset();
    drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
    let init_handles = security_handle_log::count();
    assert_eq!(
        init_handles, 11,
        "expected 7 set_owner + 4 validate_repo_owner security handles during Repo::init"
    );

    // Repo::open: 1 open_dir_handle (.ord) + 1 SecurityOnly handle (oplog) = 2
    // dedicated security handles (config and lock are checked on their data
    // handles, for 4 owner-checked handles total).
    security_handle_log::reset();
    drop(Repo::open(&dir.0, LockMode::Write).unwrap());
    let open_handles = security_handle_log::count();
    assert_eq!(
        open_handles, 2,
        "expected 2 dedicated security handles during Repo::open (.ord + oplog)"
    );
    assert!(
        init_handles + open_handles <= 15,
        "combined init + open security handles should stay within 11..=15"
    );

    // Single-handle set_owner on an already-owned path.
    security_handle_log::reset();
    set_owner(&dir.0.join(".ord/config"), user).unwrap();
    assert_eq!(security_handle_log::count(), 1);

    // Zero additional OpenProcessToken or GetTokenInformation calls after warm-up.
    assert_eq!(
        crate::windows_owner::open_process_token_count(),
        token_opens_before
    );
    assert_eq!(
        crate::windows_owner::get_token_information_count(),
        token_info_before
    );
}
