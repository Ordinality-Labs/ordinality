use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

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
    let result = Repo::open_checked(
        &inner,
        LockMode::Write,
        Duration::ZERO,
        &LockOptions::default(),
        |path, meta| require_owner(path, meta, uid),
    );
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
    let result = Repo::open_checked(
        &inner,
        LockMode::Write,
        Duration::ZERO,
        &LockOptions::default(),
        |path, file| checker.check_handle(path, file),
    );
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
        if let Err(error) = set_owner(path, &administrators) {
            println!(
                "SKIP administrators ownership: cannot assign BUILTIN\\Administrators to {} without elevation: {error}",
                path.display()
            );
            return;
        }
    }
    for path in &paths {
        assert!(
            owner_sid_is(path, &administrators).unwrap(),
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
        assert!(owner_sid_is(&dir.0.join(path), &user).unwrap(), "{path}");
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
    let r = Repo::open_with(
        &dir.0,
        LockMode::Write,
        Duration::from_secs(20),
        &LockOptions::default(),
    );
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
    let opts = LockOptions::default();
    assert!(matches!(
        Repo::open_with(&dir.0, LockMode::Write, wait, &opts),
        Err(CliError::Locked {
            requested_mode: LockMode::Write,
            ..
        })
    ));
    assert!(started.elapsed() >= wait);
    assert!(matches!(
        Repo::open_with(&dir.0, LockMode::Read, wait, &opts),
        Err(CliError::Locked {
            requested_mode: LockMode::Read,
            ..
        })
    ));
    drop(writer);

    let r1 = Repo::open_with(&dir.0, LockMode::Read, wait, &opts).unwrap();
    let r2 = Repo::open_with(&dir.0, LockMode::Read, wait, &opts).unwrap();
    assert!(matches!(
        Repo::open_with(&dir.0, LockMode::Write, wait, &opts),
        Err(CliError::Locked {
            requested_mode: LockMode::Write,
            ..
        })
    ));
    drop((r1, r2));
    assert!(Repo::open_with(&dir.0, LockMode::Write, wait, &opts).is_ok());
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
        Repo::open_with(
            &root,
            LockMode::Write,
            Duration::from_secs(20),
            &LockOptions::default(),
        )
        .map(|_| ())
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
fn parse_lock_timeout_accepts_valid_units_and_rejects_invalid_inputs() {
    assert_eq!(parse_lock_timeout("0").unwrap(), Duration::ZERO);
    assert_eq!(parse_lock_timeout("0s").unwrap(), Duration::ZERO);
    assert_eq!(
        parse_lock_timeout("500ms").unwrap(),
        Duration::from_millis(500)
    );
    assert_eq!(parse_lock_timeout("5s").unwrap(), Duration::from_secs(5));
    assert_eq!(parse_lock_timeout("2m").unwrap(), Duration::from_secs(120));
    assert_eq!(parse_lock_timeout("1h").unwrap(), Duration::from_secs(3600));
    assert_eq!(
        parse_lock_timeout(" 10s ").unwrap(),
        Duration::from_secs(10)
    );

    for bad in [
        "",
        "   ",
        "-1s",
        "5",
        "5d",
        "abc",
        "1.5s",
        "999999999999999999999h",
    ] {
        assert!(
            parse_lock_timeout(bad).is_err(),
            "expected error for {bad:?}"
        );
    }
}

#[test]
fn resolve_lock_wait_honors_precedence_and_errors_on_invalid_env() {
    let mut guard = crate::env::EnvGuard::new();
    guard.remove(LOCK_TIMEOUT_ENV);
    guard.remove(LOCK_WAIT_ENV);

    assert_eq!(resolve_lock_wait(None).unwrap(), LOCK_WAIT);

    guard.set(LOCK_WAIT_ENV, "250");
    assert_eq!(resolve_lock_wait(None).unwrap(), Duration::from_millis(250));

    guard.set(LOCK_TIMEOUT_ENV, "5s");
    assert_eq!(resolve_lock_wait(None).unwrap(), Duration::from_secs(5));

    assert_eq!(
        resolve_lock_wait(Some(Duration::from_millis(1200))).unwrap(),
        Duration::from_millis(1200)
    );

    guard.set(LOCK_TIMEOUT_ENV, "not-a-duration");
    assert_eq!(
        resolve_lock_wait(Some(Duration::ZERO)).unwrap(),
        Duration::ZERO
    );
    assert!(matches!(
        resolve_lock_wait(None),
        Err(CliError::InvalidLockTimeout { ref value, .. }) if value == "not-a-duration"
    ));
}

#[test]
fn lock_owner_is_written_atomically_removed_on_drop_and_stale_file_is_ignored() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let ord_dir = repo.dir().to_path_buf();
    let owner_path = ord_dir.join(LOCK_OWNER_FILE);

    let holder = read_lock_owner(&ord_dir).expect("init write lock writes lock.owner");
    assert_eq!(holder.pid, std::process::id());
    assert_eq!(holder.command, "init");
    assert_eq!(holder.mode, "write");
    assert!(holder.started_at.ends_with('Z'), "{}", holder.started_at);

    drop(repo);
    assert!(!owner_path.exists(), "lock.owner should be removed on drop");

    // Stale or corrupt lock.owner must not block opening the repository.
    fs::write(&owner_path, "pid = 999999\ncommand = stale\nmode = write\n").unwrap();
    let opts = LockOptions {
        timeout: Some(Duration::from_secs(1)),
        suppress_wait_notice: true,
        command_name: Some("save".to_owned()),
    };
    let writer = Repo::open_with_options(&dir.0, LockMode::Write, &opts).unwrap();
    let updated = read_lock_owner(&ord_dir).expect("writer replaces stale lock.owner");
    assert_eq!(updated.pid, std::process::id());
    assert_eq!(updated.command, "save");
    drop(writer);
    assert!(!owner_path.exists());

    // Malformed lock.owner returns None on read and does not block open.
    fs::write(&owner_path, "garbage without pid").unwrap();
    assert_eq!(read_lock_owner(&ord_dir), None);
    let reader = Repo::open(&dir.0, LockMode::Read).unwrap();
    drop(reader);
}

#[test]
fn delayed_wait_notice_emits_once_and_respects_suppression_and_short_timeout() {
    let dir = TestDir::new();
    let init_repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let ord_dir = init_repo.dir().to_path_buf();
    let lock_path = ord_dir.join("lock");
    drop(init_repo);

    let opts = LockOptions {
        timeout: Some(Duration::from_secs(1)),
        suppress_wait_notice: true,
        command_name: Some("save\x1b[31m".to_owned()),
    };
    let _holder = Repo::open_with_options(&dir.0, LockMode::Write, &opts).unwrap();

    // Emits exactly once when wait > notice_delay and not suppressed.
    let (file, _) = open_file_nofollow(&lock_path, FileAccess::Read).unwrap();
    let mut notices = Vec::new();
    let err = lock_open_file_with_notice(
        &ord_dir,
        &lock_path,
        file,
        LockMode::Read,
        Duration::from_millis(350),
        Duration::from_millis(100),
        false,
        |n| notices.push(n.to_owned()),
    )
    .unwrap_err();
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert!(notices[0].contains("read lock"), "{}", notices[0]);
    assert!(
        notices[0].contains(&format!("PID {}", std::process::id())),
        "{}",
        notices[0]
    );
    assert!(
        notices[0].contains(r"command 'save\x1b[31m'"),
        "{}",
        notices[0]
    );
    assert!(!notices[0].contains('\x1b'));
    assert!(matches!(
        err,
        CliError::Locked {
            requested_mode: LockMode::Read,
            holder: Some(_),
            ..
        }
    ));

    // Suppressed when suppress_wait_notice is true.
    let (file, _) = open_file_nofollow(&lock_path, FileAccess::Read).unwrap();
    let mut suppressed = Vec::new();
    let _ = lock_open_file_with_notice(
        &ord_dir,
        &lock_path,
        file,
        LockMode::Read,
        Duration::from_millis(250),
        Duration::from_millis(50),
        true,
        |n| suppressed.push(n.to_owned()),
    )
    .unwrap_err();
    assert!(suppressed.is_empty(), "{suppressed:?}");

    // Suppressed when wait <= notice_delay.
    let (file, _) = open_file_nofollow(&lock_path, FileAccess::Read).unwrap();
    let mut short = Vec::new();
    let _ = lock_open_file_with_notice(
        &ord_dir,
        &lock_path,
        file,
        LockMode::Read,
        Duration::from_millis(100),
        Duration::from_millis(100),
        false,
        |n| short.push(n.to_owned()),
    )
    .unwrap_err();
    assert!(short.is_empty(), "{short:?}");
}
