use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A temporary directory, removed on drop (no `tempfile` crate is pinned).
struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("pqvcs-cli-repo-{}-{n}", std::process::id()));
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
        pre_save_hook: None,
        git_pre_commit_hook: false,
    }
}

fn is_config_error(r: Result<Config, CliError>, key: &str, value: &str) -> bool {
    matches!(r, Err(CliError::Config { key: k, value: v }) if k == key && v == value)
}

#[test]
fn config_text_is_exact_and_round_trips() {
    let text = sample().render();
    assert_eq!(
        text,
        format!(
            "format = 1\nrepository = {}\nhash = sha384\nprofile = default\n\
                 case_insensitive = false\nnormalization = none\n\
                 max_new_file_size = 1048576\ngit_provenance_trailers = false\n",
            "ab".repeat(16)
        )
    );
    assert_eq!(Config::parse(text.as_bytes()).unwrap(), sample());
    let strict = Config {
        hash: HashAlgorithm::Sha512,
        profile: Profile::Strict,
        case_insensitive: true,
        normalization: Normalization::Canonical,
        max_new_file_size: 0,
        git_provenance_trailers: true,
        ..sample()
    };
    assert_eq!(Config::parse(strict.render().as_bytes()).unwrap(), strict);

    // Configs written before git_provenance_trailers existed default to false.
    let legacy = format!(
        "format = 1\nrepository = {}\nhash = sha384\nprofile = default\n\
         case_insensitive = false\nnormalization = none\n\
         max_new_file_size = 1048576\n",
        "ab".repeat(16)
    );
    assert_eq!(Config::parse(legacy.as_bytes()).unwrap(), sample());
}

#[test]
fn config_parsing_rejects_unknown_keys() {
    let text = format!("{}extra = 1\n", sample().render());
    assert!(is_config_error(
        Config::parse(text.as_bytes()),
        "extra",
        "1"
    ));
}

#[test]
fn config_parsing_rejects_duplicate_keys() {
    let text = format!("{}profile = strict\n", sample().render());
    assert!(is_config_error(
        Config::parse(text.as_bytes()),
        "profile",
        "strict"
    ));
}

#[test]
fn config_parsing_rejects_unknown_values() {
    let good = sample().render();
    for (key, from, to) in [
        ("format", "format = 1", "format = 2"),
        ("hash", "hash = sha384", "hash = sha3-256"),
        ("profile", "profile = default", "profile = Default"),
        (
            "case_insensitive",
            "case_insensitive = false",
            "case_insensitive = yes",
        ),
        (
            "normalization",
            "normalization = none",
            "normalization = yes",
        ),
        ("max_new_file_size", "= 1048576", "= -1"),
        ("max_new_file_size", "= 1048576", "= +5"),
        (
            "max_new_file_size",
            "= 1048576",
            "= 99999999999999999999999",
        ),
        ("repository", &"ab".repeat(16), &"AB".repeat(16)),
        ("repository", &"ab".repeat(16), &"ab".repeat(15)),
    ] {
        let text = good.replace(from, to);
        assert_ne!(text, good, "{key}: test setup");
        let r = Config::parse(text.as_bytes());
        assert!(
            matches!(&r, Err(CliError::Config { key: k, .. }) if k == key),
            "{key}: {r:?}"
        );
    }
}

#[test]
fn config_parsing_rejects_missing_keys_and_bad_framing() {
    let good = sample().render();
    let without = good.replacen("hash = sha384\n", "", 1);
    assert!(is_config_error(
        Config::parse(without.as_bytes()),
        "hash",
        "missing"
    ));
    assert!(Config::parse(b"").is_err());
    assert!(Config::parse(good.trim_end().as_bytes()).is_err());
    assert!(Config::parse(good.replace('\n', "\r\n").as_bytes()).is_err());
    assert!(Config::parse(&[0xff, 0xfe, b'\n']).is_err());
    assert!(Config::parse(b"format=1\n").is_err());
}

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
fn config_errors_do_not_echo_long_or_control_text() {
    let text = format!("{}\x1b[31m{} = 1\n", sample().render(), "k".repeat(500));
    let Err(CliError::Config { key, .. }) = Config::parse(text.as_bytes()) else {
        panic!("expected a config error");
    };
    assert!(key.chars().count() <= 70 && !key.contains('\x1b'));
}

#[test]
#[cfg(not(windows))]
fn case_probe_reports_case_sensitive_on_linux() {
    let dir = TestDir::new();
    // macOS disks are usually case-insensitive; Linux ones are not.
    assert_eq!(case_probe(&dir.0).unwrap(), cfg!(target_os = "macos"));
    assert_eq!(
        fs::read_dir(&dir.0).unwrap().count(),
        0,
        "probe file removed"
    );
}

#[test]
fn normalization_probe_matches_the_platform_and_cleans_up() {
    let dir = TestDir::new();
    let found = normalization_probe(&dir.0).unwrap();
    // ext4 and NTFS don't fold canonical equivalents. Both APFS and HFS+
    // do; only a macOS host can tell which of the two probe dialects applies.
    if cfg!(target_os = "macos") {
        assert!(found.insensitive(), "{found:?}");
    } else {
        assert_eq!(found, Normalization::None);
    }
    assert_eq!(
        fs::read_dir(&dir.0).unwrap().count(),
        0,
        "probe files removed"
    );
}

#[test]
fn config_without_normalization_key_reads_as_sensitive() {
    let text = sample().render().replace("normalization = none\n", "");
    assert!(!text.contains("normalization"));
    assert_eq!(Config::parse(text.as_bytes()).unwrap(), sample());
    let both = format!("{}normalization = hfs\n", sample().render());
    assert!(is_config_error(
        Config::parse(both.as_bytes()),
        "normalization",
        "hfs"
    ));
}

#[test]
fn config_hook_settings_round_trip_and_reject_invalid_values() {
    let with_hooks = Config {
        pre_save_hook: Some("cargo fmt --all -- --check".to_owned()),
        git_pre_commit_hook: true,
        ..sample()
    };
    let rendered = with_hooks.render();
    assert!(rendered.contains("pre_save_hook = cargo fmt --all -- --check\n"));
    assert!(rendered.contains("git_pre_commit_hook = true\n"));
    assert_eq!(Config::parse(rendered.as_bytes()).unwrap(), with_hooks);

    // Explicit git_pre_commit_hook = false parses and normalizes to default.
    let explicit_false = format!("{}git_pre_commit_hook = false\n", sample().render());
    assert_eq!(Config::parse(explicit_false.as_bytes()).unwrap(), sample());

    // Invalid boolean value for git_pre_commit_hook is rejected.
    let bad_bool = format!("{}git_pre_commit_hook = yes\n", sample().render());
    assert!(is_config_error(
        Config::parse(bad_bool.as_bytes()),
        "git_pre_commit_hook",
        "yes"
    ));

    // Empty or whitespace-only pre_save_hook is rejected.
    for bad_cmd in ["", "   "] {
        let text = format!("{}pre_save_hook = {bad_cmd}\n", sample().render());
        assert!(is_config_error(
            Config::parse(text.as_bytes()),
            "pre_save_hook",
            bad_cmd
        ));
    }

    // Duplicate hook keys are rejected.
    let dup = format!("{rendered}pre_save_hook = true\n");
    assert!(is_config_error(
        Config::parse(dup.as_bytes()),
        "pre_save_hook",
        "true"
    ));
    let dup_git = format!("{rendered}git_pre_commit_hook = false\n");
    assert!(is_config_error(
        Config::parse(dup_git.as_bytes()),
        "git_pre_commit_hook",
        "false"
    ));
}

#[test]
#[cfg(windows)]
fn case_probe_reports_case_insensitive_on_ntfs() {
    let dir = TestDir::new();
    assert!(case_probe(&dir.0).unwrap());
    assert_eq!(
        fs::read_dir(&dir.0).unwrap().count(),
        0,
        "probe file removed"
    );
}

#[test]
fn init_builds_the_layout_and_open_finds_it_from_a_subdirectory() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha512, Profile::Strict).unwrap();
    assert_eq!(repo.dir(), dir.0.join(".sor"));
    assert_eq!(repo.config().hash, HashAlgorithm::Sha512);
    assert_eq!(repo.config().profile, Profile::Strict);
    assert_eq!(repo.config().max_new_file_size, 1_048_576);
    assert_ne!(repo.config().repository, [0; 16]);
    assert_eq!(repo.store().alg(), HashAlgorithm::Sha512);
    for d in ["objects", "signers", "runs"] {
        assert!(dir.0.join(".sor").join(d).is_dir(), "{d}");
    }
    assert_eq!(fs::metadata(dir.0.join(".sor/oplog")).unwrap().len(), 0);
    assert_eq!(
        fs::read_dir(&dir.0).unwrap().count(),
        1,
        "only .sor in the root"
    );
    let config = fs::read(dir.0.join(".sor/config")).unwrap();
    assert_eq!(Config::parse(&config).unwrap(), *repo.config());
    let want = repo.config().clone();
    drop(repo);

    let deep = dir.0.join("a/b/c");
    fs::create_dir_all(&deep).unwrap();
    let again = Repo::open(&deep, LockMode::Read).unwrap();
    assert_eq!(again.root(), dir.0);
    assert_eq!(*again.config(), want);
}

#[test]
fn init_twice_reports_the_repository_exists_and_changes_nothing() {
    let dir = TestDir::new();
    drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
    let before = fs::read(dir.0.join(".sor/config")).unwrap();
    let r = Repo::init(&dir.0, HashAlgorithm::Sha512, Profile::Strict);
    assert!(matches!(r, Err(CliError::RepositoryExists(_))));
    assert_eq!(fs::read(dir.0.join(".sor/config")).unwrap(), before);
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
}

#[test]
fn a_sor_dir_created_before_the_rename_leaves_no_temporary_directory() {
    let dir = TestDir::new();
    let rival = dir.0.join(".sor");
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
    assert_eq!(names, [std::ffi::OsString::from(".sor")]);
}

#[test]
fn an_empty_sor_dir_created_before_the_rename_is_not_replaced() {
    let dir = TestDir::new();
    let rival = dir.0.join(".sor");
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
    assert_eq!(names, [std::ffi::OsString::from(".sor")]);
}

#[test]
fn init_in_a_missing_directory_is_an_io_error_and_creates_nothing() {
    let dir = TestDir::new();
    let gone = dir.0.join("missing");
    let r = Repo::init(&gone, HashAlgorithm::Sha384, Profile::Default);
    assert!(matches!(r, Err(CliError::Io { .. })));
    assert!(!gone.exists());
}

#[test]
fn open_ignores_init_leftovers_and_a_sor_file() {
    let dir = TestDir::new();
    assert!(matches!(
        Repo::open(&dir.0, LockMode::Read),
        Err(CliError::NoRepository)
    ));
    fs::create_dir(dir.0.join(".sor-init-0123")).unwrap();
    fs::create_dir(dir.0.join(".sor-init-0123/config")).unwrap();
    assert!(matches!(
        Repo::open(&dir.0, LockMode::Read),
        Err(CliError::NoRepository)
    ));
    fs::write(dir.0.join(".sor"), b"not a directory").unwrap();
    assert!(matches!(
        Repo::open(&dir.0, LockMode::Read),
        Err(CliError::NoRepository)
    ));
}

#[test]
fn an_empty_sor_dir_is_not_a_repository_and_init_names_rmdir() {
    let dir = TestDir::new();
    let sor = dir.0.join(".sor");
    fs::create_dir(&sor).unwrap();

    let open = Repo::open(&dir.0, LockMode::Read);
    let init = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default);
    let init_error = init.expect_err("init must refuse an empty .sor");
    let shown = init_error.to_string();
    let open_is_no_repository = matches!(&open, Err(CliError::NoRepository));
    let init_refuses = matches!(&init_error, CliError::RepositoryExists(_));
    assert_eq!(
        (
            open_is_no_repository,
            init_refuses,
            shown.contains("empty"),
            shown.contains("rmdir")
        ),
        (true, true, true, true),
        "open: {open:?}, init error: {shown}"
    );
    assert_eq!(fs::read_dir(&sor).unwrap().count(), 0, ".sor left empty");

    fs::write(sor.join("stray"), b"not empty").unwrap();
    assert!(matches!(
        Repo::open(&dir.0, LockMode::Read),
        Err(CliError::Io { .. })
    ));

    fs::write(sor.join("config"), sample().render()).unwrap();
    fs::write(sor.join("lock"), b"").unwrap();
    let inner = dir.0.join("inner");
    fs::create_dir(&inner).unwrap();
    fs::create_dir(inner.join(".sor")).unwrap();
    let repo = Repo::open(&inner, LockMode::Read).unwrap();
    assert_eq!(repo.root(), dir.0);
}

#[test]
fn open_uses_the_nearest_repository() {
    let dir = TestDir::new();
    drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
    let inner = dir.0.join("inner");
    fs::create_dir(&inner).unwrap();
    drop(Repo::init(&inner, HashAlgorithm::Sha512, Profile::Default).unwrap());
    let repo = Repo::open(&inner.join(".."), LockMode::Read).unwrap();
    assert_eq!(repo.config().hash, HashAlgorithm::Sha384);
    drop(repo);
    let repo = Repo::open(&inner, LockMode::Read).unwrap();
    assert_eq!(repo.config().hash, HashAlgorithm::Sha512);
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
            if path == dir.0.join(".sor") && source.kind() == io::ErrorKind::PermissionDenied
    ));
}

#[cfg(windows)]
fn wrong_user_sid() -> crate::windows_owner::Sid {
    crate::windows_owner::parse_sid("S-1-1-0").unwrap()
}

#[cfg(windows)]
#[test]
fn discovery_refuses_a_parent_repository_owned_by_another_user() {
    let dir = TestDir::new();
    drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
    let inner = dir.0.join("inner");
    fs::create_dir(&inner).unwrap();
    let wrong_user = wrong_user_sid();
    let result = Repo::open_checked(&inner, LockMode::Write, Duration::ZERO, |path, _| {
        require_owner(path, &wrong_user)
    });
    assert!(matches!(
        result,
        Err(CliError::Io { path, source })
            if path == dir.0.join(".sor") && source.kind() == io::ErrorKind::PermissionDenied
    ));
}

#[cfg(windows)]
#[test]
fn administrators_owned_metadata_is_accepted_only_for_admin_members() {
    let dir = TestDir::new();
    let sor = dir.0.join(".sor");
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
        ".sor",
        ".sor/config",
        ".sor/lock",
        ".sor/oplog",
        ".sor/objects",
        ".sor/signers",
        ".sor/runs",
    ] {
        assert!(owner_sid_is(&dir.0.join(path), &user).unwrap(), "{path}");
    }
}

#[cfg(windows)]
fn long_paths_enabled() -> Option<bool> {
    let output = std::process::Command::new("reg")
        .args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem",
            "/v",
            "LongPathsEnabled",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return Some(false);
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if line.to_ascii_lowercase().contains("longpathsenabled") {
            return line
                .split_whitespace()
                .last()
                .map(|value| value != "0x0" && value != "0");
        }
    }
    Some(false)
}

#[cfg(windows)]
fn path_units(path: &Path) -> usize {
    use std::os::windows::ffi::OsStrExt;

    path.as_os_str().encode_wide().count()
}

#[cfg(windows)]
#[test]
fn open_reads_metadata_owner_on_a_path_over_the_win32_limit() {
    match long_paths_enabled() {
        Some(false) => {}
        Some(true) => {
            println!("SKIP long path: LongPathsEnabled is on in this machine's registry");
            return;
        }
        None => {
            println!("SKIP long path: could not read the LongPathsEnabled setting");
            return;
        }
    }

    let dir = TestDir::new();
    let base_units = path_units(&dir.0);
    if base_units >= 249 {
        println!("SKIP long path: the temporary directory is already too long");
        return;
    }
    let root = dir.0.join("a".repeat(250 - base_units - 1));
    assert_eq!(path_units(&root), 250);
    assert_eq!(path_units(&root.join(".sor")), 255);
    assert_eq!(path_units(&root.join(".sor/config")), 262);
    fs::create_dir(&root).unwrap();
    drop(Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap());
    let inner = root.join("inner");
    fs::create_dir(&inner).unwrap();

    let repo = Repo::open(&inner, LockMode::Read).unwrap();
    assert_eq!(repo.root(), root);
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
                    .starts_with(".sor-init-")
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
    let config = dir.0.join(".sor/config");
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
    let wait = Duration::from_millis(250);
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
    let waiter = std::thread::spawn(move || {
        Repo::open_with(&root, LockMode::Write, Duration::from_secs(20)).map(|_| ())
    });
    std::thread::sleep(Duration::from_millis(300));
    drop(holder);
    waiter.join().unwrap().unwrap();
}

#[test]
fn lock_wait_defaults_to_30_seconds_and_the_test_variable_shortens_it() {
    assert_eq!(lock_wait(None), Duration::from_secs(30));
    assert_eq!(lock_wait(Some("x")), Duration::from_secs(30));
    assert_eq!(lock_wait(Some("1500")), Duration::from_millis(1500));
}

#[test]
fn flush_dir_accepts_a_directory() {
    let dir = TestDir::new();
    flush_dir(&dir.0).unwrap();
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
        "expected flush_dir on .sor, got {flushed:?}"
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
fn write_config_refuses_read_lock() {
    let dir = TestDir::new();
    let writer = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    drop(writer);
    let mut reader = Repo::open(&dir.0, LockMode::Read).unwrap();
    let mut updated = reader.config().clone();
    updated.max_new_file_size = 42;
    assert!(reader.write_config(updated).is_err());
    assert_eq!(reader.config().max_new_file_size, DEFAULT_MAX_NEW_FILE_SIZE);
}
