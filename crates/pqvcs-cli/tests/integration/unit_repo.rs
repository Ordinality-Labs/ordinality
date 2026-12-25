//! Public-API `repo` unit tests relocated from `src/repo.rs`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli::error::CliError;
use pqvcs_cli::repo::{
    case_probe, flush_dir, normalization_probe, Config, LockMode, Repo,
    DEFAULT_AUTO_PACK_LOOSE_BYTES, DEFAULT_AUTO_PACK_LOOSE_OBJECTS,
    DEFAULT_GIT_PROVENANCE_TRAILERS, DEFAULT_MAX_NEW_FILE_SIZE,
};
use pqvcs_cli::wc::portable::Normalization;
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

/// A temporary directory, removed on drop (no `tempfile` crate is pinned).
struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = pqvcs_cli::test_tmp::temp_root()
            .join(format!("pqvcs-cli-repo-{}-{n}", std::process::id()));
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
        commit_msg_hook: None,
        post_save_hook: None,
        pre_push_hook: None,
        allow_tracked_pre_save_hook: false,
        allow_tracked_hooks: false,
        git_pre_commit_hook: false,
        git_hooks: false,
        git_pre_push_hook: false,
        hook_timeout_seconds: pqvcs_cli::repo::DEFAULT_HOOK_TIMEOUT_SECONDS,
        lock_timeout_ms: None,
        auto_pack_loose_objects: DEFAULT_AUTO_PACK_LOOSE_OBJECTS,
        auto_pack_loose_bytes: DEFAULT_AUTO_PACK_LOOSE_BYTES,
    }
}

fn is_config_error(r: Result<Config, CliError>, key: &str, value: &str) -> bool {
    matches!(r, Err(CliError::Config { key: k, value: v }) if k == key && v == value)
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
fn path_units(path: &std::path::Path) -> usize {
    use std::os::windows::ffi::OsStrExt;

    path.as_os_str().encode_wide().count()
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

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
    let with_tool = Config {
        mergetool: Some("meld".to_owned()),
        ..sample()
    };
    assert!(with_tool.render().ends_with("mergetool = meld\n"));
    assert_eq!(
        Config::parse(with_tool.render().as_bytes()).unwrap(),
        with_tool
    );
    let bad_tool = format!("{}mergetool = invalid_tool\n", sample().render());
    assert!(is_config_error(
        Config::parse(bad_tool.as_bytes()),
        "mergetool",
        "invalid_tool"
    ));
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
        commit_msg_hook: Some("grep -q '^feat:' \"$1\"".to_owned()),
        post_save_hook: Some("echo saved".to_owned()),
        pre_push_hook: Some("cargo test --lib".to_owned()),
        allow_tracked_pre_save_hook: true,
        allow_tracked_hooks: true,
        git_pre_commit_hook: true,
        git_hooks: true,
        git_pre_push_hook: true,
        hook_timeout_seconds: 15,
        ..sample()
    };
    let rendered = with_hooks.render();
    assert!(rendered.contains("pre_save_hook = cargo fmt --all -- --check\n"));
    assert!(rendered.contains("commit_msg_hook = grep -q '^feat:' \"$1\"\n"));
    assert!(rendered.contains("post_save_hook = echo saved\n"));
    assert!(rendered.contains("pre_push_hook = cargo test --lib\n"));
    assert!(rendered.contains("allow_tracked_pre_save_hook = true\n"));
    assert!(rendered.contains("allow_tracked_hooks = true\n"));
    assert!(rendered.contains("git_pre_commit_hook = true\n"));
    assert!(rendered.contains("git_hooks = true\n"));
    assert!(rendered.contains("git_pre_push_hook = true\n"));
    assert!(rendered.contains("hook_timeout_seconds = 15\n"));
    assert_eq!(Config::parse(rendered.as_bytes()).unwrap(), with_hooks);

    // Explicit false hook keys and default timeout parse and normalize to default.
    let explicit_false = format!(
        "{}allow_tracked_pre_save_hook = false\nallow_tracked_hooks = false\ngit_pre_commit_hook = false\ngit_hooks = false\ngit_pre_push_hook = false\nhook_timeout_seconds = {}\n",
        sample().render(),
        pqvcs_cli::repo::DEFAULT_HOOK_TIMEOUT_SECONDS
    );
    assert_eq!(Config::parse(explicit_false.as_bytes()).unwrap(), sample());

    // Zero timeout round-trips explicitly.
    let zero_timeout = Config {
        hook_timeout_seconds: 0,
        ..sample()
    };
    let zero_rendered = zero_timeout.render();
    assert!(zero_rendered.contains("hook_timeout_seconds = 0\n"));
    assert_eq!(
        Config::parse(zero_rendered.as_bytes()).unwrap(),
        zero_timeout
    );

    // Invalid hook_timeout_seconds values are rejected.
    for bad_timeout in ["-1", "abc", ""] {
        let text = format!(
            "{}hook_timeout_seconds = {bad_timeout}\n",
            sample().render()
        );
        assert!(is_config_error(
            Config::parse(text.as_bytes()),
            "hook_timeout_seconds",
            bad_timeout
        ));
    }

    // Invalid boolean value for allow_tracked_pre_save_hook is rejected.
    let bad_tracked = format!("{}allow_tracked_pre_save_hook = yes\n", sample().render());
    assert!(is_config_error(
        Config::parse(bad_tracked.as_bytes()),
        "allow_tracked_pre_save_hook",
        "yes"
    ));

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
    assert_eq!(repo.dir(), dir.0.join(".ord"));
    assert_eq!(repo.config().hash, HashAlgorithm::Sha512);
    assert_eq!(repo.config().profile, Profile::Strict);
    assert_eq!(repo.config().max_new_file_size, 1_048_576);
    assert_ne!(repo.config().repository, [0; 16]);
    assert_eq!(repo.store().alg(), HashAlgorithm::Sha512);
    for d in ["objects", "signers", "runs"] {
        assert!(dir.0.join(".ord").join(d).is_dir(), "{d}");
    }
    assert_eq!(fs::metadata(dir.0.join(".ord/oplog")).unwrap().len(), 0);
    assert_eq!(
        fs::read_dir(&dir.0).unwrap().count(),
        1,
        "only .ord in the root"
    );
    let config = fs::read(dir.0.join(".ord/config")).unwrap();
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
    let before = fs::read(dir.0.join(".ord/config")).unwrap();
    let r = Repo::init(&dir.0, HashAlgorithm::Sha512, Profile::Strict);
    assert!(matches!(r, Err(CliError::RepositoryExists(_))));
    assert_eq!(fs::read(dir.0.join(".ord/config")).unwrap(), before);
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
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
fn open_ignores_init_leftovers_and_an_ord_file() {
    let dir = TestDir::new();
    assert!(matches!(
        Repo::open(&dir.0, LockMode::Read),
        Err(CliError::NoRepository)
    ));
    fs::create_dir(dir.0.join(".ord-init-0123")).unwrap();
    fs::create_dir(dir.0.join(".ord-init-0123/config")).unwrap();
    assert!(matches!(
        Repo::open(&dir.0, LockMode::Read),
        Err(CliError::NoRepository)
    ));
    fs::write(dir.0.join(".ord"), b"not a directory").unwrap();
    assert!(matches!(
        Repo::open(&dir.0, LockMode::Read),
        Err(CliError::NoRepository)
    ));
}

#[test]
fn an_empty_ord_dir_is_not_a_repository_and_init_names_rmdir() {
    let dir = TestDir::new();
    let ord = dir.0.join(".ord");
    fs::create_dir(&ord).unwrap();

    let open = Repo::open(&dir.0, LockMode::Read);
    let init = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default);
    let init_error = init.expect_err("init must refuse an empty .ord");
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
    assert_eq!(fs::read_dir(&ord).unwrap().count(), 0, ".ord left empty");

    fs::write(ord.join("stray"), b"not empty").unwrap();
    assert!(matches!(
        Repo::open(&dir.0, LockMode::Read),
        Err(CliError::Io { .. })
    ));

    fs::write(ord.join("config"), sample().render()).unwrap();
    fs::write(ord.join("lock"), b"").unwrap();
    let inner = dir.0.join("inner");
    fs::create_dir(&inner).unwrap();
    fs::create_dir(inner.join(".ord")).unwrap();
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
    assert_eq!(path_units(&root.join(".ord")), 255);
    assert_eq!(path_units(&root.join(".ord/config")), 262);
    fs::create_dir(&root).unwrap();
    drop(Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap());
    let inner = root.join("inner");
    fs::create_dir(&inner).unwrap();

    let repo = Repo::open(&inner, LockMode::Read).unwrap();
    assert_eq!(repo.root(), root);
}

#[test]
fn flush_dir_accepts_a_directory() {
    let dir = TestDir::new();
    flush_dir(&dir.0).unwrap();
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
