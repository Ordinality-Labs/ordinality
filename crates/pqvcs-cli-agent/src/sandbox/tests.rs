use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;

use pqvcs_cli_core::env::EnvGuard;
use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};

use super::env::{build_scrubbed_env, build_scrubbed_env_windows};
use super::macos::generate_seatbelt_profile;
use super::proxy::{host_is_allowed, AllowlistProxy};
use super::{
    extract_concrete_deny_paths, probe_sandbox_backend, SandboxBackend, SandboxConfig,
    FORCE_SANDBOX_UNAVAILABLE_ENV,
};
use crate::error::CliError;

fn sample_config(mode: SandboxMode, network: NetworkPolicy) -> SandboxConfig {
    SandboxConfig {
        mode,
        network,
        network_allowlist: vec!["api.anthropic.com:443".to_owned()],
        workspace_root: PathBuf::from("/tmp/repo-work"),
        repo_dir: PathBuf::from("/tmp/repo-work/.ord"),
        git_dir: None,
        key_store_dir: PathBuf::from("/home/user/.config/ord/keys"),
        deny_paths: vec![PathBuf::from("/tmp/repo-work/secrets")],
        allow_read: vec![PathBuf::from("/opt/toolchain")],
        allow_write: vec![PathBuf::from("/tmp/shared-cache")],
        allow_env: vec!["CUSTOM_SAFE_VAR".to_owned()],
        temp_dir: PathBuf::from("/tmp/ord-agent-tmp-test"),
        budget: Default::default(),
    }
}

#[test]
fn concrete_deny_paths_extracts_static_and_subtree_patterns_only() {
    let root = PathBuf::from("/repo");
    let patterns = vec![
        "secrets/key.pem".to_owned(),
        "src/secrets/**".to_owned(),
        "keys/*".to_owned(),
        "**/*.env".to_owned(),
        "src/*/private".to_owned(),
    ];
    let concrete = extract_concrete_deny_paths(&root, &patterns);
    assert_eq!(
        concrete,
        vec![
            PathBuf::from("/repo/secrets/key.pem"),
            PathBuf::from("/repo/src/secrets"),
            PathBuf::from("/repo/keys"),
        ]
    );
}

#[test]
fn env_scrubber_strips_host_secrets_unless_explicitly_allowlisted() {
    let mut guard = EnvGuard::new();
    guard.set("AWS_SECRET_ACCESS_KEY", "super-secret-aws");
    guard.set("GITHUB_TOKEN", "ghp_secret_token");
    guard.set("CUSTOM_SAFE_VAR", "safe-value");
    guard.set("PATH", "/usr/bin:/bin");

    let scrubbed = build_scrubbed_env(
        SandboxMode::Strict,
        &["CUSTOM_SAFE_VAR".to_owned()],
        &PathBuf::from("/tmp/sb-tmp"),
        &PathBuf::from("/tmp/sb-ws"),
        Some("127.0.0.1:43210"),
    );

    assert!(scrubbed.iter().all(|(k, _)| k != "AWS_SECRET_ACCESS_KEY"));
    assert!(scrubbed.iter().all(|(k, _)| k != "GITHUB_TOKEN"));
    assert!(scrubbed
        .iter()
        .any(|(k, v)| k == "CUSTOM_SAFE_VAR" && v == "safe-value"));
    assert!(scrubbed
        .iter()
        .any(|(k, v)| k == "HTTPS_PROXY" && v == "http://127.0.0.1:43210"));
}

#[test]
fn seatbelt_profile_confines_writes_blocks_keystore_and_controls_network() {
    let cfg = sample_config(SandboxMode::Strict, NetworkPolicy::Off);
    let profile = generate_seatbelt_profile(&cfg, None);
    assert!(profile.contains("(deny default)"));
    assert!(
        profile.contains("(deny file-read* file-write* (subpath \"/home/user/.config/ord/keys\"))")
    );
    assert!(profile.contains("(deny file-read* file-write* (subpath \"/tmp/repo-work/secrets\"))"));
    assert!(profile.contains("(subpath \"/tmp/repo-work\")"));
    assert!(profile.contains("(subpath \"/tmp/shared-cache\")"));
    assert!(profile.contains("(deny network*)"));

    let allow_cfg = sample_config(SandboxMode::Workspace, NetworkPolicy::Allowlist);
    let allow_profile = generate_seatbelt_profile(&allow_cfg, Some(45678));
    assert!(allow_profile.contains("(allow file-read*)"));
    assert!(allow_profile.contains("(allow network-outbound (remote ip \"localhost:45678\"))"));
}

#[test]
fn probe_sandbox_backend_fails_closed_when_forced_unavailable() {
    let mut guard = EnvGuard::new();
    guard.set(FORCE_SANDBOX_UNAVAILABLE_ENV, "1");

    let err = probe_sandbox_backend(SandboxMode::Strict, NetworkPolicy::Off).unwrap_err();
    assert!(matches!(
        err,
        CliError::SandboxUnavailable { mode: "strict", .. }
    ));
    assert!(err.to_string().contains("--sandbox off"));

    assert_eq!(
        probe_sandbox_backend(SandboxMode::Off, NetworkPolicy::Off).unwrap(),
        SandboxBackend::None
    );
}

#[test]
fn allowlist_proxy_rejects_unlisted_hosts_with_403() {
    assert!(host_is_allowed(
        &["api.anthropic.com:443".to_owned(), "example.org".to_owned()],
        "API.ANTHROPIC.COM",
        443
    ));
    assert!(!host_is_allowed(
        &["api.anthropic.com:443".to_owned()],
        "api.anthropic.com",
        80
    ));
    assert!(host_is_allowed(
        &["example.org".to_owned()],
        "example.org",
        8443
    ));

    let proxy = AllowlistProxy::start(vec!["api.anthropic.com:443".to_owned()]).unwrap();
    let mut stream = TcpStream::connect(proxy.addr_string()).unwrap();
    stream
        .write_all(b"CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n")
        .unwrap();
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "got: {resp}");
}

#[test]
fn seatbelt_profile_places_key_store_deny_after_broad_allow_rules() {
    for mode in [SandboxMode::Workspace, SandboxMode::Strict] {
        let cfg = sample_config(mode, NetworkPolicy::Off);
        let profile = generate_seatbelt_profile(&cfg, None);

        let allow_read_pos = profile
            .find("(allow file-read*")
            .expect("expected allow file-read* rule");
        let allow_write_pos = profile
            .find("(allow file-write*")
            .expect("expected allow file-write* rule");
        let deny_key_pos = profile
            .find("(deny file-read* file-write* (subpath \"/home/user/.config/ord/keys\"))")
            .expect("expected key_store_dir deny rule");
        let deny_secret_pos = profile
            .find("(deny file-read* file-write* (subpath \"/tmp/repo-work/secrets\"))")
            .expect("expected deny_paths deny rule");

        assert!(
            deny_key_pos > allow_read_pos && deny_key_pos > allow_write_pos,
            "key_store_dir deny must appear after allow rules for Seatbelt last-match-wins:\n{profile}"
        );
        assert!(
            deny_secret_pos > allow_read_pos && deny_secret_pos > allow_write_pos,
            "deny_paths deny must appear after allow rules for Seatbelt last-match-wins:\n{profile}"
        );
    }
}

#[cfg(unix)]
#[test]
fn seatbelt_canonicalizes_symlinked_paths_including_nonexistent_children() {
    use std::os::unix::fs::symlink;

    use super::macos::canonicalize_for_seatbelt;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let base =
        std::env::temp_dir().join(format!("ord-seatbelt-symlink-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let _cleanup = TempDirGuard(base.clone());

    let real_root = std::fs::canonicalize(&base).unwrap().join("real");
    let link_root = base.join("link");
    std::fs::create_dir_all(real_root.join("work/.ord")).unwrap();
    std::fs::create_dir_all(real_root.join("git")).unwrap();
    std::fs::create_dir_all(real_root.join("keys")).unwrap();
    std::fs::create_dir_all(real_root.join("extra-rw")).unwrap();
    symlink(&real_root, &link_root).unwrap();

    let symlinked_work = link_root.join("work");
    let canonical_work = real_root.join("work");
    assert_eq!(canonicalize_for_seatbelt(&symlinked_work), canonical_work);

    let nonexistent_via_link = link_root.join("future-dir/nested/secret.key");
    let expected_nonexistent = real_root.join("future-dir/nested/secret.key");
    assert_eq!(
        canonicalize_for_seatbelt(&nonexistent_via_link),
        expected_nonexistent
    );

    let cfg = SandboxConfig {
        mode: SandboxMode::Workspace,
        network: NetworkPolicy::Off,
        network_allowlist: Vec::new(),
        workspace_root: symlinked_work,
        repo_dir: link_root.join("work/.ord"),
        git_dir: Some(link_root.join("git")),
        key_store_dir: link_root.join("keys"),
        deny_paths: vec![nonexistent_via_link],
        allow_read: Vec::new(),
        allow_write: vec![link_root.join("extra-rw")],
        allow_env: Vec::new(),
        temp_dir: link_root.join("tmp-run"),
        budget: Default::default(),
    };
    let profile = generate_seatbelt_profile(&cfg, None);

    let canon_work_str = canonical_work.to_string_lossy();
    let canon_git_str = real_root.join("git").to_string_lossy().into_owned();
    let canon_keys_str = real_root.join("keys").to_string_lossy().into_owned();
    let canon_extra_str = real_root.join("extra-rw").to_string_lossy().into_owned();
    let canon_tmp_str = real_root.join("tmp-run").to_string_lossy().into_owned();
    let canon_deny_str = expected_nonexistent.to_string_lossy().into_owned();

    assert!(
        profile.contains(&format!("(subpath \"{canon_work_str}\")")),
        "missing canonical workspace_root in profile:\n{profile}"
    );
    assert!(
        profile.contains(&format!("(subpath \"{canon_git_str}\")")),
        "missing canonical git_dir in profile:\n{profile}"
    );
    assert!(
        profile.contains(&format!("(subpath \"{canon_extra_str}\")")),
        "missing canonical allow_write in profile:\n{profile}"
    );
    assert!(
        profile.contains(&format!("(subpath \"{canon_tmp_str}\")")),
        "missing canonical nonexistent temp_dir in profile:\n{profile}"
    );

    let allow_read_pos = profile.find("(allow file-read*)").unwrap();
    let deny_keys_rule = format!("(deny file-read* file-write* (subpath \"{canon_keys_str}\"))");
    let deny_keys_pos = profile
        .find(&deny_keys_rule)
        .unwrap_or_else(|| panic!("missing canonical key_store_dir deny rule:\n{profile}"));
    assert!(
        deny_keys_pos > allow_read_pos,
        "canonical key_store_dir deny must come after (allow file-read*):\n{profile}"
    );

    let deny_future_rule = format!("(deny file-read* file-write* (subpath \"{canon_deny_str}\"))");
    assert!(
        profile.contains(&deny_future_rule),
        "missing canonical nonexistent deny_path rule:\n{profile}"
    );
}

#[test]
fn windows_env_scrubber_preserves_localappdata_and_scrubs_ord_key_dir() {
    let mut guard = EnvGuard::new();
    guard.set("LOCALAPPDATA", r"C:\Users\alice\AppData\Local");
    guard.set("USERPROFILE", r"C:\Users\alice");
    guard.set("SYSTEMROOT", r"C:\Windows");
    guard.set("WINDIR", r"C:\Windows");
    guard.set("COMSPEC", r"C:\Windows\System32\cmd.exe");
    guard.set("PATHEXT", ".COM;.EXE;.BAT;.CMD");
    guard.set("ORD_KEY_DIR", r"C:\Users\alice\private-keys");
    guard.set("AWS_SECRET_ACCESS_KEY", "super-secret-aws");

    let scrubbed = build_scrubbed_env_windows(
        SandboxMode::Workspace,
        &[],
        &PathBuf::from(r"C:\Temp\ord-run"),
        &PathBuf::from(r"C:\Work\repo"),
        None,
    );

    assert!(
        scrubbed
            .iter()
            .any(|(k, v)| k == "LOCALAPPDATA" && v == r"C:\Users\alice\AppData\Local"),
        "LOCALAPPDATA must be preserved for default_key_dir(): {scrubbed:?}"
    );
    assert!(
        scrubbed
            .iter()
            .any(|(k, v)| k == "USERPROFILE" && v == r"C:\Users\alice"),
        "USERPROFILE must be preserved in workspace mode: {scrubbed:?}"
    );
    assert!(scrubbed.iter().any(|(k, _)| k == "SYSTEMROOT"));
    assert!(scrubbed.iter().any(|(k, _)| k == "WINDIR"));
    assert!(scrubbed.iter().any(|(k, _)| k == "COMSPEC"));
    assert!(scrubbed.iter().any(|(k, _)| k == "PATHEXT"));
    assert!(scrubbed
        .iter()
        .any(|(k, v)| k == "TEMP" && v == r"C:\Temp\ord-run"));
    assert!(scrubbed
        .iter()
        .any(|(k, v)| k == "TMP" && v == r"C:\Temp\ord-run"));
    assert!(
        scrubbed
            .iter()
            .all(|(k, _)| !k.eq_ignore_ascii_case("ORD_KEY_DIR")),
        "ORD_KEY_DIR must remain scrubbed: {scrubbed:?}"
    );
    assert!(
        scrubbed
            .iter()
            .all(|(k, _)| !k.eq_ignore_ascii_case("AWS_SECRET_ACCESS_KEY")),
        "host secrets must remain scrubbed: {scrubbed:?}"
    );

    // Verify case-insensitive deduplication when allow_env specifies a different casing.
    guard.set("localappdata", r"C:\Override\Local");
    let deduped = build_scrubbed_env_windows(
        SandboxMode::Workspace,
        &["localappdata".to_owned()],
        &PathBuf::from(r"C:\Temp\ord-run"),
        &PathBuf::from(r"C:\Work\repo"),
        None,
    );
    let localappdata_entries: Vec<_> = deduped
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("LOCALAPPDATA"))
        .collect();
    assert_eq!(
        localappdata_entries.len(),
        1,
        "expected case-insensitive deduplication of LOCALAPPDATA: {deduped:?}"
    );
    assert_eq!(localappdata_entries[0].1, r"C:\Override\Local");
}

#[test]
fn windows_command_line_quoting_handles_spaces_quotes_and_backslashes() {
    use super::env::build_windows_command_line_utf16;

    let to_u16 = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let decode = |v: &[u16]| {
        assert_eq!(v.last(), Some(&0));
        String::from_utf16(&v[..v.len() - 1]).unwrap()
    };

    let cmd = build_windows_command_line_utf16(
        &to_u16(r"C:\Program Files\ord.exe"),
        &[
            to_u16("plain"),
            to_u16(""),
            to_u16("two words"),
            to_u16(r#"say "hi""#),
            to_u16(r"C:\dir with space\"),
        ],
    )
    .unwrap();
    assert_eq!(
        decode(&cmd),
        r#""C:\Program Files\ord.exe" plain "" "two words" "say \"hi\"" "C:\dir with space\\""#
    );

    // Interior NUL must be rejected.
    assert!(build_windows_command_line_utf16(&[b'a' as u16, 0], &[]).is_err());
}

#[test]
fn windows_env_block_sorts_case_insensitively_and_double_nul_terminates() {
    use super::env::build_windows_env_block_utf16;

    let to_u16 = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let block = build_windows_env_block_utf16(&[
        (to_u16("zeta"), to_u16("3")),
        (to_u16("Alpha"), to_u16("1")),
        (to_u16("beta"), to_u16("2")),
    ])
    .unwrap();
    let decoded = String::from_utf16(&block).unwrap();
    assert_eq!(decoded, "Alpha=1\0beta=2\0zeta=3\0\0");

    // Empty block still terminates with double NUL.
    assert_eq!(build_windows_env_block_utf16(&[]).unwrap(), vec![0, 0]);

    // Invalid keys/values are rejected.
    assert!(build_windows_env_block_utf16(&[(to_u16(""), to_u16("v"))]).is_err());
    assert!(build_windows_env_block_utf16(&[(to_u16("A=B"), to_u16("v"))]).is_err());
    assert!(build_windows_env_block_utf16(&[(to_u16("A"), vec![b'v' as u16, 0])]).is_err());
}

#[test]
fn windows_path_containment_handles_case_separators_and_verbatim_prefix() {
    use super::env::windows_path_is_within;

    assert!(windows_path_is_within(
        r"\\?\C:\Work\Repo\secrets\key.pem",
        r"c:/work/repo/"
    ));
    assert!(windows_path_is_within(r"C:\Work\Repo", r"\\?\c:\work\repo"));
    assert!(!windows_path_is_within(r"C:\Work\Repo2", r"C:\Work\Repo"));
    assert!(!windows_path_is_within(
        r"C:\Users\alice\keys",
        r"C:\Work\Repo"
    ));
}

#[cfg(windows)]
#[test]
#[ignore]
fn windows_appcontainer_child_probe_helper() {
    if std::env::var_os("ORD_TEST_WIN_APPCONTAINER_PROBE").is_none() {
        return;
    }
    // 1. Verify child token reports TokenIsAppContainer == 1.
    let is_ac = super::windows::test_support::current_token_is_appcontainer().unwrap_or(false);
    if !is_ac {
        std::process::exit(10);
    }
    // 2. Verify canary outside workspace_root is unreadable.
    if let Some(outside) = std::env::var_os("ORD_TEST_OUTSIDE_CANARY")
        && std::fs::read(&outside).is_ok()
    {
        std::process::exit(11);
    }
    // 3. Verify canary in key_store_dir is unreadable.
    if let Some(keystore) = std::env::var_os("ORD_TEST_KEYSTORE_CANARY")
        && std::fs::read(&keystore).is_ok()
    {
        std::process::exit(12);
    }
    // 4. Verify deny_paths canary inside workspace_root is unreadable.
    if let Some(denied) = std::env::var_os("ORD_TEST_DENY_CANARY")
        && std::fs::read(&denied).is_ok()
    {
        std::process::exit(13);
    }
    // 5. Verify writing inside workspace_root succeeds.
    if let Some(out_file) = std::env::var_os("ORD_TEST_WORKSPACE_OUT")
        && std::fs::write(&out_file, b"workspace-ok").is_err()
    {
        std::process::exit(14);
    }
    // 6. Verify outbound TCP connection fails under --network off.
    let addr = std::net::SocketAddr::from(([1, 1, 1, 1], 80));
    if TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(1)).is_ok() {
        std::process::exit(15);
    }
}

#[cfg(windows)]
#[test]
fn windows_appcontainer_enforces_token_filesystem_network_and_preserves_dacl() {
    use std::ffi::OsString;

    use pqvcs_kernel::crypto::{KeyPair, Profile};

    use super::spawn_sandboxed;
    use super::windows::test_support::{
        add_test_explicit_dacl_entry, count_explicit_dacl_entries, has_test_explicit_dacl_entry,
    };
    use crate::prefs::ScopeViolationAction;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let backend = probe_sandbox_backend(SandboxMode::Workspace, NetworkPolicy::Off).unwrap();
    assert_eq!(backend, SandboxBackend::WindowsAppContainer);

    let base =
        std::env::temp_dir().join(format!("ord-win-appcontainer-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let workspace_root = base.join("workspace");
    let repo_dir = workspace_root.join(".ord");
    let deny_dir = workspace_root.join("secrets");
    let outside_dir = base.join("outside");
    let key_store_dir = base.join("keystore");
    let temp_dir = base.join("tmp");
    for d in [
        &workspace_root,
        &repo_dir,
        &deny_dir,
        &outside_dir,
        &key_store_dir,
        &temp_dir,
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    let _cleanup = TempDirGuard(base.clone());

    let outside_canary = outside_dir.join("canary.txt");
    let keystore_canary = key_store_dir.join("device.key");
    let deny_canary = deny_dir.join("secret.txt");
    let workspace_out = workspace_root.join("child-wrote.txt");
    std::fs::write(&outside_canary, b"OUTSIDE_SECRET").unwrap();
    std::fs::write(&keystore_canary, b"KEYSTORE_SECRET").unwrap();
    std::fs::write(&deny_canary, b"DENIED_SECRET").unwrap();

    // Add a pre-existing explicit DACL entry on workspace_root before launch.
    add_test_explicit_dacl_entry(&workspace_root).unwrap();
    assert!(has_test_explicit_dacl_entry(&workspace_root).unwrap());
    let explicit_before = count_explicit_dacl_entries(&workspace_root).unwrap();

    let mut env_guard = EnvGuard::new();
    env_guard.set("ORD_TEST_WIN_APPCONTAINER_PROBE", "1");
    env_guard.set("ORD_TEST_OUTSIDE_CANARY", &outside_canary);
    env_guard.set("ORD_TEST_KEYSTORE_CANARY", &keystore_canary);
    env_guard.set("ORD_TEST_DENY_CANARY", &deny_canary);
    env_guard.set("ORD_TEST_WORKSPACE_OUT", &workspace_out);

    let cfg = SandboxConfig {
        mode: SandboxMode::Workspace,
        network: NetworkPolicy::Off,
        network_allowlist: Vec::new(),
        workspace_root: workspace_root.clone(),
        repo_dir,
        git_dir: None,
        key_store_dir,
        deny_paths: vec![deny_dir],
        allow_read: Vec::new(),
        allow_write: Vec::new(),
        allow_env: vec![
            "ORD_TEST_WIN_APPCONTAINER_PROBE".to_owned(),
            "ORD_TEST_OUTSIDE_CANARY".to_owned(),
            "ORD_TEST_KEYSTORE_CANARY".to_owned(),
            "ORD_TEST_DENY_CANARY".to_owned(),
            "ORD_TEST_WORKSPACE_OUT".to_owned(),
        ],
        temp_dir,
        budget: Default::default(),
    };

    let (_, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let run = [0xA5u8; 16];
    let helper = std::env::current_exe().unwrap();
    let args = vec![
        OsString::from("sandbox::tests::windows_appcontainer_child_probe_helper"),
        OsString::from("--exact"),
        OsString::from("--ignored"),
        OsString::from("--nocapture"),
    ];

    {
        let mut child = spawn_sandboxed(
            helper.as_os_str(),
            &args,
            &run,
            secret,
            ScopeViolationAction::Keep,
            Some(&workspace_root),
            &cfg,
            backend,
        )
        .unwrap();
        let status = child.wait().unwrap();
        assert!(
            status.success(),
            "AppContainer probe child failed with exit code {:?} (10=not AppContainer, 11=read outside, 12=read keystore, 13=read deny_path, 14=workspace write failed, 15=outbound TCP succeeded)",
            status.code()
        );
    }

    assert_eq!(
        std::fs::read_to_string(&workspace_out).unwrap(),
        "workspace-ok"
    );

    // After WindowsSandboxGuard drops, the pre-existing explicit DACL entry
    // must remain intact and the temporary AppContainer SID ACE must be revoked.
    assert!(
        has_test_explicit_dacl_entry(&workspace_root).unwrap(),
        "pre-existing explicit DACL entry on workspace_root was overwritten"
    );
    assert_eq!(
        count_explicit_dacl_entries(&workspace_root).unwrap(),
        explicit_before,
        "temporary AppContainer SID ACE was not revoked on guard drop"
    );
}

#[cfg(windows)]
#[test]
fn windows_appcontainer_fails_closed_for_network_allowlist() {
    let err = probe_sandbox_backend(SandboxMode::Workspace, NetworkPolicy::Allowlist).unwrap_err();
    assert!(matches!(
        err,
        CliError::SandboxUnavailable {
            mode: "workspace",
            ..
        }
    ));
}
