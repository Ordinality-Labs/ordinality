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

#[cfg(target_os = "linux")]
#[test]
fn bwrap_strict_mode_omits_root_ro_bind_and_includes_system_dirs_and_allow_read() {
    use std::ffi::{OsStr, OsString};
    use std::path::Path;

    use super::linux::STRICT_SYSTEM_DIRS;
    use super::linux_bwrap::build_bwrap_args;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let base = std::env::temp_dir().join(format!("ord-bwrap-strict-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("work/.ord")).unwrap();
    std::fs::create_dir_all(base.join("tmp")).unwrap();
    std::fs::create_dir_all(base.join("allow-read-dir")).unwrap();
    std::fs::create_dir_all(base.join("custom-bin")).unwrap();
    let _cleanup = TempDirGuard(base.clone());

    let canonical_base = std::fs::canonicalize(&base).unwrap();
    let allow_read_dir = canonical_base.join("allow-read-dir");
    let custom_bin_dir = canonical_base.join("custom-bin");
    let custom_prog = custom_bin_dir.join("agent-tool");

    let strict_cfg = SandboxConfig {
        mode: SandboxMode::Strict,
        network: NetworkPolicy::Off,
        network_allowlist: Vec::new(),
        workspace_root: canonical_base.join("work"),
        repo_dir: canonical_base.join("work/.ord"),
        git_dir: None,
        key_store_dir: canonical_base.join("nonexistent-keys"),
        deny_paths: Vec::new(),
        allow_read: vec![allow_read_dir.clone()],
        allow_write: Vec::new(),
        allow_env: Vec::new(),
        temp_dir: canonical_base.join("tmp"),
        budget: Default::default(),
    };

    let args = build_bwrap_args(&strict_cfg, custom_prog.as_os_str(), None, None).unwrap();

    // Must NOT emit `--ro-bind / /` in strict mode.
    let has_root_ro_bind = args
        .windows(3)
        .any(|w| w[0] == "--ro-bind" && w[1] == "/" && w[2] == "/");
    assert!(
        !has_root_ro_bind,
        "strict mode must not emit `--ro-bind / /`: {args:?}"
    );

    // Every present STRICT_SYSTEM_DIRS entry on `/` must be emitted as `--ro-bind` (dir)
    // or `--symlink` (symlink).
    for name in STRICT_SYSTEM_DIRS {
        let host_path = Path::new("/").join(name);
        let Ok(meta) = std::fs::symlink_metadata(&host_path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(&host_path).unwrap();
            let has_symlink = args.windows(3).any(|w| {
                w[0] == "--symlink" && w[1] == target.as_os_str() && w[2] == host_path.as_os_str()
            });
            assert!(
                has_symlink,
                "expected `--symlink {target:?} {host_path:?}` in strict args: {args:?}"
            );
        } else if meta.is_dir() {
            let has_ro = args.windows(3).any(|w| {
                w[0] == "--ro-bind"
                    && w[1] == host_path.as_os_str()
                    && w[2] == host_path.as_os_str()
            });
            assert!(
                has_ro,
                "expected `--ro-bind {host_path:?} {host_path:?}` in strict args: {args:?}"
            );
        }
    }

    // Must include `allow_read`, `current_exe()` parent, and absolute `program` parent.
    let mut expected_ro = vec![allow_read_dir, custom_bin_dir];
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        expected_ro.push(std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf()));
    }
    for dir in expected_ro {
        let has_ro = args
            .windows(3)
            .any(|w| w[0] == "--ro-bind" && w[1] == dir.as_os_str() && w[2] == dir.as_os_str());
        assert!(
            has_ro,
            "expected `--ro-bind {dir:?} {dir:?}` in strict args: {args:?}"
        );
    }

    // Workspace mode must still emit `--ro-bind / /`.
    let mut workspace_cfg = strict_cfg;
    workspace_cfg.mode = SandboxMode::Workspace;
    let ws_args = build_bwrap_args(&workspace_cfg, OsStr::new("/bin/true"), None, None).unwrap();
    let ws_has_root_ro_bind = ws_args
        .windows(3)
        .any(|w| w[0] == "--ro-bind" && w[1] == "/" && w[2] == "/");
    assert!(
        ws_has_root_ro_bind,
        "workspace mode must keep `--ro-bind / /`: {ws_args:?}"
    );
    assert!(ws_args.contains(&OsString::from("--unshare-net")));
}

#[cfg(target_os = "linux")]
#[test]
fn bwrap_overmounts_denied_directories_and_regular_files_including_symlinks() {
    use std::ffi::OsStr;
    use std::os::unix::fs::symlink;

    use super::linux_bwrap::build_bwrap_args;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let base = std::env::temp_dir().join(format!("ord-bwrap-deny-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let _cleanup = TempDirGuard(base.clone());

    let real_root = std::fs::canonicalize(&base).unwrap().join("real");
    let link_root = base.join("link");
    std::fs::create_dir_all(real_root.join("work/.ord")).unwrap();
    std::fs::create_dir_all(real_root.join("work/secret-dir")).unwrap();
    std::fs::write(real_root.join("work/secret.env"), b"TOP_SECRET=1\n").unwrap();
    std::fs::create_dir_all(real_root.join("keys")).unwrap();
    std::fs::create_dir_all(real_root.join("tmp")).unwrap();
    symlink(&real_root, &link_root).unwrap();

    let deny_file_src = real_root.join(".ord_deny_file");
    std::fs::write(&deny_file_src, b"").unwrap();

    let cfg = SandboxConfig {
        mode: SandboxMode::Strict,
        network: NetworkPolicy::Off,
        network_allowlist: Vec::new(),
        workspace_root: link_root.join("work"),
        repo_dir: link_root.join("work/.ord"),
        git_dir: None,
        key_store_dir: link_root.join("keys"),
        deny_paths: vec![
            link_root.join("work/secret.env"),
            link_root.join("work/secret-dir"),
        ],
        allow_read: Vec::new(),
        allow_write: Vec::new(),
        allow_env: Vec::new(),
        temp_dir: link_root.join("tmp"),
        budget: Default::default(),
    };

    let args = build_bwrap_args(
        &cfg,
        OsStr::new("/bin/true"),
        Some(&link_root.join("work")),
        Some(&deny_file_src),
    )
    .unwrap();

    let canon_work = real_root.join("work");
    let canon_keys = real_root.join("keys");
    let canon_secret_dir = real_root.join("work/secret-dir");
    let canon_secret_file = real_root.join("work/secret.env");

    let work_bind_pos = args
        .windows(3)
        .position(|w| {
            w[0] == "--bind" && w[1] == canon_work.as_os_str() && w[2] == canon_work.as_os_str()
        })
        .unwrap_or_else(|| panic!("missing canonical workspace `--bind`: {args:?}"));

    let keys_deny_pos = args
        .windows(4)
        .position(|w| {
            w[0] == "--perms"
                && w[1] == "0000"
                && w[2] == "--tmpfs"
                && w[3] == canon_keys.as_os_str()
        })
        .unwrap_or_else(|| panic!("missing key_store_dir `--perms 0000 --tmpfs`: {args:?}"));

    let dir_deny_pos = args
        .windows(4)
        .position(|w| {
            w[0] == "--perms"
                && w[1] == "0000"
                && w[2] == "--tmpfs"
                && w[3] == canon_secret_dir.as_os_str()
        })
        .unwrap_or_else(|| panic!("missing secret-dir `--perms 0000 --tmpfs`: {args:?}"));

    let file_deny_pos = args
        .windows(3)
        .position(|w| {
            w[0] == "--ro-bind"
                && w[1] == deny_file_src.as_os_str()
                && w[2] == canon_secret_file.as_os_str()
        })
        .unwrap_or_else(|| panic!("missing secret.env `--ro-bind <deny_file_src>`: {args:?}"));

    assert!(
        keys_deny_pos > work_bind_pos
            && dir_deny_pos > work_bind_pos
            && file_deny_pos > work_bind_pos,
        "all deny overmounts must appear after workspace `--bind`: {args:?}"
    );

    let has_canon_chdir = args
        .windows(2)
        .any(|w| w[0] == "--chdir" && w[1] == canon_work.as_os_str());
    assert!(
        has_canon_chdir,
        "expected canonical `--chdir {canon_work:?}`: {args:?}"
    );
}
