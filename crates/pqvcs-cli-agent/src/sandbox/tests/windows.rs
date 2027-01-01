use super::super::env::{
    build_windows_batch_command_line_utf16, build_windows_command_line_utf16,
    build_windows_env_block_utf16, windows_path_is_within,
};

#[test]
fn windows_batch_command_line_wraps_inner_command_for_cmd_c() {
    let to_u16 = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let decode = |v: &[u16]| {
        assert_eq!(v.last(), Some(&0));
        String::from_utf16(&v[..v.len() - 1]).unwrap()
    };

    let cmd = build_windows_batch_command_line_utf16(
        &to_u16(r"C:\Windows\System32\cmd.exe"),
        &to_u16(r"C:\Users\runner\shim bin\ord-agent-shim.cmd"),
        &[to_u16("alpha"), to_u16("beta gamma")],
    )
    .unwrap();
    assert_eq!(
        decode(&cmd),
        r#"C:\Windows\System32\cmd.exe /D /S /C ""C:\Users\runner\shim bin\ord-agent-shim.cmd" alpha "beta gamma"""#
    );

    let spaceless = build_windows_batch_command_line_utf16(
        &to_u16(r"C:\Windows\System32\cmd.exe"),
        &to_u16(r"C:\Users\runner\shim-bin\ord-agent-shim.cmd"),
        &[to_u16("alpha"), to_u16("beta gamma")],
    )
    .unwrap();
    assert_eq!(
        decode(&spaceless),
        r#"C:\Windows\System32\cmd.exe /D /S /C ""C:\Users\runner\shim-bin\ord-agent-shim.cmd" alpha "beta gamma"""#
    );
}

#[test]
fn windows_command_line_quoting_handles_spaces_quotes_and_backslashes() {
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
    use std::net::TcpStream;

    if std::env::var_os("ORD_TEST_WIN_APPCONTAINER_PROBE").is_none() {
        return;
    }
    // 1. Verify child token reports TokenIsAppContainer == 1.
    let is_ac =
        super::super::windows::test_support::current_token_is_appcontainer().unwrap_or(false);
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
    use std::path::PathBuf;

    use pqvcs_cli_core::env::EnvGuard;
    use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};
    use pqvcs_kernel::crypto::{KeyPair, Profile};

    use super::super::windows::test_support::{
        add_test_explicit_dacl_entry, count_explicit_dacl_entries, has_test_explicit_dacl_entry,
    };
    use super::super::{probe_sandbox_backend, spawn_sandboxed, SandboxBackend, SandboxConfig};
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
    let deny_explicit_before = count_explicit_dacl_entries(&deny_dir).unwrap();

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
        deny_paths: vec![deny_dir.clone()],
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
        OsString::from("sandbox::tests::windows::windows_appcontainer_child_probe_helper"),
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
    assert_eq!(
        count_explicit_dacl_entries(&deny_dir).unwrap(),
        deny_explicit_before,
        "temporary protected DACL on deny_dir was not restored on guard drop"
    );
}

#[cfg(windows)]
#[test]
fn windows_appcontainer_fails_closed_for_network_allowlist() {
    use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};

    use super::super::probe_sandbox_backend;
    use crate::error::CliError;

    let err = probe_sandbox_backend(SandboxMode::Workspace, NetworkPolicy::Allowlist).unwrap_err();
    assert!(matches!(
        err,
        CliError::SandboxUnavailable {
            mode: "workspace",
            ..
        }
    ));
}

#[cfg(windows)]
#[test]
fn windows_appcontainer_runs_cmd_batch_shim_with_default_workspace_cwd() {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};
    use pqvcs_kernel::crypto::{KeyPair, Profile};

    use super::super::{probe_sandbox_backend, spawn_sandboxed, SandboxBackend, SandboxConfig};
    use crate::prefs::ScopeViolationAction;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let backend = probe_sandbox_backend(SandboxMode::Workspace, NetworkPolicy::Off).unwrap();
    assert_eq!(backend, SandboxBackend::WindowsAppContainer);

    let base = std::env::temp_dir().join(format!(
        "ord-win-appcontainer-batch-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let workspace_root = base.join("work");
    let repo_dir = workspace_root.join(".ord");
    let bin_dir = base.join("shim-bin");
    let key_store_dir = base.join("keystore");
    let temp_dir = base.join("tmp");
    for d in [
        &workspace_root,
        &repo_dir,
        &bin_dir,
        &key_store_dir,
        &temp_dir,
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    let _cleanup = TempDirGuard(base.clone());

    let shim = bin_dir.join("test-shim.cmd");
    std::fs::write(
        &shim,
        "@echo off\r\n> \"..\\shim-args.txt\" echo %~1^|%~2\r\n> \"shim-output.txt\" echo from-shim\r\n",
    )
    .unwrap();

    let cfg = SandboxConfig {
        mode: SandboxMode::Workspace,
        network: NetworkPolicy::Off,
        network_allowlist: Vec::new(),
        workspace_root: workspace_root.clone(),
        repo_dir,
        git_dir: None,
        key_store_dir,
        deny_paths: Vec::new(),
        allow_read: Vec::new(),
        allow_write: vec![base.clone()],
        allow_env: Vec::new(),
        temp_dir,
        budget: Default::default(),
    };

    let (_, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let run = [0x5Au8; 16];
    let args = [OsString::from("alpha"), OsString::from("beta gamma")];

    let mut child = spawn_sandboxed(
        shim.as_os_str(),
        &args,
        &run,
        secret,
        ScopeViolationAction::Keep,
        None,
        &cfg,
        backend,
    )
    .unwrap();
    let status = child.wait().unwrap();
    assert!(
        status.success(),
        "AppContainer .cmd batch shim failed with exit code {:?}",
        status.code()
    );
    assert_eq!(
        std::fs::read_to_string(base.join("shim-args.txt"))
            .unwrap()
            .trim(),
        "alpha|beta gamma"
    );
    assert_eq!(
        std::fs::read_to_string(workspace_root.join("shim-output.txt"))
            .unwrap()
            .trim(),
        "from-shim"
    );
}

#[cfg(windows)]
#[test]
fn windows_appcontainer_resolves_and_runs_extensionless_path_cmd_shim() {
    use std::ffi::{OsStr, OsString};
    use std::path::PathBuf;

    use pqvcs_cli_core::env::EnvGuard;
    use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};
    use pqvcs_kernel::crypto::{KeyPair, Profile};

    use super::super::{
        create_sandbox_temp_dir, probe_sandbox_backend, resolve_allow_paths, spawn_sandboxed,
        SandboxBackend, SandboxConfig,
    };
    use crate::keys::{AGENT_KEY_VAR, AGENT_RUN_VAR};
    use crate::prefs::ScopeViolationAction;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let backend = probe_sandbox_backend(SandboxMode::Workspace, NetworkPolicy::Off).unwrap();
    assert_eq!(backend, SandboxBackend::WindowsAppContainer);

    let base = std::env::temp_dir().join(format!(
        "ord-win-appcontainer-pathext-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let workspace_root = base.join("work");
    let repo_dir = workspace_root.join(".ord");
    let bin_dir = base.join("shim-bin");
    let key_store_dir = std::env::temp_dir().join(format!(
        "ord-win-appcontainer-pathext-keys-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&key_store_dir);
    for d in [&workspace_root, &repo_dir, &bin_dir, &key_store_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    let _cleanup = TempDirGuard(base.clone());
    let _key_cleanup = TempDirGuard(key_store_dir.clone());

    std::fs::write(bin_dir.join("ord-agent-shim"), "#!/bin/sh\nexit 99\n").unwrap();
    std::fs::write(
        bin_dir.join("ord-agent-shim.cmd"),
        format!(
            "@echo off\r\n\
             if not defined {AGENT_RUN_VAR} exit /b 2\r\n\
             if not defined {AGENT_KEY_VAR} exit /b 3\r\n\
             > \"..\\shim-args.txt\" echo %~1^|%~2\r\n\
             > \"shim-output.txt\" echo from-shim\r\n",
        ),
    )
    .unwrap();

    let mut path_entries = vec![bin_dir];
    if let Some(existing) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&existing));
    }
    let joined_path = std::env::join_paths(path_entries).unwrap();
    let mut env_guard = EnvGuard::new();
    env_guard.set("PATH", &joined_path);

    let resolved = crate::executable::resolve_executable_or_error(
        OsStr::new("ord-agent-shim"),
        Some(&workspace_root),
    )
    .unwrap();

    let run = [0x6Bu8; 16];
    let temp_dir = create_sandbox_temp_dir(&run).unwrap();
    let allow_write = resolve_allow_paths(&workspace_root, &[base.to_string_lossy().into_owned()]);
    let cfg = SandboxConfig {
        mode: SandboxMode::Workspace,
        network: NetworkPolicy::Off,
        network_allowlist: Vec::new(),
        workspace_root: workspace_root.clone(),
        repo_dir,
        git_dir: None,
        key_store_dir,
        deny_paths: Vec::new(),
        allow_read: Vec::new(),
        allow_write,
        allow_env: Vec::new(),
        temp_dir,
        budget: Default::default(),
    };

    let (_, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let args = [OsString::from("alpha"), OsString::from("beta gamma")];
    let mut child = spawn_sandboxed(
        resolved.as_os_str(),
        &args,
        &run,
        secret,
        ScopeViolationAction::Revert,
        Some(workspace_root.as_path()),
        &cfg,
        backend,
    )
    .unwrap();
    let status = child.wait().unwrap();
    assert!(
        status.success(),
        "AppContainer extensionless PATH .cmd shim failed with exit code {:?}",
        status.code()
    );
    assert_eq!(
        std::fs::read_to_string(base.join("shim-args.txt"))
            .unwrap()
            .trim(),
        "alpha|beta gamma"
    );
    assert_eq!(
        std::fs::read_to_string(workspace_root.join("shim-output.txt"))
            .unwrap()
            .trim(),
        "from-shim"
    );
}
