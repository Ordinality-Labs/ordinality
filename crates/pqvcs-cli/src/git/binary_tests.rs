use super::test_support::{fake_git, isolate_git_env, real_git, EnvGuard, TestDir};
use super::*;
use std::fs;

/// A fake Git that prints a version for `version` and otherwise reports
/// whether selected variables are present in its environment.
fn env_probe_git(dir: &Path) -> PathBuf {
    fake_git(
        dir,
        "git",
        r#"#!/bin/sh
for arg in "$@"; do
if [ "$arg" = "version" ]; then
    echo 'git version 2.40.0'
    exit 0
fi
done
if [ "${GIT_DIR+x}" = x ]; then echo GIT_DIR=present; else echo GIT_DIR=absent; fi
if [ "${GIT_INDEX_FILE+x}" = x ]; then echo GIT_INDEX_FILE=present; else echo GIT_INDEX_FILE=absent; fi
if [ "${GIT_CONFIG_PARAMETERS+x}" = x ]; then echo GIT_CONFIG_PARAMETERS=present; else echo GIT_CONFIG_PARAMETERS=absent; fi
if [ "${GIT_CONFIG+x}" = x ]; then echo GIT_CONFIG=present; else echo GIT_CONFIG=absent; fi
if [ "${GIT_CONFIG_GLOBAL+x}" = x ]; then echo GIT_CONFIG_GLOBAL=present; else echo GIT_CONFIG_GLOBAL=absent; fi
if [ "${GIT_CONFIG_SYSTEM+x}" = x ]; then echo GIT_CONFIG_SYSTEM=present; else echo GIT_CONFIG_SYSTEM=absent; fi
if [ "${ORD_AGENT_KEY+x}" = x ]; then echo ORD_AGENT_KEY=present; else echo ORD_AGENT_KEY=absent; fi
"#,
        "@echo off\r\n:scan\r\nif \"%~1\"==\"\" goto probe\r\nif \"%~1\"==\"version\" (\r\n  echo git version 2.40.0\r\n  exit /b 0\r\n)\r\nshift\r\ngoto scan\r\n:probe\r\nif defined GIT_DIR (echo GIT_DIR=present) else (echo GIT_DIR=absent)\r\nif defined GIT_INDEX_FILE (echo GIT_INDEX_FILE=present) else (echo GIT_INDEX_FILE=absent)\r\nif defined GIT_CONFIG_PARAMETERS (echo GIT_CONFIG_PARAMETERS=present) else (echo GIT_CONFIG_PARAMETERS=absent)\r\nif defined GIT_CONFIG (echo GIT_CONFIG=present) else (echo GIT_CONFIG=absent)\r\nif defined GIT_CONFIG_GLOBAL (echo GIT_CONFIG_GLOBAL=present) else (echo GIT_CONFIG_GLOBAL=absent)\r\nif defined GIT_CONFIG_SYSTEM (echo GIT_CONFIG_SYSTEM=present) else (echo GIT_CONFIG_SYSTEM=absent)\r\nif defined ORD_AGENT_KEY (echo ORD_AGENT_KEY=present) else (echo ORD_AGENT_KEY=absent)\r\n",
    )
}

/// Initializes a scratch Git repository.
fn init_git(root: &Path) {
    fs::create_dir_all(root).unwrap();
    let init = real_git(root, &["init", "--quiet", "--template="]);
    assert!(init.status.success(), "{init:?}");
}

#[test]
fn git_older_than_2_34_is_unavailable() {
    let dir = TestDir::new("old-git");
    let fake = fake_git(
        dir.path(),
        "git",
        "#!/bin/sh\necho 'git version 2.33.0'\n",
        "@echo off\r\necho git version 2.33.0\r\n",
    );
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &fake);
    let root = dir.path().join("repo");
    fs::create_dir(&root).unwrap();
    let found = Git::find(&root);
    assert!(matches!(found, Err(Unavailable("git older than 2.34"))));
}

#[test]
fn redirecting_git_environment_does_not_reach_child() {
    let dir = TestDir::new("git-env");
    let fake = env_probe_git(dir.path());
    let root = dir.path().join("repo");
    fs::create_dir(&root).unwrap();
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &fake);
    env.set("GIT_DIR", dir.path().join("wrong-git"));
    env.set("GIT_INDEX_FILE", dir.path().join("wrong-index"));
    env.set("GIT_CONFIG_PARAMETERS", "'core.answer=wrong'");
    env.set("GIT_CONFIG", dir.path().join("wrong-config"));
    env.set("GIT_CONFIG_GLOBAL", dir.path().join("wrong-global"));
    env.set("GIT_CONFIG_SYSTEM", dir.path().join("wrong-system"));

    let git = Git::find(&root).unwrap();
    let output = git.run(&[OsStr::new("probe")], b"").unwrap();
    let text = String::from_utf8_lossy(&output);
    assert!(text.contains("GIT_DIR=absent"), "{text}");
    assert!(text.contains("GIT_INDEX_FILE=absent"), "{text}");
    assert!(text.contains("GIT_CONFIG_PARAMETERS=absent"), "{text}");
    assert!(text.contains("GIT_CONFIG=absent"), "{text}");
    assert!(text.contains("GIT_CONFIG_GLOBAL=absent"), "{text}");
    assert!(text.contains("GIT_CONFIG_SYSTEM=absent"), "{text}");
}

#[test]
fn git_bridge_reads_scoped_home_config_after_scrubbing_global_override() {
    let dir = TestDir::new("scoped-global-config");
    let home = TestDir::new("scoped-global-config-home");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    let attributes = home.path().join("attributes");
    let encoded_attributes = attributes.to_string_lossy().replace('\\', "\\\\");
    fs::write(
        home.path().join(".gitconfig"),
        format!(
            "[core]\nattributesFile = \"{encoded_attributes}\"\nautocrlf = true\n[user]\nname = scoped agent\n"
        ),
    )
    .unwrap();
    env.set("GIT_CONFIG_GLOBAL", dir.path().join("wrong-global"));
    let root = dir.path().join("repo");
    init_git(&root);

    let git = Git::find(&root).unwrap();
    let output = git
        .run(
            &[
                OsStr::new("config"),
                OsStr::new("--global"),
                OsStr::new("user.name"),
            ],
            b"",
        )
        .unwrap();
    assert_eq!(output, b"scoped agent\n");
    let output = git
        .run(
            &[
                OsStr::new("config"),
                OsStr::new("--global"),
                OsStr::new("core.attributesFile"),
            ],
            b"",
        )
        .unwrap();
    assert_eq!(output, format!("{}\n", attributes.display()).as_bytes());
    let output = git
        .run(
            &[
                OsStr::new("config"),
                OsStr::new("--global"),
                OsStr::new("core.autocrlf"),
            ],
            b"",
        )
        .unwrap();
    assert_eq!(output, b"true\n");
}

#[test]
fn sor_agent_key_does_not_reach_child() {
    let dir = TestDir::new("agent-key-env");
    let fake = env_probe_git(dir.path());
    let root = dir.path().join("repo");
    fs::create_dir(&root).unwrap();
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &fake);
    env.set("ORD_AGENT_KEY", "secret-test-key");

    let git = Git::find(&root).unwrap();
    let output = git.run(&[OsStr::new("probe")], b"").unwrap();
    let text = String::from_utf8_lossy(&output);
    assert!(text.contains("ORD_AGENT_KEY=absent"), "{text}");
}

#[test]
fn bridge_uses_the_null_device_for_hooks() {
    let dir = TestDir::new("hooks-path");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");
    init_git(&root);

    let git = Git::find(&root).unwrap();
    let args = ["config", "-z", "--get", "core.hooksPath"].map(OsStr::new);
    #[cfg(not(windows))]
    let expected = b"/dev/null\0";
    #[cfg(windows)]
    let expected = b"\\\\.\\NUL\0";
    assert_eq!(git.run(&args, b"").unwrap(), expected);
}

#[test]
fn reference_transaction_hook_does_not_run_for_update_ref() {
    let dir = TestDir::new("hooks-off");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");
    init_git(&root);
    for args in [
        &["config", "user.name", "Sor Test Committer"][..],
        &["config", "user.email", "committer@ord.invalid"][..],
        &["commit", "--allow-empty", "-m", "initial"][..],
    ] {
        let out = real_git(&root, args);
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }

    let hooks = root.join(".git").join("hooks");
    fs::create_dir_all(&hooks).unwrap();
    let hook = hooks.join("reference-transaction");
    fs::write(&hook, "#!/bin/sh\necho ran > reference-hook-ran\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let control = real_git(&root, &["update-ref", "refs/heads/control", "HEAD"]);
    assert!(control.status.success(), "{control:?}");
    assert!(root.join("reference-hook-ran").exists());
    fs::remove_file(root.join("reference-hook-ran")).unwrap();

    let git = Git::find(&root).unwrap();
    let head = real_git(&root, &["rev-parse", "HEAD"]);
    assert!(head.status.success(), "{head:?}");
    let head = String::from_utf8(head.stdout).unwrap().trim().to_owned();
    let head_os = OsStr::new(&head);
    git.run(
        &[
            OsStr::new("update-ref"),
            OsStr::new("refs/heads/bridge-test"),
            head_os,
        ],
        b"",
    )
    .unwrap();
    assert!(!root.join("reference-hook-ran").exists());
}

#[test]
fn batch_reads_cat_file_response() {
    let dir = TestDir::new("batch");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");
    init_git(&root);

    let git = Git::find(&root).unwrap();
    let hash = git
        .run(
            &[
                OsStr::new("hash-object"),
                OsStr::new("-w"),
                OsStr::new("--stdin"),
            ],
            b"hello",
        )
        .unwrap();
    let hash = String::from_utf8(hash).unwrap().trim().to_owned();
    let mut batch = git
        .batch(&[OsStr::new("cat-file"), OsStr::new("--batch")])
        .unwrap();
    batch.write_all(hash.as_bytes()).unwrap();
    batch.write_all(b"\n").unwrap();
    batch.flush().unwrap();
    let expected = format!("{hash} blob 5\nhello\n");
    let mut answer = vec![0; expected.len()];
    batch.read_exact(&mut answer).unwrap();
    assert_eq!(answer, expected.as_bytes());
}

#[test]
fn find_caches_verified_version_per_resolved_executable() {
    let dir = TestDir::new("find-version-cache");
    let root = dir.path().join("repo");
    fs::create_dir(&root).unwrap();
    let count_a = dir.path().join("count-a");
    let count_b = dir.path().join("count-b");
    #[cfg(not(windows))]
    let make_counting_git = |name: &str, version: &str, log: &Path| {
        let log_quoted = super::test_support::shell_quote(log);
        fake_git(
            dir.path(),
            name,
            &format!("#!/bin/sh\necho x >> {log_quoted}\necho 'git version {version}'\n"),
            "",
        )
    };
    #[cfg(windows)]
    let make_counting_git = |name: &str, version: &str, log: &Path| {
        let log_str = log.to_string_lossy();
        fake_git(
            dir.path(),
            name,
            "",
            &format!("@echo off\r\necho x>>\"{log_str}\"\r\necho git version {version}\r\n"),
        )
    };
    let git_a = make_counting_git("git-a", "2.41.0", &count_a);
    let git_b = make_counting_git("git-b", "2.42.1", &count_b);

    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &git_a);
    let first = Git::find(&root).unwrap();
    let second = Git::find(&root).unwrap();
    assert_eq!(first.version(), (2, 41, 0));
    assert_eq!(second.version(), (2, 41, 0));
    assert_eq!(
        fs::read_to_string(&count_a).unwrap().lines().count(),
        1,
        "second Git::find for the same executable should hit the in-process cache"
    );

    env.set("ORD_GIT", &git_b);
    let other = Git::find(&root).unwrap();
    assert_eq!(other.version(), (2, 42, 1));
    assert_eq!(
        fs::read_to_string(&count_b).unwrap().lines().count(),
        1,
        "switching ORD_GIT to a different executable must probe the new binary"
    );
}

#[cfg(windows)]
#[test]
fn path_entry_with_spaces_works() {
    let dir = TestDir::new("path spaces");
    let bin = dir.path().join("bin with spaces");
    fs::create_dir(&bin).unwrap();
    fake_git(
        &bin,
        "git",
        "#!/bin/sh\necho 'git version 2.34.0'\n",
        "@echo off\r\necho git version 2.34.0\r\n",
    );
    let root = dir.path().join("repo");
    fs::create_dir(&root).unwrap();
    let mut env = EnvGuard::new();
    env.remove("ORD_GIT");
    env.set("PATH", &bin);
    env.set("PATHEXT", ".COM;.EXE;.BAT;.CMD");

    let git = Git::find(&root).unwrap();
    assert_eq!(git.version(), (2, 34, 0));
}

#[cfg(windows)]
#[test]
fn git_for_windows_cmd_trampoline_is_unwrapped() {
    let dir = TestDir::new("cmd trampoline");
    let installation = dir.path().join("Git");
    let cmd = installation.join("cmd");
    let mingw_bin = installation.join("mingw64").join("bin");
    fs::create_dir_all(&cmd).unwrap();
    fs::create_dir_all(&mingw_bin).unwrap();
    fs::write(cmd.join("git.exe"), b"trampoline").unwrap();
    fs::write(mingw_bin.join("git.exe"), b"real").unwrap();
    let mut env = EnvGuard::new();
    env.remove("ORD_GIT");
    env.remove("MSYSTEM");
    env.set("PATH", &cmd);
    env.set("PATHEXT", ".EXE");

    assert_eq!(find_on_path(), Some(mingw_bin.join("git.exe")));
}

#[test]
fn empty_stdin_runs_without_piping_and_non_empty_pipes_input() {
    let dir = TestDir::new("empty-stdin");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");
    init_git(&root);

    let git = Git::find(&root).unwrap();
    let empty_hash = git
        .run(&[OsStr::new("hash-object"), OsStr::new("--stdin")], b"")
        .unwrap();
    assert_eq!(
        String::from_utf8(empty_hash).unwrap().trim(),
        "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    );

    let non_empty_hash = git
        .run(
            &[OsStr::new("hash-object"), OsStr::new("--stdin")],
            b"hello\n",
        )
        .unwrap();
    assert_eq!(
        String::from_utf8(non_empty_hash).unwrap().trim(),
        "ce013625030ba8dba906f756967f9e9ca394464a"
    );

    let index = dir.path().join("alt-index");
    let run_in_empty = git
        .run_in(
            &root,
            &index,
            &[OsStr::new("hash-object"), OsStr::new("--stdin")],
            b"",
        )
        .unwrap();
    assert_eq!(
        String::from_utf8(run_in_empty).unwrap().trim(),
        "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    );
    let run_in_non_empty = git
        .run_in(
            &root,
            &index,
            &[OsStr::new("hash-object"), OsStr::new("--stdin")],
            b"hello\n",
        )
        .unwrap();
    assert_eq!(
        String::from_utf8(run_in_non_empty).unwrap().trim(),
        "ce013625030ba8dba906f756967f9e9ca394464a"
    );
}

#[test]
fn selected_executable_caches_positive_results_per_env_and_never_caches_none() {
    let dir = TestDir::new("selected-exe-cache");
    let bin_a = dir.path().join("bin-a");
    let bin_b = dir.path().join("bin-b");
    fs::create_dir_all(&bin_a).unwrap();
    fs::create_dir_all(&bin_b).unwrap();

    let mut env = EnvGuard::new();
    env.remove("ORD_GIT");
    env.set("PATH", &bin_a);
    env.remove("MSYSTEM");

    // Missing executable returns None and is NOT cached.
    assert_eq!(selected_executable(), None);

    let git_a = fake_git(
        &bin_a,
        "git",
        "#!/bin/sh\necho 'git version 2.40.0'\n",
        "@echo off\r\necho git version 2.40.0\r\n",
    );
    let expected_a = resolved_path(&git_a);
    assert_eq!(selected_executable(), Some(expected_a.clone()));

    // Positive lookup is cached for the same environment key even if the file disappears.
    fs::remove_file(&git_a).unwrap();
    assert_eq!(selected_executable(), Some(expected_a));

    // Changing PATH misses the cache and probes the new environment.
    let git_b = fake_git(
        &bin_b,
        "git",
        "#!/bin/sh\necho 'git version 2.41.0'\n",
        "@echo off\r\necho git version 2.41.0\r\n",
    );
    let expected_b = resolved_path(&git_b);
    env.set("PATH", &bin_b);
    assert_eq!(selected_executable(), Some(expected_b));

    // Changing ORD_GIT overrides PATH and caches separately.
    let custom_dir = dir.path().join("custom");
    fs::create_dir_all(&custom_dir).unwrap();
    let custom_missing = custom_dir.join("git");
    env.set("ORD_GIT", &custom_missing);
    assert_eq!(selected_executable(), None);
    let custom_git = fake_git(
        &custom_dir,
        "git",
        "#!/bin/sh\necho 'git version 2.42.0'\n",
        "@echo off\r\necho git version 2.42.0\r\n",
    );
    env.set("ORD_GIT", &custom_git);
    let expected_custom = resolved_path(&custom_git);
    assert_eq!(selected_executable(), Some(expected_custom));
}

#[test]
fn unwrap_cmd_trampoline_respects_msystem_and_sh_on_path() {
    let make_exec = |path: &Path| {
        fs::write(path, b"stub").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    };

    let dir = TestDir::new("msystem-trampoline");
    let installation = dir.path().join("Git");
    let cmd = installation.join("cmd");
    let mingw_bin = installation.join("mingw64").join("bin");
    let fallback_bin = installation.join("bin");
    let usr_bin = installation.join("usr").join("bin");
    fs::create_dir_all(&cmd).unwrap();
    fs::create_dir_all(&mingw_bin).unwrap();
    fs::create_dir_all(&fallback_bin).unwrap();
    fs::create_dir_all(&usr_bin).unwrap();

    let trampoline = cmd.join("git.exe");
    let mingw_git = mingw_bin.join("git.exe");
    let fallback_git = fallback_bin.join("git.exe");
    let sh_exe = usr_bin.join("sh.exe");
    make_exec(&trampoline);
    make_exec(&mingw_git);
    make_exec(&fallback_git);
    make_exec(&sh_exe);

    let path_without_sh = std::env::join_paths([&cmd]).unwrap();
    let path_with_sh = std::env::join_paths([&cmd, &usr_bin]).unwrap();

    let mut env = EnvGuard::new();
    // MSYSTEM unset: unwraps to mingw64\bin\git.exe even without sh.exe on PATH.
    env.remove("MSYSTEM");
    assert_eq!(
        unwrap_cmd_trampoline(trampoline.clone(), &path_without_sh),
        mingw_git
    );

    // MSYSTEM set and sh.exe absent from PATH: keeps trampoline.
    env.set("MSYSTEM", "MINGW64");
    assert_eq!(
        unwrap_cmd_trampoline(trampoline.clone(), &path_without_sh),
        trampoline
    );

    // MSYSTEM set and sh.exe present on PATH: unwraps to mingw64\bin\git.exe.
    assert_eq!(
        unwrap_cmd_trampoline(trampoline.clone(), &path_with_sh),
        mingw_git
    );

    // Fallback to bin\git.exe when mingw64\bin\git.exe is absent.
    fs::remove_file(&mingw_git).unwrap();
    assert_eq!(
        unwrap_cmd_trampoline(trampoline.clone(), &path_with_sh),
        fallback_git
    );
}
