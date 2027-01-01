//! Unit tests for `ord fix` formatter execution, caching, and error handling.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use pqvcs_cli_core::prefs::{
    FixToolConfig, FixToolField, LayeredPreferences, PrefKey, Preferences,
};
use pqvcs_kernel::hash::HashAlgorithm;
#[cfg(unix)]
use pqvcs_kernel::history::EntryKind;

use super::runner::{expand_tool_argv, FormatterCache, ToolRunOutcome};
#[cfg(unix)]
use super::runner::{format_files_with_worker_limit, FileFormatWork};
use super::{is_binary_or_non_utf8, matching_tools, select_tools};
use crate::env::EnvGuard;

static FIX_TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let n = FIX_TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = crate::test_tmp::executable_root()
            .join(format!("ord-fix-unit-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn prefs_layering_and_validation_for_fix_tools() {
    let mut global = Preferences::new();
    global
        .set(
            PrefKey::parse("fix.tool.rustfmt.command").unwrap(),
            "rustfmt --edition 2021".to_owned(),
        )
        .unwrap();
    global
        .set(
            PrefKey::parse("fix.tool.rustfmt.patterns").unwrap(),
            "**/*.rs".to_owned(),
        )
        .unwrap();
    global
        .set(
            PrefKey::parse("fix.tool.prettier.command").unwrap(),
            "prettier --stdin-filepath $path".to_owned(),
        )
        .unwrap();
    global
        .set(
            PrefKey::parse("fix.tool.prettier.patterns").unwrap(),
            "**/*.ts,**/*.tsx".to_owned(),
        )
        .unwrap();
    global
        .set(
            PrefKey::parse("fix.default_revset").unwrap(),
            "mutable() & ancestors(@)".to_owned(),
        )
        .unwrap();

    let mut local = Preferences::new();
    local
        .set(
            PrefKey::parse("fix.tool.prettier.enabled").unwrap(),
            "false".to_owned(),
        )
        .unwrap();

    let layered = LayeredPreferences::from_layers(global, local);
    assert_eq!(
        layered.fix_default_revset(),
        Some("mutable() & ancestors(@)")
    );
    assert_eq!(layered.fix_tool_names(), vec!["prettier", "rustfmt"]);

    let tools = layered.resolve_fix_tools().unwrap();
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[0].name, "prettier");
    assert!(!tools[0].enabled);
    assert_eq!(tools[1].name, "rustfmt");
    assert!(tools[1].enabled);
    assert_eq!(tools[1].command, vec!["rustfmt", "--edition", "2021"]);
    assert_eq!(tools[1].patterns, vec![b"**/*.rs".to_vec()]);

    // Default selection includes only enabled tools.
    let active = select_tools(&layered, &[]).unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].name, "rustfmt");

    // Requesting a disabled tool fails clearly.
    let err = select_tools(&layered, &["prettier".to_owned()]).unwrap_err();
    assert!(
        err.to_string().contains("disabled"),
        "unexpected error: {err}"
    );

    // Requesting an unknown tool fails clearly.
    let err = select_tools(&layered, &["unknown".to_owned()]).unwrap_err();
    assert!(
        err.to_string().contains("unknown formatter tool"),
        "unexpected error: {err}"
    );

    // Reject invalid keys and values.
    assert!(PrefKey::parse("fix.tool.rustfmt.bogus").is_err());
    assert!(PrefKey::parse("fix.tool.-bad.command").is_err());
    let mut bad_prefs = Preferences::new();
    assert!(bad_prefs
        .set(
            PrefKey::FixTool {
                name: "rustfmt".to_owned(),
                field: FixToolField::Enabled,
            },
            "yes".to_owned(),
        )
        .is_err());
}

#[test]
fn matching_tools_and_binary_detection() {
    let tools = vec![
        FixToolConfig {
            name: "rs".to_owned(),
            command: vec!["rustfmt".to_owned()],
            patterns: vec![b"**/*.rs".to_vec()],
            enabled: true,
        },
        FixToolConfig {
            name: "ts".to_owned(),
            command: vec!["prettier".to_owned()],
            patterns: vec![b"**/*.ts".to_vec(), b"**/*.tsx".to_vec()],
            enabled: true,
        },
    ];
    let matched = matching_tools(&tools, b"crates/app/src/main.rs");
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].name, "rs");
    assert!(matching_tools(&tools, b"README.md").is_empty());

    assert!(!is_binary_or_non_utf8(b"fn main() {}\n"));
    assert!(is_binary_or_non_utf8(b"abc\0def"));
    assert!(is_binary_or_non_utf8(&[0xff, 0xfe, 0x01]));
}

#[cfg(unix)]
#[test]
fn formatter_cache_deduplicates_identical_blobs() {
    let tool = FixToolConfig {
        name: "upper".to_owned(),
        command: vec!["tr".to_owned(), "a-z".to_owned(), "A-Z".to_owned()],
        patterns: vec![b"**/*.txt".to_vec()],
        enabled: true,
    };
    let cache = FormatterCache::new();
    let dir = std::env::temp_dir();

    let first = cache.run_tool(&tool, "a.txt", b"hello\n", HashAlgorithm::Sha384, &dir);
    let second = cache.run_tool(&tool, "b.txt", b"hello\n", HashAlgorithm::Sha384, &dir);
    match (first, second) {
        (ToolRunOutcome::Success(a), ToolRunOutcome::Success(b)) => {
            assert_eq!(a, b"HELLO\n");
            assert_eq!(b, b"HELLO\n");
        }
        other => panic!("expected success, got {other:?}"),
    }
    assert_eq!(cache.tool_invocations(), 1);
    assert_eq!(cache.cache_hits(), 1);
}

#[test]
fn expand_tool_argv_normalizes_leading_hyphen_and_avoids_double_substitution() {
    let cmd = |parts: &[&str]| parts.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

    // Empty command stays empty.
    assert!(expand_tool_argv(&[], "--inert-flag-test.txt").is_empty());

    // Executable token command[0] is never expanded.
    assert_eq!(
        expand_tool_argv(&cmd(&["$path", "{path}", "$path"]), "--inert-flag-test.txt"),
        vec![
            "$path",
            "./--inert-flag-test.txt",
            "./--inert-flag-test.txt"
        ]
    );
    assert_eq!(
        expand_tool_argv(&cmd(&["{path}", "--flag=$path"]), "dir/file.txt"),
        vec!["{path}", "--flag=dir/file.txt"]
    );

    // Leading-hyphen paths are normalized to ./<path> when substituting at index 0.
    assert_eq!(
        expand_tool_argv(
            &cmd(&[
                "fmt",
                "$path",
                "{path}",
                "$path.bak",
                "{path}.bak",
                "--stdin-filepath=$path",
                "--stdin-filepath={path}",
            ]),
            "--inert-flag-test.txt",
        ),
        vec![
            "fmt",
            "./--inert-flag-test.txt",
            "./--inert-flag-test.txt",
            "./--inert-flag-test.txt.bak",
            "./--inert-flag-test.txt.bak",
            "--stdin-filepath=--inert-flag-test.txt",
            "--stdin-filepath=--inert-flag-test.txt",
        ]
    );

    // Subdirectory paths and normal paths do not start with '-' and stay unchanged.
    assert_eq!(
        expand_tool_argv(&cmd(&["fmt", "$path", "{path}"]), "dir/-foo.txt"),
        vec!["fmt", "dir/-foo.txt", "dir/-foo.txt"]
    );

    // Single-pass substitution prevents double expansion when filenames contain placeholders.
    assert_eq!(
        expand_tool_argv(
            &cmd(&["fmt", "$path", "{path}", "$path/{path}"]),
            "{path}.txt"
        ),
        vec!["fmt", "{path}.txt", "{path}.txt", "{path}.txt/{path}.txt"]
    );
    assert_eq!(
        expand_tool_argv(
            &cmd(&["fmt", "$path", "{path}", "{path}/$path"]),
            "$path.txt"
        ),
        vec!["fmt", "$path.txt", "$path.txt", "$path.txt/$path.txt"]
    );
    assert_eq!(
        expand_tool_argv(&cmd(&["fmt", "$path", "{path}"]), "-{path}$path.txt"),
        vec!["fmt", "./-{path}$path.txt", "./-{path}$path.txt"]
    );
}

#[cfg(unix)]
#[test]
fn formatter_runner_passes_normalized_leading_hyphen_path() {
    let tool = FixToolConfig {
        name: "probe".to_owned(),
        command: vec![
            "sh".to_owned(),
            "-c".to_owned(),
            "printf '%s\\n' \"$1\"".to_owned(),
            "_".to_owned(),
            "$path".to_owned(),
        ],
        patterns: vec![b"*.txt".to_vec()],
        enabled: true,
    };
    let cache = FormatterCache::new();
    let dir = std::env::temp_dir();

    let outcome = cache.run_tool(
        &tool,
        "--inert-flag-test.txt",
        b"hello\n",
        HashAlgorithm::Sha384,
        &dir,
    );
    match outcome {
        ToolRunOutcome::Success(out) => {
            assert_eq!(out, b"./--inert-flag-test.txt\n");
        }
        other => panic!("expected success, got {other:?}"),
    }
}

#[test]
fn formatter_resolves_relative_path_against_work_dir() {
    let dir = TestDir::new("rel-work-dir");
    let scripts = dir.path().join("scripts");
    fs::create_dir_all(&scripts).unwrap();

    #[cfg(unix)]
    let script_arg = {
        use std::os::unix::fs::PermissionsExt;
        let script = scripts.join("fmt.sh");
        fs::write(&script, "#!/bin/sh\nprintf '%s:' \"$1\"\nexec tr a-z A-Z\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        "./scripts/fmt.sh"
    };
    #[cfg(windows)]
    let script_arg = {
        let script = scripts.join("fmt.cmd");
        fs::write(
            &script,
            "@echo off\r\nif not \"%~1\"==\"\" echo %~1\r\nfindstr \"^\"\r\n",
        )
        .unwrap();
        "./scripts/fmt.cmd"
    };

    let tool = FixToolConfig {
        name: "local".to_owned(),
        command: vec![script_arg.to_owned(), "$path".to_owned()],
        patterns: vec![b"**/*.txt".to_vec()],
        enabled: true,
    };
    let cache = FormatterCache::new();
    let outcome = cache.run_tool(
        &tool,
        "sub/a.txt",
        b"hello\r\n",
        HashAlgorithm::Sha384,
        dir.path(),
    );

    match outcome {
        ToolRunOutcome::Success(out) => {
            let text = String::from_utf8(out).unwrap();
            #[cfg(unix)]
            assert_eq!(text, "sub/a.txt:HELLO\r\n");
            #[cfg(windows)]
            {
                assert!(text.contains("sub/a.txt"), "unexpected output: {text:?}");
                assert!(text.contains("hello"), "unexpected output: {text:?}");
            }
        }
        other => panic!("expected success, got {other:?}"),
    }
}

#[test]
fn formatter_honors_env_guard_path_override() {
    let dir = TestDir::new("env-guard-path");
    let bin = dir.path().join("bin");
    let empty_bin = dir.path().join("empty-bin");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&empty_bin).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = bin.join("ord-test-env-fmt");
        fs::write(
            &script,
            "#!/bin/sh\nwhile IFS= read -r line; do printf 'env:%s\\n' \"$line\"; done\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(windows)]
    {
        fs::write(
            bin.join("ord-test-env-fmt.cmd"),
            "@echo off\r\necho from-env-guard\r\nfindstr \"^\"\r\n",
        )
        .unwrap();
    }

    let tool = FixToolConfig {
        name: "envfmt".to_owned(),
        command: vec!["ord-test-env-fmt".to_owned()],
        patterns: vec![b"**/*.txt".to_vec()],
        enabled: true,
    };

    {
        let mut env = EnvGuard::new();
        #[cfg(unix)]
        env.set("PATH", &bin);
        #[cfg(windows)]
        {
            let existing = std::env::var_os("PATH").unwrap_or_default();
            let mut entries = vec![bin.clone()];
            entries.extend(std::env::split_paths(&existing));
            env.set("PATH", std::env::join_paths(entries).unwrap());
            env.set("PATHEXT", ".CMD;.BAT;.EXE");
        }

        let cache = FormatterCache::new();
        let outcome = cache.run_tool(
            &tool,
            "a.txt",
            b"hello\n",
            HashAlgorithm::Sha384,
            dir.path(),
        );
        match outcome {
            ToolRunOutcome::Success(out) => {
                let text = String::from_utf8(out).unwrap();
                #[cfg(unix)]
                assert_eq!(text, "env:hello\n");
                #[cfg(windows)]
                {
                    assert!(
                        text.contains("from-env-guard"),
                        "unexpected output: {text:?}"
                    );
                    assert!(text.contains("hello"), "unexpected output: {text:?}");
                }
            }
            other => panic!("expected success, got {other:?}"),
        }
    }

    // Without `bin` on PATH, spawning the bare tool fails cleanly.
    let mut env = EnvGuard::new();
    env.set("PATH", &empty_bin);
    let cache = FormatterCache::new();
    let outcome = cache.run_tool(
        &tool,
        "a.txt",
        b"hello\n",
        HashAlgorithm::Sha384,
        dir.path(),
    );
    match outcome {
        ToolRunOutcome::Failed { exit_code, stderr } => {
            assert_eq!(exit_code, None);
            assert!(
                stderr.contains("failed to spawn"),
                "expected spawn error, got: {stderr:?}"
            );
        }
        other => panic!("expected spawn failure, got {other:?}"),
    }
}

#[cfg(windows)]
#[test]
fn formatter_runs_extensionless_cmd_and_bat_shims_on_path() {
    let dir = TestDir::new("win-shims");
    let bin = dir.path().join("bin");
    fs::create_dir_all(&bin).unwrap();

    // Include an extensionless POSIX sibling to verify PATHEXT selects `.cmd`.
    fs::write(bin.join("myfmt"), "#!/bin/sh\nexit 1\n").unwrap();
    fs::write(
        bin.join("myfmt.cmd"),
        "@echo off\r\necho from-cmd-shim\r\nfindstr \"^\"\r\n",
    )
    .unwrap();
    fs::write(
        bin.join("batfmt.bat"),
        "@echo off\r\necho from-bat-shim\r\nfindstr \"^\"\r\n",
    )
    .unwrap();

    let mut env = EnvGuard::new();
    let existing = std::env::var_os("PATH").unwrap_or_default();
    let mut entries = vec![bin];
    entries.extend(std::env::split_paths(&existing));
    env.set("PATH", std::env::join_paths(entries).unwrap());
    env.set("PATHEXT", ".CMD;.BAT;.EXE");

    let cache = FormatterCache::new();
    let cmd_tool = FixToolConfig {
        name: "cmdfmt".to_owned(),
        command: vec!["myfmt".to_owned()],
        patterns: vec![b"**/*.txt".to_vec()],
        enabled: true,
    };
    match cache.run_tool(
        &cmd_tool,
        "a.txt",
        b"hello-cmd\r\n",
        HashAlgorithm::Sha384,
        dir.path(),
    ) {
        ToolRunOutcome::Success(out) => {
            let text = String::from_utf8(out).unwrap();
            assert!(
                text.contains("from-cmd-shim"),
                "unexpected output: {text:?}"
            );
            assert!(text.contains("hello-cmd"), "unexpected output: {text:?}");
        }
        other => panic!("expected .cmd shim success, got {other:?}"),
    }

    let bat_tool = FixToolConfig {
        name: "batfmt".to_owned(),
        command: vec!["batfmt".to_owned()],
        patterns: vec![b"**/*.txt".to_vec()],
        enabled: true,
    };
    match cache.run_tool(
        &bat_tool,
        "b.txt",
        b"hello-bat\r\n",
        HashAlgorithm::Sha384,
        dir.path(),
    ) {
        ToolRunOutcome::Success(out) => {
            let text = String::from_utf8(out).unwrap();
            assert!(
                text.contains("from-bat-shim"),
                "unexpected output: {text:?}"
            );
            assert!(text.contains("hello-bat"), "unexpected output: {text:?}");
        }
        other => panic!("expected .bat shim success, got {other:?}"),
    }
}

#[cfg(windows)]
#[test]
fn formatter_runs_ps1_script_and_reports_missing_powershell() {
    let dir = TestDir::new("win-ps1");
    let scripts = dir.path().join("scripts");
    let empty_bin = dir.path().join("empty-bin");
    fs::create_dir_all(&scripts).unwrap();
    fs::create_dir_all(&empty_bin).unwrap();

    fs::write(
        scripts.join("fmt.ps1"),
        "$text = [Console]::In.ReadToEnd()\r\n[Console]::Out.Write($text.ToUpperInvariant())\r\n",
    )
    .unwrap();

    let tool = FixToolConfig {
        name: "psfmt".to_owned(),
        command: vec!["./scripts/fmt.ps1".to_owned()],
        patterns: vec![b"**/*.txt".to_vec()],
        enabled: true,
    };

    // With PowerShell on PATH, the relative `.ps1` formatter runs and transforms stdin.
    let cache = FormatterCache::new();
    match cache.run_tool(
        &tool,
        "a.txt",
        b"hello\n",
        HashAlgorithm::Sha384,
        dir.path(),
    ) {
        ToolRunOutcome::Success(out) => assert_eq!(out, b"HELLO\n"),
        other => panic!("expected .ps1 success, got {other:?}"),
    }

    // Without PowerShell on PATH, `command_for_script` error maps to `ToolRunOutcome::Failed`.
    let mut env = EnvGuard::new();
    env.set("PATH", &empty_bin);
    let empty_cache = FormatterCache::new();
    match empty_cache.run_tool(
        &tool,
        "a.txt",
        b"hello\n",
        HashAlgorithm::Sha384,
        dir.path(),
    ) {
        ToolRunOutcome::Failed { exit_code, stderr } => {
            assert_eq!(exit_code, None);
            assert!(
                stderr.contains("failed to spawn"),
                "expected failed to spawn message, got: {stderr:?}"
            );
            assert!(
                stderr.contains("pwsh") || stderr.contains("powershell"),
                "expected PowerShell interpreter detail, got: {stderr:?}"
            );
        }
        other => panic!("expected spawn failure without PowerShell, got {other:?}"),
    }
}

fn test_tool(name: &str, command: &[&str]) -> FixToolConfig {
    FixToolConfig {
        name: name.to_owned(),
        command: command.iter().map(|s| (*s).to_owned()).collect(),
        patterns: vec![b"**/*.txt".to_vec()],
        enabled: true,
    }
}

#[test]
fn formatter_cache_single_flight_deduplicates_concurrent_identical_blobs() {
    let tool = test_tool("upper", &["upper"]);
    let cache = FormatterCache::new();
    let dir = std::env::temp_dir();
    let exec_calls = AtomicUsize::new(0);
    let started = (Mutex::new(false), Condvar::new());
    let release = (Mutex::new(false), Condvar::new());

    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|i| {
                let (tool, cache, dir) = (&tool, &cache, &dir);
                let (exec_calls, started, release) = (&exec_calls, &started, &release);
                scope.spawn(move || {
                    let path = format!("f{i}.txt");
                    cache.run_tool_with(
                        tool,
                        &path,
                        b"same-blob\n",
                        HashAlgorithm::Sha384,
                        dir,
                        |_argv, input, _wd| {
                            exec_calls.fetch_add(1, Ordering::SeqCst);
                            *started.0.lock().unwrap() = true;
                            started.1.notify_all();
                            let mut go = release.0.lock().unwrap();
                            while !*go {
                                go = release.1.wait(go).unwrap();
                            }
                            ToolRunOutcome::Success(input.to_ascii_uppercase())
                        },
                    )
                })
            })
            .collect();

        let mut is_started = started.0.lock().unwrap();
        while !*is_started {
            is_started = started.1.wait(is_started).unwrap();
        }
        drop(is_started);
        std::thread::sleep(Duration::from_millis(20));
        *release.0.lock().unwrap() = true;
        release.1.notify_all();

        for handle in handles {
            match handle.join().unwrap() {
                ToolRunOutcome::Success(out) => assert_eq!(out, b"SAME-BLOB\n"),
                other => panic!("expected success, got {other:?}"),
            }
        }
    });

    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);
    assert_eq!(cache.tool_invocations(), 1);
    assert_eq!(cache.cache_hits(), 3);
}

#[test]
fn formatter_cache_clears_inflight_entry_on_worker_panic() {
    let tool = test_tool("flaky", &["flaky"]);
    let cache = Arc::new(FormatterCache::new());
    let dir = std::env::temp_dir();
    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let proceed_to_panic = Arc::new((Mutex::new(false), Condvar::new()));

    let (c1, t1, d1, e1, p1) = (
        Arc::clone(&cache),
        tool.clone(),
        dir.clone(),
        Arc::clone(&entered),
        Arc::clone(&proceed_to_panic),
    );
    let leader = std::thread::spawn(move || {
        c1.run_tool_with(
            &t1,
            "a.txt",
            b"panic-test\n",
            HashAlgorithm::Sha384,
            &d1,
            |_argv, _input, _wd| {
                *e1.0.lock().unwrap() = true;
                e1.1.notify_all();
                let mut go = p1.0.lock().unwrap();
                while !*go {
                    go = p1.1.wait(go).unwrap();
                }
                panic!("simulated worker panic during subprocess execution");
            },
        )
    });

    let mut is_entered = entered.0.lock().unwrap();
    while !*is_entered {
        is_entered = entered.1.wait(is_entered).unwrap();
    }
    drop(is_entered);

    let (c2, t2, d2) = (Arc::clone(&cache), tool, dir);
    let waiter = std::thread::spawn(move || {
        c2.run_tool_with(
            &t2,
            "b.txt",
            b"panic-test\n",
            HashAlgorithm::Sha384,
            &d2,
            |_argv, input, _wd| ToolRunOutcome::Success(input.to_ascii_uppercase()),
        )
    });

    std::thread::sleep(Duration::from_millis(20));
    *proceed_to_panic.0.lock().unwrap() = true;
    proceed_to_panic.1.notify_all();

    assert!(leader.join().is_err(), "leader thread should panic");
    match waiter.join().unwrap() {
        ToolRunOutcome::Success(out) => assert_eq!(out, b"PANIC-TEST\n"),
        other => panic!("expected waiter to recover and succeed, got {other:?}"),
    }
    assert_eq!(cache.tool_invocations(), 2);
    assert_eq!(cache.cache_hits(), 0);
}

#[cfg(unix)]
#[test]
fn parallel_pool_formats_distinct_files_concurrently_and_preserves_chaining_and_order() {
    let dir = TestDir::new("parallel-pool");
    let upper = test_tool("01-upper", &["sh", "-c", "sleep 0.12; exec tr a-z A-Z"]);
    let bang_or_fail = test_tool(
        "02-bang",
        &[
            "sh",
            "-c",
            "case \"$1\" in a.txt) sleep 0.10; printf 'err-a\\n' >&2; exit 2 ;; c.txt) printf 'err-c\\n' >&2; exit 3 ;; *) cat; printf '!' ;; esac",
            "_",
            "$path",
        ],
    );
    let make_work = |path: &str, bytes: &[u8]| FileFormatWork {
        path: path.to_owned(),
        kind: EntryKind::File,
        was_rebase_conflict: false,
        orig_bytes: bytes.to_vec(),
        matched_tools: vec![&upper, &bang_or_fail],
    };
    let work_items = vec![
        make_work("a.txt", b"alpha\n"),
        make_work("b.txt", b"bravo\n"),
        make_work("c.txt", b"charlie\n"),
        make_work("d.txt", b"delta\n"),
    ];

    let cache = FormatterCache::new();
    let started = Instant::now();
    let results =
        format_files_with_worker_limit(&work_items, &cache, HashAlgorithm::Sha384, dir.path(), 4);
    let elapsed = started.elapsed();

    let paths: Vec<&[u8]> = results.iter().map(|r| r.path.as_slice()).collect();
    assert_eq!(
        paths,
        vec![&b"a.txt"[..], &b"b.txt"[..], &b"c.txt"[..], &b"d.txt"[..]]
    );
    assert_eq!(results[1].final_bytes.as_deref(), Some(&b"BRAVO\n!"[..]));
    assert_eq!(results[1].applied_tools, vec!["01-upper", "02-bang"]);
    assert_eq!(results[3].final_bytes.as_deref(), Some(&b"DELTA\n!"[..]));
    assert_eq!(results[3].applied_tools, vec!["01-upper", "02-bang"]);

    assert_eq!(results[0].errors.len(), 1);
    assert_eq!(results[0].errors[0].exit_code, Some(2));
    assert_eq!(results[0].errors[0].stderr, "err-a");
    assert!(results[1].errors.is_empty());
    assert_eq!(results[2].errors.len(), 1);
    assert_eq!(results[2].errors[0].exit_code, Some(3));
    assert_eq!(results[2].errors[0].stderr, "err-c");
    assert!(results[3].errors.is_empty());

    assert_eq!(cache.tool_invocations(), 8);
    assert_eq!(cache.cache_hits(), 0);
    assert!(
        elapsed < Duration::from_millis(500),
        "expected parallel speedup (<500ms), took {elapsed:?}"
    );

    let inline_cache = FormatterCache::new();
    let inline = format_files_with_worker_limit(
        &work_items[1..2],
        &inline_cache,
        HashAlgorithm::Sha384,
        dir.path(),
        1,
    );
    assert_eq!(inline.len(), 1);
    assert_eq!(inline[0].final_bytes.as_deref(), Some(&b"BRAVO\n!"[..]));
    assert_eq!(inline_cache.tool_invocations(), 2);
    assert_eq!(inline_cache.cache_hits(), 0);
}
