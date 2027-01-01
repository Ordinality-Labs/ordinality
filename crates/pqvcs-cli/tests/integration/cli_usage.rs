//! Exit statuses that hold for every build of `ord` (Requirement 18.1): usage
//! errors exit 2, and a command run outside any repository fails with 1.

use crate::in_process_runner::OrdHarnessInProcessExt;
use pqvcs_cli_test_support::OrdHarness;

#[test]
fn usage_errors_exit_2() {
    let ord = OrdHarness::shared("usage");
    for args in [
        &[][..],
        &["no-such-command"],
        &["status", "--no-such-flag"],
        &["undo", "--op", "a", "--run", "b"],
        &["undo", "--op", "a", "--revision", "b"],
        &["undo", "--run", "a", "--revision", "b"],
        &["undo", "--parent", "1"],
        &["undo", "--run", "a", "--parent", "1"],
        &["undo", "--yes"],
        &["agent", "--hours", "x", "--", "true"],
        &["agent", "--name", "a"],
        &["log", "--ops", "-r", "main"],
        &["log", "--ops", "a.txt"],
        &["who", "-r", "main"],
        &["who", "-n", "1"],
    ] {
        let out = ord.run_in_process(args);
        assert_eq!(out.status.code(), Some(2), "ord {args:?}");
    }
}

#[test]
fn proof_verify_usage_errors_exit_64_without_verdict_json() {
    let ord = OrdHarness::shared("proof-verify-usage");
    for args in [
        &["proof", "verify"][..],
        &["proof", "verify", "--json"],
        &["proof", "verify", "--unknown-flag"],
        &["proof", "verify", "bundle.ocp", "--unknown-flag"],
        &["-C", ".", "proof", "verify", "--unknown-flag"],
    ] {
        let out = ord.run_in_process(args);
        assert_eq!(out.status.code(), Some(64), "ord {args:?}");
        assert!(
            out.stdout.is_empty(),
            "ord {args:?} wrote unexpected stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            !out.stderr.is_empty(),
            "ord {args:?} should write usage text to stderr"
        );
    }

    let help = ord.run_in_process(["proof", "verify", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(!help.stdout.is_empty());
    assert!(help.stderr.is_empty());
}

#[test]
fn commands_outside_a_repository_exit_1() {
    let ord = OrdHarness::new("no-repo");
    for args in [
        &["status"][..],
        &["save", "-m", "x", "--allow-empty"],
        &["restore", "--from", "@-", "a"],
        &["undo"],
        &["undo", "--op", "abcdef"],
        &["undo", "--run", "abcd", "--yes"],
        &["undo", "--revision", "@-", "--yes"],
        &["log", "-n", "3", "--ops"],
        &["who", "a"],
        &["verify"],
        &["git", "mapping"],
        &["agent", "--name", "a", "--hours", "2", "--", "true"],
    ] {
        let out = ord.run_in_process(args);
        assert_eq!(out.status.code(), Some(1), "ord {args:?}");
        assert!(!out.stderr.is_empty(), "ord {args:?} says why");
    }
    // Nothing was created anywhere.
    for sub in ["work", "device-keys", "sign-keys"] {
        let entries = std::fs::read_dir(ord.dir().join(sub)).unwrap().count();
        assert_eq!(entries, 0, "{sub} stays empty");
    }
}

#[test]
fn fast_path_commands_preserve_stdout_stderr_and_exit_codes() {
    let ord = OrdHarness::shared("fast-path");

    // Version fast paths work outside any repository.
    let v_text = ord.run_in_process(["version"]);
    assert_eq!(v_text.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&v_text.stdout),
        format!("{}\n", pqvcs_cli::commands::version::VERSION_BANNER)
    );
    assert!(v_text.stderr.is_empty());

    for flag_args in [
        &["--version"][..],
        &["-V"],
        &["-C", ".", "--version"],
        &["-C", ".", "-V"],
    ] {
        let out = ord.run_in_process(flag_args);
        assert_eq!(out.status.code(), Some(0), "ord {flag_args:?}");
        assert_eq!(out.stdout, v_text.stdout, "ord {flag_args:?}");
        assert!(out.stderr.is_empty(), "ord {flag_args:?}");
    }

    // -V is not propagated to subcommands.
    let sub_v = ord.run_in_process(["status", "-V"]);
    assert_eq!(sub_v.status.code(), Some(2));

    let v_json = ord.run_in_process(["version", "--json"]);
    assert_eq!(v_json.status.code(), Some(0));
    let v_json_str = String::from_utf8_lossy(&v_json.stdout);
    assert!(
        v_json_str.contains("\"command\":\"version\""),
        "{v_json_str}"
    );
    assert!(
        v_json_str.contains("\"product\":\"Ordinality\""),
        "{v_json_str}"
    );
    assert!(v_json.stderr.is_empty());

    // -C / -R validation still runs when passed with `version`.
    let v_with_valid_c = ord.run_in_process(["-C", ".", "version"]);
    assert_eq!(v_with_valid_c.status.code(), Some(0));
    assert_eq!(v_with_valid_c.stdout, v_text.stdout);
    assert!(v_with_valid_c.stderr.is_empty());

    for bad_args in [
        &["-C", "no-such-dir", "version"][..],
        &["-R", "no-such-dir", "version"],
    ] {
        let out = ord.run_in_process(bad_args);
        assert_eq!(out.status.code(), Some(1), "ord {bad_args:?}");
        assert!(!out.stderr.is_empty(), "ord {bad_args:?}");
    }

    // Fast-path JSON error envelopes outside a repository.
    for (args, expected_cmd) in [
        (&["config", "list", "--json"][..], "config list"),
        (&["config", "path", "--json"][..], "config path"),
    ] {
        let out = ord.run_in_process(args);
        assert_eq!(out.status.code(), Some(1), "ord {args:?}");
        assert!(out.stdout.is_empty(), "ord {args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(&format!("\"command\":\"{expected_cmd}\""))
                && err.contains("\"ok\":false"),
            "expected JSON error envelope for {args:?}, got: {err}"
        );
    }

    // Help flags fall through to clap and exit 0.
    for help_args in [
        &["--help"][..],
        &["version", "--help"],
        &["config", "--help"],
    ] {
        let out = ord.run_in_process(help_args);
        assert_eq!(out.status.code(), Some(0), "ord {help_args:?}");
        assert!(!out.stdout.is_empty(), "ord {help_args:?}");
        assert!(out.stderr.is_empty(), "ord {help_args:?}");
        if help_args == ["--help"] {
            let help_str = String::from_utf8_lossy(&out.stdout);
            assert!(
                help_str.contains("-V, --version"),
                "expected -V, --version in `ord --help`:\n{help_str}"
            );
        }
    }

    // Fast-path status and config commands inside an initialized repository
    // match the clap path (`-C . ...`) byte-for-byte.
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0));

    for (fast_args, clap_args) in [
        (&["version"][..], &["-C", ".", "version"][..]),
        (&["version", "--json"], &["-C", ".", "version", "--json"]),
        (&["status"], &["-C", ".", "status"]),
        (&["config", "list"], &["-C", ".", "config", "list"]),
        (
            &["config", "list", "--json"],
            &["-C", ".", "config", "list", "--json"],
        ),
        (&["config", "path"], &["-C", ".", "config", "path"]),
        (
            &["config", "path", "--json"],
            &["-C", ".", "config", "path", "--json"],
        ),
    ] {
        let fast_out = ord.run_in_process(fast_args);
        let clap_out = ord.run_in_process(clap_args);
        assert_eq!(fast_out.status.code(), Some(0), "ord {fast_args:?}");
        assert_eq!(
            fast_out.status.code(),
            clap_out.status.code(),
            "exit code mismatch for {fast_args:?}"
        );
        assert_eq!(
            fast_out.stdout, clap_out.stdout,
            "stdout mismatch for {fast_args:?}"
        );
        assert_eq!(
            fast_out.stderr, clap_out.stderr,
            "stderr mismatch for {fast_args:?}"
        );
    }
}

#[test]
fn top_level_and_hosted_help_describe_local_first_preview() {
    let ord = OrdHarness::shared("help-copy");

    let top = ord.run_in_process(["--help"]);
    assert_eq!(top.status.code(), Some(0));
    let top_stdout = String::from_utf8_lossy(&top.stdout);
    for needle in [
        "Local-first",
        "Git colocation",
        "coding-agent attribution",
        "offline proof verification",
        "daemon",
        "self-hosted",
        "hosted",
        "--features hosted-client",
    ] {
        assert!(
            top_stdout.contains(needle),
            "expected {needle:?} in `ord --help`:\n{top_stdout}"
        );
    }
    #[cfg(not(feature = "hosted-client"))]
    for needle in ["no remote server", "local-only"] {
        assert!(
            top_stdout.contains(needle),
            "expected {needle:?} in default `ord --help`:\n{top_stdout}"
        );
    }
    #[cfg(feature = "hosted-client")]
    {
        assert!(
            top_stdout.contains("hosted-client") && !top_stdout.contains("no remote server"),
            "expected opt-in hosted-client wording in `ord --help`:\n{top_stdout}"
        );
    }

    let hosted = ord.run_in_process(["hosted", "--help"]);
    assert_eq!(hosted.status.code(), Some(0));
    let hosted_stdout = String::from_utf8_lossy(&hosted.stdout);
    #[cfg(not(feature = "hosted-client"))]
    for needle in [
        "offline build by default",
        "never contact a remote host",
        "--features hosted-client",
        "disable-sync",
        "enable-sync",
    ] {
        assert!(
            hosted_stdout.contains(needle),
            "expected {needle:?} in default `ord hosted --help`:\n{hosted_stdout}"
        );
    }
    assert!(
        !hosted_stdout.contains(
            "These subcommands manage local pins and policy state and never contact a remote host"
        ),
        "ord hosted --help must not make an unqualified never-contact claim:\n{hosted_stdout}"
    );
    #[cfg(feature = "hosted-client")]
    {
        for needle in ["login", "policy-pull", "proof-push", "sync-status"] {
            assert!(
                hosted_stdout.contains(needle),
                "expected {needle:?} in hosted-client `ord hosted --help`:\n{hosted_stdout}"
            );
        }
        assert!(
            !hosted_stdout.contains("never contact a remote host")
                && !hosted_stdout.contains("no remote server"),
            "hosted-client `ord hosted --help` must omit blanket offline disclaimers:\n{hosted_stdout}"
        );
        for sub in ["login", "policy-pull", "proof-push", "sync-status"] {
            let sub_help = ord.run_in_process(["hosted", sub, "--help"]);
            assert_eq!(
                sub_help.status.code(),
                Some(0),
                "expected `ord hosted {sub} --help` to succeed with hosted-client feature:\n{}",
                String::from_utf8_lossy(&sub_help.stderr)
            );
        }
    }
    #[cfg(not(feature = "hosted-client"))]
    {
        for sub in ["login", "policy-pull", "proof-push", "sync-status"] {
            let sub_help = ord.run_in_process(["hosted", sub, "--help"]);
            assert_ne!(
                sub_help.status.code(),
                Some(0),
                "expected `ord hosted {sub} --help` to be unavailable in default offline build"
            );
        }
    }

    for sub in ["preview", "enroll"] {
        let sub_help = ord.run_in_process(["hosted", sub, "--help"]);
        assert_eq!(sub_help.status.code(), Some(0));
        let sub_stdout = String::from_utf8_lossy(&sub_help.stdout);
        #[cfg(not(feature = "hosted-client"))]
        {
            assert!(
                !sub_stdout.contains("--bundle-ca"),
                "default `ord hosted {sub} --help` must omit `--bundle-ca`:\n{sub_stdout}"
            );
            assert!(
                sub_stdout.contains("local signed enrollment bundle file"),
                "default `ord hosted {sub} --help` must describe local bundle path:\n{sub_stdout}"
            );
        }
        #[cfg(feature = "hosted-client")]
        {
            assert!(
                sub_stdout.contains("--bundle-ca") && sub_stdout.contains("Path or HTTPS URL"),
                "hosted-client `ord hosted {sub} --help` must expose `--bundle-ca` and HTTPS URLs:\n{sub_stdout}"
            );
        }
    }
}

#[test]
fn help_copy_matches_preview_scope_and_subcommands() {
    let ord = OrdHarness::shared("help-copy-subcommands");

    let top_help = ord.run_in_process(["--help"]);
    assert_eq!(top_help.status.code(), Some(0));
    let top_text = String::from_utf8_lossy(&top_help.stdout);
    #[cfg(not(feature = "hosted-client"))]
    assert!(
        top_text.contains("local-only")
            && top_text.contains("no remote server")
            && top_text.contains("--features hosted-client"),
        "default ord --help must state local-only hosted scope and opt-in hosted-client:\n{top_text}"
    );
    #[cfg(feature = "hosted-client")]
    assert!(
        top_text.contains("opt-in TLS appliance sync")
            && top_text.contains("--features hosted-client"),
        "hosted-client ord --help must state opt-in TLS appliance sync:\n{top_text}"
    );
    assert!(
        top_text.contains("Create, warrant, verify, protect, or show proof bundles"),
        "ord --help must cover all five proof subcommands:\n{top_text}"
    );

    let hosted_help = ord.run_in_process(["hosted", "--help"]);
    assert_eq!(hosted_help.status.code(), Some(0));
    let hosted_text = String::from_utf8_lossy(&hosted_help.stdout);
    assert!(
        hosted_text.contains("without contacting a host"),
        "ord hosted --help must state no host contact for offline transfer gate controls:\n{hosted_text}"
    );
    assert!(
        hosted_text.contains("Disable the offline local transfer gate"),
        "ord hosted --help must describe disable-sync as offline local gate:\n{hosted_text}"
    );
    assert!(
        hosted_text.contains("Re-enable the offline local transfer gate"),
        "ord hosted --help must describe enable-sync as offline local gate:\n{hosted_text}"
    );

    let proof_help = ord.run_in_process(["proof", "--help"]);
    assert_eq!(proof_help.status.code(), Some(0));
    let proof_text = String::from_utf8_lossy(&proof_help.stdout);
    assert!(
        proof_text.contains("Create, warrant, verify, protect, or show proof bundles"),
        "ord proof --help must summarize all five subcommands:\n{proof_text}"
    );
    for sub in ["create", "warrant", "verify", "protect", "show"] {
        assert!(
            proof_text.contains(sub),
            "ord proof --help must list `{sub}`:\n{proof_text}"
        );
    }

    for cmd in [
        "undo",
        "redo",
        "restore",
        "rebase",
        "merge",
        "duplicate",
        "resolve",
    ] {
        let out = ord.run_in_process([cmd, "--help"]);
        assert_eq!(out.status.code(), Some(0), "ord {cmd} --help");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            !text.contains("reserved for the Git bridge"),
            "ord {cmd} --help must not contain stale Git bridge placeholder:\n{text}"
        );
        assert!(
            text.contains("overrides the Git-operation guard"),
            "ord {cmd} --help must describe --force as overriding the Git-operation guard:\n{text}"
        );
    }
}

#[test]
fn help_describes_network_commands_and_current_flag_contracts() {
    let ord = OrdHarness::shared("help-flag-contracts");

    let top_help = ord.run_in_process(["--help"]);
    assert_eq!(top_help.status.code(), Some(0));
    let top_text = String::from_utf8_lossy(&top_help.stdout);
    assert!(
        !top_text.contains("runs entirely locally"),
        "ord --help must not claim it runs entirely locally:\n{top_text}"
    );
    assert!(
        !top_text.contains("ord rehearse --github"),
        "ord --help must not advertise invalid `ord rehearse --github` syntax:\n{top_text}"
    );
    for needle in [
        "ord clone",
        "ord pull",
        "ord pr",
        "ord git",
        "fetch",
        "push",
        "lfs",
        "submodule",
        "ord rehearse",
        "--github",
        "--forge",
        "--remote",
        "--repo",
        "--features hosted-client",
        "commit mappings",
    ] {
        assert!(
            top_text.contains(needle),
            "expected {needle:?} in `ord --help`:\n{top_text}"
        );
    }

    let redo_help = ord.run_in_process(["redo", "--help"]);
    assert_eq!(redo_help.status.code(), Some(0));
    let redo_text = String::from_utf8_lossy(&redo_help.stdout);
    assert!(
        !redo_text.contains("reserved for the Git bridge"),
        "ord redo --help must not contain stale Git bridge placeholder:\n{redo_text}"
    );
    assert!(
        redo_text.contains("overrides the Git-operation guard"),
        "ord redo --help must describe --force as overriding the Git-operation guard:\n{redo_text}"
    );

    let log_help = ord.run_in_process(["log", "--help"]);
    assert_eq!(log_help.status.code(), Some(0));
    let log_text = String::from_utf8_lossy(&log_help.stdout);
    for needle in ["local branches", "tags", "remote branches"] {
        assert!(
            log_text.contains(needle),
            "expected {needle:?} in `ord log --help`:\n{log_text}"
        );
    }
    assert!(
        !log_text.contains("ASCII DAG graph"),
        "ord log --help must not assume ASCII-only graph in --no-graph:\n{log_text}"
    );

    let proof_help = ord.run_in_process(["proof", "--help"]);
    assert_eq!(proof_help.status.code(), Some(0));
    let proof_text = String::from_utf8_lossy(&proof_help.stdout);
    assert!(
        !proof_text.contains("without repository or network access"),
        "ord proof --help must not claim verify runs without repository access:\n{proof_text}"
    );
    for needle in ["--repo", "--object-root"] {
        assert!(
            proof_text.contains(needle),
            "expected {needle:?} in `ord proof --help`:\n{proof_text}"
        );
    }

    let proof_show_help = ord.run_in_process(["proof", "show", "--help"]);
    assert_eq!(proof_show_help.status.code(), Some(0));
    let proof_show_text = String::from_utf8_lossy(&proof_show_help.stdout);
    assert!(
        proof_show_text.contains("ordinality.cli.v1"),
        "expected `ordinality.cli.v1` in `ord proof show --help`:\n{proof_show_text}"
    );

    let proof_verify_help = ord.run_in_process(["proof", "verify", "--help"]);
    assert_eq!(proof_verify_help.status.code(), Some(0));
    let proof_verify_text = String::from_utf8_lossy(&proof_verify_help.stdout);
    for needle in ["`.ocp`", "ordinality.cli.v1"] {
        assert!(
            proof_verify_text.contains(needle),
            "expected {needle:?} in `ord proof verify --help`:\n{proof_verify_text}"
        );
    }
}

#[test]
fn top_level_help_hides_preview_commands_while_keeping_them_invocable() {
    let ord = OrdHarness::shared("help-hidden-preview");

    let top_help = ord.run_in_process(["--help"]);
    assert_eq!(top_help.status.code(), Some(0));
    let top_text = String::from_utf8_lossy(&top_help.stdout);

    let help_all = ord.run_in_process(["help", "--all"]);
    assert_eq!(help_all.status.code(), Some(0));
    let help_all_text = String::from_utf8_lossy(&help_all.stdout);
    assert!(
        help_all_text.contains("Hidden and compatibility commands:\n"),
        "expected `ord help --all` to include hidden commands section:\n{help_all_text}"
    );
    assert!(
        help_all_text.contains("  hosted "),
        "expected `ord help --all` to list `hosted`:\n{help_all_text}"
    );
    assert!(
        help_all_text.contains("  sparse "),
        "expected `ord help --all` to list `sparse`:\n{help_all_text}"
    );

    let short_help = ord.run_in_process(["-h"]);
    assert_eq!(short_help.status.code(), Some(0));
    let short_text = String::from_utf8_lossy(&short_help.stdout);
    assert!(
        short_text.lines().count() <= 42,
        "expected `ord -h` to fit within 42 lines, got {}:\n{short_text}",
        short_text.lines().count()
    );
    assert!(short_text.contains("Core commands:\n"), "{short_text}");
    assert!(short_text.contains("[aliases: bookmark]"), "{short_text}");
    assert!(short_text.contains("[aliases: checkout]"), "{short_text}");
    assert!(short_text.contains("ord --help"), "{short_text}");
    assert!(short_text.contains("ord help --all"), "{short_text}");
    assert!(!short_text.contains("  hosted"), "{short_text}");
    assert!(!short_text.contains("  rehearse"), "{short_text}");

    let bare_ord = ord.run_in_process(std::iter::empty::<&str>());
    assert_eq!(bare_ord.status.code(), Some(2));
    assert!(bare_ord.stdout.is_empty());
    let bare_text = String::from_utf8_lossy(&bare_ord.stderr);
    assert_eq!(
        bare_text, short_text,
        "expected bare `ord` stderr to match compact `ord -h` output"
    );

    // Verify all five category headings appear in `ord --help` and list
    // all 51 visible local-ready commands, including `rehearse` and omitting `hosted`.
    let category_headings = [
        "Repository and everyday workflow:\n",
        "Setup, maintenance, and diagnostics:\n",
        "History editing and conflict resolution:\n",
        "Agent control, proofs, and verification:\n",
        "Inspection and Git colocation:\n",
    ];
    for heading in category_headings {
        assert!(
            top_text.contains(heading),
            "missing category heading {heading:?} in `ord --help`:\n{top_text}"
        );
    }

    let commands_section = top_text
        .split("Repository and everyday workflow:\n")
        .nth(1)
        .and_then(|rest| rest.split("\nOptions:\n").next())
        .unwrap_or_else(|| {
            panic!("missing categorized commands block in `ord --help`:\n{top_text}")
        });

    let listed_commands: Vec<&str> = commands_section
        .lines()
        .filter_map(|line| {
            let trimmed = line.strip_prefix("  ")?;
            let name = trimmed.split_whitespace().next()?;
            if name.starts_with('-') || name == "help" {
                return None;
            }
            Some(name)
        })
        .collect();

    #[cfg(not(feature = "hosted-client"))]
    let expected_visible_count = 60;
    #[cfg(feature = "hosted-client")]
    let expected_visible_count = 61;
    assert_eq!(
        listed_commands.len(),
        expected_visible_count,
        "expected {expected_visible_count} visible commands in `ord --help` Commands: list, got {listed_commands:?}"
    );
    #[cfg(not(feature = "hosted-client"))]
    assert!(
        !listed_commands.contains(&"hosted"),
        "expected `hosted` to be hidden from default `ord --help`:\n{commands_section}"
    );
    #[cfg(feature = "hosted-client")]
    assert!(
        listed_commands.contains(&"hosted"),
        "expected `hosted` to be visible when hosted-client is enabled:\n{commands_section}"
    );
    assert!(
        !listed_commands.contains(&"sparse"),
        "expected `sparse` shim to be hidden from `ord --help`:\n{commands_section}"
    );
    assert!(
        listed_commands.contains(&"rehearse"),
        "expected `rehearse` to be visible in default Commands: list:\n{commands_section}"
    );
    for expected in [
        "clone",
        "pull",
        "diff",
        "show",
        "range-diff",
        "archive",
        "branch",
        "switch",
        "stash",
        "describe",
        "squash",
        "absorb",
        "fix",
        "cherry-pick",
        "revert",
        "split",
        "abandon",
        "shelve",
        "bisect",
        "redo",
        "apply",
        "gc",
        "doctor",
        "provenance",
        "pr",
        "workspace",
        "completions",
        "bugreport",
        "bundle",
    ] {
        assert!(
            listed_commands.contains(&expected),
            "expected `{expected}` in `ord --help` Commands: list:\n{commands_section}"
        );
    }

    // `ord help --all` displays hidden and compatibility commands (`hosted`, `sparse`).
    let help_all = ord.run_in_process(["help", "--all"]);
    assert_eq!(help_all.status.code(), Some(0));
    let help_all_text = String::from_utf8_lossy(&help_all.stdout);
    assert!(
        help_all_text.contains("Hidden and compatibility commands:\n"),
        "expected hidden section in `ord help --all`:\n{help_all_text}"
    );
    assert!(
        help_all_text.contains("  hosted "),
        "expected `hosted` in `ord help --all`:\n{help_all_text}"
    );
    assert!(
        help_all_text.contains("  sparse "),
        "expected `sparse` in `ord help --all`:\n{help_all_text}"
    );

    // `ord hosted --help` remains directly accessible even when hidden from default `ord --help`.
    let hosted_help = ord.run_in_process(["hosted", "--help"]);
    assert_eq!(hosted_help.status.code(), Some(0));
    let hosted_help_text = String::from_utf8_lossy(&hosted_help.stdout);
    assert!(
        hosted_help_text.contains("Usage: ord hosted")
            || hosted_help_text.contains("Usage: ord.exe hosted"),
        "expected `ord hosted --help` to work:\n{hosted_help_text}"
    );

    // `ord -h` includes key trust and recovery commands (`verify`, `doctor`, `resolve`, `proof`).
    let short_help = ord.run_in_process(["-h"]);
    assert_eq!(short_help.status.code(), Some(0));
    let short_help_text = String::from_utf8_lossy(&short_help.stdout);
    for core in ["fetch", "push", "verify", "doctor", "resolve", "proof"] {
        assert!(
            short_help_text.contains(&format!("  {core} ")),
            "expected `{core}` in `ord -h`:\n{short_help_text}"
        );
    }
    assert!(
        short_help_text.lines().count() <= 42,
        "expected `ord -h` <= 42 lines, got {}:\n{short_help_text}",
        short_help_text.lines().count()
    );

    // Both hosted and rehearse are visible and fully invocable.
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0));

    let hosted_status = ord.run_in_process(["hosted", "status"]);
    assert_eq!(
        hosted_status.status.code(),
        Some(0),
        "ord hosted status failed: {}",
        String::from_utf8_lossy(&hosted_status.stderr)
    );

    let rehearse_help = ord.run_in_process(["rehearse", "--help"]);
    assert_eq!(rehearse_help.status.code(), Some(0));
    let rehearse_inventory = ord.run_in_process(["rehearse", "inventory"]);
    assert_eq!(
        rehearse_inventory.status.code(),
        Some(0),
        "ord rehearse inventory failed: {}",
        String::from_utf8_lossy(&rehearse_inventory.stderr)
    );
}
