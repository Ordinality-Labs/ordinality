use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::path::Path;

use pqvcs_cli_engine::revset::REVSET_FUNCTIONS;
use pqvcs_cli_test_support::lib_fixture::EnvGuard;
use pqvcs_cli_test_support::TestDir as TempDir;

use super::complete::{
    append_root_command_alias_candidates, classify_completion_scope_words,
    complete_revisions_in_dir, rewrite_leading_command_alias, split_revset_token_for_test,
    CompletionScope, RevsetSplitForTest, REVSET_FUNCTION_COMPLETIONS,
};
use super::dispatch::{HelpLevel, NestedChild, StageOneMatch, TopCommand};
use crate::run_in_process;

fn os_vec(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn run_ok(dir: &Path, args: &[&str]) -> String {
    let out = run_in_process(dir, args);
    assert_eq!(
        out.exit_code,
        0,
        "ord {args:?} failed (exit {}):\nstdout: {}\nstderr: {}",
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn complete_in_process_shell(
    dir: &Path,
    shell: &str,
    words: &[&str],
    index: Option<usize>,
) -> String {
    let mut env = EnvGuard::new();
    env.set("COMPLETE", shell);
    if let Some(idx) = index {
        env.set("_CLAP_COMPLETE_INDEX", idx.to_string());
    } else {
        env.remove("_CLAP_COMPLETE_INDEX");
    }
    let mut args: Vec<&str> = Vec::with_capacity(words.len() + 1);
    args.push("--");
    args.extend_from_slice(words);
    let out = run_in_process(dir, &args);
    assert_eq!(
        out.exit_code,
        0,
        "completion ({shell}) for {words:?} failed (exit {}):\nstderr: {}",
        out.exit_code,
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        out.stderr.is_empty(),
        "completion ({shell}) for {words:?} wrote to stderr: {}",
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn parse_fish_candidates(stdout: &str) -> Vec<(String, Option<String>)> {
    stdout
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| match line.split_once('\t') {
            Some((val, help)) => (val.to_owned(), Some(help.to_owned())),
            None => (line.to_owned(), None),
        })
        .collect()
}

#[test]
fn root_completion_lists_global_and_local_command_aliases_with_local_override() {
    let dir = TempDir::new("complete-root-aliases");
    let keys_dir = dir.path().join("keys");
    let home_dir = dir.path().join("home");
    let config_dir = dir.path().join("config");
    let repo_dir = dir.path().join("repo");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&config_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let mut env = EnvGuard::new();
    env.set("PQVCS_KEY_DIR", &keys_dir);
    env.set("HOME", &home_dir);
    env.set("ORD_CONFIG_HOME", &config_dir);

    run_ok(&repo_dir, &["init", "--no-git"]);
    run_ok(
        &repo_dir,
        &["config", "set", "--global", "alias.ll", "log -n 10"],
    );
    run_ok(
        &repo_dir,
        &["config", "set", "--global", "alias.shared", "status"],
    );
    run_ok(
        &repo_dir,
        &["config", "set", "--local", "alias.shared", "log -n 5"],
    );
    run_ok(
        &repo_dir,
        &["config", "set", "--local", "alias.localonly", "branch list"],
    );

    // Root completion with prefix `l` suggests `ll`, `localonly`, and built-in `log`.
    let fish_out = complete_in_process_shell(&repo_dir, "fish", &["ord", "l"], None);
    let cands = parse_fish_candidates(&fish_out);
    assert!(
        cands.contains(&("ll".to_owned(), Some("alias: log -n 10".to_owned()))),
        "expected global alias `ll` in {cands:?}"
    );
    assert!(
        cands.contains(&(
            "localonly".to_owned(),
            Some("alias: branch list".to_owned())
        )),
        "expected local alias `localonly` in {cands:?}"
    );
    assert!(
        cands.iter().any(|(v, _)| v == "log"),
        "expected built-in `log` alongside aliases in {cands:?}"
    );

    // Local alias overrides global alias help text.
    let shared_out = complete_in_process_shell(&repo_dir, "fish", &["ord", "sh"], None);
    let shared_cands = parse_fish_candidates(&shared_out);
    assert!(
        shared_cands.contains(&("shared".to_owned(), Some("alias: log -n 5".to_owned()))),
        "expected local override for `shared` in {shared_cands:?}"
    );

    // `ord help <TAB>` preserves canonical help targets without user aliases.
    let help_out = complete_in_process_shell(&repo_dir, "fish", &["ord", "help", "l"], None);
    let help_cands = parse_fish_candidates(&help_out);
    assert!(help_cands.iter().any(|(v, _)| v == "log"));
    assert!(
        !help_cands
            .iter()
            .any(|(v, _)| v == "ll" || v == "localonly"),
        "user aliases must not appear under `ord help`: {help_cands:?}"
    );

    // Built-in command names injected into alias map are excluded from root alias candidates.
    let mut raw_aliases = BTreeMap::new();
    raw_aliases.insert("log".to_owned(), "status".to_owned());
    raw_aliases.insert("help".to_owned(), "status".to_owned());
    raw_aliases.insert("ll".to_owned(), "log -n 10".to_owned());
    let mut alias_cands = Vec::new();
    append_root_command_alias_candidates("", &raw_aliases, &mut alias_cands);
    assert_eq!(alias_cands.len(), 1);
    assert_eq!(alias_cands[0].get_value(), "ll");
    assert_eq!(
        alias_cands[0].get_help().map(ToString::to_string),
        Some("alias: log -n 10".to_owned())
    );
}

#[test]
fn alias_expansion_completes_arguments_and_dynamic_values_across_shells() {
    let dir = TempDir::new("complete-alias-expansion");
    let keys_dir = dir.path().join("keys");
    let home_dir = dir.path().join("home");
    let config_dir = dir.path().join("config");
    let outside_dir = dir.path().join("outside");
    let repo_dir = dir.path().join("repo");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&config_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let mut env = EnvGuard::new();
    env.set("PQVCS_KEY_DIR", &keys_dir);
    env.set("HOME", &home_dir);
    env.set("ORD_CONFIG_HOME", &config_dir);

    run_ok(&repo_dir, &["init", "--no-git"]);
    fs::write(repo_dir.join("file.txt"), b"hello\n").unwrap();
    run_ok(&repo_dir, &["save", "-m", "alias completion commit"]);
    run_ok(&repo_dir, &["branch", "create", "feature/alias-branch"]);

    // Single-token, multi-token, and chained aliases.
    run_ok(
        &repo_dir,
        &["config", "set", "--local", "alias.b", "branch"],
    );
    run_ok(
        &repo_dir,
        &["config", "set", "--local", "alias.bs", "branch set"],
    );
    run_ok(
        &repo_dir,
        &["config", "set", "--local", "alias.bset", "b set"],
    );
    run_ok(
        &repo_dir,
        &["config", "set", "--local", "alias.ll", "log -n 10"],
    );

    // Verify rewriting keeps classification on Scoped(StageOneMatch), not FullFallback.
    let mut aliases = BTreeMap::new();
    aliases.insert("b".to_owned(), "branch".to_owned());
    aliases.insert("bs".to_owned(), "branch set".to_owned());
    aliases.insert("bset".to_owned(), "b set".to_owned());
    aliases.insert("ll".to_owned(), "log -n 10".to_owned());

    let mut bs_words = os_vec(&["ord", "bs", ""]);
    let mut bs_idx = 2;
    rewrite_leading_command_alias(&mut bs_words, &mut bs_idx, &aliases);
    assert_eq!(bs_words, os_vec(&["ord", "branch", "set", ""]));
    assert_eq!(bs_idx, 3);
    assert_eq!(
        classify_completion_scope_words(&bs_words, bs_idx),
        CompletionScope::Scoped(StageOneMatch::new(
            TopCommand::Branch,
            Some(NestedChild::BranchSet),
            HelpLevel::None
        ))
    );

    let mut ll_words = os_vec(&["ord", "ll", "-r", ""]);
    let mut ll_idx = 3;
    rewrite_leading_command_alias(&mut ll_words, &mut ll_idx, &aliases);
    assert_eq!(ll_words, os_vec(&["ord", "log", "-n", "10", "-r", ""]));
    assert_eq!(ll_idx, 5);
    assert_eq!(
        classify_completion_scope_words(&ll_words, ll_idx),
        CompletionScope::Scoped(StageOneMatch::new(TopCommand::Log, None, HelpLevel::None))
    );

    // Single-token alias (`b`) completes target subcommands (`delete`, `set`, ...).
    let b_out = complete_in_process_shell(&repo_dir, "fish", &["ord", "b", "s"], None);
    let b_cands = parse_fish_candidates(&b_out);
    assert!(
        b_cands.iter().any(|(v, _)| v == "set"),
        "expected `set` subcommand after single-token alias `b`: {b_cands:?}"
    );

    // Multi-token alias (`ll`) completes flags and dynamic revision values across all 4 shells.
    let ll_flags = complete_in_process_shell(&repo_dir, "fish", &["ord", "ll", "--rev"], None);
    assert!(
        ll_flags.contains("--revision"),
        "expected `--revision` flag after `ord ll`: {ll_flags}"
    );
    for (shell, words, index) in [
        ("bash", &["ord", "ll", "-r", "fe"][..], Some(3)),
        ("zsh", &["ord", "ll", "-r", "fe"], Some(3)),
        ("fish", &["ord", "ll", "-r", "fe"], None),
        ("powershell", &["ord", "ll", "-r", "fe"], None),
    ] {
        let out = complete_in_process_shell(&repo_dir, shell, words, index);
        assert!(
            out.contains("feature/alias-branch"),
            "expected branch revision completion for {shell} on {words:?}, got: {out}"
        );
    }

    // Zsh trailing-empty-word rule (`args.len() == index`) works with multi-token alias.
    let zsh_trailing = complete_in_process_shell(&repo_dir, "zsh", &["ord", "bs"], Some(2));
    assert!(
        zsh_trailing.contains("feature/alias-branch"),
        "expected branch completion in zsh with args.len() == index, got: {zsh_trailing}"
    );

    // Chained alias (`bset` -> `b set` -> `branch set`) completes branch names.
    for (shell, index) in [
        ("bash", Some(2)),
        ("zsh", Some(2)),
        ("fish", None),
        ("powershell", None),
    ] {
        let out = complete_in_process_shell(&repo_dir, shell, &["ord", "bset", "fe"], index);
        assert!(
            out.contains("feature/alias-branch"),
            "expected chained alias completion for {shell}, got: {out}"
        );
    }

    // `-C` and `-R` prefixed aliases load local aliases and complete target values from outside.
    let repo_str = repo_dir.to_str().unwrap();
    for (flag, shell, index) in [
        ("-C", "fish", None),
        ("-C", "bash", Some(4)),
        ("-R", "fish", None),
        ("-R", "zsh", Some(4)),
    ] {
        let out = complete_in_process_shell(
            &outside_dir,
            shell,
            &["ord", flag, repo_str, "bs", "fe"],
            index,
        );
        assert!(
            out.contains("feature/alias-branch"),
            "expected `{flag}` prefixed alias completion for {shell}, got: {out}"
        );
    }
}

#[test]
fn cyclic_and_malformed_command_aliases_degrade_silently() {
    let dir = TempDir::new("complete-bad-aliases");
    let keys_dir = dir.path().join("keys");
    let home_dir = dir.path().join("home");
    let config_dir = dir.path().join("config");
    let repo_dir = dir.path().join("repo");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&config_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let mut env = EnvGuard::new();
    env.set("PQVCS_KEY_DIR", &keys_dir);
    env.set("HOME", &home_dir);
    env.set("ORD_CONFIG_HOME", &config_dir);

    run_ok(&repo_dir, &["init", "--no-git"]);
    let prefs_path = repo_dir.join(".ord").join("preferences");
    fs::write(
        &prefs_path,
        "alias.cyc1 = cyc2\nalias.cyc2 = cyc1\nalias.badquote = log 'unterminated\nalias.good = status\n",
    )
    .unwrap();

    let _ = complete_in_process_shell(&repo_dir, "fish", &["ord", "cyc1", ""], None);
    let _ = complete_in_process_shell(&repo_dir, "bash", &["ord", "badquote", ""], Some(2));
    let _ = complete_in_process_shell(&repo_dir, "zsh", &["ord", "cyc1"], Some(2));

    let good_out = complete_in_process_shell(&repo_dir, "fish", &["ord", "good", "--"], None);
    assert!(
        good_out.contains("--short") || good_out.contains("--json"),
        "expected valid alias `good` to still complete status flags: {good_out}"
    );
    let root_out = complete_in_process_shell(&repo_dir, "fish", &["ord", "st"], None);
    assert!(root_out.contains("status"));
}

#[test]
fn revision_completer_emits_all_builtin_revset_functions_and_layered_revset_aliases() {
    assert_eq!(REVSET_FUNCTION_COMPLETIONS.len(), REVSET_FUNCTIONS.len());
    let completion_names: Vec<&str> = REVSET_FUNCTION_COMPLETIONS
        .iter()
        .map(|(cand, help)| {
            assert!(
                !help.is_empty(),
                "empty help for revset completion `{cand}`"
            );
            assert!(
                cand.ends_with("()") || cand.ends_with('('),
                "revset function `{cand}` must use `name()` or `name(` syntax"
            );
            cand.trim_end_matches("()").trim_end_matches('(')
        })
        .collect();
    assert_eq!(completion_names.as_slice(), REVSET_FUNCTIONS);

    let dir = TempDir::new("complete-revsets");
    let keys_dir = dir.path().join("keys");
    let home_dir = dir.path().join("home");
    let config_dir = dir.path().join("config");
    let outside_dir = dir.path().join("outside");
    let repo_dir = dir.path().join("repo");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&config_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let mut env = EnvGuard::new();
    env.set("PQVCS_KEY_DIR", &keys_dir);
    env.set("HOME", &home_dir);
    env.set("ORD_CONFIG_HOME", &config_dir);

    run_ok(&repo_dir, &["init", "--no-git"]);
    fs::write(repo_dir.join("hello.txt"), b"hello\n").unwrap();
    run_ok(&repo_dir, &["save", "-m", "revset completion commit"]);
    run_ok(
        &repo_dir,
        &[
            "config",
            "set",
            "--global",
            "revset-alias.my_work",
            "mutable() & mine()",
        ],
    );
    run_ok(
        &repo_dir,
        &[
            "config",
            "set",
            "--global",
            "revset-alias.shared_rev",
            "trunk()",
        ],
    );
    run_ok(
        &repo_dir,
        &[
            "config",
            "set",
            "--local",
            "revset-alias.shared_rev",
            "trunk()..@",
        ],
    );
    run_ok(
        &repo_dir,
        &[
            "config",
            "set",
            "--local",
            "revset-alias.local_only",
            "heads()",
        ],
    );

    let tr = complete_revisions_in_dir(&repo_dir, OsStr::new("tr"));
    assert!(
        tr.iter()
            .any(|c| c.get_value() == OsStr::new("trunk()") && c.get_help().is_some()),
        "expected `trunk()` for prefix `tr`, got {tr:?}"
    );

    let anc = complete_revisions_in_dir(&repo_dir, OsStr::new("anc"));
    assert!(
        anc.iter()
            .any(|c| c.get_value() == OsStr::new("ancestors(") && c.get_help().is_some()),
        "expected `ancestors(` for prefix `anc`, got {anc:?}"
    );

    let shared = complete_revisions_in_dir(&repo_dir, OsStr::new("shared_"));
    let shared_cand = shared
        .iter()
        .find(|c| c.get_value() == OsStr::new("shared_rev"))
        .expect("expected `shared_rev` revset alias");
    assert!(
        shared_cand
            .get_help()
            .is_some_and(|h| h.to_string().contains("trunk()..@")),
        "expected local override help for `shared_rev`, got {:?}",
        shared_cand.get_help()
    );
    let my_work = complete_revisions_in_dir(&repo_dir, OsStr::new("my_"));
    assert!(my_work.iter().any(|c| {
        c.get_value() == OsStr::new("my_work")
            && c.get_help()
                .is_some_and(|h| h.to_string().contains("mutable() & mine()"))
    }));

    // Under active `.ord/lock`: omits repo-view items & local-only aliases,
    // still returns global revset aliases and built-in revset functions.
    let lock_path = repo_dir.join(".ord").join("lock");
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    lock_file.lock().unwrap();
    let locked_all: Vec<String> = complete_revisions_in_dir(&repo_dir, OsStr::new(""))
        .into_iter()
        .map(|c| c.get_value().to_string_lossy().into_owned())
        .collect();
    assert!(!locked_all.contains(&"@".to_owned()));
    assert!(!locked_all.contains(&"local_only".to_owned()));
    assert!(locked_all.contains(&"my_work".to_owned()));
    assert!(locked_all.contains(&"trunk()".to_owned()));
    assert!(locked_all.contains(&"ancestors(".to_owned()));
    drop(lock_file);

    // Outside any repository: returns global revset aliases and built-in revset functions.
    let outside_all: Vec<String> = complete_revisions_in_dir(&outside_dir, OsStr::new(""))
        .into_iter()
        .map(|c| c.get_value().to_string_lossy().into_owned())
        .collect();
    assert!(!outside_all.contains(&"@".to_owned()));
    assert!(!outside_all.contains(&"local_only".to_owned()));
    assert!(outside_all.contains(&"my_work".to_owned()));
    assert!(outside_all.contains(&"trunk()".to_owned()));
    assert!(outside_all.contains(&"diff_contains(".to_owned()));
}

#[test]
fn revset_token_splitter_handles_delimiters_offsets_colon_branches_and_suppression() {
    let no_colon = |_: &str| false;

    assert_eq!(
        split_revset_token_for_test("ancestors(", no_colon),
        RevsetSplitForTest::Complete {
            prefix: "ancestors(",
            leaf: ""
        }
    );
    assert_eq!(
        split_revset_token_for_test("ancestors(ma", no_colon),
        RevsetSplitForTest::Complete {
            prefix: "ancestors(",
            leaf: "ma"
        }
    );
    assert_eq!(
        split_revset_token_for_test("main..fe", no_colon),
        RevsetSplitForTest::Complete {
            prefix: "main..",
            leaf: "fe"
        }
    );
    assert_eq!(
        split_revset_token_for_test("main::", no_colon),
        RevsetSplitForTest::Complete {
            prefix: "main::",
            leaf: ""
        }
    );
    assert_eq!(
        split_revset_token_for_test("mutable()&mi", no_colon),
        RevsetSplitForTest::Complete {
            prefix: "mutable()&",
            leaf: "mi"
        }
    );
    assert_eq!(
        split_revset_token_for_test("mutable() & mi", no_colon),
        RevsetSplitForTest::Complete {
            prefix: "mutable() & ",
            leaf: "mi"
        }
    );
    assert_eq!(
        split_revset_token_for_test("mutable()~ma", no_colon),
        RevsetSplitForTest::Complete {
            prefix: "mutable()~",
            leaf: "ma"
        }
    );
    assert_eq!(
        split_revset_token_for_test("(main|fe", no_colon),
        RevsetSplitForTest::Complete {
            prefix: "(main|",
            leaf: "fe"
        }
    );
    assert_eq!(
        split_revset_token_for_test("(fe", no_colon),
        RevsetSplitForTest::Complete {
            prefix: "(",
            leaf: "fe"
        }
    );

    // `~N` parent offsets stay intact, while set-difference `~` splits.
    assert_eq!(
        split_revset_token_for_test("main~1", no_colon),
        RevsetSplitForTest::Complete {
            prefix: "",
            leaf: "main~1"
        }
    );
    assert_eq!(
        split_revset_token_for_test("main~12..fe", no_colon),
        RevsetSplitForTest::Complete {
            prefix: "main~12..",
            leaf: "fe"
        }
    );
    assert_eq!(
        split_revset_token_for_test("main~1~ma", no_colon),
        RevsetSplitForTest::Complete {
            prefix: "main~1~",
            leaf: "ma"
        }
    );
    assert_eq!(
        split_revset_token_for_test("mutable()~1a2b", no_colon),
        RevsetSplitForTest::Complete {
            prefix: "mutable()~",
            leaf: "1a2b"
        }
    );

    // Exact `::`-containing branch names are preserved; chained `::` still splits.
    let has_ns_branch = |seg: &str| "ns::feat".starts_with(seg) || seg == "ns::feat~1";
    assert_eq!(
        split_revset_token_for_test("ns::f", has_ns_branch),
        RevsetSplitForTest::Complete {
            prefix: "",
            leaf: "ns::f"
        }
    );
    assert_eq!(
        split_revset_token_for_test("ancestors(ns::f", has_ns_branch),
        RevsetSplitForTest::Complete {
            prefix: "ancestors(",
            leaf: "ns::f"
        }
    );
    assert_eq!(
        split_revset_token_for_test("ns::feat::fe", has_ns_branch),
        RevsetSplitForTest::Complete {
            prefix: "ns::feat::",
            leaf: "fe"
        }
    );

    // Suppress inside unclosed string-arg functions and unclosed quotes.
    for suppressed in [
        "files(src",
        "description(foo",
        "author(alice",
        "diff_contains(fn",
        "after(7d",
        "before(2026-01-01",
        "bookmarks(ma",
        "agent(run",
        "ancestors(description(foo",
        "description(\"foo",
        "description('foo",
        "\"unclosed",
    ] {
        assert_eq!(
            split_revset_token_for_test(suppressed, no_colon),
            RevsetSplitForTest::Suppress,
            "expected Suppress for `{suppressed}`"
        );
    }

    // Closed string-argument functions followed by operators resume completion.
    assert_eq!(
        split_revset_token_for_test("description(\"a | b\") & ma", no_colon),
        RevsetSplitForTest::Complete {
            prefix: "description(\"a | b\") & ",
            leaf: "ma"
        }
    );
}

#[test]
fn compound_revset_completion_preserves_prefixes_across_shells_locks_and_outside_repo() {
    let dir = TempDir::new("complete-compound-revsets");
    let keys_dir = dir.path().join("keys");
    let home_dir = dir.path().join("home");
    let config_dir = dir.path().join("config");
    let outside_dir = dir.path().join("outside");
    let repo_dir = dir.path().join("repo");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&config_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let mut env = EnvGuard::new();
    env.set("PQVCS_KEY_DIR", &keys_dir);
    env.set("HOME", &home_dir);
    env.set("ORD_CONFIG_HOME", &config_dir);
    env.set("ORD_ALLOW_UNENCRYPTED_KEY", "1");

    run_ok(&repo_dir, &["init", "--no-git"]);
    fs::write(repo_dir.join("file.txt"), b"hello\n").unwrap();
    run_ok(&repo_dir, &["save", "-m", "compound revset commit"]);
    run_ok(&repo_dir, &["branch", "create", "feature/split"]);
    run_ok(
        &repo_dir,
        &[
            "config",
            "set",
            "--global",
            "revset-alias.mine_work",
            "mutable() & mine()",
        ],
    );

    let vals = |token: &str| -> Vec<String> {
        complete_revisions_in_dir(&repo_dir, OsStr::new(token))
            .into_iter()
            .map(|c| c.get_value().to_string_lossy().into_owned())
            .collect()
    };

    assert!(vals("ancestors(").contains(&"ancestors(main".to_owned()));
    assert!(vals("ancestors(ma").contains(&"ancestors(main".to_owned()));
    assert!(vals("main..fe").contains(&"main..feature/split".to_owned()));
    assert!(vals("main::").contains(&"main::feature/split".to_owned()));
    assert!(vals("mutable()&mi").contains(&"mutable()&mine()".to_owned()));
    assert!(vals("mutable() & mi").contains(&"mutable() & mine()".to_owned()));
    assert!(vals("mutable()~ma").contains(&"mutable()~main".to_owned()));
    assert!(vals("(fe").contains(&"(feature/split".to_owned()));

    // `main~1` is a parent offset, not a set-difference boundary.
    assert!(
        !vals("main~1").iter().any(|v| v.starts_with("main~")),
        "main~1 must not split at `~`"
    );

    // String-argument functions suppress revision candidates.
    assert!(vals("description(foo").is_empty());
    assert!(vals("files(src").is_empty());

    // End-to-end across all five supported shells with empty stderr and exit 0.
    for (shell, index) in [
        ("bash", Some(3)),
        ("zsh", Some(3)),
        ("fish", None),
        ("elvish", Some(3)),
        ("powershell", None),
    ] {
        let out =
            complete_in_process_shell(&repo_dir, shell, &["ord", "log", "-r", "main..fe"], index);
        assert!(
            out.contains("main..feature/split"),
            "expected `main..feature/split` for {shell}, got: {out}"
        );
        let quoted = complete_in_process_shell(
            &repo_dir,
            shell,
            &["ord", "log", "-r", "mutable() & mi"],
            index,
        );
        assert!(
            quoted.contains("mutable() & mine()"),
            "expected `mutable() & mine()` for {shell}, got: {quoted}"
        );
    }

    // Held `.ord/lock` and outside-repo still complete global aliases and built-in functions with prefix.
    let lock_path = repo_dir.join(".ord").join("lock");
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    lock_file.lock().unwrap();
    let locked_out = complete_in_process_shell(
        &repo_dir,
        "fish",
        &["ord", "log", "-r", "ancestors(mi"],
        None,
    );
    assert!(locked_out.contains("ancestors(mine()"));
    assert!(locked_out.contains("ancestors(mine_work"));
    drop(lock_file);

    let outside_out = complete_in_process_shell(
        &outside_dir,
        "fish",
        &["ord", "log", "-r", "mutable() & mi"],
        None,
    );
    assert!(outside_out.contains("mutable() & mine()"));
    assert!(outside_out.contains("mutable() & mine_work"));
}
