//! Integration tests for structured `EntityNotFound` diagnostics and typo
//! suggestions across `ord switch`, `ord branch`, `ord tag`, and `ord workspace`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use pqvcs_cli_test_support::git::colocated_with_untracked_bare_origin;
use pqvcs_cli_test_support::{ok_output as ok, stderr, OrdHarness};

fn assert_json_error_envelope(
    raw: &str,
    expected_kind: &str,
    expected_msg: &str,
    expected_hint_substr: Option<&str>,
) {
    assert!(raw.ends_with('\n'), "expected trailing newline: {raw:?}");
    assert_eq!(
        raw.matches('\n').count(),
        1,
        "expected single-line minified JSON envelope: {raw:?}"
    );
    assert!(
        raw.contains("\"schema\":\"ordinality.cli.v1\"") && raw.contains("\"ok\":false"),
        "{raw}"
    );
    assert!(
        raw.contains(&format!("\"kind\":\"{expected_kind}\"")),
        "{raw}"
    );
    assert!(
        raw.contains(&format!("\"message\":\"{expected_msg}\"")),
        "{raw}"
    );
    match expected_hint_substr {
        Some(sub) => assert!(raw.contains(sub), "expected hint containing {sub:?}: {raw}"),
        None => assert!(
            !raw.contains("did you mean"),
            "did not expect typo suggestion in: {raw}"
        ),
    }
}

#[test]
fn branch_and_switch_not_found_suggest_closest_branch_and_preserve_json_kind() {
    let ord = OrdHarness::shared("entity-not-found-branch");
    ok(ord.run_in_process(["init", "--no-git"]));
    std::fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "initial"]));

    // `ord switch mian` -> suggests `main` and preserves `--create (-c)` / `--detach` guidance.
    let sw = ord.run_in_process(["switch", "mian"]);
    assert_eq!(sw.status.code(), Some(1));
    let sw_err = stderr(&sw);
    assert!(sw_err.contains("branch 'mian' does not exist"), "{sw_err}");
    assert!(sw_err.contains("hint: did you mean 'main'?"), "{sw_err}");
    assert!(
        sw_err.contains("pass --create (-c) to create it or --detach to switch to a revision"),
        "{sw_err}"
    );

    let sw_json = ord.run_in_process(["--json", "switch", "mian"]);
    assert_eq!(sw_json.status.code(), Some(1));
    assert_json_error_envelope(
        &stderr(&sw_json),
        "switch_error",
        "branch 'mian' does not exist",
        Some("did you mean 'main'?"),
    );

    // `ord branch delete` and `ord branch rename` suggest `main` with `branch_error`.
    for args in [
        vec!["branch", "delete", "mian"],
        vec!["branch", "rename", "mian", "foo"],
    ] {
        let out = ord.run_in_process(&args);
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        let err = stderr(&out);
        assert!(
            err.contains("branch 'mian' does not exist"),
            "args={args:?}: {err}"
        );
        assert!(
            err.contains("hint: did you mean 'main'?"),
            "args={args:?}: {err}"
        );

        let mut json_args = vec!["--json"];
        json_args.extend(args.iter().copied());
        let json_out = ord.run_in_process(&json_args);
        assert_eq!(json_out.status.code(), Some(1), "args={json_args:?}");
        assert_json_error_envelope(
            &stderr(&json_out),
            "branch_error",
            "branch 'mian' does not exist",
            Some("did you mean 'main'?"),
        );
    }

    // `ord branch track` and `ord branch untrack` in a colocated repo also suggest `main`.
    let (colocated, _origin) = colocated_with_untracked_bare_origin("entity-not-found-track");
    for args in [
        vec!["branch", "track", "origin/main", "mian"],
        vec!["branch", "untrack", "mian"],
    ] {
        let out = colocated.run_in_process(&args);
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        let err = stderr(&out);
        assert!(
            err.contains("branch 'mian' does not exist"),
            "args={args:?}: {err}"
        );
        assert!(
            err.contains("hint: did you mean 'main'?"),
            "args={args:?}: {err}"
        );

        let mut json_args = vec!["--json"];
        json_args.extend(args.iter().copied());
        let json_out = colocated.run_in_process(&json_args);
        assert_eq!(json_out.status.code(), Some(1), "args={json_args:?}");
        assert_json_error_envelope(
            &stderr(&json_out),
            "branch_error",
            "branch 'mian' does not exist",
            Some("did you mean 'main'?"),
        );
    }

    // Unrelated branch name omits typo suggestion and keeps standard recovery hint.
    let miss = ord.run_in_process(["branch", "delete", "zzzzzzz"]);
    assert_eq!(miss.status.code(), Some(1));
    let miss_err = stderr(&miss);
    assert!(
        miss_err.contains("branch 'zzzzzzz' does not exist"),
        "{miss_err}"
    );
    assert!(!miss_err.contains("did you mean"), "{miss_err}");
    assert!(miss_err.contains("ord branch list"), "{miss_err}");

    let miss_json = ord.run_in_process(["--json", "branch", "delete", "zzzzzzz"]);
    assert_eq!(miss_json.status.code(), Some(1));
    assert_json_error_envelope(
        &stderr(&miss_json),
        "branch_error",
        "branch 'zzzzzzz' does not exist",
        None,
    );
}

#[test]
fn tag_not_found_suggests_closest_tag_across_delete_show_and_verify() {
    let ord = OrdHarness::shared("entity-not-found-tag");
    ok(ord.run_in_process(["init", "--no-git"]));
    std::fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "initial"]));
    ok(ord.run_in_process(["tag", "set", "v1.0.0"]));

    for args in [
        vec!["tag", "delete", "v1.0"],
        vec!["tag", "delete", "--dry-run", "v1.0"],
        vec!["tag", "show", "v1.0"],
        vec!["tag", "verify", "v1.0"],
    ] {
        let out = ord.run_in_process(&args);
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        let err = stderr(&out);
        assert!(
            err.contains("tag 'v1.0' does not exist"),
            "args={args:?}: {err}"
        );
        assert!(
            err.contains("hint: did you mean 'v1.0.0'?"),
            "args={args:?}: {err}"
        );

        let mut json_args = vec!["--json"];
        json_args.extend(args.iter().copied());
        let json_out = ord.run_in_process(&json_args);
        assert_eq!(json_out.status.code(), Some(1), "args={json_args:?}");
        assert_json_error_envelope(
            &stderr(&json_out),
            "tag_error",
            "tag 'v1.0' does not exist",
            Some("did you mean 'v1.0.0'?"),
        );
    }

    let miss = ord.run_in_process(["tag", "show", "zzzzzzz"]);
    assert_eq!(miss.status.code(), Some(1));
    let miss_err = stderr(&miss);
    assert!(!miss_err.contains("did you mean"), "{miss_err}");
    assert!(miss_err.contains("ord tag list"), "{miss_err}");
}

#[test]
fn workspace_not_found_suggests_closest_workspace_and_gates_default_candidate() {
    let ord = OrdHarness::shared("entity-not-found-workspace");
    ok(ord.run_in_process(["init", "--no-git"]));
    std::fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "initial"]));

    let ws_work = ord.work().parent().unwrap().join("ws-work");
    ok(ord.run_in_process([
        "workspace",
        "add",
        ws_work.to_str().unwrap(),
        "--name",
        "work",
    ]));

    // `forget`, `root`, and `rename` suggest `work` in both human and `--json` modes.
    for args in [
        vec!["workspace", "forget", "wkr"],
        vec!["workspace", "root", "wkr"],
        vec!["workspace", "rename", "wkr", "w2"],
    ] {
        let out = ord.run_in_process(&args);
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        let err = stderr(&out);
        assert!(
            err.contains("workspace 'wkr' does not exist"),
            "args={args:?}: {err}"
        );
        assert!(
            err.contains("hint: did you mean 'work'?"),
            "args={args:?}: {err}"
        );

        let mut json_args = vec!["--json"];
        json_args.extend(args.iter().copied());
        let json_out = ord.run_in_process(&json_args);
        assert_eq!(json_out.status.code(), Some(1), "args={json_args:?}");
        assert_json_error_envelope(
            &stderr(&json_out),
            "workspace_error",
            "workspace 'wkr' does not exist",
            Some("did you mean 'work'?"),
        );
    }

    // `workspace resolve` suggests `work` in human mode.
    let res_out = ord.run_in_process(["workspace", "resolve", "wkr"]);
    assert_eq!(res_out.status.code(), Some(1));
    let res_err = stderr(&res_out);
    assert!(
        res_err.contains("workspace 'wkr' does not exist"),
        "{res_err}"
    );
    assert!(res_err.contains("hint: did you mean 'work'?"), "{res_err}");

    // `root` and `resolve` include `"default"` as a suggestion candidate...
    for args in [
        vec!["workspace", "root", "defualt"],
        vec!["workspace", "resolve", "defualt"],
    ] {
        let out = ord.run_in_process(&args);
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        let err = stderr(&out);
        assert!(
            err.contains("hint: did you mean 'default'?"),
            "args={args:?}: {err}"
        );
    }

    // ...while `forget` and `rename` exclude `"default"` because default cannot be forgotten or renamed.
    for args in [
        vec!["workspace", "forget", "defualt"],
        vec!["workspace", "rename", "defualt", "w2"],
    ] {
        let out = ord.run_in_process(&args);
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        let err = stderr(&out);
        assert!(
            !err.contains("did you mean"),
            "default should not be suggested for {args:?}: {err}"
        );
        assert!(err.contains("ord workspace list"), "args={args:?}: {err}");
    }

    // Control bytes in raw user input are escaped via `crate::display::escape`.
    let hostile = ord.run_in_process(["workspace", "forget", "bad\x1b[31m\nws"]);
    assert_eq!(hostile.status.code(), Some(1));
    let hostile_err = stderr(&hostile);
    assert!(
        hostile_err.contains("workspace 'bad\\x1b[31m\\x0aws' does not exist"),
        "{hostile_err}"
    );
    assert!(!hostile_err.contains('\x1b'), "{hostile_err}");
}
