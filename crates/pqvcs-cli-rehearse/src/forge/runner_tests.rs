//! Unit tests for the shared forge CLI command runner and in-process test hook.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::parallel::run_bounded_parallel;
use super::runner::test_hook::{try_intercept, ForgeCommandGuard, ForgeCommandOutput};
use super::runner::{run_forge_command, ForgeCommandSpec};

const TEST_SPEC: ForgeCommandSpec<'static> = ForgeCommandSpec {
    tool: "gh",
    env_var: "ORD_GH",
    default_exe: "gh",
    extra_env: &[("GH_PROMPT_DISABLED", "1")],
};

#[test]
fn interceptor_captures_tool_and_args_and_restores_on_drop() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_inner = Arc::clone(&calls);
    {
        let _guard = ForgeCommandGuard::install(move |tool, args| {
            calls_inner.fetch_add(1, Ordering::SeqCst);
            assert_eq!(tool, "gh");
            assert_eq!(args, &["pr".to_owned(), "list".to_owned()]);
            ForgeCommandOutput::ok(b"ok-stdout\n")
        });
        let out = run_forge_command(&TEST_SPEC, &["pr".to_owned(), "list".to_owned()]).unwrap();
        assert_eq!(out, "ok-stdout\n");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(try_intercept("gh", &[]).is_none());
}

#[test]
fn interceptor_formats_non_zero_exit_identically_to_subprocess() {
    let _guard = ForgeCommandGuard::install(|_tool, _args| {
        ForgeCommandOutput::err(2, b"  boom line 1\n  boom line 2\n")
    });
    let err = run_forge_command(&TEST_SPEC, &["pr".to_owned()]).unwrap_err();
    assert_eq!(
        err.to_string(),
        "gh failed (exit status 2): boom line 1 | boom line 2"
    );
}

#[test]
fn interceptor_propagates_into_bounded_parallel_workers() {
    let _guard = ForgeCommandGuard::install(|tool, args| {
        ForgeCommandOutput::ok(format!("{tool}:{}", args.join(",")))
    });
    let items = vec!["a", "b", "c", "d"];
    let results = run_bounded_parallel(&items, 4, |item| {
        run_forge_command(&TEST_SPEC, &[(*item).to_owned()])
    })
    .unwrap();
    assert_eq!(results, vec!["gh:a", "gh:b", "gh:c", "gh:d"]);
}
