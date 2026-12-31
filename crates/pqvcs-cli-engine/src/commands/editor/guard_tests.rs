use std::ffi::OsString;
use std::fs;

use pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR;
use pqvcs_cli_runtime::term::Presentation;
use pqvcs_cli_runtime::RunContext;
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

use super::{
    resolve_interactive_editor_for_repo, resolve_scripted_or_interactive_editor_for_repo,
    TempEditorDir,
};
use crate::env::EnvGuard;
use crate::keys::AgentCredentials;
use crate::repo::Repo;

#[test]
fn resolve_interactive_editor_enforces_non_interactive_even_with_explicit_editor() {
    let tmp = TempEditorDir::create().unwrap();
    let repo_root = tmp.path().join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    let repo = Repo::init(&repo_root, HashAlgorithm::Sha384, Profile::Default).unwrap();

    let mut guard = EnvGuard::new();
    guard.set("ORD_CONFIG_HOME", tmp.path().as_os_str());
    guard.remove("VISUAL");
    guard.set("EDITOR", "ed -s");
    guard.remove(NON_INTERACTIVE_VAR);

    let ctx = RunContext::without_directory(Presentation::plain());
    let hint = "run 'ord rebase' without '-i'/'--interactive'";

    // Scripted non-TTY run with explicit $EDITOR succeeds when non-interactive is inactive.
    let spec = resolve_interactive_editor_for_repo(
        &repo,
        &ctx,
        false,
        "ord rebase -i/--interactive",
        hint,
    )
    .unwrap();
    assert_eq!(spec.command().program, OsString::from("ed"));

    // --json refuses even on a TTY with $EDITOR set.
    let err = resolve_interactive_editor_for_repo(
        &repo,
        &ctx.clone().with_json(true),
        true,
        "ord rebase -i/--interactive",
        hint,
    )
    .unwrap_err();
    assert_eq!(err.stable_kind(), "interactive_required");
    assert_eq!(err.diagnostic().hint.as_deref(), Some(hint));

    // Explicit --non-interactive refuses even on a TTY with $EDITOR set.
    let err = resolve_interactive_editor_for_repo(
        &repo,
        &ctx.clone().with_non_interactive(true),
        true,
        "ord rebase -i/--interactive",
        hint,
    )
    .unwrap_err();
    assert_eq!(err.stable_kind(), "interactive_required");
    assert_eq!(err.diagnostic().hint.as_deref(), Some(hint));

    // Active agent run refuses even on a TTY with $EDITOR set.
    let agent_ctx = ctx
        .clone()
        .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"));
    let err = resolve_interactive_editor_for_repo(
        &repo,
        &agent_ctx,
        true,
        "ord rebase -i/--interactive",
        hint,
    )
    .unwrap_err();
    assert_eq!(err.stable_kind(), "interactive_required");

    // ORD_NON_INTERACTIVE=1 refuses even on a TTY with $EDITOR set.
    guard.set(NON_INTERACTIVE_VAR, "1");
    let err =
        resolve_interactive_editor_for_repo(&repo, &ctx, true, "ord rebase -i/--interactive", hint)
            .unwrap_err();
    assert_eq!(err.stable_kind(), "interactive_required");
    guard.remove(NON_INTERACTIVE_VAR);

    // Non-TTY without explicit editor is refused with interactive_required.
    guard.remove("EDITOR");
    let err = resolve_interactive_editor_for_repo(
        &repo,
        &ctx,
        false,
        "ord rebase -i/--interactive",
        hint,
    )
    .unwrap_err();
    assert_eq!(err.stable_kind(), "interactive_required");

    // Scripted-or-interactive resolver allows --json only when an explicit editor
    // is configured and non-interactive mode is not enforced.
    let err = resolve_scripted_or_interactive_editor_for_repo(
        &repo,
        &ctx.clone().with_json(true),
        true,
        "ord rebase -i/--interactive",
        hint,
    )
    .unwrap_err();
    assert_eq!(err.stable_kind(), "interactive_required");

    guard.set("EDITOR", "ed -s");
    let spec = resolve_scripted_or_interactive_editor_for_repo(
        &repo,
        &ctx.clone().with_json(true),
        false,
        "ord rebase -i/--interactive",
        hint,
    )
    .unwrap();
    assert_eq!(spec.command().program, OsString::from("ed"));

    // Non-interactive guards still block --json even when $EDITOR is set.
    let err = resolve_scripted_or_interactive_editor_for_repo(
        &repo,
        &ctx.clone().with_json(true).with_non_interactive(true),
        true,
        "ord rebase -i/--interactive",
        hint,
    )
    .unwrap_err();
    assert_eq!(err.stable_kind(), "interactive_required");
}
