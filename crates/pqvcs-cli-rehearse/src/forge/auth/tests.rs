use super::{resolve_auth, resolve_git_credential, DISABLE_GIT_CREDENTIAL_HELPER_ENV};
use crate::forge::runner::test_hook::{ForgeCommandGuard, ForgeCommandOutput};
use crate::forge::ForgeKind;

#[test]
fn resolve_git_credential_skips_probe_when_forge_test_hook_is_active() {
    let mut env = crate::env::EnvGuard::new();
    env.remove(DISABLE_GIT_CREDENTIAL_HELPER_ENV);
    env.remove("ORD_GITHUB_TOKEN");
    env.remove("GITHUB_TOKEN");
    env.remove("GH_TOKEN");
    // Point ORD_GIT at a path that would fail if executed; the hook guard
    // must short-circuit before spawning anything.
    env.set("ORD_GIT", "/nonexistent/git-should-not-run");

    let _hook = ForgeCommandGuard::install(|_, _| ForgeCommandOutput::ok("[]"));
    assert!(resolve_git_credential(ForgeKind::GitHub, "github.com").is_none());
    assert!(resolve_auth(ForgeKind::GitHub, "github.com").is_none());
}

#[test]
fn resolve_git_credential_skips_probe_when_disable_env_is_set() {
    let mut env = crate::env::EnvGuard::new();
    env.set(DISABLE_GIT_CREDENTIAL_HELPER_ENV, "1");
    assert!(resolve_git_credential(ForgeKind::GitHub, "github.com").is_none());
}
