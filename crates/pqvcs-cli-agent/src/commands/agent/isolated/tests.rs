use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::helpers::strip_windows_verbatim_prefix;
use pqvcs_cli_engine::commands::workspace::{create_workspace, CreateWorkspaceOptions};

use super::super::{check_args, AgentArgs};
use super::{resolve_colocated_git_dir, resolve_validated_worktree_common_dir};
use crate::error::CliError;
use crate::ops::test_support::{fixture, init, TestDir};
use crate::repo::{LockMode, Repo};

/// Creates a minimal valid linked Git worktree structure under `primary_root/.git`
/// pointing to `workspace_root/.git` and returns the canonical `primary_root/.git`.
fn setup_valid_linked_worktree(primary_root: &Path, workspace_root: &Path, name: &str) -> PathBuf {
    let common_git = primary_root.join(".git");
    let wt_git_dir = common_git.join("worktrees").join(name);
    fs::create_dir_all(&wt_git_dir).unwrap();
    fs::create_dir_all(workspace_root).unwrap();

    let canonical_common =
        strip_windows_verbatim_prefix(&fs::canonicalize(&common_git).unwrap()).into_owned();
    let canonical_wt =
        strip_windows_verbatim_prefix(&fs::canonicalize(&wt_git_dir).unwrap()).into_owned();

    let ws_dot_git = workspace_root.join(".git");
    fs::write(&ws_dot_git, format!("gitdir: {}\n", canonical_wt.display())).unwrap();
    let canonical_ws_dot_git =
        strip_windows_verbatim_prefix(&fs::canonicalize(&ws_dot_git).unwrap()).into_owned();

    fs::write(wt_git_dir.join("commondir"), "../..\n").unwrap();
    fs::write(
        wt_git_dir.join("gitdir"),
        format!("{}\n", canonical_ws_dot_git.display()),
    )
    .unwrap();
    canonical_common
}

#[test]
fn check_args_validates_isolated_workspace_and_base_flags() {
    let valid_isolated = AgentArgs {
        isolated: true,
        workspace: Some("agent-exp".to_owned()),
        base: Some("@-".to_owned()),
        ..AgentArgs::for_command(vec![OsString::from("true")])
    };
    assert!(check_args(&valid_isolated).is_ok());

    let workspace_without_isolated = AgentArgs {
        isolated: false,
        workspace: Some("agent-exp".to_owned()),
        ..AgentArgs::for_command(vec![OsString::from("true")])
    };
    assert!(matches!(
        check_args(&workspace_without_isolated),
        Err(CliError::BadAgentArgs(_))
    ));

    let base_without_isolated = AgentArgs {
        isolated: false,
        base: Some("@-".to_owned()),
        ..AgentArgs::for_command(vec![OsString::from("true")])
    };
    assert!(matches!(
        check_args(&base_without_isolated),
        Err(CliError::BadAgentArgs(_))
    ));

    let reserved_default = AgentArgs {
        isolated: true,
        workspace: Some("default".to_owned()),
        ..AgentArgs::for_command(vec![OsString::from("true")])
    };
    assert!(matches!(
        check_args(&reserved_default),
        Err(CliError::BadAgentArgs(_))
    ));

    let bad_workspace_name = AgentArgs {
        isolated: true,
        workspace: Some("../escape".to_owned()),
        ..AgentArgs::for_command(vec![OsString::from("true")])
    };
    assert!(check_args(&bad_workspace_name).is_err());
}

#[test]
fn resolve_validated_worktree_rejects_arbitrary_gitdir() {
    let tmp = TestDir::new();
    let primary = tmp.0.join("primary");
    let workspace = tmp.0.join("workspace");
    let outside = tmp.0.join("outside");
    fs::create_dir_all(primary.join(".git")).unwrap();
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&outside).unwrap();

    fs::write(
        workspace.join(".git"),
        format!("gitdir: {}\n", outside.display()),
    )
    .unwrap();

    assert_eq!(
        resolve_validated_worktree_common_dir(&workspace, &primary),
        None
    );
}

#[test]
fn resolve_validated_worktree_rejects_nonexistent_worktrees_path() {
    let tmp = TestDir::new();
    let primary = tmp.0.join("primary");
    let workspace = tmp.0.join("workspace");
    let outside = tmp.0.join("outside");
    fs::create_dir_all(primary.join(".git")).unwrap();
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&outside).unwrap();

    fs::write(
        workspace.join(".git"),
        format!("gitdir: {}/worktrees/nonexistent\n", outside.display()),
    )
    .unwrap();

    assert_eq!(
        resolve_validated_worktree_common_dir(&workspace, &primary),
        None
    );
}

#[cfg(unix)]
#[test]
fn resolve_validated_worktree_rejects_symlinked_dot_git() {
    use std::os::unix::fs::symlink;

    let tmp = TestDir::new();
    let primary = tmp.0.join("primary");
    let real_workspace = tmp.0.join("real-workspace");
    let symlink_workspace = tmp.0.join("symlink-workspace");
    setup_valid_linked_worktree(&primary, &real_workspace, "wt1");
    fs::create_dir_all(&symlink_workspace).unwrap();

    symlink(real_workspace.join(".git"), symlink_workspace.join(".git")).unwrap();

    assert_eq!(
        resolve_validated_worktree_common_dir(&symlink_workspace, &primary),
        None
    );
}

#[test]
fn resolve_validated_worktree_rejects_submodule_and_foreign_repo() {
    let tmp = TestDir::new();
    let primary = tmp.0.join("primary");
    let foreign = tmp.0.join("foreign");
    let sub_ws = tmp.0.join("submodule-ws");
    let foreign_ws = tmp.0.join("foreign-ws");

    // Submodule layout under primary/.git/modules/sub (no commondir / not under worktrees).
    let sub_gitdir = primary.join(".git").join("modules").join("sub");
    fs::create_dir_all(&sub_gitdir).unwrap();
    fs::create_dir_all(&sub_ws).unwrap();
    fs::write(
        sub_ws.join(".git"),
        format!("gitdir: {}\n", sub_gitdir.display()),
    )
    .unwrap();
    assert_eq!(
        resolve_validated_worktree_common_dir(&sub_ws, &primary),
        None
    );

    // Legitimate linked worktree pointing to a *different* Git repository than primary.
    setup_valid_linked_worktree(&foreign, &foreign_ws, "wt-foreign");
    assert_eq!(
        resolve_validated_worktree_common_dir(&foreign_ws, &primary),
        None
    );
}

#[test]
fn resolve_validated_worktree_accepts_legitimate_primary_worktree() {
    let tmp = TestDir::new();
    let primary = tmp.0.join("primary");
    let workspace = tmp.0.join("workspace");
    let expected = setup_valid_linked_worktree(&primary, &workspace, "agent-12345678");

    assert_eq!(
        resolve_validated_worktree_common_dir(&workspace, &primary),
        Some(expected)
    );
}

#[test]
fn resolve_colocated_git_dir_rejects_primary_and_non_colocated_workspaces() {
    pqvcs_cli_git::register_bridge_provider();
    let mut f = fixture();
    init(&mut f);
    let outside = TestDir::new();

    // Primary non-colocated workspace with crafted .git pointing outside -> None.
    fs::write(
        f.repo.root().join(".git"),
        format!("gitdir: {}\n", outside.0.display()),
    )
    .unwrap();
    assert_eq!(resolve_colocated_git_dir(&f.repo, false), None);

    // Secondary workspace in a non-colocated repo, even with a valid-looking
    // primary/.git + linked worktree, must return None because the repo is not colocated.
    let ws_root = f.repo.dir().join("agent-workspaces").join("agent-noncoloc");
    let created = create_workspace(
        &f.repo,
        &mut f.idx,
        &f.device,
        &CreateWorkspaceOptions {
            name: "agent-noncoloc",
            root: &ws_root,
            revision: None,
        },
    )
    .unwrap();
    fs::remove_file(f.repo.root().join(".git")).unwrap();
    setup_valid_linked_worktree(f.repo.root(), &created.root, "agent-noncoloc");

    let ws_repo = Repo::open(&created.root, LockMode::Read).unwrap();
    assert_eq!(resolve_colocated_git_dir(&ws_repo, true), None);
    assert_eq!(resolve_colocated_git_dir(&ws_repo, false), None);
}

#[test]
fn resolve_colocated_git_dir_accepts_legitimate_colocated_isolated_worktree() {
    pqvcs_cli_git::register_bridge_provider();
    let mut f = fixture();
    init(&mut f);
    // Mark the repository as colocated by creating `.ord/git/config` and a real `.git` dir.
    let git_meta_dir = f.repo.dir().join("git");
    fs::create_dir_all(&git_meta_dir).unwrap();
    fs::write(git_meta_dir.join("config"), b"object_format = sha1\n").unwrap();

    let ws_root = f.repo.dir().join("agent-workspaces").join("agent-coloc");
    let expected = setup_valid_linked_worktree(f.repo.root(), &ws_root, "agent-coloc");
    Repo::init_secondary_workspace(
        &ws_root,
        "agent-coloc",
        f.repo.dir(),
        f.idx.current_view().unwrap(),
    )
    .unwrap();

    let ws_repo = Repo::open(&ws_root, LockMode::Read).unwrap();
    assert_eq!(
        resolve_colocated_git_dir(&ws_repo, true),
        Some(expected.clone())
    );
    assert_eq!(resolve_colocated_git_dir(&ws_repo, false), Some(expected));

    // Replacing the isolated workspace's .git with a crafted pointer fails closed to None.
    let outside = TestDir::new();
    fs::write(
        ws_root.join(".git"),
        format!("gitdir: {}\n", outside.0.display()),
    )
    .unwrap();
    assert_eq!(resolve_colocated_git_dir(&ws_repo, true), None);
}
