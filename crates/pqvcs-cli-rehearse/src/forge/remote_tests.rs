use super::remote::parse_remote_url;
use super::{ForgeKind, ForgeTarget};

#[test]
fn parses_gitea_forgejo_and_azure_devops_urls() {
    assert_eq!(
        parse_remote_url("https://gitea.com/acme/tools.git", None).unwrap(),
        ForgeTarget {
            kind: ForgeKind::Gitea,
            host: None,
            repo: "acme/tools".to_owned(),
        }
    );
    assert_eq!(
        parse_remote_url("git@gitea.corp.example:acme/tools.git", None).unwrap(),
        ForgeTarget {
            kind: ForgeKind::Gitea,
            host: Some("gitea.corp.example".to_owned()),
            repo: "acme/tools".to_owned(),
        }
    );
    assert_eq!(
        parse_remote_url("https://codeberg.org/alice/ordinality.git", None).unwrap(),
        ForgeTarget {
            kind: ForgeKind::Forgejo,
            host: None,
            repo: "alice/ordinality".to_owned(),
        }
    );
    assert_eq!(
        parse_remote_url("https://forgejo.internal.example/team/app.git", None).unwrap(),
        ForgeTarget {
            kind: ForgeKind::Forgejo,
            host: Some("forgejo.internal.example".to_owned()),
            repo: "team/app".to_owned(),
        }
    );
    assert_eq!(
        parse_remote_url("https://dev.azure.com/contoso/platform/_git/core", None).unwrap(),
        ForgeTarget {
            kind: ForgeKind::AzureDevOps,
            host: None,
            repo: "contoso/platform/core".to_owned(),
        }
    );
    assert_eq!(
        parse_remote_url("git@ssh.dev.azure.com:v3/contoso/platform/core", None).unwrap(),
        ForgeTarget {
            kind: ForgeKind::AzureDevOps,
            host: None,
            repo: "contoso/platform/core".to_owned(),
        }
    );
    assert_eq!(
        parse_remote_url("https://contoso.visualstudio.com/platform/_git/core", None).unwrap(),
        ForgeTarget {
            kind: ForgeKind::AzureDevOps,
            host: None,
            repo: "contoso/platform/core".to_owned(),
        }
    );
    assert_eq!(
        parse_remote_url("https://bitbucket.org/acme/widget.git", None).unwrap(),
        ForgeTarget {
            kind: ForgeKind::Bitbucket,
            host: None,
            repo: "acme/widget".to_owned(),
        }
    );
    assert_eq!(
        parse_remote_url("git@bitbucket.org:acme/widget.git", None).unwrap(),
        ForgeTarget {
            kind: ForgeKind::Bitbucket,
            host: None,
            repo: "acme/widget".to_owned(),
        }
    );
    assert_eq!(
        parse_remote_url("https://bitbucket.corp.example/scm/PROJ/service.git", None).unwrap(),
        ForgeTarget {
            kind: ForgeKind::BitbucketDataCenter,
            host: Some("bitbucket.corp.example".to_owned()),
            repo: "PROJ/service".to_owned(),
        }
    );
    assert_eq!(
        parse_remote_url(
            "https://bitbucket.corp.example/projects/PROJ/repos/service",
            None
        )
        .unwrap(),
        ForgeTarget {
            kind: ForgeKind::BitbucketDataCenter,
            host: Some("bitbucket.corp.example".to_owned()),
            repo: "PROJ/service".to_owned(),
        }
    );
    assert_eq!(
        parse_remote_url(
            "ssh://git@bitbucket.corp.example:7999/PROJ/service.git",
            None
        )
        .unwrap(),
        ForgeTarget {
            kind: ForgeKind::BitbucketDataCenter,
            host: Some("bitbucket.corp.example".to_owned()),
            repo: "PROJ/service".to_owned(),
        }
    );
    assert_eq!(
        parse_remote_url(
            "https://git.internal.example/scm/TEAM/app.git",
            Some(ForgeKind::BitbucketDataCenter)
        )
        .unwrap(),
        ForgeTarget {
            kind: ForgeKind::BitbucketDataCenter,
            host: Some("git.internal.example".to_owned()),
            repo: "TEAM/app".to_owned(),
        }
    );
    assert_eq!(
        <ForgeKind as clap::ValueEnum>::from_str("bitbucket", true).unwrap(),
        ForgeKind::Bitbucket
    );
    assert_eq!(
        <ForgeKind as clap::ValueEnum>::from_str("bitbucket-dc", true).unwrap(),
        ForgeKind::BitbucketDataCenter
    );
}

#[cfg(unix)]
#[test]
fn explicit_overrides_perform_zero_git_spawns() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::remote::{resolve_from_git, resolve_target_from_git, ForgeOverrides};
    use crate::git::binary::Git;

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ord-forge-remote-zero-git-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let sentinel = dir.join("git-was-spawned");
    let shim = dir.join("fake-git.sh");
    // Allow `git version` during Git::find, then fail and touch `sentinel`
    // if any other git subcommand is invoked.
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = \"version\" ] || [ \"$4\" = \"version\" ] || [ \"$5\" = \"version\" ]; then\n  echo 'git version 2.45.0'\n  exit 0\nfi\ntouch '{}'\nexit 99\n",
        sentinel.display()
    );
    fs::write(&shim, script).unwrap();
    let mut perms = fs::metadata(&shim).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&shim, perms).unwrap();

    let _override = pqvcs_cli_git::git::binary::override_executable(shim);
    let git = Git::find(&dir).expect("construct Git with shim");

    // 1. resolve_from_git with explicit --forge, --repo, and --remote -> zero git spawns.
    let full_overrides = ForgeOverrides {
        forge: Some(ForgeKind::GitHub),
        remote: Some("upstream".to_owned()),
        repo: Some("acme/app".to_owned()),
    };
    let (target, remote) = resolve_from_git(&git, &full_overrides).unwrap();
    assert_eq!(
        target,
        ForgeTarget {
            kind: ForgeKind::GitHub,
            host: None,
            repo: "acme/app".to_owned(),
        }
    );
    assert_eq!(remote.as_deref(), Some("upstream"));
    assert!(
        !sentinel.exists(),
        "resolve_from_git must not spawn git when --forge, --repo, and --remote are explicit"
    );

    // 2. resolve_target_from_git with explicit --forge and --repo (no --remote) -> zero git spawns.
    let target_only_overrides = ForgeOverrides {
        forge: Some(ForgeKind::GitLab),
        remote: None,
        repo: Some("acme/sub/app".to_owned()),
    };
    let target_only = resolve_target_from_git(&git, &target_only_overrides).unwrap();
    assert_eq!(
        target_only,
        ForgeTarget {
            kind: ForgeKind::GitLab,
            host: None,
            repo: "acme/sub/app".to_owned(),
        }
    );
    assert!(
        !sentinel.exists(),
        "resolve_target_from_git must not spawn git when --forge and --repo are explicit"
    );

    let _ = fs::remove_dir_all(&dir);
}
