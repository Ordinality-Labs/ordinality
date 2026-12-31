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
