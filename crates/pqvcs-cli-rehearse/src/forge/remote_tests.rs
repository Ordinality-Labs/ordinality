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
}
