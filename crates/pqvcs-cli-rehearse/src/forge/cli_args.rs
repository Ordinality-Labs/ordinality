//! Manual `clap` trait implementations for `mod`.

use super::ForgeKind;

impl clap::ValueEnum for ForgeKind {
    fn value_variants<'a>() -> &'a [Self] {
        &[
            Self::GitHub,
            Self::GitLab,
            Self::Gitea,
            Self::Forgejo,
            Self::AzureDevOps,
            Self::Bitbucket,
            Self::BitbucketDataCenter,
        ]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::GitHub => {
                clap::builder::PossibleValue::new("github").help("GitHub or GitHub Enterprise")
            }
            Self::GitLab => {
                clap::builder::PossibleValue::new("gitlab").help("GitLab or self-hosted GitLab")
            }
            Self::Gitea => clap::builder::PossibleValue::new("gitea").help("Gitea"),
            Self::Forgejo => {
                clap::builder::PossibleValue::new("forgejo").help("Forgejo / Codeberg")
            }
            Self::AzureDevOps => clap::builder::PossibleValue::new("azure-devops")
                .alias("azdo")
                .help("Azure DevOps Repos"),
            Self::Bitbucket => clap::builder::PossibleValue::new("bitbucket")
                .help("Bitbucket Cloud (`bitbucket.org`)"),
            Self::BitbucketDataCenter => clap::builder::PossibleValue::new("bitbucket-dc")
                .alias("bitbucket-datacenter")
                .alias("bitbucket-server")
                .help("Bitbucket Data Center / Server"),
        })
    }
}
