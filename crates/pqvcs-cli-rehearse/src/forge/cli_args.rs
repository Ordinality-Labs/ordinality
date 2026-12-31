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
        ]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::GitHub => clap::builder::PossibleValue::new("github")
                .help("GitHub or GitHub Enterprise (`gh`)"),
            Self::GitLab => clap::builder::PossibleValue::new("gitlab")
                .help("GitLab or self-hosted GitLab (`glab`)"),
            Self::Gitea => clap::builder::PossibleValue::new("gitea").help("Gitea (`tea`)"),
            Self::Forgejo => {
                clap::builder::PossibleValue::new("forgejo").help("Forgejo / Codeberg (`tea`)")
            }
            Self::AzureDevOps => clap::builder::PossibleValue::new("azure-devops")
                .alias("azdo")
                .help("Azure DevOps Repos (`az`)"),
        })
    }
}
