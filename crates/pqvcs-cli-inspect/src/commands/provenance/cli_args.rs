//! Manual `clap` trait implementations for `provenance`.

use super::ProvenanceArgs;

/// Output format for `ord provenance`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProvenanceFormat {
    /// Human-readable plain text summary.
    #[default]
    Text,
    /// Markdown summary suitable for pull request descriptions.
    Markdown,
    /// Stable `ordinality.cli.v1` JSON envelope.
    Json,
    /// Self-contained offline HTML5 viewer report.
    Html,
}

impl clap::ValueEnum for ProvenanceFormat {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Text, Self::Markdown, Self::Json, Self::Html]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Text => {
                clap::builder::PossibleValue::new("text").help("Human-readable plain text summary")
            }
            Self::Markdown => clap::builder::PossibleValue::new("markdown")
                .help("Markdown summary suitable for pull request descriptions"),
            Self::Json => clap::builder::PossibleValue::new("json")
                .help("Stable `ordinality.cli.v1` JSON envelope"),
            Self::Html => clap::builder::PossibleValue::new("html")
                .help("Self-contained offline HTML5 viewer report"),
        })
    }
}

impl clap::Args for ProvenanceArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revset")
                .required(true)
                .value_name("REVSET")
                .help("Revision or revset expression to summarize (for example `main..@`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::value_enum::<ProvenanceFormat>("format")
                .long("format")
                .value_name("FORMAT")
                .conflicts_with("json")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| {
                            clap::ValueEnum::to_possible_value(&(ProvenanceFormat::Text))
                                .map(|v| v.get_name().to_owned())
                                .unwrap_or_default()
                        })
                        .as_str()
                })
                .help("Output format (`text`, `markdown`, `json`, or `html`)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("require_trusted").long("require-trusted").help("Fail with exit code 1 if any human signer or agent delegator in the revset is untrusted or revoked"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("fail_on_revoked").long("fail-on-revoked").help("Fail with exit code 1 if any human signer or agent delegator in the revset is revoked"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("local_trust_only").long("local-trust-only").help("Evaluate only the repository-local trust store without loading the user-global key store"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ProvenanceArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revset: pqvcs_cli_runtime::cli_args::take_req(matches, "revset")?,
            format: pqvcs_cli_runtime::cli_args::take_req(matches, "format")?,
            require_trusted: pqvcs_cli_runtime::cli_args::take_flag(matches, "require_trusted"),
            fail_on_revoked: pqvcs_cli_runtime::cli_args::take_flag(matches, "fail_on_revoked"),
            local_trust_only: pqvcs_cli_runtime::cli_args::take_flag(matches, "local_trust_only"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
