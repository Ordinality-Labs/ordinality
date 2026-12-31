//! Manual `clap` trait implementations for `evolog`.

use super::{EvologArgs, GraphStyleArg, LogFormat};

impl clap::Args for EvologArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .help("Revision whose evolution history to show (defaults to `@`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("count")
                .short('n')
                .value_name("COUNT")
                .help("Show at most this many predecessor revisions"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_graph")
                .long("no-graph")
                .help("Print flat revision lines without the DAG graph"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::value_enum::<GraphStyleArg>("graph_style")
                .long("graph-style")
                .value_name("GRAPH_STYLE")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| {
                            clap::ValueEnum::to_possible_value(&(GraphStyleArg::Auto))
                                .map(|v| v.get_name().to_owned())
                                .unwrap_or_default()
                        })
                        .as_str()
                })
                .help("Graph connector and glyph style (`auto`, `unicode`, or `ascii`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::value_enum::<LogFormat>("format")
                .long("format")
                .value_name("FORMAT")
                .conflicts_with("json")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| {
                            clap::ValueEnum::to_possible_value(&(LogFormat::Text))
                                .map(|v| v.get_name().to_owned())
                                .unwrap_or_default()
                        })
                        .as_str()
                })
                .help("Output format (`text`, `dot`, `mermaid`, or `html`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stat")
                .long("stat")
                .help("Show paths changed between each revision and its first predecessor"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("patch")
                .short('p')
                .long("patch")
                .help("Show unified diff patches between each revision and its first predecessor"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for EvologArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            count: pqvcs_cli_runtime::cli_args::take_opt(matches, "count")?,
            no_graph: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_graph"),
            graph_style: pqvcs_cli_runtime::cli_args::take_req(matches, "graph_style")?,
            format: pqvcs_cli_runtime::cli_args::take_req(matches, "format")?,
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "patch"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
