//! Manual `clap` trait implementations for `log`.

use super::{DiffWhitespaceArgs, GraphStyleArg, LogArgs, LogFormat, LOG_AFTER_HELP};

impl clap::Args for LogArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.after_help(LOG_AFTER_HELP);
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("count")
                .short('n')
                .value_name("COUNT")
                .help("Show at most this many entries"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("ops")
                .long("ops")
                .conflicts_with_all([
                    "ignore_all_space",
                    "ignore_space_change",
                    "ignore_blank_lines",
                ])
                .help("List Operations instead of Revisions"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .conflicts_with("ops")
                .help("Revision or revset expression to list (defaults to `@`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("all")
                .long("all")
                .conflicts_with("ops")
                .help(
                    "Show revisions reachable from `@`, local branches, tags, and remote branches",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_graph")
                .long("no-graph")
                .conflicts_with("ops")
                .help("Print flat revision lines without the DAG graph"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::value_enum::<GraphStyleArg>("graph_style")
                .long("graph-style")
                .value_name("GRAPH_STYLE")
                .conflicts_with_all(["ops", "json"])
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
                .conflicts_with("ops")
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
            pqvcs_cli_runtime::cli_args::string("grep")
                .long("grep")
                .value_name("TEXT")
                .conflicts_with("ops")
                .help("Show only revisions whose description contains TEXT"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("pickaxe").short('S').value_name("TEXT").conflicts_with("ops").help("Show only revisions that change the occurrence count of literal TEXT in a changed text file"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("diff_regex").short('G').value_name("REGEX").conflicts_with("ops").help("Show only revisions with an inserted or deleted line matching REGEX in a changed text file"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("author")
                .long("author")
                .value_name("TEXT")
                .help(
                    "Show only revisions or operations whose signer (or Git author) contains TEXT",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("template")
                .short('T')
                .long("template")
                .value_name("TEMPLATE")
                .conflicts_with_all(["ops", "json"])
                .help("Format each revision using TEMPLATE (overrides `log.template`)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("op_type").long("op-type").value_name("TYPE").requires("ops").help("With `--ops`, show only operations of this type (e.g. `rebase`, `save`, `run start`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("since").long("since").value_name("DATE").help("Show only entries at or after this UTC date/time or relative duration (e.g. `2026-12-01`, `7d`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("until")
                .long("until")
                .value_name("DATE")
                .help("Show only entries at or before this UTC date/time or relative duration"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stat")
                .long("stat")
                .conflicts_with("ops")
                .help("Show per-revision changed-file statistics"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("name_status")
                .long("name-status")
                .conflicts_with("ops")
                .help("Show per-revision changed paths with status codes (A/M/D/C)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("patch")
                .short('p')
                .long("patch")
                .conflicts_with("ops")
                .help("Show unified diff patches for each listed revision"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_patch")
                .short('s')
                .long("no-patch")
                .conflicts_with_all(["ops", "patch"])
                .help("Suppress diff patch output (useful with `-L`)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("line_ranges").short('L').value_name("RANGE:FILE").conflicts_with("ops").help("Trace the evolution of a line range (`START,END:FILE`, `START,+COUNT:FILE`) or function (`:FUNC:FILE`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("reverse")
                .long("reverse")
                .help("Reverse output order (oldest first)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("follow")
                .long("follow")
                .conflicts_with("ops")
                .help("Follow file history across renames (requires a single PATH)"),
        );
        cmd = cmd.arg(
            clap::Arg::new("find_renames")
                .value_parser(clap::builder::RangedU64ValueParser::<u8>::new().range(0..=100))
                .short('M')
                .long("find-renames")
                .value_name("PERCENT")
                .num_args(0..=1)
                .default_missing_value("50")
                .conflicts_with("ops")
                .help("Detect renamed files (optional similarity percentage 0..=100, default 50)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("show_signature").long("show-signature").conflicts_with("ops").help("Cryptographically verify each revision's creator operation signature and agent delegation chain"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("shortlog")
                .long("shortlog")
                .conflicts_with_all([
                    "ops",
                    "patch",
                    "stat",
                    "name_status",
                    "template",
                    "line_ranges",
                ])
                .help(
                    "Group matched revisions by contributor (human signer or delegated agent run)",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("summary")
                .long("summary")
                .requires("shortlog")
                .help("With `--shortlog`, show only revision counts per contributor"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("numbered")
                .long("numbered")
                .requires("shortlog")
                .help("With `--shortlog`, sort contributors by revision count descending"),
        );
        cmd = <DiffWhitespaceArgs as clap::Args>::augment_args(cmd);
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .num_args(0..)
                .value_name("PATH")
                .conflicts_with("ops")
                .help("Show only revisions where at least one of these paths changed"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for LogArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            count: pqvcs_cli_runtime::cli_args::take_opt(matches, "count")?,
            ops: pqvcs_cli_runtime::cli_args::take_flag(matches, "ops"),
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            all: pqvcs_cli_runtime::cli_args::take_flag(matches, "all"),
            no_graph: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_graph"),
            graph_style: pqvcs_cli_runtime::cli_args::take_req(matches, "graph_style")?,
            format: pqvcs_cli_runtime::cli_args::take_req(matches, "format")?,
            grep: pqvcs_cli_runtime::cli_args::take_opt(matches, "grep")?,
            pickaxe: pqvcs_cli_runtime::cli_args::take_opt(matches, "pickaxe")?,
            diff_regex: pqvcs_cli_runtime::cli_args::take_opt(matches, "diff_regex")?,
            author: pqvcs_cli_runtime::cli_args::take_opt(matches, "author")?,
            template: pqvcs_cli_runtime::cli_args::take_opt(matches, "template")?,
            op_type: pqvcs_cli_runtime::cli_args::take_opt(matches, "op_type")?,
            since: pqvcs_cli_runtime::cli_args::take_opt(matches, "since")?,
            until: pqvcs_cli_runtime::cli_args::take_opt(matches, "until")?,
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            name_status: pqvcs_cli_runtime::cli_args::take_flag(matches, "name_status"),
            patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "patch"),
            no_patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_patch"),
            line_ranges: pqvcs_cli_runtime::cli_args::take_vec(matches, "line_ranges")?,
            reverse: pqvcs_cli_runtime::cli_args::take_flag(matches, "reverse"),
            follow: pqvcs_cli_runtime::cli_args::take_flag(matches, "follow"),
            find_renames: pqvcs_cli_runtime::cli_args::take_opt(matches, "find_renames")?,
            show_signature: pqvcs_cli_runtime::cli_args::take_flag(matches, "show_signature"),
            shortlog: pqvcs_cli_runtime::cli_args::take_flag(matches, "shortlog"),
            summary: pqvcs_cli_runtime::cli_args::take_flag(matches, "summary"),
            numbered: pqvcs_cli_runtime::cli_args::take_flag(matches, "numbered"),
            whitespace: <DiffWhitespaceArgs as clap::FromArgMatches>::from_arg_matches_mut(
                matches,
            )?,
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

pub(super) fn validate_log_args(args: &LogArgs, json: bool) -> Result<(), crate::error::CliError> {
    if json && args.format != LogFormat::Text {
        return Err(crate::error::CliError::InvalidUsage(
            "--json cannot be combined with non-text --format".to_owned(),
        ));
    }
    if args.ops && args.whitespace.is_active() {
        return Err(crate::error::CliError::InvalidUsage(
            "whitespace-ignore flags cannot be combined with --ops".to_owned(),
        ));
    }
    super::line_range::validate_line_range_args(args)?;
    super::shortlog::validate_shortlog_args(args)?;
    if args.follow {
        if args.ops {
            return Err(crate::error::CliError::InvalidUsage(
                "--follow cannot be combined with --ops".to_owned(),
            ));
        }
        if args.paths.len() != 1 {
            return Err(crate::error::CliError::InvalidUsage(
                "--follow requires exactly one PATH".to_owned(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
impl Default for super::RevisionQuery<'_> {
    fn default() -> Self {
        Self {
            limit: usize::MAX,
            revision: None,
            revset_aliases: None,
            all: false,
            no_graph: false,
            format: LogFormat::Text,
            render_options: super::RenderOptions::ascii_plain(),
            grep: None,
            diff_filter: None,
            author: None,
            template: None,
            since_ms: None,
            until_ms: None,
            stat: false,
            name_status: false,
            patch: false,
            no_patch: false,
            patch_mode: super::PatchRenderMode::Raw,
            whitespace: super::WhitespaceOptions::default(),
            reverse: false,
            follow: false,
            find_renames: None,
            show_signature: false,
            shortlog: false,
            summary: false,
            numbered: false,
            json: false,
            paths: &[],
            line_ranges: &[],
        }
    }
}
