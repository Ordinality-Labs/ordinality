//! Manual `clap` trait implementations for `rehearse`.

use super::{
    ForgeOverrideArgs, InventoryArgs, PackageArgs, PairsArgs, PairsFormat, PlanArgs, PlanFormat,
    PrArgs, RehearseCommand, DEFAULT_CAP_BYTES, DEFAULT_GROUP_SIZE, DEFAULT_LIMIT,
    DEFAULT_MAX_GROUPS,
};

impl clap::Subcommand for RehearseCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<InventoryArgs as clap::Args>::augment_args(
            clap::Command::new("inventory")
                .about("List integration candidates and their availability. Writes nothing"),
        ));
        cmd = cmd.subcommand(<PairsArgs as clap::Args>::augment_args(
            clap::Command::new("pairs").about(
                "Merge every candidate onto one base, then every pair, in memory. Writes nothing",
            ),
        ));
        cmd = cmd.subcommand(<PlanArgs as clap::Args>::augment_args(clap::Command::new("plan").about("Run the full read-only rehearsal pipeline (pairs, bounded groups, conflict graph, and verified repair waves) in one in-memory overlay")));
        cmd = cmd.subcommand(<PackageArgs as clap::Args>::augment_args(clap::Command::new("package").about("Emit a digest-bound, advice-only repair package for one conflicted candidate (`pqvcs/repair-package/v1` JSON or plain text)")));
        cmd = cmd.subcommand(<PrArgs as clap::Args>::augment_args(clap::Command::new("pr").about("Inspect one pull request or merge request's metadata and diff via `gh`, `glab`, `tea`, or `az` (read-only)").hide(true)));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(name, "inventory" | "pairs" | "plan" | "package" | "pr")
    }
}

impl clap::FromArgMatches for RehearseCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "inventory" => Ok(Self::Inventory(
                <InventoryArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "pairs" => Ok(Self::Pairs(
                <PairsArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "plan" => Ok(Self::Plan(
                <PlanArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "package" => Ok(Self::Package(
                <PackageArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "pr" => Ok(Self::Pr(
                <PrArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PrArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("number")
                .required(true)
                .value_name("NUMBER")
                .help("Pull request or merge request number"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("github").long("github").value_name("OWNER/REPO").help("GitHub repository (`OWNER/REPO`). Optional: inferred from the colocated Git remote when omitted"));
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_diff")
                .long("no-diff")
                .help("Show only pull request metadata without fetching the unified diff"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            number: pqvcs_cli_runtime::cli_args::take_req(matches, "number")?,
            github: pqvcs_cli_runtime::cli_args::take_opt(matches, "github")?,
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
            no_diff: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_diff"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for InventoryArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("candidates")
                .long("candidate")
                .value_name("REV")
                .help("Add a revision or Git commit to the listing. May be repeated"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("github").long("github").value_name("OWNER/REPO").help("Also list open pull requests of OWNER/REPO through `gh`. This is an opt-in read-only network call; it fetches nothing"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("forge").long("forge").help("Also list open pull/merge requests from the auto-detected Git remote forge (`gh`, `glab`, `tea`, or `az`, or native HTTPS for GitHub, GitLab, Gitea, Forgejo, Azure DevOps, Bitbucket Cloud, or Bitbucket Data Center; read-only, fetches nothing)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("remote")
                .long("remote")
                .value_name("REMOTE")
                .requires("forge")
                .help("Override the Git remote used with `--forge`"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("repo")
                .long("repo")
                .value_name("REPO")
                .requires("forge")
                .help("Override the forge repository used with `--forge`"),
        );
        cmd = cmd.arg(
            clap::Arg::new("limit")
                .value_parser(clap::builder::TypedValueParser::map(
                    clap::builder::RangedU64ValueParser::<u16>::new().range(1..=1024),
                    usize::from,
                ))
                .long("limit")
                .value_name("N")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT.get_or_init(|| (DEFAULT_LIMIT).to_string()).as_str()
                })
                .help("List at most this many candidates (default 256, maximum 1024)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for InventoryArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            candidates: pqvcs_cli_runtime::cli_args::take_vec(matches, "candidates")?,
            github: pqvcs_cli_runtime::cli_args::take_opt(matches, "github")?,
            forge: pqvcs_cli_runtime::cli_args::take_flag(matches, "forge"),
            remote: pqvcs_cli_runtime::cli_args::take_opt(matches, "remote")?,
            repo: pqvcs_cli_runtime::cli_args::take_opt(matches, "repo")?,
            limit: pqvcs_cli_runtime::cli_args::take_req(matches, "limit")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::ValueEnum for PairsFormat {
    fn value_variants<'a>() -> &'a [Self] {
        &[
            Self::Text,
            Self::Matrix,
            Self::Dot,
            Self::Mermaid,
            Self::Html,
        ]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Text => clap::builder::PossibleValue::new("text")
                .help("Human-readable summary and non-disjoint pair details"),
            Self::Matrix => clap::builder::PossibleValue::new("matrix")
                .help("Symmetric terminal conflict matrix with legend, index key, and details"),
            Self::Dot => clap::builder::PossibleValue::new("dot").help("Graphviz DOT graph export"),
            Self::Mermaid => {
                clap::builder::PossibleValue::new("mermaid").help("Mermaid flowchart export")
            }
            Self::Html => clap::builder::PossibleValue::new("html")
                .help("Interactive self-contained offline HTML viewer"),
        })
    }
}

impl clap::ValueEnum for PlanFormat {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Text, Self::Html]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Text => clap::builder::PossibleValue::new("text")
                .help("Human-readable summary, group simulations, and verified waves"),
            Self::Html => clap::builder::PossibleValue::new("html")
                .help("Interactive self-contained offline HTML viewer"),
        })
    }
}

impl clap::Args for PairsArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("candidates")
                .long("candidate")
                .value_name("REV")
                .help("Add a revision or Git commit to the candidates. May be repeated"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("github").long("github").value_name("OWNER/REPO").help("Also rehearse open pull requests of OWNER/REPO listed through `gh`. Fetches nothing: a head that is not local is reported unavailable"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("forge").long("forge").help("Also rehearse open pull/merge requests from the auto-detected Git remote forge (read-only)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("remote")
                .long("remote")
                .value_name("REMOTE")
                .requires("forge")
                .help("Override the Git remote used with `--forge`"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("repo")
                .long("repo")
                .value_name("REPO")
                .requires("forge")
                .help("Override the forge repository used with `--forge`"),
        );
        cmd = cmd.arg(
            clap::Arg::new("limit")
                .value_parser(clap::builder::TypedValueParser::map(
                    clap::builder::RangedU64ValueParser::<u16>::new().range(1..=1024),
                    usize::from,
                ))
                .long("limit")
                .value_name("N")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT.get_or_init(|| (DEFAULT_LIMIT).to_string()).as_str()
                })
                .help("Rehearse at most this many candidates (default 256, maximum 1024)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("base").long("base").value_name("REV").help("The base every candidate is integrated onto: an ord revision or a Git commit. Default: the one base all available candidates declare"));
        cmd = cmd.arg(
            clap::Arg::new("overlay_cap_mib")
                .value_parser(clap::builder::TypedValueParser::map(
                    clap::builder::RangedU64ValueParser::<u32>::new().range(1..=65536),
                    u64::from,
                ))
                .long("overlay-cap-mib")
                .value_name("MIB")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| (DEFAULT_CAP_BYTES >> 20).to_string())
                        .as_str()
                })
                .help("Stop with an incomplete result after this many MiB of new objects"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::value_enum::<PairsFormat>("format")
                .long("format")
                .value_name("FORMAT")
                .conflicts_with("json")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| {
                            clap::ValueEnum::to_possible_value(&(PairsFormat::Text))
                                .map(|v| v.get_name().to_owned())
                                .unwrap_or_default()
                        })
                        .as_str()
                })
                .help("Output format (`text`, `matrix`, `dot`, `mermaid`, or `html`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("out")
                .long("out")
                .value_name("PATH")
                .help("Atomically write the `ordinality.cli.v1` JSON envelope to PATH while still emitting stdout (requires `--json`)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PairsArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            candidates: pqvcs_cli_runtime::cli_args::take_vec(matches, "candidates")?,
            github: pqvcs_cli_runtime::cli_args::take_opt(matches, "github")?,
            forge: pqvcs_cli_runtime::cli_args::take_flag(matches, "forge"),
            remote: pqvcs_cli_runtime::cli_args::take_opt(matches, "remote")?,
            repo: pqvcs_cli_runtime::cli_args::take_opt(matches, "repo")?,
            limit: pqvcs_cli_runtime::cli_args::take_req(matches, "limit")?,
            base: pqvcs_cli_runtime::cli_args::take_opt(matches, "base")?,
            overlay_cap_mib: pqvcs_cli_runtime::cli_args::take_req(matches, "overlay_cap_mib")?,
            format: pqvcs_cli_runtime::cli_args::take_req(matches, "format")?,
            out: pqvcs_cli_runtime::cli_args::take_opt(matches, "out")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PlanArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("candidates")
                .long("candidate")
                .value_name("REV")
                .help("Add a revision or Git commit to the candidates. May be repeated"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("github").long("github").value_name("OWNER/REPO").help("Also rehearse open pull requests of OWNER/REPO listed through `gh`. Fetches nothing: a head that is not local is reported unavailable"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("forge").long("forge").help("Also rehearse open pull/merge requests from the auto-detected Git remote forge (read-only)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("remote")
                .long("remote")
                .value_name("REMOTE")
                .requires("forge")
                .help("Override the Git remote used with `--forge`"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("repo")
                .long("repo")
                .value_name("REPO")
                .requires("forge")
                .help("Override the forge repository used with `--forge`"),
        );
        cmd = cmd.arg(
            clap::Arg::new("limit")
                .value_parser(clap::builder::TypedValueParser::map(
                    clap::builder::RangedU64ValueParser::<u16>::new().range(1..=1024),
                    usize::from,
                ))
                .long("limit")
                .value_name("N")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT.get_or_init(|| (DEFAULT_LIMIT).to_string()).as_str()
                })
                .help("Rehearse at most this many candidates (default 256, maximum 1024)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("base").long("base").value_name("REV").help("The base every candidate is integrated onto: an ord revision or a Git commit. Default: the one base all available candidates declare"));
        cmd = cmd.arg(
            clap::Arg::new("overlay_cap_mib")
                .value_parser(clap::builder::TypedValueParser::map(
                    clap::builder::RangedU64ValueParser::<u32>::new().range(1..=65536),
                    u64::from,
                ))
                .long("overlay-cap-mib")
                .value_name("MIB")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| (DEFAULT_CAP_BYTES >> 20).to_string())
                        .as_str()
                })
                .help("Stop with an incomplete result after this many MiB of new objects"),
        );
        cmd = cmd.arg(
            clap::Arg::new("group_size")
                .value_parser(clap::builder::TypedValueParser::map(
                    clap::builder::RangedU64ValueParser::<u8>::new().range(3..=8),
                    usize::from,
                ))
                .long("group-size")
                .value_name("N")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| (DEFAULT_GROUP_SIZE).to_string())
                        .as_str()
                })
                .help("Maximum group size for aggregate order simulation (default 3, maximum 8)"),
        );
        cmd = cmd.arg(clap::Arg::new("orders").value_parser(clap::builder::TypedValueParser::map(clap::builder::RangedU64ValueParser::<u8>::new().range(1..=64), usize::from)).long("orders").value_name("N").help("Number of deterministic merge orders per group (default: each candidate last once)"));
        cmd = cmd.arg(clap::Arg::new("max_groups").value_parser(clap::builder::TypedValueParser::map(clap::builder::RangedU64ValueParser::<u16>::new().range(1..=10000), usize::from)).long("max-groups").value_name("N").default_value({ static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new(); DEFAULT.get_or_init(|| (DEFAULT_MAX_GROUPS).to_string()).as_str() }).help("Stop with an incomplete result after simulating this many groups (default 512)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::value_enum::<PlanFormat>("format")
                .long("format")
                .value_name("FORMAT")
                .conflicts_with("json")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| {
                            clap::ValueEnum::to_possible_value(&(PlanFormat::Text))
                                .map(|v| v.get_name().to_owned())
                                .unwrap_or_default()
                        })
                        .as_str()
                })
                .help("Output format (`text` or `html`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("out")
                .long("out")
                .value_name("PATH")
                .help("Atomically write the `ordinality.cli.v1` JSON envelope to PATH while still emitting stdout (requires `--json`)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PlanArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            candidates: pqvcs_cli_runtime::cli_args::take_vec(matches, "candidates")?,
            github: pqvcs_cli_runtime::cli_args::take_opt(matches, "github")?,
            forge: pqvcs_cli_runtime::cli_args::take_flag(matches, "forge"),
            remote: pqvcs_cli_runtime::cli_args::take_opt(matches, "remote")?,
            repo: pqvcs_cli_runtime::cli_args::take_opt(matches, "repo")?,
            limit: pqvcs_cli_runtime::cli_args::take_req(matches, "limit")?,
            base: pqvcs_cli_runtime::cli_args::take_opt(matches, "base")?,
            overlay_cap_mib: pqvcs_cli_runtime::cli_args::take_req(matches, "overlay_cap_mib")?,
            group_size: pqvcs_cli_runtime::cli_args::take_req(matches, "group_size")?,
            orders: pqvcs_cli_runtime::cli_args::take_opt(matches, "orders")?,
            max_groups: pqvcs_cli_runtime::cli_args::take_req(matches, "max_groups")?,
            format: pqvcs_cli_runtime::cli_args::take_req(matches, "format")?,
            out: pqvcs_cli_runtime::cli_args::take_opt(matches, "out")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PackageArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("candidate").long("candidate").required(true).value_name("CANDIDATE").help("Conflicted candidate to emit a repair package for (`source:name`, `name`, short branch name, or pinned head)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::path("from_rehearsal").long("from-rehearsal").value_name("PATH").help("Reuse a previously saved `ord rehearse plan --json` or `pairs --json` file after re-verifying every pinned base, head, and tree digest locally"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("checks").long("check").value_name("CMD").help("Check command to include in the repair package (may be repeated; never inferred)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("output")
                .long("output")
                .value_name("PATH")
                .help("Write the package to PATH instead of standard output"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("resolution_bundle")
                .long("resolution-bundle")
                .value_name("PATH")
                .help("Write matching local resolution cache entries for the package's conflicted paths to a companion bundle at PATH and record its SHA-384 digest"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("base").long("base").value_name("REV").help("The base every candidate is integrated onto (used when `--from-rehearsal` is absent)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("github").long("github").value_name("OWNER/REPO").help("Also rehearse open pull requests of OWNER/REPO (used when `--from-rehearsal` is absent)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("forge").long("forge").help("Also rehearse open pull/merge requests from the auto-detected Git remote forge (read-only)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("remote")
                .long("remote")
                .value_name("REMOTE")
                .requires("forge")
                .help("Override the Git remote used with `--forge`"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("repo")
                .long("repo")
                .value_name("REPO")
                .requires("forge")
                .help("Override the forge repository used with `--forge`"),
        );
        cmd = cmd.arg(
            clap::Arg::new("limit")
                .value_parser(clap::builder::TypedValueParser::map(
                    clap::builder::RangedU64ValueParser::<u16>::new().range(1..=1024),
                    usize::from,
                ))
                .long("limit")
                .value_name("N")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT.get_or_init(|| (DEFAULT_LIMIT).to_string()).as_str()
                })
                .help("Rehearse at most this many candidates (default 256, maximum 1024)"),
        );
        cmd = cmd.arg(
            clap::Arg::new("overlay_cap_mib")
                .value_parser(clap::builder::TypedValueParser::map(
                    clap::builder::RangedU64ValueParser::<u32>::new().range(1..=65536),
                    u64::from,
                ))
                .long("overlay-cap-mib")
                .value_name("MIB")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| (DEFAULT_CAP_BYTES >> 20).to_string())
                        .as_str()
                })
                .help("Stop with an incomplete result after this many MiB of new objects"),
        );
        cmd = cmd.arg(
            clap::Arg::new("group_size")
                .value_parser(clap::builder::TypedValueParser::map(
                    clap::builder::RangedU64ValueParser::<u8>::new().range(3..=8),
                    usize::from,
                ))
                .long("group-size")
                .value_name("N")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| (DEFAULT_GROUP_SIZE).to_string())
                        .as_str()
                })
                .help("Maximum group size for aggregate order simulation (default 3, maximum 8)"),
        );
        cmd = cmd.arg(clap::Arg::new("orders").value_parser(clap::builder::TypedValueParser::map(clap::builder::RangedU64ValueParser::<u8>::new().range(1..=64), usize::from)).long("orders").value_name("N").help("Number of deterministic merge orders per group (default: each candidate last once)"));
        cmd = cmd.arg(clap::Arg::new("max_groups").value_parser(clap::builder::TypedValueParser::map(clap::builder::RangedU64ValueParser::<u16>::new().range(1..=10000), usize::from)).long("max-groups").value_name("N").default_value({ static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new(); DEFAULT.get_or_init(|| (DEFAULT_MAX_GROUPS).to_string()).as_str() }).help("Stop with an incomplete result after simulating this many groups (default 512)"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PackageArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            candidate: pqvcs_cli_runtime::cli_args::take_req(matches, "candidate")?,
            from_rehearsal: pqvcs_cli_runtime::cli_args::take_opt(matches, "from_rehearsal")?,
            checks: pqvcs_cli_runtime::cli_args::take_vec(matches, "checks")?,
            output: pqvcs_cli_runtime::cli_args::take_opt(matches, "output")?,
            resolution_bundle: pqvcs_cli_runtime::cli_args::take_opt(matches, "resolution_bundle")?,
            base: pqvcs_cli_runtime::cli_args::take_opt(matches, "base")?,
            github: pqvcs_cli_runtime::cli_args::take_opt(matches, "github")?,
            forge: pqvcs_cli_runtime::cli_args::take_flag(matches, "forge"),
            remote: pqvcs_cli_runtime::cli_args::take_opt(matches, "remote")?,
            repo: pqvcs_cli_runtime::cli_args::take_opt(matches, "repo")?,
            limit: pqvcs_cli_runtime::cli_args::take_req(matches, "limit")?,
            overlay_cap_mib: pqvcs_cli_runtime::cli_args::take_req(matches, "overlay_cap_mib")?,
            group_size: pqvcs_cli_runtime::cli_args::take_req(matches, "group_size")?,
            orders: pqvcs_cli_runtime::cli_args::take_opt(matches, "orders")?,
            max_groups: pqvcs_cli_runtime::cli_args::take_req(matches, "max_groups")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
