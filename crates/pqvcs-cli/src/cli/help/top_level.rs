//! Pre-rendered top-level help fast path for `ord`, `-h`, `--help`, `help`, and `help --all` (parity-tested with `build_cli_command()`).
use crate::cli::{color, parse_lock_timeout};
use crate::term::ColorChoice;
use std::ffi::{OsStr, OsString};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cli) enum TopLevelHelpStream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cli) enum TopLevelHelpKind {
    ShortStdout,
    ShortStderr,
    LongStdout,
    AllStdout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cli) struct TopLevelHelp {
    pub(in crate::cli) text: &'static str,
    pub(in crate::cli) stream: TopLevelHelpStream,
    pub(in crate::cli) exit_code: u8,
}

impl TopLevelHelp {
    pub(in crate::cli) fn write_and_exit_code(self) -> std::process::ExitCode {
        let _ = match self.stream {
            TopLevelHelpStream::Stdout => {
                std::io::Write::write_all(&mut std::io::stdout(), self.text.as_bytes())
            }
            TopLevelHelpStream::Stderr => {
                std::io::Write::write_all(&mut std::io::stderr(), self.text.as_bytes())
            }
        };
        std::process::ExitCode::from(self.exit_code)
    }
}

fn is_hyphen_prefixed(arg: &OsStr) -> bool {
    arg.as_encoded_bytes().first() == Some(&b'-')
}

fn is_ord_binary_name(arg: &OsStr) -> bool {
    let Some(name) = Path::new(arg).file_name().and_then(OsStr::to_str) else {
        return false;
    };
    if cfg!(windows) {
        name.eq_ignore_ascii_case("ord") || name.eq_ignore_ascii_case("ord.exe")
    } else {
        name == "ord" || name.eq_ignore_ascii_case("ord.exe")
    }
}

#[derive(Debug, Default)]
pub(super) struct GlobalFlagScanner {
    seen_change_dir: bool,
    seen_repository: bool,
    seen_color: bool,
    seen_no_pager: bool,
    seen_time: bool,
    seen_json: bool,
    seen_non_interactive: bool,
    seen_lock_timeout: bool,
    seen_quiet: bool,
    seen_verbose: bool,
    pub(super) color: Option<ColorChoice>,
    pub(super) no_pager: bool,
    pub(super) json: bool,
    pub(super) quiet: bool,
    pub(super) verbose: bool,
}

pub(super) enum GlobalFlagStep {
    Consumed(usize),
    NotAFlag,
    Invalid,
}

impl GlobalFlagScanner {
    /// Attempts to consume a single [`GlobalArgs`](crate::cli::GlobalArgs) flag
    /// starting at `args[idx]`, rejecting unknown, invalid, duplicate, or
    /// conflicting flags.
    pub(super) fn try_consume(&mut self, args: &[OsString], idx: usize) -> GlobalFlagStep {
        let Some(arg) = args.get(idx) else {
            return GlobalFlagStep::NotAFlag;
        };
        let Some(text) = arg.to_str() else {
            return GlobalFlagStep::Invalid;
        };
        if text == "-C" {
            if self.seen_repository {
                return GlobalFlagStep::Invalid;
            }
            let Some(next) = args.get(idx.saturating_add(1)) else {
                return GlobalFlagStep::Invalid;
            };
            if is_hyphen_prefixed(next) {
                return GlobalFlagStep::Invalid;
            }
            self.seen_change_dir = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(2));
        }
        if let Some(rest) = text.strip_prefix("-C") {
            if rest.is_empty() || rest.starts_with('-') || self.seen_repository {
                return GlobalFlagStep::Invalid;
            }
            self.seen_change_dir = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "-R" || text == "--repository" {
            if self.seen_change_dir || self.seen_repository {
                return GlobalFlagStep::Invalid;
            }
            let Some(next) = args.get(idx.saturating_add(1)) else {
                return GlobalFlagStep::Invalid;
            };
            if is_hyphen_prefixed(next) {
                return GlobalFlagStep::Invalid;
            }
            self.seen_repository = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(2));
        }
        if let Some(rest) = text
            .strip_prefix("--repository=")
            .or_else(|| text.strip_prefix("-R"))
        {
            if rest.is_empty()
                || rest.starts_with('-')
                || self.seen_change_dir
                || self.seen_repository
            {
                return GlobalFlagStep::Invalid;
            }
            self.seen_repository = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "--color" {
            if self.seen_color {
                return GlobalFlagStep::Invalid;
            }
            let Some(next) = args.get(idx.saturating_add(1)).and_then(|v| v.to_str()) else {
                return GlobalFlagStep::Invalid;
            };
            let Some(parsed) = ColorChoice::parse(next) else {
                return GlobalFlagStep::Invalid;
            };
            self.seen_color = true;
            self.color = Some(parsed);
            return GlobalFlagStep::Consumed(idx.saturating_add(2));
        }
        if let Some(rest) = text.strip_prefix("--color=") {
            if self.seen_color {
                return GlobalFlagStep::Invalid;
            }
            let Some(parsed) = ColorChoice::parse(rest) else {
                return GlobalFlagStep::Invalid;
            };
            self.seen_color = true;
            self.color = Some(parsed);
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "--no-pager" {
            if self.seen_no_pager {
                return GlobalFlagStep::Invalid;
            }
            self.seen_no_pager = true;
            self.no_pager = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "--time" {
            if self.seen_time {
                return GlobalFlagStep::Invalid;
            }
            let Some(next) = args.get(idx.saturating_add(1)).and_then(|v| v.to_str()) else {
                return GlobalFlagStep::Invalid;
            };
            if !matches!(next, "relative" | "utc") {
                return GlobalFlagStep::Invalid;
            }
            self.seen_time = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(2));
        }
        if let Some(rest) = text.strip_prefix("--time=") {
            if self.seen_time || !matches!(rest, "relative" | "utc") {
                return GlobalFlagStep::Invalid;
            }
            self.seen_time = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "--json" {
            if self.seen_json {
                return GlobalFlagStep::Invalid;
            }
            self.seen_json = true;
            self.json = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "--non-interactive" {
            if self.seen_non_interactive {
                return GlobalFlagStep::Invalid;
            }
            self.seen_non_interactive = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "--lock-timeout" {
            if self.seen_lock_timeout {
                return GlobalFlagStep::Invalid;
            }
            let Some(next) = args.get(idx.saturating_add(1)).and_then(|v| v.to_str()) else {
                return GlobalFlagStep::Invalid;
            };
            if next.starts_with('-') || parse_lock_timeout(next).is_err() {
                return GlobalFlagStep::Invalid;
            }
            self.seen_lock_timeout = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(2));
        }
        if let Some(rest) = text.strip_prefix("--lock-timeout=") {
            if self.seen_lock_timeout || parse_lock_timeout(rest).is_err() {
                return GlobalFlagStep::Invalid;
            }
            self.seen_lock_timeout = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "-q" || text == "--quiet" {
            if self.seen_quiet || self.seen_verbose {
                return GlobalFlagStep::Invalid;
            }
            self.seen_quiet = true;
            self.quiet = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text == "-v" || text == "--verbose" {
            if self.seen_verbose || self.seen_quiet {
                return GlobalFlagStep::Invalid;
            }
            self.seen_verbose = true;
            self.verbose = true;
            return GlobalFlagStep::Consumed(idx.saturating_add(1));
        }
        if text.starts_with('-') {
            return GlobalFlagStep::Invalid;
        }
        GlobalFlagStep::NotAFlag
    }

    /// Consumes zero or more consecutive valid global flags starting at `idx`,
    /// returning the next index or `None` if an invalid/conflicting flag was
    /// encountered.
    pub(super) fn consume_all(&mut self, args: &[OsString], mut idx: usize) -> Option<usize> {
        while idx < args.len() {
            match self.try_consume(args, idx) {
                GlobalFlagStep::Consumed(next) => idx = next,
                GlobalFlagStep::NotAFlag => return Some(idx),
                GlobalFlagStep::Invalid => return None,
            }
        }
        Some(idx)
    }
}

/// Classifies `raw_args` (including `argv[0]`) as a top-level help invocation
/// when `argv[0]` is `ord` (or `ord.exe`) and all leading flags are valid,
/// non-conflicting, non-duplicate [`GlobalArgs`](crate::cli::GlobalArgs) options.
///
/// Any unknown, invalid, duplicate, or conflicting flag returns `None` so
/// execution falls through to `clap` error reporting.
pub(in crate::cli) fn match_top_level_help_kind(raw_args: &[OsString]) -> Option<TopLevelHelpKind> {
    if !raw_args
        .first()
        .is_some_and(|arg| is_ord_binary_name(arg.as_os_str()))
    {
        return None;
    }
    if raw_args.len() <= 1 {
        return Some(TopLevelHelpKind::ShortStderr);
    }

    let mut scanner = GlobalFlagScanner::default();
    let mut idx = 1usize;
    while let Some(arg) = raw_args.get(idx) {
        let text = arg.to_str()?;
        if text == "-h" {
            return (idx.saturating_add(1) == raw_args.len())
                .then_some(TopLevelHelpKind::ShortStdout);
        }
        if text == "--help" {
            return (idx.saturating_add(1) == raw_args.len())
                .then_some(TopLevelHelpKind::LongStdout);
        }
        if text == "help" {
            if idx.saturating_add(1) == raw_args.len() {
                return Some(TopLevelHelpKind::LongStdout);
            }
            if idx.saturating_add(2) == raw_args.len()
                && raw_args.get(idx.saturating_add(1)).and_then(|a| a.to_str()) == Some("--all")
            {
                return Some(TopLevelHelpKind::AllStdout);
            }
            return None;
        }
        match scanner.try_consume(raw_args, idx) {
            GlobalFlagStep::Consumed(next) => idx = next,
            GlobalFlagStep::NotAFlag | GlobalFlagStep::Invalid => return None,
        }
    }

    None
}

/// Resolves a pre-rendered top-level help response for `raw_args` (including
/// `argv[0]`), honoring `--color`, `--json`, `NO_COLOR`, `TERM=dumb`,
/// `CLICOLOR_FORCE`, `CLICOLOR`, and terminal detection for the target stream.
pub(in crate::cli) fn resolve_top_level_help(
    raw_args: &[OsString],
    stdout_is_terminal: impl FnOnce() -> bool,
    stderr_is_terminal: impl FnOnce() -> bool,
) -> Option<TopLevelHelp> {
    let kind = match_top_level_help_kind(raw_args)?;
    let (stream, exit_code) = match kind {
        TopLevelHelpKind::ShortStdout
        | TopLevelHelpKind::LongStdout
        | TopLevelHelpKind::AllStdout => (TopLevelHelpStream::Stdout, 0),
        TopLevelHelpKind::ShortStderr => (TopLevelHelpStream::Stderr, 2),
    };
    let use_ansi = match color::resolve_clap_color_choice(raw_args) {
        clap::ColorChoice::Never => false,
        clap::ColorChoice::Always => true,
        clap::ColorChoice::Auto => {
            if pqvcs_cli_core::env::var_os("CLICOLOR_FORCE")
                .is_some_and(|v| !v.is_empty() && v != "0")
            {
                true
            } else if pqvcs_cli_core::env::var_os("CLICOLOR").is_some_and(|v| v == "0") {
                false
            } else {
                let is_tty = match stream {
                    TopLevelHelpStream::Stdout => stdout_is_terminal(),
                    TopLevelHelpStream::Stderr => stderr_is_terminal(),
                };
                #[cfg(windows)]
                if is_tty {
                    return None;
                }
                is_tty
            }
        }
    };
    let text = match (kind, use_ansi) {
        (TopLevelHelpKind::ShortStdout | TopLevelHelpKind::ShortStderr, false) => {
            TOP_LEVEL_SHORT_HELP_PLAIN
        }
        (TopLevelHelpKind::ShortStdout | TopLevelHelpKind::ShortStderr, true) => {
            TOP_LEVEL_SHORT_HELP_ANSI
        }
        (TopLevelHelpKind::LongStdout, false) => TOP_LEVEL_LONG_HELP_PLAIN,
        (TopLevelHelpKind::LongStdout, true) => TOP_LEVEL_LONG_HELP_ANSI,
        (TopLevelHelpKind::AllStdout, false) => TOP_LEVEL_ALL_HELP_PLAIN,
        (TopLevelHelpKind::AllStdout, true) => TOP_LEVEL_ALL_HELP_ANSI,
    };
    Some(TopLevelHelp {
        text,
        stream,
        exit_code,
    })
}

#[cfg(not(feature = "hosted-client"))]
macro_rules! short_after_help {
    () => {
        "\
Run `ord --help` for all 60 commands, or `ord help --all` for hidden commands and additional help topics.
Companion binaries: run `ord-tui` (interactive terminal UI) or `ord-mcp` (MCP stdio server)."
    };
}
#[cfg(feature = "hosted-client")]
macro_rules! short_after_help {
    () => {
        "\
Run `ord --help` for all 61 commands, or `ord help --all` for hidden commands and additional help topics.
Companion binaries: run `ord-tui` (interactive terminal UI) or `ord-mcp` (MCP stdio server)."
    };
}

#[cfg(not(feature = "hosted-client"))]
macro_rules! hosted_category_line {
    () => {
        ""
    };
}
#[cfg(feature = "hosted-client")]
macro_rules! hosted_category_line {
    () => {
        concat!("  hosted       ", hosted_about!(), "\n")
    };
}

#[cfg(not(feature = "hosted-client"))]
macro_rules! hidden_commands_section {
    () => {
        concat!(
            "\nHidden and compatibility commands:\n",
            "  hosted       ",
            hosted_about!(),
            "\n",
            "  sparse       Manage Git sparse-checkout patterns in a colocated repository\n",
        )
    };
}
#[cfg(feature = "hosted-client")]
macro_rules! hidden_commands_section {
    () => {
        "\nHidden and compatibility commands:\n  sparse       Manage Git sparse-checkout patterns in a colocated repository\n"
    };
}

macro_rules! core_commands_body {
    () => {
        "\
Core commands:
  init     Create a repository in the current or target directory
  clone    Clone a Git repository and initialize Ordinality colocation in one step
  fetch    Fetch from a Git remote and immediately sync remote-tracking refs into Ordinality
  pull     Fetch from a Git remote and integrate upstream commits into the active branch (`--ff-only` by default; pass `--rebase` or `--merge` when diverged)
  push     Export local changes, push to a Git remote, and sync updated remote-tracking refs
  status   Show what changed in the working copy
  diff     Show line-level changes in the working copy or between revisions
  save     Describe the current change and start a new one
  branch   List, create, move, or delete named branches [aliases: bookmark]
  switch   Switch the working copy onto a branch or revision [aliases: checkout]
  resolve  Inspect and resolve working-copy conflicts
  log      List revisions or operations
  undo     Take back the last step, files included
  redo     Redo the last undone step, files included
  verify   Check the whole repository offline
  proof    Create, warrant, verify, protect, or show proof bundles
  doctor   Check local environment, repository health, stranded work, and stale locks (read-only by default; supports --fix)
  agent    Run a command (a coding agent) under its own key
  git      Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository
  pr       Check readiness and manage pull/merge requests across GitHub, GitLab, Gitea, Forgejo, Azure DevOps, Bitbucket Cloud, and Bitbucket Data Center (gh, glab, tea, az)\n"
    };
}

macro_rules! long_categories_body {
    () => {
        concat!(
            "Repository and everyday workflow:
  init         Create a repository in the current or target directory
  clone        Clone a Git repository and initialize Ordinality colocation in one step
  fetch        Fetch from a Git remote and immediately sync remote-tracking refs into Ordinality
  pull         Fetch from a Git remote and integrate upstream commits into the active branch (`--ff-only` by default; pass `--rebase` or `--merge` when diverged)
  push         Export local changes, push to a Git remote, and sync updated remote-tracking refs
  workspace    Add, list, forget, or update linked workspaces sharing this repository
  status       Show what changed in the working copy
  diff         Show line-level changes in the working copy or between revisions
  save         Describe the current change and start a new one
  branch       List, create, move, or delete named branches [aliases: bookmark]
  switch       Switch the working copy onto a branch or revision [aliases: checkout]
  stash        Stash, list, pop, or drop uncommitted working-copy edits
  tag          Create, list, inspect, verify, or delete lightweight, annotated, and signed tags
  restore      Take files back from another revision
  shelve       Park and reapply uncommitted working-copy edits as named local shelves
  apply        Apply unified diff patches to the working copy
  undo         Take back the last step, files included
  redo         Redo the last undone step, files included

Setup, maintenance, and diagnostics:
  gc           Pack loose objects into compressed packfiles and clean up stale files
  clean        Preview or remove ignored and oversized untracked artifacts from the working copy
  doctor       Check local environment, repository health, stranded work, and stale locks (read-only by default; supports --fix)
  config       Inspect or update repository configuration in `.ord/config`
  version      Identify this Ordinality binary
  completions  Generate shell completion scripts for bash, zsh, fish, or powershell
  bugreport    Generate a sanitized diagnostic bundle for bug reports (read-only)

History editing and conflict resolution:
  describe     Update the description of a revision
  squash       Fold changes from one revision into another
  absorb       Conservatively fold unambiguous hunks into their originating ancestor revisions
  fix          Format matching files across mutable revisions in one signed operation
  split        Partition a revision into two sequential revisions by path or hunk
  abandon      Remove revisions from the active history and reparent their children
  rebase       Rebase revisions onto a new destination, preserving conflicts
  merge        Merge two or more revisions into a multi-parent change
  duplicate    Copy revisions with new Change_IDs, optionally onto a new destination
  cherry-pick  Replay revisions linearly onto the active branch or working copy [aliases: pick]
  revert       Create inverse commits that undo the changes of one or more revisions [aliases: backout]
  resolve      Inspect and resolve working-copy conflicts
  edit         Position the working copy directly on a revision for in-place editing
  next         Step the working-copy parent forward to a child revision
  prev         Step the working-copy parent backward to a parent revision

Agent control, proofs, and verification:
  agent        Run a command (a coding agent) under its own key
  proof        Create, warrant, verify, protect, or show proof bundles
  bundle       Create, verify, or import signed offline history bundles
  verify       Check the whole repository offline
  provenance   Summarize signed human and agent provenance for a revision range (Git metadata is advisory until verified offline)
  who          Show this computer's key, or who changed a path
  key          Export, list, label, and manage local trust for signer keys
",
            hosted_category_line!(),
            "
Inspection and Git colocation:
  context      Show a read-only, budget-capped repository orientation packet
  show         Show revision metadata, signer provenance, and diff output
  range-diff   Compare two revision ranges or a revision against its predecessor using Change_IDs
  log          List revisions or operations
  evolog       Show the predecessor evolution history of a change
  op           Inspect signed operations and compare repository views between operations
  file         Inspect files at any revision without modifying the working copy
  blame        Attribute each line of a file to its originating revision and signer (alias for `ord file annotate`)
  archive      Export a reproducible `.tar`, `.tar.gz`, or `.zip` source archive from a revision (read-only)
  bisect       Binary-search revision history to isolate a regression without recording operations
  git          Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository
  pr           Check readiness and manage pull/merge requests across GitHub, GitLab, Gitea, Forgejo, Azure DevOps, Bitbucket Cloud, and Bitbucket Data Center (gh, glab, tea, az)
  rehearse     Rehearse integrating several candidates without changing anything\n"
        )
    };
}

macro_rules! long_options_plain {
    () => {
        "\nOptions:
  -C <PATH>
          Run as if ord was started in <PATH> instead of the current directory. May be repeated; each path is resolved relative to the previous one

  -R, --repository <PATH>
          Path to the repository to operate on without changing external path resolution

      --color <WHEN>
          When to emit ANSI color in human-readable output

          Possible values:
          - auto:   Enable ANSI color automatically on interactive terminals unless disabled by environment
          - always: Always emit ANSI color for human-readable output (still forced off for JSON output)
          - never:  Never emit ANSI color

      --no-pager
          Write output directly to standard output without spawning a pager

      --time <FORMAT>
          Timestamp format for human-readable output (defaults to relative on interactive terminals)

          Possible values:
          - relative: Render human-friendly relative ages (e.g. `5m ago`, `3h ago`, `YYYY-MM-DD`)
          - utc:      Render exact UTC RFC 3339 timestamps (`YYYY-MM-DDTHH:MM:SSZ`)

      --json
          Write one minified JSON envelope (`ordinality.cli.v1`) instead of human prose

      --non-interactive
          Disable interactive prompts and editor launches; fail fast or use non-interactive defaults

      --lock-timeout <DURATION>
          Maximum time to wait for the repository lock (e.g. 500ms, 10s, 2m, or milliseconds)

  -q, --quiet
          Suppress human-readable output on success and non-error warnings

  -v, --verbose
          Emit additional diagnostic context on standard error

  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version

Additional help topics:
  ord help revsets        Complete revset syntax, operators, and all 24 functions
  ord help templates      Complete log template placeholders, combinators, and styling rules
  ord help git-migration  Git-to-ord command equivalence table and mental-model guide

Companion binaries:
  ord-tui              Opt-in Ratatui terminal UI over `ord --json` (standalone companion binary)
  ord-mcp              Opt-in MCP stdio server over `ord --json` for coding agents (standalone companion binary)\n"
    };
}

#[cfg(not(feature = "hosted-client"))]
macro_rules! hosted_category_line_ansi {
    () => {
        ""
    };
}
#[cfg(feature = "hosted-client")]
macro_rules! hosted_category_line_ansi {
    () => {
        concat!("  \x1b[1mhosted\x1b[0m       ", hosted_about!(), "\n")
    };
}

#[cfg(not(feature = "hosted-client"))]
macro_rules! hidden_commands_section_ansi {
    () => {
        concat!(
            "\n\x1b[1m\x1b[4mHidden and compatibility commands:\x1b[0m\n",
            "  \x1b[1mhosted\x1b[0m       ",
            hosted_about!(),
            "\n",
            "  \x1b[1msparse\x1b[0m       Manage Git sparse-checkout patterns in a colocated repository\n",
        )
    };
}
#[cfg(feature = "hosted-client")]
macro_rules! hidden_commands_section_ansi {
    () => {
        "\n\x1b[1m\x1b[4mHidden and compatibility commands:\x1b[0m\n  \x1b[1msparse\x1b[0m       Manage Git sparse-checkout patterns in a colocated repository\n"
    };
}

macro_rules! core_commands_body_ansi {
    () => {
        "\
\x1b[1m\x1b[4mCore commands:\x1b[0m
  \x1b[1minit\x1b[0m     Create a repository in the current or target directory
  \x1b[1mclone\x1b[0m    Clone a Git repository and initialize Ordinality colocation in one step
  \x1b[1mfetch\x1b[0m    Fetch from a Git remote and immediately sync remote-tracking refs into Ordinality
  \x1b[1mpull\x1b[0m     Fetch from a Git remote and integrate upstream commits into the active branch (`--ff-only` by default; pass `--rebase` or `--merge` when diverged)
  \x1b[1mpush\x1b[0m     Export local changes, push to a Git remote, and sync updated remote-tracking refs
  \x1b[1mstatus\x1b[0m   Show what changed in the working copy
  \x1b[1mdiff\x1b[0m     Show line-level changes in the working copy or between revisions
  \x1b[1msave\x1b[0m     Describe the current change and start a new one
  \x1b[1mbranch\x1b[0m   List, create, move, or delete named branches [aliases: bookmark]
  \x1b[1mswitch\x1b[0m   Switch the working copy onto a branch or revision [aliases: checkout]
  \x1b[1mresolve\x1b[0m  Inspect and resolve working-copy conflicts
  \x1b[1mlog\x1b[0m      List revisions or operations
  \x1b[1mundo\x1b[0m     Take back the last step, files included
  \x1b[1mredo\x1b[0m     Redo the last undone step, files included
  \x1b[1mverify\x1b[0m   Check the whole repository offline
  \x1b[1mproof\x1b[0m    Create, warrant, verify, protect, or show proof bundles
  \x1b[1mdoctor\x1b[0m   Check local environment, repository health, stranded work, and stale locks (read-only by default; supports --fix)
  \x1b[1magent\x1b[0m    Run a command (a coding agent) under its own key
  \x1b[1mgit\x1b[0m      Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository
  \x1b[1mpr\x1b[0m       Check readiness and manage pull/merge requests across GitHub, GitLab, Gitea, Forgejo, Azure DevOps, Bitbucket Cloud, and Bitbucket Data Center (gh, glab, tea, az)\n"
    };
}

macro_rules! long_categories_body_ansi {
    () => {
        concat!(
            "\x1b[1m\x1b[4mRepository and everyday workflow:\x1b[0m
  \x1b[1minit\x1b[0m         Create a repository in the current or target directory
  \x1b[1mclone\x1b[0m        Clone a Git repository and initialize Ordinality colocation in one step
  \x1b[1mfetch\x1b[0m        Fetch from a Git remote and immediately sync remote-tracking refs into Ordinality
  \x1b[1mpull\x1b[0m         Fetch from a Git remote and integrate upstream commits into the active branch (`--ff-only` by default; pass `--rebase` or `--merge` when diverged)
  \x1b[1mpush\x1b[0m         Export local changes, push to a Git remote, and sync updated remote-tracking refs
  \x1b[1mworkspace\x1b[0m    Add, list, forget, or update linked workspaces sharing this repository
  \x1b[1mstatus\x1b[0m       Show what changed in the working copy
  \x1b[1mdiff\x1b[0m         Show line-level changes in the working copy or between revisions
  \x1b[1msave\x1b[0m         Describe the current change and start a new one
  \x1b[1mbranch\x1b[0m       List, create, move, or delete named branches [aliases: bookmark]
  \x1b[1mswitch\x1b[0m       Switch the working copy onto a branch or revision [aliases: checkout]
  \x1b[1mstash\x1b[0m        Stash, list, pop, or drop uncommitted working-copy edits
  \x1b[1mtag\x1b[0m          Create, list, inspect, verify, or delete lightweight, annotated, and signed tags
  \x1b[1mrestore\x1b[0m      Take files back from another revision
  \x1b[1mshelve\x1b[0m       Park and reapply uncommitted working-copy edits as named local shelves
  \x1b[1mapply\x1b[0m        Apply unified diff patches to the working copy
  \x1b[1mundo\x1b[0m         Take back the last step, files included
  \x1b[1mredo\x1b[0m         Redo the last undone step, files included

\x1b[1m\x1b[4mSetup, maintenance, and diagnostics:\x1b[0m
  \x1b[1mgc\x1b[0m           Pack loose objects into compressed packfiles and clean up stale files
  \x1b[1mclean\x1b[0m        Preview or remove ignored and oversized untracked artifacts from the working copy
  \x1b[1mdoctor\x1b[0m       Check local environment, repository health, stranded work, and stale locks (read-only by default; supports --fix)
  \x1b[1mconfig\x1b[0m       Inspect or update repository configuration in `.ord/config`
  \x1b[1mversion\x1b[0m      Identify this Ordinality binary
  \x1b[1mcompletions\x1b[0m  Generate shell completion scripts for bash, zsh, fish, or powershell
  \x1b[1mbugreport\x1b[0m    Generate a sanitized diagnostic bundle for bug reports (read-only)

\x1b[1m\x1b[4mHistory editing and conflict resolution:\x1b[0m
  \x1b[1mdescribe\x1b[0m     Update the description of a revision
  \x1b[1msquash\x1b[0m       Fold changes from one revision into another
  \x1b[1mabsorb\x1b[0m       Conservatively fold unambiguous hunks into their originating ancestor revisions
  \x1b[1mfix\x1b[0m          Format matching files across mutable revisions in one signed operation
  \x1b[1msplit\x1b[0m        Partition a revision into two sequential revisions by path or hunk
  \x1b[1mabandon\x1b[0m      Remove revisions from the active history and reparent their children
  \x1b[1mrebase\x1b[0m       Rebase revisions onto a new destination, preserving conflicts
  \x1b[1mmerge\x1b[0m        Merge two or more revisions into a multi-parent change
  \x1b[1mduplicate\x1b[0m    Copy revisions with new Change_IDs, optionally onto a new destination
  \x1b[1mcherry-pick\x1b[0m  Replay revisions linearly onto the active branch or working copy [aliases: pick]
  \x1b[1mrevert\x1b[0m       Create inverse commits that undo the changes of one or more revisions [aliases: backout]
  \x1b[1mresolve\x1b[0m      Inspect and resolve working-copy conflicts
  \x1b[1medit\x1b[0m         Position the working copy directly on a revision for in-place editing
  \x1b[1mnext\x1b[0m         Step the working-copy parent forward to a child revision
  \x1b[1mprev\x1b[0m         Step the working-copy parent backward to a parent revision

\x1b[1m\x1b[4mAgent control, proofs, and verification:\x1b[0m
  \x1b[1magent\x1b[0m        Run a command (a coding agent) under its own key
  \x1b[1mproof\x1b[0m        Create, warrant, verify, protect, or show proof bundles
  \x1b[1mbundle\x1b[0m       Create, verify, or import signed offline history bundles
  \x1b[1mverify\x1b[0m       Check the whole repository offline
  \x1b[1mprovenance\x1b[0m   Summarize signed human and agent provenance for a revision range (Git metadata is advisory until verified offline)
  \x1b[1mwho\x1b[0m          Show this computer's key, or who changed a path
  \x1b[1mkey\x1b[0m          Export, list, label, and manage local trust for signer keys
",
            hosted_category_line_ansi!(),
            "
\x1b[1m\x1b[4mInspection and Git colocation:\x1b[0m
  \x1b[1mcontext\x1b[0m      Show a read-only, budget-capped repository orientation packet
  \x1b[1mshow\x1b[0m         Show revision metadata, signer provenance, and diff output
  \x1b[1mrange-diff\x1b[0m   Compare two revision ranges or a revision against its predecessor using Change_IDs
  \x1b[1mlog\x1b[0m          List revisions or operations
  \x1b[1mevolog\x1b[0m       Show the predecessor evolution history of a change
  \x1b[1mop\x1b[0m           Inspect signed operations and compare repository views between operations
  \x1b[1mfile\x1b[0m         Inspect files at any revision without modifying the working copy
  \x1b[1mblame\x1b[0m        Attribute each line of a file to its originating revision and signer (alias for `ord file annotate`)
  \x1b[1marchive\x1b[0m      Export a reproducible `.tar`, `.tar.gz`, or `.zip` source archive from a revision (read-only)
  \x1b[1mbisect\x1b[0m       Binary-search revision history to isolate a regression without recording operations
  \x1b[1mgit\x1b[0m          Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository
  \x1b[1mpr\x1b[0m           Check readiness and manage pull/merge requests across GitHub, GitLab, Gitea, Forgejo, Azure DevOps, Bitbucket Cloud, and Bitbucket Data Center (gh, glab, tea, az)
  \x1b[1mrehearse\x1b[0m     Rehearse integrating several candidates without changing anything\n"
        )
    };
}

macro_rules! long_options_ansi {
    () => {
        "\n\x1b[1m\x1b[4mOptions:\x1b[0m
  \x1b[1m-C\x1b[0m <PATH>
          Run as if ord was started in <PATH> instead of the current directory. May be repeated; each path is resolved relative to the previous one

  \x1b[1m-R\x1b[0m, \x1b[1m--repository\x1b[0m <PATH>
          Path to the repository to operate on without changing external path resolution

      \x1b[1m--color\x1b[0m <WHEN>
          When to emit ANSI color in human-readable output

          Possible values:
          - \x1b[1mauto\x1b[0m:   Enable ANSI color automatically on interactive terminals unless disabled by environment
          - \x1b[1malways\x1b[0m: Always emit ANSI color for human-readable output (still forced off for JSON output)
          - \x1b[1mnever\x1b[0m:  Never emit ANSI color

      \x1b[1m--no-pager\x1b[0m
          Write output directly to standard output without spawning a pager

      \x1b[1m--time\x1b[0m <FORMAT>
          Timestamp format for human-readable output (defaults to relative on interactive terminals)

          Possible values:
          - \x1b[1mrelative\x1b[0m: Render human-friendly relative ages (e.g. `5m ago`, `3h ago`, `YYYY-MM-DD`)
          - \x1b[1mutc\x1b[0m:      Render exact UTC RFC 3339 timestamps (`YYYY-MM-DDTHH:MM:SSZ`)

      \x1b[1m--json\x1b[0m
          Write one minified JSON envelope (`ordinality.cli.v1`) instead of human prose

      \x1b[1m--non-interactive\x1b[0m
          Disable interactive prompts and editor launches; fail fast or use non-interactive defaults

      \x1b[1m--lock-timeout\x1b[0m <DURATION>
          Maximum time to wait for the repository lock (e.g. 500ms, 10s, 2m, or milliseconds)

  \x1b[1m-q\x1b[0m, \x1b[1m--quiet\x1b[0m
          Suppress human-readable output on success and non-error warnings

  \x1b[1m-v\x1b[0m, \x1b[1m--verbose\x1b[0m
          Emit additional diagnostic context on standard error

  \x1b[1m-h\x1b[0m, \x1b[1m--help\x1b[0m
          Print help (see a summary with '-h')

  \x1b[1m-V\x1b[0m, \x1b[1m--version\x1b[0m
          Print version

\x1b[1m\x1b[4mAdditional help topics:\x1b[0m
  \x1b[1mord help revsets\x1b[0m        Complete revset syntax, operators, and all 24 functions
  \x1b[1mord help templates\x1b[0m      Complete log template placeholders, combinators, and styling rules
  \x1b[1mord help git-migration\x1b[0m  Git-to-ord command equivalence table and mental-model guide

\x1b[1m\x1b[4mCompanion binaries:\x1b[0m
  \x1b[1mord-tui\x1b[0m              Opt-in Ratatui terminal UI over `ord --json` (standalone companion binary)
  \x1b[1mord-mcp\x1b[0m              Opt-in MCP stdio server over `ord --json` for coding agents (standalone companion binary)\n"
    };
}

pub(in crate::cli) const TOP_LEVEL_SHORT_HELP_PLAIN: &str = concat!(
    "Local-first signed, undoable version control with Git colocation, coding-agent attribution, offline proof verification, and optional self-hosted governance appliance sync\n\n",
    "Usage: ord [OPTIONS] <COMMAND>\n\n",
    core_commands_body!(),
    "\nOptions:
  -C <PATH>                      Run as if ord was started in <PATH> instead of the current directory. May be repeated; each path is resolved relative to the previous one
  -R, --repository <PATH>        Path to the repository to operate on without changing external path resolution
      --color <WHEN>             When to emit ANSI color in human-readable output [possible values: auto, always, never]
      --no-pager                 Write output directly to standard output without spawning a pager
      --time <FORMAT>            Timestamp format for human-readable output (defaults to relative on interactive terminals) [possible values: relative, utc]
      --json                     Write one minified JSON envelope (`ordinality.cli.v1`) instead of human prose
      --non-interactive          Disable interactive prompts and editor launches; fail fast or use non-interactive defaults
      --lock-timeout <DURATION>  Maximum time to wait for the repository lock (e.g. 500ms, 10s, 2m, or milliseconds)
  -q, --quiet                    Suppress human-readable output on success and non-error warnings
  -v, --verbose                  Emit additional diagnostic context on standard error
  -h, --help                     Print help (see more with '--help')
  -V, --version                  Print version\n\n",
    short_after_help!(),
    "\n"
);

pub(in crate::cli) const TOP_LEVEL_LONG_HELP_PLAIN: &str = concat!(
    cli_long_about!(),
    "\n\nUsage: ord [OPTIONS] <COMMAND>\n\n",
    long_categories_body!(),
    long_options_plain!()
);

pub(in crate::cli) const TOP_LEVEL_ALL_HELP_PLAIN: &str = concat!(
    cli_long_about!(),
    "\n\nUsage: ord [OPTIONS] <COMMAND>\n\n",
    long_categories_body!(),
    hidden_commands_section!(),
    long_options_plain!()
);

pub(in crate::cli) const TOP_LEVEL_SHORT_HELP_ANSI: &str = concat!(
    "Local-first signed, undoable version control with Git colocation, coding-agent attribution, offline proof verification, and optional self-hosted governance appliance sync\n\n",
    "\x1b[1m\x1b[4mUsage:\x1b[0m \x1b[1mord\x1b[0m [OPTIONS] <COMMAND>\n\n",
    core_commands_body_ansi!(),
    "\n\x1b[1m\x1b[4mOptions:\x1b[0m
  \x1b[1m-C\x1b[0m <PATH>                      Run as if ord was started in <PATH> instead of the current directory. May be repeated; each path is resolved relative to the previous one
  \x1b[1m-R\x1b[0m, \x1b[1m--repository\x1b[0m <PATH>        Path to the repository to operate on without changing external path resolution
      \x1b[1m--color\x1b[0m <WHEN>             When to emit ANSI color in human-readable output [possible values: auto, always, never]
      \x1b[1m--no-pager\x1b[0m                 Write output directly to standard output without spawning a pager
      \x1b[1m--time\x1b[0m <FORMAT>            Timestamp format for human-readable output (defaults to relative on interactive terminals) [possible values: relative, utc]
      \x1b[1m--json\x1b[0m                     Write one minified JSON envelope (`ordinality.cli.v1`) instead of human prose
      \x1b[1m--non-interactive\x1b[0m          Disable interactive prompts and editor launches; fail fast or use non-interactive defaults
      \x1b[1m--lock-timeout\x1b[0m <DURATION>  Maximum time to wait for the repository lock (e.g. 500ms, 10s, 2m, or milliseconds)
  \x1b[1m-q\x1b[0m, \x1b[1m--quiet\x1b[0m                    Suppress human-readable output on success and non-error warnings
  \x1b[1m-v\x1b[0m, \x1b[1m--verbose\x1b[0m                  Emit additional diagnostic context on standard error
  \x1b[1m-h\x1b[0m, \x1b[1m--help\x1b[0m                     Print help (see more with '--help')
  \x1b[1m-V\x1b[0m, \x1b[1m--version\x1b[0m                  Print version\n\n",
    short_after_help!(),
    "\n"
);

pub(in crate::cli) const TOP_LEVEL_LONG_HELP_ANSI: &str = concat!(
    cli_long_about!(),
    "\n\n\x1b[1m\x1b[4mUsage:\x1b[0m \x1b[1mord\x1b[0m [OPTIONS] <COMMAND>\n\n",
    long_categories_body_ansi!(),
    long_options_ansi!()
);

pub(in crate::cli) const TOP_LEVEL_ALL_HELP_ANSI: &str = concat!(
    cli_long_about!(),
    "\n\n\x1b[1m\x1b[4mUsage:\x1b[0m \x1b[1mord\x1b[0m [OPTIONS] <COMMAND>\n\n",
    long_categories_body_ansi!(),
    hidden_commands_section_ansi!(),
    long_options_ansi!()
);
