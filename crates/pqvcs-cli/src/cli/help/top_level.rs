//! Pre-rendered top-level help fast path for `ord`, `ord -h`, `ord --help`,
//! `ord help`, and `ord help --all`.
//!
//! Serves static plain or ANSI-styled help text in a single buffered write
//! before alias expansion and `clap` construction. Automated parity tests in
//! `crates/pqvcs-cli/src/cli/tests.rs` verify byte-for-byte equality with
//! `build_cli_command()`.

use std::ffi::{OsStr, OsString};
use std::path::Path;

use crate::cli::{color, parse_lock_timeout};
use crate::term::ColorChoice;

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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cli) struct TopLevelHelp {
    pub(in crate::cli) text: &'static str,
    pub(in crate::cli) stream: TopLevelHelpStream,
    pub(in crate::cli) exit_code: u8,
}

impl TopLevelHelp {
    pub(in crate::cli) fn write_and_exit_code(self) -> std::process::ExitCode {
        match self.stream {
            TopLevelHelpStream::Stdout => {
                let _ = std::io::Write::write_all(&mut std::io::stdout(), self.text.as_bytes());
            }
            TopLevelHelpStream::Stderr => {
                let _ = std::io::Write::write_all(&mut std::io::stderr(), self.text.as_bytes());
            }
        }
        std::process::ExitCode::from(self.exit_code)
    }
}

fn is_hyphen_prefixed(arg: &OsStr) -> bool {
    arg.as_encoded_bytes().first() == Some(&b'-')
}

/// Classifies `raw_args` (including `argv[0]`) as a top-level help invocation
/// when `argv[0]` is `ord` and all leading flags are valid, non-conflicting,
/// non-duplicate [`GlobalArgs`](crate::cli::GlobalArgs) options.
///
/// Any unknown, invalid, duplicate, or conflicting flag returns `None` so
/// execution falls through to `clap` error reporting.
pub(in crate::cli) fn match_top_level_help_kind(raw_args: &[OsString]) -> Option<TopLevelHelpKind> {
    let bin_name = raw_args.first().and_then(|arg| Path::new(arg).file_name());
    if bin_name != Some(OsStr::new("ord")) {
        return None;
    }
    if raw_args.len() <= 1 {
        return Some(TopLevelHelpKind::ShortStderr);
    }

    let mut seen_change_dir = false;
    let mut seen_repository = false;
    let mut seen_color = false;
    let mut seen_no_pager = false;
    let mut seen_time = false;
    let mut seen_json = false;
    let mut seen_non_interactive = false;
    let mut seen_lock_timeout = false;
    let mut seen_quiet = false;
    let mut seen_verbose = false;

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
                return Some(TopLevelHelpKind::LongStdout);
            }
            return None;
        }
        if text == "-C" {
            if seen_repository {
                return None;
            }
            let next = raw_args.get(idx.saturating_add(1))?;
            if is_hyphen_prefixed(next) {
                return None;
            }
            seen_change_dir = true;
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(rest) = text.strip_prefix("-C") {
            if rest.is_empty() || rest.starts_with('-') || seen_repository {
                return None;
            }
            seen_change_dir = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "-R" || text == "--repository" {
            if seen_change_dir || seen_repository {
                return None;
            }
            let next = raw_args.get(idx.saturating_add(1))?;
            if is_hyphen_prefixed(next) {
                return None;
            }
            seen_repository = true;
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(rest) = text
            .strip_prefix("--repository=")
            .or_else(|| text.strip_prefix("-R"))
        {
            if rest.is_empty() || rest.starts_with('-') || seen_change_dir || seen_repository {
                return None;
            }
            seen_repository = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--color" {
            if seen_color {
                return None;
            }
            let next = raw_args.get(idx.saturating_add(1))?.to_str()?;
            ColorChoice::parse(next)?;
            seen_color = true;
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(rest) = text.strip_prefix("--color=") {
            if seen_color {
                return None;
            }
            ColorChoice::parse(rest)?;
            seen_color = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--no-pager" {
            if seen_no_pager {
                return None;
            }
            seen_no_pager = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--time" {
            if seen_time {
                return None;
            }
            let next = raw_args.get(idx.saturating_add(1))?.to_str()?;
            if !matches!(next, "relative" | "utc") {
                return None;
            }
            seen_time = true;
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(rest) = text.strip_prefix("--time=") {
            if seen_time || !matches!(rest, "relative" | "utc") {
                return None;
            }
            seen_time = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--json" {
            if seen_json {
                return None;
            }
            seen_json = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--non-interactive" {
            if seen_non_interactive {
                return None;
            }
            seen_non_interactive = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--lock-timeout" {
            if seen_lock_timeout {
                return None;
            }
            let next = raw_args.get(idx.saturating_add(1))?.to_str()?;
            if next.starts_with('-') || parse_lock_timeout(next).is_err() {
                return None;
            }
            seen_lock_timeout = true;
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(rest) = text.strip_prefix("--lock-timeout=") {
            if seen_lock_timeout || parse_lock_timeout(rest).is_err() {
                return None;
            }
            seen_lock_timeout = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "-q" || text == "--quiet" {
            if seen_quiet || seen_verbose {
                return None;
            }
            seen_quiet = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "-v" || text == "--verbose" {
            if seen_verbose || seen_quiet {
                return None;
            }
            seen_verbose = true;
            idx = idx.saturating_add(1);
            continue;
        }
        return None;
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
        TopLevelHelpKind::ShortStdout | TopLevelHelpKind::LongStdout => {
            (TopLevelHelpStream::Stdout, 0)
        }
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
    };
    Some(TopLevelHelp {
        text,
        stream,
        exit_code,
    })
}

pub(in crate::cli) const TOP_LEVEL_SHORT_HELP_PLAIN: &str = "\
Local-first signed, undoable version control with Git colocation, coding-agent attribution, offline proof verification, and optional self-hosted governance appliance sync

Usage: ord [OPTIONS] <COMMAND>

Core commands:
  init    Create a repository in the current or target directory
  clone   Clone a Git repository and initialize Ordinality colocation in one step
  pull    Fetch from a Git remote and integrate upstream commits into the active branch (`--ff-only` by default; pass `--rebase` or `--merge` when diverged)
  status  Show what changed in the working copy
  diff    Show line-level changes in the working copy or between revisions
  save    Describe the current change and start a new one
  branch  List, create, move, or delete named branches [aliases: bookmark]
  switch  Switch the working copy onto a branch or revision [aliases: checkout]
  log     List revisions or operations
  undo    Take back the last step, files included
  redo    Redo the last undone step, files included
  agent   Run a command (a coding agent) under its own key
  git     Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository
  pr      Check readiness, list, view, create, review, or merge pull/merge requests across GitHub and GitLab

Options:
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
  -V, --version                  Print version

Run `ord --help` or `ord help --all` for all 51 commands and additional help topics.
";

pub(in crate::cli) const TOP_LEVEL_LONG_HELP_PLAIN: &str = "\
Local-first signed, undoable version control with Git colocation, coding-agent attribution, offline proof verification, and optional self-hosted governance appliance sync.

Early developer preview: offline-first by default with no remote server or daemon, contacting the network only for `ord clone`, `ord pull`, `ord pr`, `ord git` remote commands (`clone`, `fetch`, `pull`, `push`, `lfs`, `submodule`), `ord rehearse` subcommands with `--github` or `--forge` (plus `--remote` and `--repo`), and explicit self-hosted appliance sync (`ord hosted`, included by default via `--features hosted-client` or omitted with `--no-default-features --features mldsa-context`). Every change is recorded as a signed operation, and `ord undo` takes it back.

Usage: ord [OPTIONS] <COMMAND>

Repository and everyday workflow:
  init         Create a repository in the current or target directory
  clone        Clone a Git repository and initialize Ordinality colocation in one step
  pull         Fetch from a Git remote and integrate upstream commits into the active branch (`--ff-only` by default; pass `--rebase` or `--merge` when diverged)
  workspace    Add, list, forget, or update linked workspaces sharing this repository
  status       Show what changed in the working copy
  diff         Show line-level changes in the working copy or between revisions
  save         Describe the current change and start a new one
  branch       List, create, move, or delete named branches [aliases: bookmark]
  switch       Switch the working copy onto a branch or revision [aliases: checkout]
  stash        Stash, list, pop, or drop uncommitted working-copy edits
  tag          Create, list, or delete lightweight tags
  restore      Take files back from another revision
  shelve       Park and reapply uncommitted working-copy edits as named local shelves
  apply        Apply unified diff patches to the working copy
  undo         Take back the last step, files included
  redo         Redo the last undone step, files included

Setup, maintenance, and diagnostics:
  gc           Pack loose objects into compressed packfiles and clean up stale files
  doctor       Check local environment, repository health, stranded work, and stale locks (read-only)
  config       Inspect or update repository configuration in `.ord/config`
  version      Identify this Ordinality binary
  completions  Generate shell completion scripts for bash, zsh, fish, or powershell
  bugreport    Generate a sanitized diagnostic bundle for bug reports (read-only)

History editing and conflict resolution:
  describe     Update the description of a revision
  squash       Fold changes from one revision into another
  absorb       Conservatively fold unambiguous hunks into their originating ancestor revisions
  split        Partition a revision into two sequential revisions by path
  abandon      Remove revisions from the active history and reparent their children
  rebase       Rebase revisions onto a new destination, preserving conflicts
  merge        Merge two or more revisions into a multi-parent change
  duplicate    Copy revisions with new Change_IDs, optionally onto a new destination
  cherry-pick  Replay revisions linearly onto the active branch or working copy [aliases: pick]
  resolve      Inspect and resolve working-copy conflicts

Agent control, proofs, and verification:
  agent        Run a command (a coding agent) under its own key
  proof        Create, warrant, verify, protect, or show proof bundles
  verify       Check the whole repository offline
  provenance   Summarize signed human and agent provenance for a revision range (Git metadata is advisory until verified offline)
  who          Show this computer's key, or who changed a path
  key          Export, list, label, and manage local trust for signer keys
  hosted       Manage enrollment pins, signed policies, sync gates, and optional self-hosted appliance sync

Inspection and Git colocation:
  show         Show revision metadata, signer provenance, and diff output
  range-diff   Compare two revision ranges or a revision against its predecessor using Change_IDs
  log          List revisions or operations
  evolog       Show the predecessor evolution history of a change
  op           Inspect signed operations and compare repository views between operations
  file         Inspect files at any revision without modifying the working copy
  blame        Attribute each line of a file to its originating revision and signer (alias for `ord file annotate`)
  bisect       Binary-search revision history to isolate a regression without recording operations
  git          Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository
  sparse       Manage Git sparse-checkout patterns in a colocated repository
  pr           Check readiness, list, view, create, review, or merge pull/merge requests across GitHub and GitLab
  rehearse     Rehearse integrating several candidates without changing anything

Options:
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
  ord help revsets     Complete revset syntax, operators, and all 17 functions
  ord help templates   Complete log template placeholders, escapes, and styling rules
";

pub(in crate::cli) const TOP_LEVEL_SHORT_HELP_ANSI: &str = "\
Local-first signed, undoable version control with Git colocation, coding-agent attribution, offline proof verification, and optional self-hosted governance appliance sync

\x1b[1m\x1b[4mUsage:\x1b[0m \x1b[1mord\x1b[0m [OPTIONS] <COMMAND>

Core commands:
  init    Create a repository in the current or target directory
  clone   Clone a Git repository and initialize Ordinality colocation in one step
  pull    Fetch from a Git remote and integrate upstream commits into the active branch (`--ff-only` by default; pass `--rebase` or `--merge` when diverged)
  status  Show what changed in the working copy
  diff    Show line-level changes in the working copy or between revisions
  save    Describe the current change and start a new one
  branch  List, create, move, or delete named branches [aliases: bookmark]
  switch  Switch the working copy onto a branch or revision [aliases: checkout]
  log     List revisions or operations
  undo    Take back the last step, files included
  redo    Redo the last undone step, files included
  agent   Run a command (a coding agent) under its own key
  git     Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository
  pr      Check readiness, list, view, create, review, or merge pull/merge requests across GitHub and GitLab

Options:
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
  \x1b[1m-V\x1b[0m, \x1b[1m--version\x1b[0m                  Print version

Run `ord --help` or `ord help --all` for all 51 commands and additional help topics.
";

pub(in crate::cli) const TOP_LEVEL_LONG_HELP_ANSI: &str = "\
Local-first signed, undoable version control with Git colocation, coding-agent attribution, offline proof verification, and optional self-hosted governance appliance sync.

Early developer preview: offline-first by default with no remote server or daemon, contacting the network only for `ord clone`, `ord pull`, `ord pr`, `ord git` remote commands (`clone`, `fetch`, `pull`, `push`, `lfs`, `submodule`), `ord rehearse` subcommands with `--github` or `--forge` (plus `--remote` and `--repo`), and explicit self-hosted appliance sync (`ord hosted`, included by default via `--features hosted-client` or omitted with `--no-default-features --features mldsa-context`). Every change is recorded as a signed operation, and `ord undo` takes it back.

\x1b[1m\x1b[4mUsage:\x1b[0m \x1b[1mord\x1b[0m [OPTIONS] <COMMAND>

Repository and everyday workflow:
  init         Create a repository in the current or target directory
  clone        Clone a Git repository and initialize Ordinality colocation in one step
  pull         Fetch from a Git remote and integrate upstream commits into the active branch (`--ff-only` by default; pass `--rebase` or `--merge` when diverged)
  workspace    Add, list, forget, or update linked workspaces sharing this repository
  status       Show what changed in the working copy
  diff         Show line-level changes in the working copy or between revisions
  save         Describe the current change and start a new one
  branch       List, create, move, or delete named branches [aliases: bookmark]
  switch       Switch the working copy onto a branch or revision [aliases: checkout]
  stash        Stash, list, pop, or drop uncommitted working-copy edits
  tag          Create, list, or delete lightweight tags
  restore      Take files back from another revision
  shelve       Park and reapply uncommitted working-copy edits as named local shelves
  apply        Apply unified diff patches to the working copy
  undo         Take back the last step, files included
  redo         Redo the last undone step, files included

Setup, maintenance, and diagnostics:
  gc           Pack loose objects into compressed packfiles and clean up stale files
  doctor       Check local environment, repository health, stranded work, and stale locks (read-only)
  config       Inspect or update repository configuration in `.ord/config`
  version      Identify this Ordinality binary
  completions  Generate shell completion scripts for bash, zsh, fish, or powershell
  bugreport    Generate a sanitized diagnostic bundle for bug reports (read-only)

History editing and conflict resolution:
  describe     Update the description of a revision
  squash       Fold changes from one revision into another
  absorb       Conservatively fold unambiguous hunks into their originating ancestor revisions
  split        Partition a revision into two sequential revisions by path
  abandon      Remove revisions from the active history and reparent their children
  rebase       Rebase revisions onto a new destination, preserving conflicts
  merge        Merge two or more revisions into a multi-parent change
  duplicate    Copy revisions with new Change_IDs, optionally onto a new destination
  cherry-pick  Replay revisions linearly onto the active branch or working copy [aliases: pick]
  resolve      Inspect and resolve working-copy conflicts

Agent control, proofs, and verification:
  agent        Run a command (a coding agent) under its own key
  proof        Create, warrant, verify, protect, or show proof bundles
  verify       Check the whole repository offline
  provenance   Summarize signed human and agent provenance for a revision range (Git metadata is advisory until verified offline)
  who          Show this computer's key, or who changed a path
  key          Export, list, label, and manage local trust for signer keys
  hosted       Manage enrollment pins, signed policies, sync gates, and optional self-hosted appliance sync

Inspection and Git colocation:
  show         Show revision metadata, signer provenance, and diff output
  range-diff   Compare two revision ranges or a revision against its predecessor using Change_IDs
  log          List revisions or operations
  evolog       Show the predecessor evolution history of a change
  op           Inspect signed operations and compare repository views between operations
  file         Inspect files at any revision without modifying the working copy
  blame        Attribute each line of a file to its originating revision and signer (alias for `ord file annotate`)
  bisect       Binary-search revision history to isolate a regression without recording operations
  git          Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository
  sparse       Manage Git sparse-checkout patterns in a colocated repository
  pr           Check readiness, list, view, create, review, or merge pull/merge requests across GitHub and GitLab
  rehearse     Rehearse integrating several candidates without changing anything

Options:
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

Additional help topics:
  ord help revsets     Complete revset syntax, operators, and all 17 functions
  ord help templates   Complete log template placeholders, escapes, and styling rules
";
