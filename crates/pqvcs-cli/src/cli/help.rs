//! Built-in CLI help topic text, categorized top-level help rendering, and
//! topic lookup for `ord help <topic>`.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::sync::OnceLock;

use clap::Command as ClapCommand;

use super::dispatch::{skip_global_flags, TopCommand};
pub(super) const CLI_SHORT_AFTER_HELP: &str =
    "Run `ord --help` or `ord help --all` for all 50 commands and additional help topics.";

pub(super) struct HelpCategory {
    pub(super) heading: &'static str,
    pub(super) commands: &'static [&'static str],
}

/// Core everyday commands shown in compact short help (`ord -h` and bare `ord`).
pub(super) const CORE_COMMANDS: &[&str] = &[
    "init", "clone", "pull", "status", "diff", "save", "branch", "switch", "log", "undo", "redo",
    "agent", "git", "pr",
];

/// Top-level command categories matching `README.md`'s command reference.
pub(super) const COMMAND_CATEGORIES: &[HelpCategory] = &[
    HelpCategory {
        heading: "Repository and everyday workflow",
        commands: &[
            "init",
            "clone",
            "pull",
            "workspace",
            "status",
            "diff",
            "save",
            "branch",
            "switch",
            "stash",
            "tag",
            "restore",
            "shelve",
            "apply",
            "undo",
            "redo",
        ],
    },
    HelpCategory {
        heading: "Setup, maintenance, and diagnostics",
        commands: &[
            "gc",
            "doctor",
            "config",
            "version",
            "completions",
            "bugreport",
        ],
    },
    HelpCategory {
        heading: "History editing and conflict resolution",
        commands: &[
            "describe",
            "squash",
            "absorb",
            "split",
            "abandon",
            "rebase",
            "merge",
            "duplicate",
            "cherry-pick",
            "resolve",
        ],
    },
    HelpCategory {
        heading: "Agent control, proofs, and verification",
        commands: &["agent", "proof", "verify", "provenance", "who", "key"],
    },
    HelpCategory {
        heading: "Inspection and Git colocation",
        commands: &[
            "show",
            "range-diff",
            "log",
            "evolog",
            "op",
            "file",
            "blame",
            "bisect",
            "git",
            "sparse",
            "pr",
            "rehearse",
        ],
    },
];

const CATEGORIZED_HELP_TEMPLATE: &str = "\
{about-with-newline}\n\
{usage-heading} {usage}\n\n\
{before-help}\
Options:\n\
{options}{after-help}";

fn format_static_command_list(out: &mut String, commands: &[&str], name_width: usize) {
    for &name in commands {
        let Some(top) = TopCommand::from_name(name) else {
            continue;
        };
        if top.is_hidden() {
            continue;
        }
        let about = top.about();
        let aliases = top.visible_aliases();
        if aliases.is_empty() {
            let _ = writeln!(out, "  {name:<name_width$}  {about}");
        } else {
            let _ = writeln!(
                out,
                "  {name:<name_width$}  {about} [aliases: {}]",
                aliases.join(", ")
            );
        }
    }
}

pub(super) fn cached_categorized_help_sections() -> (&'static str, &'static str) {
    static SECTIONS: OnceLock<(String, String)> = OnceLock::new();
    let (compact, full) = SECTIONS.get_or_init(|| {
        let core_name_width = CORE_COMMANDS
            .iter()
            .filter(|&&name| TopCommand::from_name(name).is_some_and(|t| !t.is_hidden()))
            .map(|name| name.len())
            .max()
            .unwrap_or(0);
        let mut compact_sections = String::with_capacity(1280);
        compact_sections.push_str("Core commands:\n");
        format_static_command_list(&mut compact_sections, CORE_COMMANDS, core_name_width);
        let compact_sections = compact_sections.trim_end_matches('\n').to_owned();

        let full_name_width = COMMAND_CATEGORIES
            .iter()
            .flat_map(|cat| cat.commands.iter())
            .filter(|&&name| TopCommand::from_name(name).is_some_and(|t| !t.is_hidden()))
            .map(|name| name.len())
            .max()
            .unwrap_or(0);
        let mut full_sections = String::with_capacity(4096);
        for (idx, category) in COMMAND_CATEGORIES.iter().enumerate() {
            if idx > 0 {
                full_sections.push('\n');
            }
            let _ = writeln!(full_sections, "{}:", category.heading);
            format_static_command_list(&mut full_sections, category.commands, full_name_width);
        }
        let full_sections = full_sections.trim_end_matches('\n').to_owned();

        (compact_sections, full_sections)
    });
    (compact.as_str(), full.as_str())
}

/// Applies the cached compact core-command short help (`-h` / bare `ord`) and
/// five-category full top-level command listing (`--help` / `help` /
/// `help --all`) to a minimal root command without constructing 48 subcommands
/// or a runtime `BTreeMap`.
pub(super) fn with_cached_categorized_help(cmd: ClapCommand) -> ClapCommand {
    let (compact_sections, full_sections) = cached_categorized_help_sections();
    cmd.before_help(compact_sections)
        .before_long_help(full_sections)
        .after_help(CLI_SHORT_AFTER_HELP)
        .after_long_help(CLI_AFTER_HELP)
        .help_template(CATEGORIZED_HELP_TEMPLATE)
}

fn format_command_list(
    out: &mut String,
    commands: &[&str],
    subcommands: &BTreeMap<String, (String, Vec<String>)>,
    name_width: usize,
) {
    for &name in commands {
        let Some((about, aliases)) = subcommands.get(name) else {
            continue;
        };
        if aliases.is_empty() {
            let _ = writeln!(out, "  {name:<name_width$}  {about}");
        } else {
            let _ = writeln!(
                out,
                "  {name:<name_width$}  {about} [aliases: {}]",
                aliases.join(", ")
            );
        }
    }
}

/// Applies compact core-command short help (`-h` / bare `ord`) and the
/// five-category full top-level command listing (`--help` / `help` /
/// `help --all`) to `ord`'s root `clap::Command` while keeping all subcommand
/// definitions, aliases, hidden commands, global options, and `CLI_AFTER_HELP`
/// topics intact.
pub(super) fn with_categorized_help(cmd: ClapCommand) -> ClapCommand {
    let subcommands: BTreeMap<String, (String, Vec<String>)> = cmd
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
        .map(|sub| {
            let about = sub.get_about().map(|s| s.to_string()).unwrap_or_default();
            let aliases = sub.get_visible_aliases().map(str::to_owned).collect();
            (sub.get_name().to_owned(), (about, aliases))
        })
        .collect();

    let core_name_width = CORE_COMMANDS
        .iter()
        .filter(|&&name| subcommands.contains_key(name))
        .map(|name| name.len())
        .max()
        .unwrap_or(0);
    let mut compact_sections = String::from("Core commands:\n");
    format_command_list(
        &mut compact_sections,
        CORE_COMMANDS,
        &subcommands,
        core_name_width,
    );
    let compact_sections = compact_sections.trim_end_matches('\n').to_owned();

    let full_name_width = COMMAND_CATEGORIES
        .iter()
        .flat_map(|cat| cat.commands.iter())
        .filter(|&&name| subcommands.contains_key(name))
        .map(|name| name.len())
        .max()
        .unwrap_or(0);
    let mut full_sections = String::new();
    for (idx, category) in COMMAND_CATEGORIES.iter().enumerate() {
        if idx > 0 {
            full_sections.push('\n');
        }
        let _ = writeln!(full_sections, "{}:", category.heading);
        format_command_list(
            &mut full_sections,
            category.commands,
            &subcommands,
            full_name_width,
        );
    }
    let full_sections = full_sections.trim_end_matches('\n').to_owned();

    cmd.before_help(compact_sections)
        .before_long_help(full_sections)
        .after_help(CLI_SHORT_AFTER_HELP)
        .after_long_help(CLI_AFTER_HELP)
        .help_template(CATEGORIZED_HELP_TEMPLATE)
}

pub(super) const CLI_ABOUT: &str = "Local-first signed, undoable version control with Git colocation, coding-agent attribution, and offline proof verification";

// Shared with the pre-rendered text in `help/top_level.rs`, so the
// `hosted-client` wording cannot drift between the two.
#[cfg(not(feature = "hosted-client"))]
macro_rules! cli_long_about {
    () => {
        "Local-first signed, undoable version control with Git colocation, coding-agent attribution, and offline proof verification.\n\nEarly developer preview: runs locally with no remote server or daemon, contacting the network only for `ord clone`, `ord pull`, `ord pr`, `ord git` remote commands (`clone`, `fetch`, `pull`, `push`, `lfs`, `submodule`), and `ord rehearse` subcommands with `--github` or `--forge` (plus `--remote` and `--repo`). Every change is recorded as a signed operation, and `ord undo` takes it back."
    };
}
#[cfg(feature = "hosted-client")]
macro_rules! cli_long_about {
    () => {
        "Local-first signed, undoable version control with Git colocation, coding-agent attribution, and offline proof verification.\n\nEarly developer preview built with opt-in `hosted-client` TLS appliance sync: runs locally by default with no background daemon, contacting the network only for explicit Git/forge commands (`ord clone`, `ord pull`, `ord pr`, `ord git` remote commands (`clone`, `fetch`, `pull`, `push`, `lfs`, `submodule`), and `ord rehearse` subcommands with `--github` or `--forge`, plus `--remote` and `--repo`) or opt-in `ord hosted` TLS appliance sync. Every change is recorded as a signed operation, and `ord undo` takes it back."
    };
}
#[cfg(not(feature = "hosted-client"))]
macro_rules! hosted_run_line {
    () => {
        "  Run `ord hosted --help` (local-only offline enrollment pins/policies in default builds; no remote server; opt-in `--features hosted-client` adds TLS appliance sync and HTTPS bundle fetches) to opt in."
    };
}
#[cfg(feature = "hosted-client")]
macro_rules! hosted_run_line {
    () => {
        "  Run `ord hosted --help` (local enrollment pins/policies and opt-in TLS appliance sync enabled via `--features hosted-client`) to opt in."
    };
}

pub(super) const CLI_LONG_ABOUT: &str = cli_long_about!();

#[cfg(not(feature = "hosted-client"))]
pub(super) const HOSTED_ABOUT: &str =
    "Manage local-only enrollment pins, signed policies, and sync gates (offline build by default; no remote server)";

#[cfg(feature = "hosted-client")]
pub(super) const HOSTED_ABOUT: &str =
    "Manage local enrollment pins, signed policies, sync gates, and opt-in TLS appliance sync";

#[cfg(not(feature = "hosted-client"))]
pub(super) const HOSTED_LONG_ABOUT: &str = "Manage local-only enrollment pins, signed policies, and sync gates (offline build by default; no remote server).\n\nIn default builds, these subcommands manage local pins and policy state offline and never contact a remote host. Build with `--features hosted-client` for opt-in TLS appliance sync.";

#[cfg(feature = "hosted-client")]
pub(super) const HOSTED_LONG_ABOUT: &str = "Manage local enrollment pins, signed policies, sync gates, and opt-in TLS appliance sync.\n\nLocal pin, policy-import, and sync-gate subcommands operate offline; opt-in TLS subcommands (`policy-pull`, `proof-push`, `sync-status`) and HTTPS `--from-bundle` fetches contact the pinned governance appliance only when sync is enabled.";

pub(super) const CLI_AFTER_HELP: &str = concat!(
    "\
Additional help topics:
  ord help revsets     Complete revset syntax, operators, and all 17 functions
  ord help templates   Complete log template placeholders, escapes, and styling rules

Experimental preview commands (hidden from the default list):
",
    hosted_run_line!()
);

pub(super) const REVSETS_HELP: &str = "\
Ordinality Revset Syntax Guide

SYMBOLS
  @                     Working-copy revision in the current view
  <branch>              Local branch name (exact match takes priority over operators/aliases)
  tag:<name>            Explicit tag lookup
  remote:<name>         Explicit remote-tracking branch (also refs/remotes/<name>)
  <change_id>           Change_ID prefix (letters k-z, at least 4 characters)
  <revision>            Revision hex digest prefix (at least 6 hex digits, optional <hash>: prefix)
  run:<prefix>          After-run working-copy revision of an agent run
  run:<prefix>:before   Pre-run working-copy revision of an agent run
  <alias>               Revset alias defined under revset-alias.<name>

PARENT OFFSETS
  rev-                  First parent (repeatable: @--, main-)
  rev~N                 Walk N first-parents (N >= 1, e.g. @~2, main~3)
  rev^ / rev^N          1-indexed parent selector (N >= 1, e.g. @^2 for second merge parent)

OPERATORS (highest to lowest precedence)
  (expr)                Grouping
  A..B                  Revisions reachable from B that are not ancestors of A
  ..B                   Ancestors of B (inclusive)
  A..                   Revisions reachable from any head that are not ancestors of A
  A & B                 Set intersection
  A ~ B                 Set difference (in A and not in B)
  A | B                 Set union

FUNCTIONS (17 built-in)
  all()                 All revisions reachable from @, branches, tags, and remotes
  heads([x])            Heads of x (or of all() when omitted)
  ancestors(x)          x and all of its ancestors
  descendants(x)        x and all of its descendants
  children(x)           Direct children of revisions in x
  parents(x)            Direct parents of revisions in x
  conflicts()           Revisions whose tree contains conflict entries
  files(path)           Revisions that changed repository-relative path
  diff_contains(p[,f])  Revisions whose diff matches regex p (optionally restricted to path f)
  empty()               Revisions with no tree changes relative to their first parent
  merges()              Revisions with two or more parents
  description(text)     Revisions whose description contains text (case-insensitive)
  author(text)          Revisions whose signer or Git author contains text (case-insensitive)
  agent([text])         Revisions created by an agent run (optionally matching workload/run text)
  mine()                Revisions signed by this computer's local device key
  after(date)           Revisions at or after date (YYYY-MM-DD, RFC 3339 UTC, 7d, 2h, today, yesterday, now)
  before(date)          Revisions at or before date

EXAMPLES
  ord log -r 'main..@'
  ord log -r 'ancestors(@) & author(alice)'
  ord log -r 'heads() | conflicts()'
  ord log -r 'after(7d) & files(crates/pqvcs-cli/src/revset.rs)'
";

pub(super) const TEMPLATES_HELP: &str = "\
Ordinality Log Template Syntax Guide

USAGE
  ord log -T '<TEMPLATE>'
  ord config set log.template '<TEMPLATE>'

PLACEHOLDERS (14 canonical + 4 shorthands)
  {change_id}           Full 32-character Change_ID (shortest-unique prefix highlighted)
  {change_id_short}     Short 8-character Change_ID prefix (shorthand: {change})
  {revision}            Full hex Revision digest (shorthand: {commit_id})
  {revision_short}      Short 12-character Revision hex prefix (shorthand: {rev})
  {time}                Timestamp (relative age on TTY or --time=relative; UTC otherwise)
  {signer}              Signer label (you / agent / other device)
  {description}         Escaped revision description (shorthand: {desc})
  {branches}            Comma-separated escaped local branch names
  {tags}                Comma-separated escaped tag names
  {git}                 Mapped 12-character Git commit hex, if colocated
  {git_author}          Escaped observed Git author, if any
  {git_committer}       Escaped observed Git committer, if any
  {op_tag}              Operation tag (rescue / run closed), if any
  {working_copy}        '@' for the working-copy revision, empty otherwise

ESCAPES
  {{ / }}               Literal '{' or '}'
  \\n, \\t, \\\\          Newline, tab, or literal backslash
  \\{, \\}              Literal '{' or '}'

STYLING & COLOR
  Custom templates follow the same presentation rules as default 'ord log':
  - Shortest-unique Change_ID and Revision prefixes are highlighted on TTYs
  - Branches, tags, timestamps, signers, git hashes, op tags, and '@' use semantic ANSI colors
  - Pipes, NO_COLOR, TERM=dumb, and --color=never emit zero ANSI escape bytes
  - All untrusted repository bytes are escaped before rendering

EXAMPLES
  ord log -T '{working_copy} {change_id_short} {time} {branches} {description}'
  ord log --no-graph -T '{change} {rev} {signer} {desc}'
";

/// Returns the built-in topic text when `args` (excluding argv[0]) invoke
/// `[global_flags...] help revsets` or `[global_flags...] help templates`.
pub(super) fn help_topic_text(args: &[OsString]) -> Option<&'static str> {
    let cmd_idx = skip_global_flags(args, 0)?;
    let [cmd, topic] = args.get(cmd_idx..)? else {
        return None;
    };
    if cmd.as_os_str() != OsStr::new("help") {
        return None;
    }
    match topic.to_str()? {
        "revsets" => Some(REVSETS_HELP),
        "templates" => Some(TEMPLATES_HELP),
        _ => None,
    }
}

mod top_level;

#[cfg(test)]
pub(super) use top_level::{
    match_top_level_help_kind, TopLevelHelpKind, TOP_LEVEL_LONG_HELP_ANSI,
    TOP_LEVEL_LONG_HELP_PLAIN, TOP_LEVEL_SHORT_HELP_ANSI, TOP_LEVEL_SHORT_HELP_PLAIN,
};
pub(super) use top_level::{resolve_top_level_help, TopLevelHelpStream};

#[cfg(test)]
pub(super) mod tests;
