//! Built-in CLI help topics, categorized top-level help, and `ord help <topic>` lookup.
use super::dispatch::TopCommand;
use crate::term::{ColorChoice, Style, Verbosity};
use clap::builder::{StyledStr, Styles as ClapStyles};
use clap::Command as ClapCommand;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::sync::OnceLock;
#[cfg(not(feature = "hosted-client"))]
pub(super) const CLI_SHORT_AFTER_HELP: &str = "\
Run `ord --help` for all 60 commands, or `ord help --all` for hidden commands and additional help topics.
Companion binaries: run `ord-tui` (interactive terminal UI) or `ord-mcp` (MCP stdio server).";
#[cfg(feature = "hosted-client")]
pub(super) const CLI_SHORT_AFTER_HELP: &str = "\
Run `ord --help` for all 61 commands, or `ord help --all` for hidden commands and additional help topics.
Companion binaries: run `ord-tui` (interactive terminal UI) or `ord-mcp` (MCP stdio server).";

pub(super) struct HelpCategory {
    pub(super) heading: &'static str,
    pub(super) commands: &'static [&'static str],
}

/// Core everyday commands shown in compact short help (`ord -h` and bare `ord`).
pub(super) const CORE_COMMANDS: &[&str] = &[
    "init", "clone", "fetch", "pull", "push", "status", "diff", "save", "branch", "switch",
    "resolve", "log", "undo", "redo", "verify", "proof", "doctor", "agent", "git", "pr",
];

/// Hidden and compatibility commands shown in `ord help --all`.
pub(super) const HIDDEN_COMMANDS: &[&str] = &[
    #[cfg(not(feature = "hosted-client"))]
    "hosted",
    "sparse",
];

/// Top-level command categories matching `README.md`'s command reference.
pub(super) const COMMAND_CATEGORIES: &[HelpCategory] = &[
    HelpCategory {
        heading: "Repository and everyday workflow",
        commands: &[
            "init",
            "clone",
            "fetch",
            "pull",
            "push",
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
            "clean",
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
            "fix",
            "split",
            "abandon",
            "rebase",
            "merge",
            "duplicate",
            "cherry-pick",
            "revert",
            "resolve",
            "edit",
            "next",
            "prev",
        ],
    },
    HelpCategory {
        heading: "Agent control, proofs, and verification",
        commands: &[
            "agent",
            "proof",
            "bundle",
            "verify",
            "provenance",
            "who",
            "key",
            #[cfg(feature = "hosted-client")]
            "hosted",
        ],
    },
    HelpCategory {
        heading: "Inspection and Git colocation",
        commands: &[
            "context",
            "show",
            "range-diff",
            "log",
            "evolog",
            "op",
            "file",
            "blame",
            "archive",
            "bisect",
            "git",
            "pr",
            "rehearse",
        ],
    },
];

fn clap_header_style() -> clap::builder::styling::Style {
    *ClapStyles::default().get_header()
}

fn clap_literal_style() -> clap::builder::styling::Style {
    *ClapStyles::default().get_literal()
}

fn styled_categorized_help_template() -> StyledStr {
    let header = clap_header_style();
    let mut template = StyledStr::new();
    let _ = write!(
        template,
        "{{about-with-newline}}\n\
         {{usage-heading}} {{usage}}\n\n\
         {{before-help}}\
         {header}Options:{header:#}\n\
         {{options}}{{after-help}}"
    );
    template
}

fn styled_cli_after_help() -> StyledStr {
    let header = clap_header_style();
    let literal = clap_literal_style();
    let mut out = StyledStr::new();
    let _ = write!(
        out,
        "{header}Additional help topics:{header:#}\n  \
         {literal}ord help revsets{literal:#}        Complete revset syntax, operators, and all 24 functions\n  \
         {literal}ord help templates{literal:#}      Complete log template placeholders, combinators, and styling rules\n  \
         {literal}ord help git-migration{literal:#}  Git-to-ord command equivalence table and mental-model guide\n\n\
         {header}Companion binaries:{header:#}\n  \
         {literal}ord-tui{literal:#}              Opt-in Ratatui terminal UI over `ord --json` (standalone companion binary)\n  \
         {literal}ord-mcp{literal:#}              Opt-in MCP stdio server over `ord --json` for coding agents (standalone companion binary)"
    );
    out
}

fn write_styled_command_row(
    out: &mut String,
    name: &str,
    about: &str,
    aliases: &[&str],
    name_width: usize,
) {
    let literal = clap_literal_style();
    let pad = name_width.saturating_sub(name.len());
    if aliases.is_empty() {
        let _ = writeln!(out, "  {literal}{name}{literal:#}{:pad$}  {about}", "");
    } else {
        let _ = writeln!(
            out,
            "  {literal}{name}{literal:#}{:pad$}  {about} [aliases: {}]",
            "",
            aliases.join(", ")
        );
    }
}

fn format_static_command_list(
    out: &mut String,
    commands: &[&str],
    name_width: usize,
    include_hidden: bool,
) {
    for &name in commands {
        let Some(top) = TopCommand::from_name(name) else {
            continue;
        };
        if !include_hidden && top.is_hidden() {
            continue;
        }
        write_styled_command_row(out, name, top.about(), top.visible_aliases(), name_width);
    }
}

pub(super) fn cached_categorized_help_sections(
) -> (&'static StyledStr, &'static StyledStr, &'static StyledStr) {
    static SECTIONS: OnceLock<(StyledStr, StyledStr, StyledStr)> = OnceLock::new();
    let (compact, full, all) = SECTIONS.get_or_init(|| {
        let header = clap_header_style();
        let core_name_width = CORE_COMMANDS
            .iter()
            .filter(|&&name| TopCommand::from_name(name).is_some_and(|t| !t.is_hidden()))
            .map(|name| name.len())
            .max()
            .unwrap_or(0);
        let mut compact_sections = String::with_capacity(1536);
        let _ = writeln!(compact_sections, "{header}Core commands:{header:#}");
        format_static_command_list(&mut compact_sections, CORE_COMMANDS, core_name_width, false);
        let compact_len = compact_sections.trim_end_matches('\n').len();
        compact_sections.truncate(compact_len);
        let compact_sections = StyledStr::from(compact_sections);

        let full_name_width = COMMAND_CATEGORIES
            .iter()
            .flat_map(|cat| cat.commands.iter())
            .filter(|&&name| TopCommand::from_name(name).is_some_and(|t| !t.is_hidden()))
            .map(|name| name.len())
            .max()
            .unwrap_or(0);
        let mut full_sections = String::with_capacity(4608);
        for (idx, category) in COMMAND_CATEGORIES.iter().enumerate() {
            if idx > 0 {
                full_sections.push('\n');
            }
            let _ = writeln!(full_sections, "{header}{}:{header:#}", category.heading);
            format_static_command_list(
                &mut full_sections,
                category.commands,
                full_name_width,
                false,
            );
        }
        let full_len = full_sections.trim_end_matches('\n').len();
        full_sections.truncate(full_len);
        let full_sections = StyledStr::from(full_sections);

        let all_name_width = full_name_width.max(
            HIDDEN_COMMANDS
                .iter()
                .map(|name| name.len())
                .max()
                .unwrap_or(0),
        );
        let mut all_sections = String::with_capacity(full_len.saturating_add(512));
        for (idx, category) in COMMAND_CATEGORIES.iter().enumerate() {
            if idx > 0 {
                all_sections.push('\n');
            }
            let _ = writeln!(all_sections, "{header}{}:{header:#}", category.heading);
            format_static_command_list(&mut all_sections, category.commands, all_name_width, false);
        }
        if !HIDDEN_COMMANDS.is_empty() {
            all_sections.push('\n');
            let _ = writeln!(
                all_sections,
                "{header}Hidden and compatibility commands:{header:#}"
            );
            format_static_command_list(&mut all_sections, HIDDEN_COMMANDS, all_name_width, true);
        }
        let all_len = all_sections.trim_end_matches('\n').len();
        all_sections.truncate(all_len);
        let all_sections = StyledStr::from(all_sections);

        (compact_sections, full_sections, all_sections)
    });
    (compact, full, all)
}

/// Applies the cached compact core-command short help (`-h` / bare `ord`) and
/// five-category full top-level command listing (`--help` / `help`) to a
/// minimal root command without constructing all subcommands or a runtime
/// `BTreeMap`.
pub(super) fn with_cached_categorized_help(cmd: ClapCommand) -> ClapCommand {
    let (compact_sections, full_sections, _) = cached_categorized_help_sections();
    cmd.before_help(compact_sections.clone())
        .before_long_help(full_sections.clone())
        .after_help(CLI_SHORT_AFTER_HELP)
        .after_long_help(styled_cli_after_help())
        .help_template(styled_categorized_help_template())
}

/// Applies the cached `--all` top-level help listing (visible categories plus
/// hidden/compatibility commands) for `ord help --all`.
pub(super) fn with_cached_all_categorized_help(cmd: ClapCommand) -> ClapCommand {
    let (compact_sections, _, all_sections) = cached_categorized_help_sections();
    cmd.before_help(compact_sections.clone())
        .before_long_help(all_sections.clone())
        .after_help(CLI_SHORT_AFTER_HELP)
        .after_long_help(styled_cli_after_help())
        .help_template(styled_categorized_help_template())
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
        let alias_refs: Vec<&str> = aliases.iter().map(String::as_str).collect();
        write_styled_command_row(out, name, about, &alias_refs, name_width);
    }
}

/// Applies compact core-command short help (`-h` / bare `ord`) and the
/// five-category full top-level command listing (`--help` / `help` /
/// `help --all`) to `ord`'s root `clap::Command` while keeping all subcommand
/// definitions, aliases, hidden commands, global options, and `CLI_AFTER_HELP`
/// topics intact.
pub(super) fn with_categorized_help(cmd: ClapCommand) -> ClapCommand {
    let header = clap_header_style();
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
    let mut compact_sections = String::with_capacity(1536);
    let _ = writeln!(compact_sections, "{header}Core commands:{header:#}");
    format_command_list(
        &mut compact_sections,
        CORE_COMMANDS,
        &subcommands,
        core_name_width,
    );
    let compact_len = compact_sections.trim_end_matches('\n').len();
    compact_sections.truncate(compact_len);
    let compact_sections = StyledStr::from(compact_sections);

    let full_name_width = COMMAND_CATEGORIES
        .iter()
        .flat_map(|cat| cat.commands.iter())
        .filter(|&&name| subcommands.contains_key(name))
        .map(|name| name.len())
        .max()
        .unwrap_or(0);
    let mut full_sections = String::with_capacity(4608);
    for (idx, category) in COMMAND_CATEGORIES.iter().enumerate() {
        if idx > 0 {
            full_sections.push('\n');
        }
        let _ = writeln!(full_sections, "{header}{}:{header:#}", category.heading);
        format_command_list(
            &mut full_sections,
            category.commands,
            &subcommands,
            full_name_width,
        );
    }
    let full_len = full_sections.trim_end_matches('\n').len();
    full_sections.truncate(full_len);
    let full_sections = StyledStr::from(full_sections);

    cmd.before_help(compact_sections)
        .before_long_help(full_sections)
        .after_help(CLI_SHORT_AFTER_HELP)
        .after_long_help(styled_cli_after_help())
        .help_template(styled_categorized_help_template())
}

/// Applies the `--all` categorized top-level listing (including hidden and
/// compatibility commands) to `ord`'s full `clap::Command`.
#[cfg(test)]
pub(super) fn with_all_categorized_help(cmd: ClapCommand) -> ClapCommand {
    let header = clap_header_style();
    let all_subcommands: BTreeMap<String, (String, Vec<String>)> = cmd
        .get_subcommands()
        .filter(|sub| sub.get_name() != "help")
        .map(|sub| {
            let about = sub.get_about().map(|s| s.to_string()).unwrap_or_default();
            let aliases = sub.get_visible_aliases().map(str::to_owned).collect();
            (sub.get_name().to_owned(), (about, aliases))
        })
        .collect();
    let visible_subcommands: BTreeMap<String, (String, Vec<String>)> = cmd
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
        .filter(|&&name| visible_subcommands.contains_key(name))
        .map(|name| name.len())
        .max()
        .unwrap_or(0);
    let mut compact_sections = String::with_capacity(1536);
    let _ = writeln!(compact_sections, "{header}Core commands:{header:#}");
    format_command_list(
        &mut compact_sections,
        CORE_COMMANDS,
        &visible_subcommands,
        core_name_width,
    );
    let compact_len = compact_sections.trim_end_matches('\n').len();
    compact_sections.truncate(compact_len);
    let compact_sections = StyledStr::from(compact_sections);

    let all_name_width = COMMAND_CATEGORIES
        .iter()
        .flat_map(|cat| cat.commands.iter())
        .filter(|&&name| visible_subcommands.contains_key(name))
        .chain(
            HIDDEN_COMMANDS
                .iter()
                .filter(|&&name| all_subcommands.contains_key(name)),
        )
        .map(|name| name.len())
        .max()
        .unwrap_or(0);
    let mut all_sections = String::with_capacity(5120);
    for (idx, category) in COMMAND_CATEGORIES.iter().enumerate() {
        if idx > 0 {
            all_sections.push('\n');
        }
        let _ = writeln!(all_sections, "{header}{}:{header:#}", category.heading);
        format_command_list(
            &mut all_sections,
            category.commands,
            &visible_subcommands,
            all_name_width,
        );
    }
    if !HIDDEN_COMMANDS.is_empty() {
        all_sections.push('\n');
        let _ = writeln!(
            all_sections,
            "{header}Hidden and compatibility commands:{header:#}"
        );
        format_command_list(
            &mut all_sections,
            HIDDEN_COMMANDS,
            &all_subcommands,
            all_name_width,
        );
    }
    let all_len = all_sections.trim_end_matches('\n').len();
    all_sections.truncate(all_len);
    let all_sections = StyledStr::from(all_sections);

    cmd.before_help(compact_sections)
        .before_long_help(all_sections)
        .after_help(CLI_SHORT_AFTER_HELP)
        .after_long_help(styled_cli_after_help())
        .help_template(styled_categorized_help_template())
}

pub(super) const CLI_ABOUT: &str = "Local-first signed, undoable version control with Git colocation, coding-agent attribution, offline proof verification, and optional self-hosted governance appliance sync";

// Shared with the pre-rendered text in `help/top_level.rs`, so the
// `hosted-client` wording cannot drift between the two.
#[cfg(not(feature = "hosted-client"))]
macro_rules! cli_long_about {
    () => {
        "Local-first signed, undoable version control with Git colocation, coding-agent attribution, offline proof verification, and optional self-hosted governance appliance sync.\n\nEarly developer preview: runs locally with no remote server or daemon, contacting the network only for `ord clone`, `ord fetch`, `ord pull`, `ord push`, `ord pr`, `ord git` remote commands (`clone`, `fetch`, `pull`, `push`, `remote`, `lfs`, `submodule`), and `ord rehearse` subcommands with `--github` or `--forge` (plus `--remote` and `--repo`). `ord hosted` manages local-only pins and policies offline in default builds (build with `--features hosted-client` for opt-in TLS appliance sync). Every change is recorded as a signed operation, and `ord undo` takes it back."
    };
}
#[cfg(feature = "hosted-client")]
macro_rules! cli_long_about {
    () => {
        "Local-first signed, undoable version control with Git colocation, coding-agent attribution, offline proof verification, and optional self-hosted governance appliance sync.\n\nEarly developer preview built with opt-in `hosted-client` TLS appliance sync (`--features hosted-client`): runs locally by default with no background daemon, contacting the network only for explicit Git/forge commands (`ord clone`, `ord fetch`, `ord pull`, `ord push`, `ord pr`, `ord git` remote commands (`clone`, `fetch`, `pull`, `push`, `remote`, `lfs`, `submodule`), and `ord rehearse` subcommands with `--github` or `--forge`, plus `--remote` and `--repo`) or opt-in `ord hosted` TLS appliance sync. Every change is recorded as a signed operation, and `ord undo` takes it back."
    };
}
#[cfg(not(feature = "hosted-client"))]
macro_rules! hosted_about {
    () => {
        "Manage local-only enrollment pins, signed policies, and sync gates (offline build by default; no remote server)"
    };
}
#[cfg(feature = "hosted-client")]
macro_rules! hosted_about {
    () => {
        "Manage local enrollment pins, signed policies, sync gates, and opt-in TLS appliance sync"
    };
}

pub(super) const CLI_LONG_ABOUT: &str = cli_long_about!();
pub(super) const HOSTED_ABOUT: &str = hosted_about!();

#[cfg(not(feature = "hosted-client"))]
pub(super) const HOSTED_LONG_ABOUT: &str = "Manage local-only enrollment pins, signed policies, and sync gates (offline build by default; no remote server).\n\nIn default builds, these subcommands manage local pins and policy state offline and never contact a remote host. Build with `--features hosted-client` for opt-in TLS appliance sync.";

#[cfg(feature = "hosted-client")]
pub(super) const HOSTED_LONG_ABOUT: &str = "Manage local enrollment pins, signed policies, sync gates, and opt-in TLS appliance sync.\n\nLocal pin, policy-import, and sync-gate subcommands operate offline; opt-in TLS subcommands (`login`, `policy-pull`, `proof-push`, `sync-status`) and HTTPS `--from-bundle` fetches contact the pinned governance appliance only when sync is enabled.";

pub(super) const CLI_AFTER_HELP: &str = "\
Additional help topics:
  ord help revsets        Complete revset syntax, operators, and all 24 functions
  ord help templates      Complete log template placeholders, combinators, and styling rules
  ord help git-migration  Git-to-ord command equivalence table and mental-model guide

Companion binaries:
  ord-tui              Opt-in Ratatui terminal UI over `ord --json` (standalone companion binary)
  ord-mcp              Opt-in MCP stdio server over `ord --json` for coding agents (standalone companion binary)";

pub(super) const REVSETS_HELP: &str = "\
Ordinality Revset Syntax Guide

SYMBOLS
  @                     Working-copy revision in the current workspace
  <workspace>@          Working-copy revision of the named workspace (e.g. default@)
  <branch>              Local branch name (exact match takes priority over operators/aliases)
  tag:<name>            Explicit tag lookup
  remote:<name>         Explicit remote-tracking branch (also refs/remotes/<name>)
  <change_id>           Change_ID prefix (letters k-z, at least 4 characters)
  <revision>            Revision hex digest prefix (at least 6 hex digits, optional <hash>: prefix)
  run:<prefix>          After-run working-copy revision of an agent run
  run:<prefix>:before   Pre-run working-copy revision of an agent run
  <alias>               Revset alias defined under revset-alias.<name>

PARENT OFFSETS
  rev-                  First parent (repeatable: @--, main-, default@-)
  rev~N                 Walk N first-parents (N >= 1, e.g. @~2, main~3)
  rev^ / rev^N          1-indexed parent selector (N >= 1, e.g. @^2 for second merge parent)

OPERATORS (highest to lowest precedence)
  (expr)                Grouping
  A..B                  Revisions reachable from B that are not ancestors of A
  ..B                   Ancestors of B (inclusive)
  A..                   Revisions reachable from any head that are not ancestors of A
  A::B                  Inclusive DAG range: descendants of A that are also ancestors of B
  ::B                   Ancestors of B (inclusive, equivalent to ancestors(B))
  A::                   Descendants of A (inclusive, equivalent to descendants(A))
  A & B                 Set intersection
  A ~ B                 Set difference (in A and not in B)
  A | B                 Set union

FUNCTIONS (24 built-in)
  all()                 All revisions reachable from @, workspaces, branches, tags, and remotes
  heads([x])            Heads of x (or of all() when omitted)
  roots(x)              Roots of x (revisions in x with no parent in x)
  ancestors(x)          x and all of its ancestors
  descendants(x)        x and all of its descendants
  children(x)           Direct children of revisions in x
  parents(x)            Direct parents of revisions in x
  fork_point(x)         Common ancestor head(s) (merge base) of all revisions in x
  working_copies()      Working-copy revisions across all workspaces
  trunk()               Default trunk branch (configurable via revset.trunk)
  mutable()             Revisions not in immutable() (equivalent to all() ~ immutable())
  immutable()           Ancestors of trunk, tags, and remotes (configurable via revset.immutable_heads)
  bookmarks([pattern])  Revisions pointed to by local branches (optionally matching pattern/glob)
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

CONFIGURATION
  revset.trunk            Override trunk() revset (default: origin/main..trunk or local main..trunk)
  revset.immutable_heads  Override immutable() head set (default: trunk, tags, and remote branches)

EXAMPLES
  ord log -r 'trunk()..@'
  ord log -r 'working_copies() | ::default@'
  ord log -r 'mutable() & ancestors(@)'
  ord log -r 'fork_point(main | @)::main'
  ord log -r 'after(7d) & files(crates/pqvcs-cli-engine/src/revset.rs)'
";

pub(super) const TEMPLATES_HELP: &str = "\
Ordinality Log Template Syntax Guide

USAGE
  ord log -T '<TEMPLATE|PRESET|ALIAS>'
  ord config set log.template '<TEMPLATE|PRESET|ALIAS>'
  ord config set template-alias.<name> '<TEMPLATE>'

BUILT-IN PRESETS
  oneline                  Single-line change ID, branches/tags, and first-line description
  compact                  Short change ID, revision, timestamp, branches/tags, status, first line
  detailed                 Change ID, revision, timestamp, signer, metadata, and full description
  full                     Full change and revision IDs, parents, metadata, and full description

TEMPLATE ALIASES
  Define reusable named templates with 'ord config set [--global|--local] template-alias.<name> <value>'.
  Local aliases override global aliases. Aliases may reference built-in presets or chain to other
  aliases (up to 16 hops; cycles are rejected). Built-in preset names cannot be shadowed.

PLACEHOLDERS (20 canonical + 4 shorthands)
  {change_id}              Full 32-character Change_ID (shortest-unique prefix highlighted)
  {change_id_short}        Short 8-character Change_ID prefix (shorthand: {change})
  {revision}               Full hex Revision digest (shorthand: {commit_id})
  {revision_short}         Short 12-character Revision hex prefix (shorthand: {rev})
  {time}                   Timestamp (relative age on TTY or --time=relative; UTC otherwise)
  {signer}                 Signer label (you / agent / other device)
  {description}            Escaped revision description (shorthand: {desc})
  {description_first_line} First line of escaped revision description
  {branches}               Comma-separated escaped local branch names
  {tags}                   Comma-separated escaped tag names
  {git}                    Mapped 12-character Git commit hex, if colocated
  {git_author}             Escaped observed Git author, if any
  {git_committer}          Escaped observed Git committer, if any
  {op_tag}                 Operation tag (rescue / run closed), if any
  {working_copy}           '@' for the working-copy revision, empty otherwise
  {conflict}               'conflict' when the revision tree contains conflicts, empty otherwise
  {empty}                  'empty' when the revision has no tree changes, empty otherwise
  {immutable}              'immutable' when the revision is in immutable(), empty otherwise
  {parents}                Space-separated short parent revision hex prefixes
  {workspaces}             Comma-separated escaped <workspace>@ names at this revision

EXPRESSION COMBINATORS
  Templates may be written as '{placeholder}' strings, as top-level combinator
  expressions, or with combinators embedded inside '{...}':
  if(cond, then[, else])   Render 'then' when cond is non-empty, otherwise 'else' (or '')
  separate(sep, a, b, ...) Join non-empty rendered arguments with sep
  label(style, expr)       Apply semantic ANSI style to expr (warning, conflict, error, ok,
                           working_copy, dim, branch, header, bold, timestamp, change_id,
                           revision_id, added, modified, deleted)
  truncate_end(width, expr) Truncate expr to at most width visible characters
  a ++ b / !expr           Concatenate expressions / negate truthiness in expression context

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
  ord log -T oneline
  ord log -T compact
  ord config set --global template-alias.short '{change_id_short} {branches} {description_first_line}'
  ord log -T short
  ord log -T '{working_copy} {change_id_short} {time} {branches} {description}'
  ord log -T 'if(empty, \"(empty)\", description_first_line)'
  ord log -T 'separate(\" \", change_id_short, label(\"warning\", conflict), truncate_end(50, description_first_line))'
  ord log --no-graph -T '{change} {workspaces} {if(immutable, \"[imm]\", \"[mut]\")} {description_first_line}'
";

/// Built-in help guide topics served by `ord help <topic>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HelpTopic {
    Revsets,
    Templates,
    GitMigration,
}

impl HelpTopic {
    pub(super) const fn raw_text(self) -> &'static str {
        match self {
            Self::Revsets => REVSETS_HELP,
            Self::Templates => TEMPLATES_HELP,
            Self::GitMigration => git_migration::GIT_MIGRATION_HELP,
        }
    }
}

/// Parsed built-in help topic request together with presentation-relevant
/// global flags extracted from leading and trailing positions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct HelpTopicRequest {
    pub(super) topic: HelpTopic,
    pub(super) color: Option<ColorChoice>,
    pub(super) no_pager: bool,
    pub(super) json: bool,
    pub(super) quiet: bool,
    pub(super) verbose: bool,
}

impl HelpTopicRequest {
    pub(super) const fn verbosity(self) -> Verbosity {
        Verbosity::from_flags(self.quiet, self.verbose)
    }
}

/// Parses `args` (excluding `argv[0]`) as `[global_flags...] help [global_flags...]
/// <topic> [global_flags...]` for built-in topics (`revsets`, `templates`).
///
/// Any unknown, invalid, duplicate, or conflicting flag returns `None` so
/// execution falls through to `clap` error reporting.
pub(super) fn parse_help_topic(args: &[OsString]) -> Option<HelpTopicRequest> {
    let mut scanner = top_level::GlobalFlagScanner::default();
    let cmd_idx = scanner.consume_all(args, 0)?;
    if args.get(cmd_idx)?.as_os_str() != OsStr::new("help") {
        return None;
    }
    let topic_idx = scanner.consume_all(args, cmd_idx.saturating_add(1))?;
    let topic = match args.get(topic_idx)?.to_str()? {
        "revsets" => HelpTopic::Revsets,
        "templates" => HelpTopic::Templates,
        "git-migration" => HelpTopic::GitMigration,
        _ => return None,
    };
    let end_idx = scanner.consume_all(args, topic_idx.saturating_add(1))?;
    if end_idx != args.len() {
        return None;
    }
    Some(HelpTopicRequest {
        topic,
        color: scanner.color,
        no_pager: scanner.no_pager,
        json: scanner.json,
        quiet: scanner.quiet,
        verbose: scanner.verbose,
    })
}

/// Formats a built-in help topic using `style`.
///
/// When `style` is disabled, returns the static plain text unchanged with zero
/// `0x1b` escape bytes.
pub(super) fn format_help_topic(topic: HelpTopic, style: Style) -> String {
    let raw = topic.raw_text();
    if !style.is_enabled() {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len().saturating_add(512));
    for line in raw.split_inclusive('\n') {
        let (body, ending) = match line.strip_suffix('\n') {
            Some(stripped) => (stripped, "\n"),
            None => (line, ""),
        };
        if body.is_empty() {
            out.push_str(ending);
            continue;
        }
        if !body.starts_with(' ') {
            out.push_str(&style.header(body));
            out.push_str(ending);
            continue;
        }
        if let Some(after_ord) = body.strip_prefix("  ord ") {
            out.push_str("  ");
            out.push_str(&style.header("ord"));
            out.push(' ');
            if let Some(space_idx) = after_ord.find(' ') {
                if let (Some(subcmd), Some(rest)) =
                    (after_ord.get(..space_idx), after_ord.get(space_idx..))
                {
                    out.push_str(&style.header(subcmd));
                    out.push_str(rest);
                } else {
                    out.push_str(after_ord);
                }
            } else {
                out.push_str(&style.header(after_ord));
            }
            out.push_str(ending);
            continue;
        }
        if let Some(rest) = body.strip_prefix("  ")
            && !rest.starts_with(' ')
            && !rest.starts_with("- ")
        {
            let token_end = rest
                .find("  ")
                .or_else(|| {
                    rest.starts_with('{')
                        .then(|| rest.find("} ").map(|i| i.saturating_add(1)))
                        .flatten()
                })
                .or_else(|| {
                    rest.starts_with("truncate_end(")
                        .then(|| rest.find(") ").map(|i| i.saturating_add(1)))
                        .flatten()
                });
            if let Some(end) = token_end
                && let (Some(token), Some(tail)) = (rest.get(..end), rest.get(end..))
            {
                out.push_str("  ");
                out.push_str(&style.header(token));
                out.push_str(tail);
                out.push_str(ending);
                continue;
            }
        }
        out.push_str(body);
        out.push_str(ending);
    }
    out
}

/// Returns the plain built-in topic text when `args` (excluding argv[0]) invoke
/// `[global_flags...] help <topic> [global_flags...]`.
#[cfg(test)]
pub(super) fn help_topic_text(args: &[OsString]) -> Option<&'static str> {
    parse_help_topic(args).map(|req| req.topic.raw_text())
}

mod git_migration;
pub(super) mod top_level;

#[cfg(test)]
pub(super) use top_level::{
    match_top_level_help_kind, TopLevelHelpKind, TOP_LEVEL_ALL_HELP_ANSI, TOP_LEVEL_ALL_HELP_PLAIN,
    TOP_LEVEL_LONG_HELP_ANSI, TOP_LEVEL_LONG_HELP_PLAIN, TOP_LEVEL_SHORT_HELP_ANSI,
    TOP_LEVEL_SHORT_HELP_PLAIN,
};
pub(super) use top_level::{resolve_top_level_help, TopLevelHelpStream};

#[cfg(test)]
pub(super) mod tests;
