//! `ord stash {push, list, show, apply, pop, drop}`: store stashed working-copy
//! trees as signed `Change` objects tracked in the signed operation log so
//! `ord undo` and `ord verify` cover stashes, while remaining compatible with
//! legacy `.ord/shelves/<name>.json` manifests.

mod ops;
mod render;
mod show;

use std::path::PathBuf;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use self::render::{render_stash_list, LegacyShelfListRow, StashListRow};
use super::integrate::load_change;
use super::shelve_store::{load_all_shelves, validate_shelf_name, ShelfManifest};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::wc::tree::TreeCache;

const STASH_NAME_PREFIX: &[u8] = b"stash-name: ";

/// Top-level arguments of `ord stash`.
#[derive(Debug, Args)]
pub struct StashArgs {
    /// Stash subcommand (defaults to `list` when omitted).
    #[command(subcommand)]
    pub subcommand: Option<StashCommand>,
}

/// Subcommands of `ord stash`.
#[derive(Debug, Subcommand)]
pub enum StashCommand {
    /// Stash uncommitted working-copy edits and reset the stashed paths to `@-`.
    Push(StashPushArgs),
    /// List active stashes, newest first.
    List(StashListArgs),
    /// Show the diff stored in a stash entry.
    Show(StashShowArgs),
    /// Apply a stashed change onto the working copy using 3-way merge without dropping it.
    Apply(StashApplyArgs),
    /// Apply a stashed change onto the working copy and drop it if the merge is conflict-free.
    Pop(StashPopArgs),
    /// Remove a stashed entry from the active stash stack without applying it.
    Drop(StashDropArgs),
}

/// Arguments of `ord stash push`.
#[derive(Debug, Args)]
pub struct StashPushArgs {
    /// Optional description for the stash entry.
    #[arg(short = 'm', long = "message", value_name = "TEXT")]
    pub message: Option<String>,
    /// Optional name for the stash entry.
    #[arg(long = "name", value_name = "NAME")]
    pub name: Option<String>,
    /// Allow stash push during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Preview what would be stashed without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Optional paths to stash (default: all modified paths).
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Arguments of `ord stash list`.
#[derive(Debug, Args)]
pub struct StashListArgs {}

/// Arguments of `ord stash show`.
#[derive(Debug, Args)]
pub struct StashShowArgs {
    /// Stash index (`0`, `stash@{0}`), stash name, or operation ID prefix (defaults to `0`).
    #[arg(value_name = "STASH")]
    pub(crate) stash: Option<String>,
    /// Show per-file change kinds and line counts instead of unified hunks.
    #[arg(long)]
    pub(crate) stat: bool,
    /// Number of unchanged context lines around each unified diff hunk (defaults to `diff.context` or 3).
    #[arg(short = 'U', long = "context", value_name = "N")]
    pub(crate) context: Option<usize>,
}

/// Arguments of `ord stash apply`.
#[derive(Debug, Args)]
pub struct StashApplyArgs {
    /// Stash index (`0`, `stash@{0}`), stash name, or operation ID prefix (defaults to `0`).
    #[arg(value_name = "STASH")]
    pub(crate) stash: Option<String>,
    /// Allow stash apply during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub(crate) force: bool,
    /// Show what stash apply would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub(crate) dry_run: bool,
}

/// Arguments of `ord stash pop`.
#[derive(Debug, Args)]
pub struct StashPopArgs {
    /// Stash index (`0`, `stash@{0}`), stash name, or operation ID prefix (defaults to `0`).
    #[arg(value_name = "STASH")]
    pub stash: Option<String>,
    /// Allow stash pop during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Show what stash pop would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

/// Arguments of `ord stash drop`.
#[derive(Debug, Args)]
pub struct StashDropArgs {
    /// Stash index (`0`, `stash@{0}`), stash name, or operation ID prefix (defaults to `0`).
    #[arg(value_name = "STASH")]
    pub stash: Option<String>,
    /// Allow stash drop during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Preview dropping the stash without modifying the repository.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

/// One active stash entry reconstructed from the signed operation log.
#[derive(Debug, Clone)]
pub(crate) struct ActiveStash {
    /// The `op_type::STASH_PUSH` operation ID that created this stash.
    pub op_id: ObjectId,
    /// The stashed `Change` object ID (`outputs[1]` of the `STASH_PUSH` op).
    pub revision: ObjectId,
}

/// A resolved stash target: either a signed oplog stash or a legacy `.ord/shelves/` manifest.
#[derive(Debug, Clone)]
pub(crate) enum ResolvedStash {
    Oplog {
        index: usize,
        entry: ActiveStash,
        change: Change,
        name: Option<String>,
        message: Vec<u8>,
    },
    Legacy(ShelfManifest),
}

impl ResolvedStash {
    pub(crate) fn display_label(&self) -> String {
        match self {
            Self::Oplog { index, name, .. } => match name {
                Some(n) => format!("stash@{{{index}}} ({})", escape(n.as_bytes())),
                None => format!("stash@{{{index}}}"),
            },
            Self::Legacy(shelf) => format!("legacy shelf {}", escape(shelf.name.as_bytes())),
        }
    }

    pub(crate) fn json_name(&self) -> String {
        match self {
            Self::Oplog { index, name, .. } => {
                name.clone().unwrap_or_else(|| format!("stash@{{{index}}}"))
            }
            Self::Legacy(shelf) => shelf.name.clone(),
        }
    }

    pub(crate) fn drop_selector_hint(&self) -> String {
        match self {
            Self::Oplog { index, name, .. } => name
                .as_deref()
                .map(|n| escape(n.as_bytes()))
                .unwrap_or_else(|| format!("stash@{{{index}}}")),
            Self::Legacy(shelf) => escape(shelf.name.as_bytes()),
        }
    }
}

/// Dispatches an `ord stash` invocation.
pub fn stash(args: &StashArgs, ctx: &RunContext) -> Result<(), CliError> {
    match &args.subcommand {
        None => list(&StashListArgs {}, ctx),
        Some(StashCommand::Push(a)) => ops::push(a, ctx),
        Some(StashCommand::List(a)) => list(a, ctx),
        Some(StashCommand::Show(a)) => show::show(a, ctx),
        Some(StashCommand::Apply(a)) => ops::apply(a, ctx),
        Some(StashCommand::Pop(a)) => ops::pop(a, ctx),
        Some(StashCommand::Drop(a)) => ops::drop_stash(a, ctx),
    }
}

/// Encodes optional stash name and message into a `Change::description` payload.
///
/// Unnamed stashes store the raw message bytes unchanged for backwards
/// compatibility with existing `op_type::STASH_PUSH` entries.
pub(crate) fn encode_stash_description(name: Option<&str>, message: Option<&str>) -> Vec<u8> {
    let msg = message.unwrap_or("");
    match name {
        None => msg.as_bytes().to_vec(),
        Some(n) if msg.is_empty() => format!("stash-name: {n}").into_bytes(),
        Some(n) => format!("stash-name: {n}\n{msg}").into_bytes(),
    }
}

/// Parses an optional stash name and message body from a `Change::description`.
pub(crate) fn parse_stash_description(raw: &[u8]) -> (Option<&str>, &[u8]) {
    let Some(rest) = raw.strip_prefix(STASH_NAME_PREFIX) else {
        return (None, raw);
    };
    let mut parts = rest.splitn(2, |&b| b == b'\n');
    let head = parts.next().unwrap_or(rest);
    let tail = parts.next().unwrap_or(&[]);
    let Ok(name) = std::str::from_utf8(head) else {
        return (None, raw);
    };
    if validate_shelf_name(name).is_ok() {
        (Some(name), tail)
    } else {
        (None, raw)
    }
}

/// Validates a user-supplied stash name, converting validation errors to `CliError::Stash`.
pub(crate) fn validate_stash_name(name: &str) -> Result<(), CliError> {
    validate_shelf_name(name).map_err(|err| match err {
        CliError::Shelve(msg) => CliError::Stash(msg.replace("shelf", "stash")),
        other => other,
    })
}

/// Replays active stashes from the signed operation log, returned newest-first
/// (index 0 = most recently pushed active stash).
pub(crate) fn active_stashes(idx: &OpIndex) -> Vec<ActiveStash> {
    let mut stack: Vec<ActiveStash> = Vec::new();
    for op in idx.ops() {
        if op.undone {
            continue;
        }
        match op.op_type {
            op_type::STASH_PUSH => {
                if let Some(stashed_rev) = op.created.first() {
                    stack.push(ActiveStash {
                        op_id: op.op_id.clone(),
                        revision: stashed_rev.clone(),
                    });
                }
            }
            op_type::STASH_POP | op_type::STASH_DROP => {
                if let Some(target_op) = &op.second_input {
                    stack.retain(|entry| &entry.op_id != target_op);
                }
            }
            _ => {}
        }
    }
    stack.reverse();
    stack
}

/// Resolves a stash selector across active oplog stashes and legacy
/// `.ord/shelves/<name>.json` manifests.
pub(crate) fn resolve_stash(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    selector: Option<&str>,
) -> Result<ResolvedStash, CliError> {
    let stashes = active_stashes(idx);
    let legacy = load_all_shelves(repo)?;

    if stashes.is_empty() && legacy.is_empty() {
        return Err(CliError::Stash("no stash entries found".to_owned()));
    }

    let Some(raw) = selector else {
        if let Some(entry) = stashes.first() {
            return build_oplog_resolved(store, 0, entry);
        }
        if let Some(shelf) = legacy.into_iter().next() {
            return Ok(ResolvedStash::Legacy(shelf));
        }
        return Err(CliError::Stash("no stash entries found".to_owned()));
    };

    // 1. Explicit `stash@{N}` syntax.
    if let Some(index_str) = raw
        .strip_prefix("stash@{")
        .and_then(|s| s.strip_suffix('}'))
    {
        let index = index_str
            .parse::<usize>()
            .map_err(|_| CliError::Stash(format!("unknown stash '{}'", escape(raw.as_bytes()))))?;
        let entry = stashes
            .get(index)
            .ok_or_else(|| CliError::Stash(format!("stash@{{{index}}} does not exist")))?;
        return build_oplog_resolved(store, index, entry);
    }

    // 2. Pure stack index `N` (when within bounds of active oplog stashes).
    let parsed_index = raw.parse::<usize>().ok();
    if let Some(index) = parsed_index
        && let Some(entry) = stashes.get(index)
    {
        return build_oplog_resolved(store, index, entry);
    }

    // 3. Exact stash name match in active oplog stashes.
    for (index, entry) in stashes.iter().enumerate() {
        let change = load_change(store, &entry.revision)?;
        let (name, msg) = parse_stash_description(&change.description);
        if name == Some(raw) {
            return Ok(ResolvedStash::Oplog {
                index,
                entry: entry.clone(),
                name: name.map(str::to_owned),
                message: msg.to_vec(),
                change,
            });
        }
    }

    // 4. Exact legacy shelf name match in `.ord/shelves/<name>.json`.
    if let Some(shelf) = legacy.into_iter().find(|s| s.name == raw) {
        return Ok(ResolvedStash::Legacy(shelf));
    }

    // If raw was a pure integer out of range and matched no name, report missing index.
    if let Some(index) = parsed_index {
        return Err(CliError::Stash(format!("stash@{{{index}}} does not exist")));
    }

    // 5. Fall back to Op_ID hex prefix match on active oplog stashes.
    let needle = raw.trim().to_ascii_lowercase();
    let matches: Vec<(usize, &ActiveStash)> = stashes
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            let full = entry.op_id.render();
            let digest = hex::encode(entry.op_id.digest());
            full.starts_with(&needle) || digest.starts_with(&needle)
        })
        .collect();
    match matches.as_slice() {
        [(idx_pos, entry)] => build_oplog_resolved(store, *idx_pos, entry),
        [] => Err(CliError::Stash(format!(
            "unknown stash '{}'",
            escape(raw.as_bytes())
        ))),
        _ => Err(CliError::Stash(format!(
            "ambiguous stash selector '{}'",
            escape(raw.as_bytes())
        ))),
    }
}

fn build_oplog_resolved(
    store: &dyn ObjectStore,
    index: usize,
    entry: &ActiveStash,
) -> Result<ResolvedStash, CliError> {
    let change = load_change(store, &entry.revision)?;
    let (name, msg) = parse_stash_description(&change.description);
    Ok(ResolvedStash::Oplog {
        index,
        entry: entry.clone(),
        name: name.map(str::to_owned),
        message: msg.to_vec(),
        change,
    })
}

fn list(_args: &StashListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let stashes = active_stashes(&idx);
    let legacy = load_all_shelves(&repo)?;

    if ctx.is_json() {
        let mut loaded = Vec::with_capacity(stashes.len());
        for entry in &stashes {
            let change = load_change(repo.store(), &entry.revision)?;
            loaded.push((entry, change));
        }
        return json::print_success_stream(ctx, "stash list", |w| {
            w.object(|obj| {
                obj.field_array("stashes", |arr| {
                    for (i, (entry, change)) in loaded.iter().enumerate() {
                        let (opt_name, msg) = parse_stash_description(&change.description);
                        let display_name = opt_name
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("stash@{{{i}}}"));
                        arr.object(|item| {
                            item.field_u64("index", i as u64);
                            item.field_str("name", &display_name);
                            item.field_str("op_id", &entry.op_id.render());
                            item.field_str("revision", &entry.revision.render());
                            item.field_str("change_id", &change.id.render());
                            item.field_str("message", &escape(msg));
                            item.field_u64("time", change.time);
                        });
                    }
                });
                if !legacy.is_empty() {
                    obj.field_array("legacy_shelves", |arr| {
                        for shelf in &legacy {
                            arr.object(|shelf_obj| shelf.write_json(shelf_obj));
                        }
                    });
                }
            });
        });
    }

    let presentation = ctx.presentation();
    let style = presentation.style();
    let now_ms = SystemClock.now();
    let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
    let mut cache = TreeCache::new(repo.store());
    let mut rows = Vec::with_capacity(stashes.len());
    for (i, entry) in stashes.iter().enumerate() {
        let change = load_change(repo.store(), &entry.revision)?;
        let parent_tree = match change.parents.first() {
            Some(parent) => load_change(repo.store(), parent)?.tree,
            None => empty_tree.clone(),
        };
        let file_count = cache.diff_trees(&parent_tree, &change.tree)?.len();
        let (opt_name, msg) = parse_stash_description(&change.description);
        rows.push(StashListRow {
            index: i,
            name: opt_name.map(str::to_owned),
            change_id_full: change.id.render(),
            rev_hex_full: hex::encode(entry.revision.digest()),
            time_ms: change.time,
            file_count,
            description: msg.to_vec(),
        });
    }
    let legacy_rows: Vec<LegacyShelfListRow<'_>> = legacy
        .iter()
        .map(|shelf| LegacyShelfListRow {
            name: &shelf.name,
            time_ms: shelf.created_at,
            message: shelf.message.as_deref(),
        })
        .collect();

    let out = render_stash_list(&rows, &legacy_rows, style, presentation.time, now_ms);
    if !legacy.is_empty() {
        ctx.write_stderr(&format!(
            "note: found {} legacy {} in .ord/shelves/; use 'ord stash show|apply|pop|drop <name>' to inspect or migrate\n",
            legacy.len(),
            if legacy.len() == 1 { "shelf" } else { "shelves" },
        ));
    }
    ctx.print_paged(&out)
}
