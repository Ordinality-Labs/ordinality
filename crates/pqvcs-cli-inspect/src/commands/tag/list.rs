//! `ord tag list [PATTERN]... [--contains REV] [--points-at REV] [--sort KEY]`
//! read-only tag listing, filtering, and deterministic sorting.

use std::cmp::Ordering;
use std::collections::{hash_map::Entry, HashMap};
use std::fmt::Write as _;

use pqvcs_cli_engine::revset::glob_match;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;

use super::super::log::{prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::super::RunContext;
use super::{classify_tag, format_object_id, load_change, load_tag, load_view};
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::repo::{LockMode, Repo};
use crate::revset::{ancestors_of_cached, resolve_with};
use crate::term::{format_timestamp, shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX};

/// Sort order for `ord tag list --sort <KEY>`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum TagSortKey {
    /// Tag name ascending (default).
    #[default]
    Name,
    /// Tag name descending (`-name`).
    NameDesc,
    /// Semantic / version order ascending (`version`).
    Version,
    /// Semantic / version order descending (`-version`).
    VersionDesc,
    /// Tag creation timestamp ascending (`creatordate`).
    CreatorDate,
    /// Tag creation timestamp descending (`-creatordate`).
    CreatorDateDesc,
}

impl clap::ValueEnum for TagSortKey {
    fn value_variants<'a>() -> &'a [Self] {
        &[
            Self::Name,
            Self::NameDesc,
            Self::Version,
            Self::VersionDesc,
            Self::CreatorDate,
            Self::CreatorDateDesc,
        ]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Name => clap::builder::PossibleValue::new("name"),
            Self::NameDesc => clap::builder::PossibleValue::new("-name"),
            Self::Version => clap::builder::PossibleValue::new("version"),
            Self::VersionDesc => clap::builder::PossibleValue::new("-version"),
            Self::CreatorDate => clap::builder::PossibleValue::new("creatordate"),
            Self::CreatorDateDesc => clap::builder::PossibleValue::new("-creatordate"),
        })
    }
}

/// Arguments of `ord tag list`.
#[derive(Debug, Default)]
pub struct TagListArgs {
    /// Optional glob patterns (`*` and `?`) to filter tag names.
    pub patterns: Vec<String>,
    /// Show only tags whose target revision contains REV as an ancestor.
    pub contains: Option<String>,
    /// Show only tags pointing directly at REV.
    pub points_at: Option<String>,
    /// Sort order (`name`, `-name`, `version`, `-version`, `creatordate`, `-creatordate`).
    pub sort: TagSortKey,
}

struct TagRow<'a> {
    name: &'a [u8],
    rev: &'a ObjectId,
    tag_type: &'static str,
    signed: bool,
    created_at: u64,
    change_id: String,
    rev_hex: String,
}

pub(super) fn list(args: &TagListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let view = match idx.current_view() {
        Some(view_id) => Some(load_view(&repo, view_id)?),
        None => None,
    };

    let contains_rev = args
        .contains
        .as_deref()
        .map(|expr| resolve_with(&repo, repo.store(), &idx, view.as_ref(), expr))
        .transpose()?;
    let points_at_rev = args
        .points_at
        .as_deref()
        .map(|expr| resolve_with(&repo, repo.store(), &idx, view.as_ref(), expr))
        .transpose()?;

    let mut changes: HashMap<ObjectId, Change> = HashMap::new();
    let mut rows: Vec<TagRow<'_>> = Vec::new();
    let need_creator_date = matches!(
        args.sort,
        TagSortKey::CreatorDate | TagSortKey::CreatorDateDesc
    );

    if let Some(view) = &view {
        rows.reserve(view.tags().len());
        for (name, rev) in view.tags() {
            if !args.patterns.is_empty()
                && !args
                    .patterns
                    .iter()
                    .any(|pat| glob_match(name, pat.as_bytes()))
            {
                continue;
            }
            if let Some(ref target) = points_at_rev
                && rev != target
            {
                continue;
            }
            if let Some(ref needle) = contains_rev {
                let ancestors = ancestors_of_cached(repo.store(), [rev.clone()], &mut changes)?;
                if !ancestors.contains(needle) {
                    continue;
                }
            }
            let change = load_change_owned_cached(&repo, &mut changes, rev)?;
            let change_time = change.time;
            let change_id = change.id.render();
            let (tag_type, signed) = classify_tag(&repo, view, name)?;
            let created_at = if need_creator_date {
                match view.tag_object(name) {
                    Some(tag_obj_id) => load_tag(&repo, tag_obj_id)?.time,
                    None => change_time,
                }
            } else {
                change_time
            };
            let rev_hex = hex::encode(rev.digest());
            rows.push(TagRow {
                name: name.as_slice(),
                rev,
                tag_type,
                signed,
                created_at,
                change_id,
                rev_hex,
            });
        }
    }

    sort_rows(&mut rows, args.sort);

    if ctx.is_json() {
        let capacity = 128usize.saturating_add(rows.len().saturating_mul(256));
        let body = json::try_success_stream("tag list", capacity, |w| {
            w.object(|obj| -> Result<(), CliError> {
                obj.field_array("tags", |arr| -> Result<(), CliError> {
                    for row in &rows {
                        let name_esc = crate::display::escape_cow(row.name);
                        let rev_str = format_object_id(row.rev);
                        arr.object(|item| {
                            item.field_str("name", &name_esc);
                            item.field_str("tag_type", row.tag_type);
                            item.field_bool("signed", row.signed);
                            item.field_str("revision", &rev_str);
                            item.field_str("change_id", &row.change_id);
                        });
                    }
                    Ok(())
                })
            })
        })?;
        return ctx.write_stdout(&body);
    }

    let change_unique =
        shortest_unique_prefixes(rows.iter().map(|r| r.change_id.as_str()), MIN_UNIQUE_PREFIX);
    let rev_unique =
        shortest_unique_prefixes(rows.iter().map(|r| r.rev_hex.as_str()), MIN_UNIQUE_PREFIX);
    let presentation = ctx.presentation();
    let style = presentation.style();
    let now_ms = SystemClock.now();

    let mut out = String::new();
    for row in &rows {
        let Some(change) = changes.get(row.rev) else {
            continue;
        };
        let change_u = change_unique
            .get(&row.change_id)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let rev_u = rev_unique
            .get(&row.rev_hex)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let type_badge = if row.tag_type == "lightweight" {
            String::new()
        } else {
            format!(" [{}]", row.tag_type)
        };
        let _ = write!(
            out,
            "{}{}  {} {}  {}",
            style.branch_badge(&escape(row.name)),
            type_badge,
            style.format_unique_prefix(
                prefix(&row.change_id, CHANGE_PREFIX),
                change_u,
                Style::change_id_unique,
            ),
            style.format_unique_prefix(
                prefix(&row.rev_hex, HEX_PREFIX),
                rev_u,
                Style::revision_id_unique,
            ),
            style.timestamp(&format_timestamp(change.time, presentation.time, now_ms)),
        );
        if !change.description.is_empty() {
            out.push_str("  ");
            out.push_str(&escape(&change.description));
        }
        out.push('\n');
    }
    ctx.print_paged(&out)
}

fn load_change_owned_cached<'c>(
    repo: &Repo,
    cache: &'c mut HashMap<ObjectId, Change>,
    id: &ObjectId,
) -> Result<&'c Change, CliError> {
    match cache.entry(id.clone()) {
        Entry::Occupied(entry) => Ok(entry.into_mut()),
        Entry::Vacant(entry) => Ok(entry.insert(load_change(repo, id)?)),
    }
}

fn sort_rows(rows: &mut [TagRow<'_>], sort: TagSortKey) {
    rows.sort_by(|a, b| match sort {
        TagSortKey::Name => a.name.cmp(b.name),
        TagSortKey::NameDesc => b.name.cmp(a.name),
        TagSortKey::Version => compare_versions(a.name, b.name),
        TagSortKey::VersionDesc => compare_versions(b.name, a.name),
        TagSortKey::CreatorDate => a
            .created_at
            .cmp(&b.created_at)
            .then_with(|| a.name.cmp(b.name)),
        TagSortKey::CreatorDateDesc => b
            .created_at
            .cmp(&a.created_at)
            .then_with(|| a.name.cmp(b.name)),
    });
}

/// SemVer-aware natural version comparator with deterministic byte tie-break.
pub(crate) fn compare_versions(a: &[u8], b: &[u8]) -> Ordering {
    let (a_core, a_pre) = split_version_parts(a);
    let (b_core, b_pre) = split_version_parts(b);
    compare_version_segments(a_core, b_core)
        .then_with(|| match (a_pre, b_pre) {
            (Some(pa), Some(pb)) => compare_version_segments(pa, pb),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        })
        .then_with(|| a.cmp(b))
}

fn split_version_parts(raw: &[u8]) -> (&[u8], Option<&[u8]>) {
    let stripped = match (raw.first(), raw.get(1)) {
        (Some(b'v' | b'V'), Some(second)) if second.is_ascii_digit() => raw.get(1..).unwrap_or(raw),
        _ => raw,
    };
    if let Some(pos) = stripped.iter().position(|&b| b == b'-') {
        let core = stripped.get(..pos).unwrap_or(stripped);
        let rest = stripped.get(pos.saturating_add(1)..).unwrap_or(&[]);
        if core.iter().any(u8::is_ascii_digit) {
            return (core, Some(rest));
        }
    }
    (stripped, None)
}

fn compare_version_segments(a: &[u8], b: &[u8]) -> Ordering {
    let (mut ai, mut bi) = (0usize, 0usize);
    while ai < a.len() && bi < b.len() {
        let (Some(&ab), Some(&bb)) = (a.get(ai), b.get(bi)) else {
            break;
        };
        if ab.is_ascii_digit() && bb.is_ascii_digit() {
            let a_end = scan_digits(a, ai);
            let b_end = scan_digits(b, bi);
            let a_num = strip_leading_zeros(a.get(ai..a_end).unwrap_or(&[]));
            let b_num = strip_leading_zeros(b.get(bi..b_end).unwrap_or(&[]));
            let ord = a_num.len().cmp(&b_num.len()).then_with(|| a_num.cmp(b_num));
            if ord != Ordering::Equal {
                return ord;
            }
            ai = a_end;
            bi = b_end;
        } else {
            let ord = ab.cmp(&bb);
            if ord != Ordering::Equal {
                return ord;
            }
            ai = ai.saturating_add(1);
            bi = bi.saturating_add(1);
        }
    }
    a.len().saturating_sub(ai).cmp(&b.len().saturating_sub(bi))
}

fn scan_digits(bytes: &[u8], start: usize) -> usize {
    let mut idx = start;
    while bytes.get(idx).is_some_and(u8::is_ascii_digit) {
        idx = idx.saturating_add(1);
    }
    idx
}

fn strip_leading_zeros(digits: &[u8]) -> &[u8] {
    let mut idx = 0usize;
    while digits.get(idx) == Some(&b'0') {
        idx = idx.saturating_add(1);
    }
    digits.get(idx..).unwrap_or(&[])
}

impl clap::Args for TagListArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("patterns")
                .num_args(0..)
                .value_name("PATTERN")
                .help("Optional glob patterns (`*` and `?`) to filter tag names"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("contains")
                .long("contains")
                .value_name("REV")
                .help("Show only tags whose target revision contains REV as an ancestor"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("points_at")
                .long("points-at")
                .value_name("REV")
                .help("Show only tags pointing directly at REV"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::value_enum::<TagSortKey>("sort")
                .long("sort")
                .value_name("KEY")
                .allow_hyphen_values(true)
                .default_value("name")
                .help("Sort order (`name`, `-name`, `version`, `-version`, `creatordate`, `-creatordate`)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for TagListArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            patterns: pqvcs_cli_runtime::cli_args::take_vec(matches, "patterns")?,
            contains: pqvcs_cli_runtime::cli_args::take_opt(matches, "contains")?,
            points_at: pqvcs_cli_runtime::cli_args::take_opt(matches, "points_at")?,
            sort: pqvcs_cli_runtime::cli_args::take_req(matches, "sort")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
