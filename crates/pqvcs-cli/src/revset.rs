//! Revision resolution: `@`, local branches, prefixes, and parent offsets
//! (Requirements 11.6, 11.7).
//!
//! - `@` is the Working_Copy_Change's Revision in the current View.
//! - Any branch name in [`View::branches`] resolves to its Revision; exact
//!   branch matching runs before suffix splitting and before prefix matching,
//!   so names containing `-`, `~`, `^`, `/`, `:` or `k`–`z` letters resolve directly.
//! - A Change_ID prefix (letters `k` to `z`, at least 4) names that Change's
//!   latest Revision among all Revisions the Operation_Log names as created,
//!   Rescue_Revisions included.
//! - A Revision prefix (lowercase hex, at least 6, optionally after the
//!   Repository's hash name and a colon, such as `sha384:`) names the
//!   Revision whose digest starts with it.
//! - Any base revision may be followed by repeated `-` suffixes (such as `@-`,
//!   `@--`, `topic-`), `~N` offsets with `N >= 1` (such as `@~2`, `main~3`)
//!   walking `Change.parents.first()`, or `^` / `^N` parent selectors with
//!   `N >= 1` (such as `@^`, `@^1`, `@^2`) selecting the 1-indexed parent.
//!
//! An unknown name or out-of-bounds parent walk is [`CliError::UnknownRevision`];
//! a prefix that matches more than one is [`CliError::AmbiguousRevision`] with
//! up to five candidates.
//!
//! shortcut: prefixes read every created Revision's Change from the store on
//! each call; add a Change_ID index to [`OpIndex`] if that shows in timings.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{ChangeId, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::commands::integrate::load_change;
use crate::commands::tree_path::{self, TreeEntry};
use crate::display::escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::prefs::{LayeredPreferences, MAX_REVSET_ALIAS_DEPTH};
use crate::repo::Repo;
use crate::wc::tree_merge;

/// Shortest Change_ID prefix accepted.
pub const MIN_CHANGE_PREFIX: usize = 4;
/// Shortest Revision prefix accepted, in hex digits.
pub const MIN_REVISION_PREFIX: usize = 6;
/// Most candidates listed for an ambiguous prefix.
const MAX_CANDIDATES: usize = 5;

/// One parent-selection suffix step parsed from a single-revision expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParentStep {
    /// Walk `Change.parents.first()` this many times (`-` or `~N`).
    First(usize),
    /// Select the 1-indexed parent `Change.parents[n - 1]` (`^` or `^N`).
    Nth(usize),
}

/// The Revision `expr` names.
pub fn resolve(repo: &Repo, idx: &OpIndex, expr: &str) -> Result<ObjectId, CliError> {
    let aliases = LayeredPreferences::load(Some(repo.dir()))?.revset_aliases();
    let mut seen = BTreeSet::new();
    resolve_with_aliases(repo, idx, expr, &aliases, &mut seen, 0)
}

fn resolve_with_aliases(
    repo: &Repo,
    idx: &OpIndex,
    expr: &str,
    aliases: &BTreeMap<String, String>,
    seen: &mut BTreeSet<String>,
    depth: usize,
) -> Result<ObjectId, CliError> {
    let unknown = || CliError::UnknownRevision(expr.to_owned());
    if expr.is_empty() {
        return Err(unknown());
    }
    let view = current_view(repo, idx)?;
    let remotes = current_remote_branches(repo, idx)?;
    let mut remaining = expr;
    let mut steps: Vec<ParentStep> = Vec::new();
    loop {
        if let Some(base) = resolve_exact_base(view.as_ref(), &remotes, remaining) {
            return walk_parents(repo, base, &steps, expr);
        }
        if let Some(target) = aliases.get(remaining) {
            if !seen.insert(remaining.to_owned()) {
                return Err(CliError::InvalidRevset(format!(
                    "recursive revset alias '{}'",
                    escape(remaining.as_bytes())
                )));
            }
            if depth >= MAX_REVSET_ALIAS_DEPTH {
                seen.remove(remaining);
                return Err(CliError::InvalidRevset(format!(
                    "revset alias expansion exceeded maximum depth ({MAX_REVSET_ALIAS_DEPTH})"
                )));
            }
            let base = resolve_with_aliases(
                repo,
                idx,
                target.trim(),
                aliases,
                seen,
                depth.saturating_add(1),
            );
            seen.remove(remaining);
            let base = base?;
            return walk_parents(repo, base, &steps, expr);
        }
        if let Some(prefix) = remaining.strip_suffix('-') {
            if prefix.is_empty() {
                return Err(unknown());
            }
            steps.push(ParentStep::First(1));
            remaining = prefix;
            continue;
        }
        if let Some((prefix, count)) = strip_tilde_offset(remaining) {
            if prefix.is_empty() {
                return Err(unknown());
            }
            steps.push(ParentStep::First(count));
            remaining = prefix;
            continue;
        }
        if let Some((prefix, parent_idx)) = strip_caret_offset(remaining) {
            if prefix.is_empty() {
                return Err(unknown());
            }
            steps.push(ParentStep::Nth(parent_idx));
            remaining = prefix;
            continue;
        }
        let base = resolve_prefix_base(repo, idx, remaining, expr)?;
        return walk_parents(repo, base, &steps, expr);
    }
}

/// Resolves `@`, `tag:<name>`, `remote:<name>`, `refs/remotes/<name>`, or an
/// exact local branch, tag, or remote-tracking branch name.
/// When a local branch collides with a tag or remote-tracking ref, the local
/// branch takes precedence; `tag:<name>`, `remote:<name>`, and
/// `refs/remotes/<name>` disambiguate explicitly.
fn resolve_exact_base(
    view: Option<&View>,
    remotes: &BTreeMap<Vec<u8>, ObjectId>,
    name: &str,
) -> Option<ObjectId> {
    if let Some(remote_name) = name
        .strip_prefix("remote:")
        .or_else(|| name.strip_prefix("refs/remotes/"))
    {
        return remotes.get(remote_name.as_bytes()).cloned();
    }
    if let Some(view) = view {
        if name == "@" {
            return Some(view.working_copy.clone());
        }
        if let Some(tag_name) = name.strip_prefix("tag:") {
            return view.tag(tag_name.as_bytes()).cloned();
        }
        if let Some(rev) = view
            .branch(name.as_bytes())
            .or_else(|| view.tag(name.as_bytes()))
        {
            return Some(rev.clone());
        }
    }
    remotes.get(name.as_bytes()).cloned()
}

/// Strips a trailing `~N` offset with `N >= 1` (ASCII digits only).
fn strip_tilde_offset(expr: &str) -> Option<(&str, usize)> {
    let (prefix, digits) = expr.rsplit_once('~')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let count: usize = digits.parse().ok()?;
    (count > 0).then_some((prefix, count))
}

/// Strips a trailing `^` (parent 1) or `^N` offset with `N >= 1` (ASCII digits only).
fn strip_caret_offset(expr: &str) -> Option<(&str, usize)> {
    if let Some(prefix) = expr.strip_suffix('^') {
        return Some((prefix, 1));
    }
    let (prefix, digits) = expr.rsplit_once('^')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parent_idx: usize = digits.parse().ok()?;
    (parent_idx > 0).then_some((prefix, parent_idx))
}

/// Resolves a Change_ID or Revision prefix base.
fn resolve_prefix_base(
    repo: &Repo,
    idx: &OpIndex,
    base: &str,
    full_expr: &str,
) -> Result<ObjectId, CliError> {
    if let Some(nibbles) = ChangeId::parse_prefix(base) {
        if nibbles.len() >= MIN_CHANGE_PREFIX {
            return by_change_prefix(repo, idx, base, full_expr, &nibbles);
        }
    } else if let Some(digits) = revision_digits(repo, base) {
        return by_revision_prefix(idx, base, full_expr, digits);
    }
    Err(CliError::UnknownRevision(full_expr.to_owned()))
}

/// Applies parent steps (stored in reverse right-to-left strip order) starting
/// from `start`.
fn walk_parents(
    repo: &Repo,
    mut current: ObjectId,
    reversed_steps: &[ParentStep],
    expr: &str,
) -> Result<ObjectId, CliError> {
    for &step in reversed_steps.iter().rev() {
        match step {
            ParentStep::First(count) => {
                for _ in 0..count {
                    current = load_change(repo, &current)?
                        .parents
                        .into_iter()
                        .next()
                        .ok_or_else(|| CliError::UnknownRevision(expr.to_owned()))?;
                }
            }
            ParentStep::Nth(parent_idx) => {
                let zero_idx = parent_idx
                    .checked_sub(1)
                    .ok_or_else(|| CliError::UnknownRevision(expr.to_owned()))?;
                current = load_change(repo, &current)?
                    .parents
                    .into_iter()
                    .nth(zero_idx)
                    .ok_or_else(|| CliError::UnknownRevision(expr.to_owned()))?;
            }
        }
    }
    Ok(current)
}

/// The hex digits of a Revision prefix, or `None` if `expr` isn't one.
fn revision_digits<'a>(repo: &Repo, expr: &'a str) -> Option<&'a str> {
    let name = repo.config().hash.name();
    let digits = match expr.split_once(':') {
        Some((n, d)) if n == name => d,
        Some(_) => return None,
        None => expr,
    };
    let is_hex = digits
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (is_hex && digits.len() >= MIN_REVISION_PREFIX).then_some(digits)
}

fn by_revision_prefix(
    idx: &OpIndex,
    prefix: &str,
    full_expr: &str,
    digits: &str,
) -> Result<ObjectId, CliError> {
    let matches: Vec<&ObjectId> = idx
        .revisions()
        .iter()
        .filter(|r| hex::encode(r.digest()).starts_with(digits))
        .collect();
    match matches.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(CliError::UnknownRevision(full_expr.to_owned())),
        many => Err(CliError::AmbiguousRevision {
            prefix: prefix.to_owned(),
            candidates: many
                .iter()
                .take(MAX_CANDIDATES)
                .map(|r| r.render())
                .collect(),
        }),
    }
}

fn by_change_prefix(
    repo: &Repo,
    idx: &OpIndex,
    prefix: &str,
    full_expr: &str,
    nibbles: &[u8],
) -> Result<ObjectId, CliError> {
    // Each matching Change_ID with its latest Revision, in first-seen order.
    let mut found: Vec<(ChangeId, ObjectId)> = Vec::new();
    for rev in idx.revisions() {
        let id = load_change(repo, rev)?.id;
        let digits = id.0.iter().flat_map(|b| [b >> 4, b & 0x0f]);
        if !digits.zip(nibbles).all(|(a, b)| a == *b) {
            continue;
        }
        match found.iter_mut().find(|(c, _)| *c == id) {
            Some(entry) => entry.1 = rev.clone(),
            None => found.push((id, rev.clone())),
        }
    }
    match found.as_slice() {
        [(_, latest)] => Ok(latest.clone()),
        [] => Err(CliError::UnknownRevision(full_expr.to_owned())),
        many => Err(CliError::AmbiguousRevision {
            prefix: prefix.to_owned(),
            candidates: many
                .iter()
                .take(MAX_CANDIDATES)
                .map(|(c, _)| c.render())
                .collect(),
        }),
    }
}

/// The current View, from the store, or `None` for an empty Operation_Log.
fn current_view(repo: &Repo, idx: &OpIndex) -> Result<Option<View>, CliError> {
    let Some(id) = idx.current_view() else {
        return Ok(None);
    };
    let bytes = repo.store().get(id)?;
    Ok(Some(View::decode(&bytes).map_err(KernelError::from)?))
}

/// Remote-tracking refs from the latest `GitSyncRecord`, mapped to Revisions.
fn current_remote_branches(
    repo: &Repo,
    idx: &OpIndex,
) -> Result<BTreeMap<Vec<u8>, ObjectId>, CliError> {
    let Some(latest_sync_id) = idx.git_syncs().last() else {
        return Ok(BTreeMap::new());
    };
    let latest_sync =
        GitSyncRecord::decode(&repo.store().get(latest_sync_id)?).map_err(KernelError::from)?;
    if !latest_sync
        .refs()
        .iter()
        .any(|(name, _)| crate::git::drift::remote_branch_for_ref(name).is_some())
    {
        return Ok(BTreeMap::new());
    }
    Ok(crate::git::mapping::load(repo, idx)?.remote_branches())
}

/// Metadata lookup used by revset predicates such as `author(...)`, `mine()`,
/// and `agent(...)`.
pub trait RevsetContext {
    /// Text fields searched by `author(text)` for `id` (such as the verified
    /// signer label and any unverified Git author metadata).
    fn author_fields(&mut self, id: &ObjectId) -> Result<Vec<String>, CliError>;

    /// Whether `id` was created by an Operation signed by this computer's
    /// local `Device_Key` (never true for agent runs or unverified Git author
    /// metadata).
    fn is_mine(&mut self, _id: &ObjectId) -> Result<bool, CliError> {
        Ok(false)
    }

    /// Agent metadata for `id` when it was created by an Operation signed
    /// under an `Agent_Run` (never matches unverified Git author metadata).
    /// Returns `Some(fields)` containing the run ID hex, escaped workload ID
    /// (when available), and agent signer label; returns `None` for non-agent
    /// revisions.
    fn agent_fields(&mut self, _id: &ObjectId) -> Result<Option<Vec<String>>, CliError> {
        Ok(None)
    }
}

/// A [`RevsetContext`] that provides no author, device-key, or agent metadata.
#[derive(Debug, Default)]
pub struct NoAuthorContext;

impl RevsetContext for NoAuthorContext {
    fn author_fields(&mut self, _id: &ObjectId) -> Result<Vec<String>, CliError> {
        Ok(Vec::new())
    }
}

/// Parsed UTC timestamp or relative duration used by `after(...)`,
/// `before(...)`, `--since`, and `--until`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DateSpec {
    /// Exact UTC timestamp in milliseconds since Unix epoch.
    ExactMs(u64),
    /// Calendar date in UTC (`YYYY-MM-DD`); stores `00:00:00.000Z` in ms.
    DateOnlyStartMs(u64),
    /// Relative duration in milliseconds before `now`.
    RelativeAgoMs(u64),
    /// Start of the current UTC day (`00:00:00.000Z`).
    Today,
    /// Start of yesterday in UTC (`00:00:00.000Z`).
    Yesterday,
}

/// Whether a date-only [`DateSpec`] resolves to the start or end of its UTC day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DateBound {
    /// `00:00:00.000Z` of that UTC date.
    Start,
    /// `23:59:59.999Z` of that UTC date.
    End,
}

const MS_PER_SECOND: u64 = 1_000;
const MS_PER_MINUTE: u64 = 60_000;
const MS_PER_HOUR: u64 = 3_600_000;
const MS_PER_DAY: u64 = 86_400_000;
const MS_PER_WEEK: u64 = 604_800_000;

impl DateSpec {
    /// Resolves this specification to a UTC millisecond timestamp relative to
    /// `now_ms`.
    pub(crate) fn to_millis(self, now_ms: u64, bound: DateBound) -> u64 {
        let day_end = |start: u64| start.saturating_add(MS_PER_DAY.saturating_sub(1));
        match self {
            Self::ExactMs(ms) => ms,
            Self::DateOnlyStartMs(start) => match bound {
                DateBound::Start => start,
                DateBound::End => day_end(start),
            },
            Self::RelativeAgoMs(delta) => now_ms.saturating_sub(delta),
            Self::Today => {
                let start = now_ms
                    .checked_div(MS_PER_DAY)
                    .and_then(|d| d.checked_mul(MS_PER_DAY))
                    .unwrap_or(0);
                match bound {
                    DateBound::Start => start,
                    DateBound::End => day_end(start),
                }
            }
            Self::Yesterday => {
                let today_start = now_ms
                    .checked_div(MS_PER_DAY)
                    .and_then(|d| d.checked_mul(MS_PER_DAY))
                    .unwrap_or(0);
                let start = today_start.saturating_sub(MS_PER_DAY);
                match bound {
                    DateBound::Start => start,
                    DateBound::End => day_end(start),
                }
            }
        }
    }
}

/// Parses a UTC date/timestamp or relative duration string without external
/// crates.
///
/// Supported formats:
/// - `YYYY-MM-DD`
/// - `YYYY-MM-DDTHH:MM[:SS[.mmm]][Z]` or `YYYY-MM-DD HH:MM[:SS[.mmm]][Z]`
/// - `ms:<u64>`
/// - Relative durations: `<N>s`, `<N>m`, `<N>h`, `<N>d`, `<N>w` (with optional ` ago`)
/// - Keywords: `now`, `today`, `yesterday`
pub(crate) fn parse_date_spec(raw: &str) -> Result<DateSpec, CliError> {
    let trimmed = raw.trim();
    let invalid = || {
        CliError::InvalidRevset(format!(
            "invalid date or duration '{}'",
            escape(trimmed.as_bytes())
        ))
    };
    if trimmed.is_empty() {
        return Err(invalid());
    }

    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "now" => return Ok(DateSpec::RelativeAgoMs(0)),
        "today" => return Ok(DateSpec::Today),
        "yesterday" => return Ok(DateSpec::Yesterday),
        _ => {}
    }

    if let Some(ms_str) = lower.strip_prefix("ms:") {
        if ms_str.is_empty() || !ms_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        let ms: u64 = ms_str.parse().map_err(|_| invalid())?;
        return Ok(DateSpec::ExactMs(ms));
    }

    if let Some(rel) = parse_relative_duration(&lower) {
        return Ok(DateSpec::RelativeAgoMs(rel));
    }

    parse_utc_datetime(trimmed).ok_or_else(invalid)
}

fn parse_relative_duration(lower: &str) -> Option<u64> {
    let body = lower.strip_suffix(" ago").map(str::trim).unwrap_or(lower);
    if body.len() < 2 {
        return None;
    }
    let unit = *body.as_bytes().last()?;
    let num_str = body.get(..body.len().checked_sub(1)?)?;
    if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let count: u64 = num_str.parse().ok()?;
    let factor = match unit {
        b's' => MS_PER_SECOND,
        b'm' => MS_PER_MINUTE,
        b'h' => MS_PER_HOUR,
        b'd' => MS_PER_DAY,
        b'w' => MS_PER_WEEK,
        _ => return None,
    };
    count.checked_mul(factor)
}

fn parse_utc_datetime(s: &str) -> Option<DateSpec> {
    let (date_part, time_part) = if let Some(pair) = s.split_once('T') {
        (pair.0, Some(pair.1))
    } else if let Some(pair) = s.split_once('t') {
        (pair.0, Some(pair.1))
    } else if let Some(pair) = s.split_once(' ') {
        (pair.0, Some(pair.1.trim_start()))
    } else {
        (s, None)
    };

    let (year, month, day) = parse_ymd(date_part)?;
    let days = days_from_civil(year, month, day)?;
    let day_ms = days.checked_mul(MS_PER_DAY)?;

    let Some(time_raw) = time_part else {
        return Some(DateSpec::DateOnlyStartMs(day_ms));
    };
    let time_no_z = time_raw
        .strip_suffix('Z')
        .or_else(|| time_raw.strip_suffix('z'))
        .unwrap_or(time_raw);
    let (hms_part, frac_part) = match time_no_z.split_once('.') {
        Some((hms, frac)) => (hms, Some(frac)),
        None => (time_no_z, None),
    };
    let mut parts = hms_part.split(':');
    let hour = parse_fixed_u64(parts.next()?, 2)?;
    let minute = parse_fixed_u64(parts.next()?, 2)?;
    let second = match parts.next() {
        Some(sec) => parse_fixed_u64(sec, 2)?,
        None => 0,
    };
    if parts.next().is_some() || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let millis = match frac_part {
        None => 0,
        Some(frac) => parse_fractional_ms(frac)?,
    };
    let in_day = hour
        .checked_mul(MS_PER_HOUR)?
        .checked_add(minute.checked_mul(MS_PER_MINUTE)?)?
        .checked_add(second.checked_mul(MS_PER_SECOND)?)?
        .checked_add(millis)?;
    Some(DateSpec::ExactMs(day_ms.checked_add(in_day)?))
}

fn parse_ymd(s: &str) -> Option<(u64, u64, u64)> {
    let mut parts = s.split('-');
    let year = parse_fixed_u64(parts.next()?, 4)?;
    let month = parse_fixed_u64(parts.next()?, 2)?;
    let day = parse_fixed_u64(parts.next()?, 2)?;
    if parts.next().is_some() {
        return None;
    }
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month)?;
    if day < 1 || day > max_day {
        return None;
    }
    Some((year, month, day))
}

fn parse_fixed_u64(s: &str, len: usize) -> Option<u64> {
    if s.len() != len || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn parse_fractional_ms(frac: &str) -> Option<u64> {
    if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut ms: u64 = 0;
    let mut weight: u64 = 100;
    for b in frac.bytes().take(3) {
        let digit = u64::from(b.checked_sub(b'0')?);
        ms = ms.checked_add(digit.checked_mul(weight)?)?;
        weight = weight.checked_div(10)?;
    }
    Some(ms)
}

fn is_leap_year(year: u64) -> bool {
    let div4 = year.checked_rem(4) == Some(0);
    let div100 = year.checked_rem(100) == Some(0);
    let div400 = year.checked_rem(400) == Some(0);
    div4 && (!div100 || div400)
}

fn days_in_month(year: u64, month: u64) -> Option<u64> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Days since 1970-01-01 using Howard Hinnant's `days_from_civil` algorithm
/// with checked arithmetic.
fn days_from_civil(year: u64, month: u64, day: u64) -> Option<u64> {
    let y = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = y.checked_div(400)?;
    let yoe = y.checked_sub(era.checked_mul(400)?)?;
    let m_adj = if month > 2 {
        month.checked_sub(3)?
    } else {
        month.checked_add(9)?
    };
    let doy = m_adj
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(day.checked_sub(1)?)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe.checked_div(4)?)?
        .checked_sub(yoe.checked_div(100)?)?
        .checked_add(doy)?;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

/// Parses a repository-relative path string for `files(path)` into path
/// components.
fn parse_revset_path(raw: &str) -> Result<Vec<Vec<u8>>, CliError> {
    let trimmed = raw.trim();
    let invalid = || {
        CliError::InvalidRevset(format!(
            "invalid path '{}' in files(...)",
            escape(trimmed.as_bytes())
        ))
    };
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.contains('\\') {
        return Err(invalid());
    }
    let mut parts: Vec<Vec<u8>> = Vec::new();
    for comp in trimmed.split('/') {
        match comp {
            "" | "." => continue,
            ".." => return Err(invalid()),
            other => parts.push(other.as_bytes().to_vec()),
        }
    }
    if parts.is_empty() {
        return Err(invalid());
    }
    Ok(parts)
}

/// All Revisions reachable from `view.working_copy`, every branch in
/// `View::branches`, and every tag in `View::tags`, following every parent in
/// `Change.parents`.
pub fn all_reachable(repo: &Repo, idx: &OpIndex) -> Result<HashSet<ObjectId>, CliError> {
    let Some(view) = current_view(repo, idx)? else {
        return Ok(HashSet::new());
    };
    let remotes = current_remote_branches(repo, idx)?;
    let mut roots = Vec::with_capacity(
        view.branches()
            .len()
            .saturating_add(view.tags().len())
            .saturating_add(remotes.len())
            .saturating_add(1),
    );
    roots.push(view.working_copy.clone());
    for (_, rev) in view.branches() {
        roots.push(rev.clone());
    }
    for (_, rev) in view.tags() {
        roots.push(rev.clone());
    }
    for rev in remotes.values() {
        roots.push(rev.clone());
    }
    ancestors_of(repo, roots)
}

/// All Revisions reachable from `roots` (inclusive), walking every parent in
/// `Change.parents`.
pub fn ancestors_of(
    repo: &Repo,
    roots: impl IntoIterator<Item = ObjectId>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut seen = HashSet::new();
    let mut stack: Vec<ObjectId> = roots.into_iter().collect();
    while let Some(id) = stack.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        let change = load_change(repo, &id)?;
        for parent in change.parents {
            if !seen.contains(&parent) {
                stack.push(parent);
            }
        }
    }
    Ok(seen)
}

/// Evaluates a composable revset expression to its exact set of Revisions.
///
/// Supports single-revision atoms (`@`, exact branches, prefixes, `-`/`~N`/`^N`
/// offsets), ranges (`A..B`, `..B`, `A..`), functions (`all()`, `heads([x])`,
/// `ancestors(x)`, `descendants(x)`, `children(x)`, `parents(x)`,
/// `conflicts()`, `files(path)`, `empty()`, `merges()`, `description(text)`,
/// `author(text)`, `agent([query])`, `mine()`, `after(date)`, `before(date)`),
/// parentheses, and set operators (`|`, `&`, `~`).
pub fn resolve_set(
    repo: &Repo,
    idx: &OpIndex,
    expr: &str,
    ctx: &mut impl RevsetContext,
) -> Result<HashSet<ObjectId>, CliError> {
    let view = current_view(repo, idx)?;
    let remotes = current_remote_branches(repo, idx)?;
    let aliases = LayeredPreferences::load(Some(repo.dir()))?.revset_aliases();
    let mut seen = BTreeSet::new();
    let ast = parse_revset_with_aliases(expr, view.as_ref(), &remotes, &aliases, &mut seen, 0)?;
    let mut eval = Evaluator {
        repo,
        idx,
        ctx,
        aliases: &aliases,
        all_cache: None,
        children_cache: None,
        now_ms: SystemClock.now(),
    };
    eval.eval(&ast)
}

/// Evaluates a revset expression for `ord log -r`: a bare single-revision
/// expression (such as `main`, `@~2`, `@^2`, or `parked:HEAD:1`) expands to
/// `ancestors(rev)` so `ord log -r REV` walks history from `REV`, while
/// compound expressions (`A..B`, `all()`, `heads()`, `description(...)`,
/// `author(...)`, `conflicts()`, `|`, `&`, `~`, etc.) evaluate to their exact set.
pub fn resolve_log_set(
    repo: &Repo,
    idx: &OpIndex,
    expr: &str,
    ctx: &mut impl RevsetContext,
) -> Result<HashSet<ObjectId>, CliError> {
    let view = current_view(repo, idx)?;
    let remotes = current_remote_branches(repo, idx)?;
    let aliases = LayeredPreferences::load(Some(repo.dir()))?.revset_aliases();
    let mut seen = BTreeSet::new();
    let ast = parse_revset_with_aliases(expr, view.as_ref(), &remotes, &aliases, &mut seen, 0)?;
    let effective = match ast {
        RevsetExpr::Symbol(sym) => RevsetExpr::Ancestors(Box::new(RevsetExpr::Symbol(sym))),
        other => other,
    };
    let mut eval = Evaluator {
        repo,
        idx,
        ctx,
        aliases: &aliases,
        all_cache: None,
        children_cache: None,
        now_ms: SystemClock.now(),
    };
    eval.eval(&effective)
}

/// Parsed revset AST.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RevsetExpr {
    Symbol(String),
    All,
    Heads(Option<Box<RevsetExpr>>),
    Ancestors(Box<RevsetExpr>),
    Descendants(Box<RevsetExpr>),
    Children(Box<RevsetExpr>),
    Parents(Box<RevsetExpr>),
    Conflicts,
    Files(Vec<Vec<u8>>),
    Empty,
    Merges,
    Description(String),
    Author(String),
    Agent(Option<String>),
    Mine,
    After(DateSpec),
    Before(DateSpec),
    Range {
        from: Option<Box<RevsetExpr>>,
        to: Option<Box<RevsetExpr>>,
    },
    Union(Box<RevsetExpr>, Box<RevsetExpr>),
    Intersect(Box<RevsetExpr>, Box<RevsetExpr>),
    Diff(Box<RevsetExpr>, Box<RevsetExpr>),
}

/// Parses `input` into a [`RevsetExpr`], checking exact branch and remote ref
/// names before operator splitting and revset alias expansion.
fn parse_revset_with_aliases(
    input: &str,
    view: Option<&View>,
    remotes: &BTreeMap<Vec<u8>, ObjectId>,
    aliases: &BTreeMap<String, String>,
    seen: &mut BTreeSet<String>,
    depth: usize,
) -> Result<RevsetExpr, CliError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CliError::InvalidRevset(
            "empty revset expression".to_owned(),
        ));
    }
    // Exact branch or remote ref name (or offset on one) takes priority over
    // operator ambiguity and revset aliases so names containing `-`, `~`,
    // `/`, `:` resolve cleanly.
    if is_exact_ref_or_offset(view, remotes, trimmed) {
        return Ok(RevsetExpr::Symbol(trimmed.to_owned()));
    }
    let mut parser = Parser {
        rest: trimmed,
        view,
        remotes,
        aliases,
        seen,
        depth,
    };
    let expr = parser.parse_union()?;
    parser.skip_ws();
    if !parser.rest.is_empty() {
        return Err(CliError::InvalidRevset(format!(
            "unexpected trailing token '{}'",
            escape(parser.rest.as_bytes())
        )));
    }
    Ok(expr)
}

/// Whether `word` is an exact branch or remote-tracking ref name (or followed
/// by `-` / `~N` / `^` / `^N` parent offsets).
fn is_exact_ref_or_offset(
    view: Option<&View>,
    remotes: &BTreeMap<Vec<u8>, ObjectId>,
    word: &str,
) -> bool {
    let mut remaining = word;
    loop {
        let is_branch = view.is_some_and(|v| v.branch(remaining.as_bytes()).is_some());
        let is_remote = remotes.contains_key(remaining.as_bytes())
            || remaining
                .strip_prefix("remote:")
                .or_else(|| remaining.strip_prefix("refs/remotes/"))
                .is_some_and(|r| remotes.contains_key(r.as_bytes()));
        if is_branch || is_remote {
            return true;
        }
        if let Some(prefix) = remaining.strip_suffix('-') {
            if prefix.is_empty() {
                return false;
            }
            remaining = prefix;
            continue;
        }
        if let Some((prefix, _)) = strip_tilde_offset(remaining) {
            if prefix.is_empty() {
                return false;
            }
            remaining = prefix;
            continue;
        }
        if let Some((prefix, _)) = strip_caret_offset(remaining) {
            if prefix.is_empty() {
                return false;
            }
            remaining = prefix;
            continue;
        }
        return false;
    }
}

struct Parser<'a> {
    rest: &'a str,
    view: Option<&'a View>,
    remotes: &'a BTreeMap<Vec<u8>, ObjectId>,
    aliases: &'a BTreeMap<String, String>,
    seen: &'a mut BTreeSet<String>,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        self.rest = self.rest.trim_start();
    }

    /// Precedence 1 (lowest): `a | b | c`
    fn parse_union(&mut self) -> Result<RevsetExpr, CliError> {
        let mut lhs = self.parse_intersect_diff()?;
        loop {
            self.skip_ws();
            if let Some(after) = self.rest.strip_prefix('|') {
                self.rest = after;
                let rhs = self.parse_intersect_diff()?;
                lhs = RevsetExpr::Union(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    /// Precedence 2: `a & b`, `a ~ b`
    fn parse_intersect_diff(&mut self) -> Result<RevsetExpr, CliError> {
        let mut lhs = self.parse_range()?;
        loop {
            self.skip_ws();
            if let Some(after) = self.rest.strip_prefix('&') {
                self.rest = after;
                let rhs = self.parse_range()?;
                lhs = RevsetExpr::Intersect(Box::new(lhs), Box::new(rhs));
            } else if let Some(after) = self.rest.strip_prefix('~') {
                self.rest = after;
                let rhs = self.parse_range()?;
                lhs = RevsetExpr::Diff(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    /// Precedence 3: `a..b`, `..b`, `a..`
    fn parse_range(&mut self) -> Result<RevsetExpr, CliError> {
        self.skip_ws();
        if let Some(after) = self.rest.strip_prefix("..") {
            self.rest = after;
            self.skip_ws();
            if self.rest.is_empty()
                || self.rest.starts_with(['|', '&', '~', ')'])
                || self.rest.starts_with("..")
            {
                return Err(CliError::InvalidRevset(
                    "expected revision after '..'".to_owned(),
                ));
            }
            let to = self.parse_primary()?;
            self.skip_ws();
            if self.rest.starts_with("..") {
                return Err(CliError::InvalidRevset(
                    "chained '..' range operators are not allowed".to_owned(),
                ));
            }
            return Ok(RevsetExpr::Range {
                from: None,
                to: Some(Box::new(to)),
            });
        }

        let lhs = self.parse_primary()?;
        self.skip_ws();
        if let Some(after) = self.rest.strip_prefix("..") {
            self.rest = after;
            self.skip_ws();
            if self.rest.starts_with("..") {
                return Err(CliError::InvalidRevset(
                    "chained '..' range operators are not allowed".to_owned(),
                ));
            }
            let to = if self.rest.is_empty() || self.rest.starts_with(['|', '&', '~', ')']) {
                None
            } else {
                let rhs = self.parse_primary()?;
                self.skip_ws();
                if self.rest.starts_with("..") {
                    return Err(CliError::InvalidRevset(
                        "chained '..' range operators are not allowed".to_owned(),
                    ));
                }
                Some(Box::new(rhs))
            };
            return Ok(RevsetExpr::Range {
                from: Some(Box::new(lhs)),
                to,
            });
        }
        Ok(lhs)
    }

    /// Precedence 4 (highest): `(expr)`, functions, or single-revision symbols.
    fn parse_primary(&mut self) -> Result<RevsetExpr, CliError> {
        self.skip_ws();
        if self.rest.is_empty() {
            return Err(CliError::InvalidRevset(
                "unexpected end of revset expression".to_owned(),
            ));
        }
        if let Some(after) = self.rest.strip_prefix('(') {
            self.rest = after;
            let inner = self.parse_union()?;
            self.skip_ws();
            let Some(after_close) = self.rest.strip_prefix(')') else {
                return Err(CliError::InvalidRevset("unclosed '('".to_owned()));
            };
            self.rest = after_close;
            return Ok(inner);
        }
        if self.rest.starts_with(['|', '&', '~', ')']) {
            let ch = self.rest.chars().next().unwrap_or('?');
            return Err(CliError::InvalidRevset(format!("unexpected '{ch}'")));
        }

        // Scan up to the next whitespace, delimiter, or `..`.
        let word_end = find_word_end(self.rest);
        let word = self
            .rest
            .get(..word_end)
            .ok_or_else(|| CliError::InvalidRevset("malformed revset token".to_owned()))?;
        let after_word = self.rest.get(word_end..).unwrap_or("");

        if let Some(after_lparen) = after_word.strip_prefix('(') {
            self.rest = after_lparen;
            return self.parse_function(word);
        }

        // Exact branch or remote ref name (or + parent offset) wins before splitting on `~`.
        if is_exact_ref_or_offset(self.view, self.remotes, word) {
            self.rest = after_word;
            return Ok(RevsetExpr::Symbol(word.to_owned()));
        }

        // Expand exact revset alias (when not shadowed by a branch, tag, or remote ref).
        if resolve_exact_base(self.view, self.remotes, word).is_none() {
            if let Some(target) = self.aliases.get(word) {
                if !self.seen.insert(word.to_owned()) {
                    return Err(CliError::InvalidRevset(format!(
                        "recursive revset alias '{}'",
                        escape(word.as_bytes())
                    )));
                }
                if self.depth >= MAX_REVSET_ALIAS_DEPTH {
                    self.seen.remove(word);
                    return Err(CliError::InvalidRevset(format!(
                        "revset alias expansion exceeded maximum depth ({MAX_REVSET_ALIAS_DEPTH})"
                    )));
                }
                let expanded = parse_revset_with_aliases(
                    target,
                    self.view,
                    self.remotes,
                    self.aliases,
                    self.seen,
                    self.depth.saturating_add(1),
                );
                self.seen.remove(word);
                self.rest = after_word;
                return expanded;
            }
        }

        // Split on the first `~` that is NOT a `~N` parent offset (where N is ASCII digits).
        if let Some(tilde_pos) = find_diff_tilde(word) {
            let prefix = word.get(..tilde_pos).unwrap_or("");
            if prefix.is_empty() {
                return Err(CliError::InvalidRevset("unexpected '~'".to_owned()));
            }
            self.rest = self.rest.get(tilde_pos..).unwrap_or("");
            return Ok(RevsetExpr::Symbol(prefix.to_owned()));
        }

        self.rest = after_word;
        Ok(RevsetExpr::Symbol(word.to_owned()))
    }

    fn parse_zero_arg(&mut self, name: &str) -> Result<(), CliError> {
        self.skip_ws();
        let Some(after) = self.rest.strip_prefix(')') else {
            return Err(CliError::InvalidRevset(format!(
                "{name}() does not take arguments"
            )));
        };
        self.rest = after;
        Ok(())
    }

    fn parse_single_expr_arg(&mut self, name: &str) -> Result<RevsetExpr, CliError> {
        self.skip_ws();
        if self.rest.starts_with(')') {
            return Err(CliError::InvalidRevset(format!(
                "{name}(...) requires an argument"
            )));
        }
        let inner = self.parse_union()?;
        self.skip_ws();
        let Some(after) = self.rest.strip_prefix(')') else {
            return Err(CliError::InvalidRevset(format!(
                "expected ')' after {name}(...) argument"
            )));
        };
        self.rest = after;
        Ok(inner)
    }

    fn parse_function(&mut self, name: &str) -> Result<RevsetExpr, CliError> {
        match name {
            "all" => {
                self.parse_zero_arg("all")?;
                Ok(RevsetExpr::All)
            }
            "heads" => {
                self.skip_ws();
                if let Some(after) = self.rest.strip_prefix(')') {
                    self.rest = after;
                    return Ok(RevsetExpr::Heads(None));
                }
                let inner = self.parse_union()?;
                self.skip_ws();
                let Some(after) = self.rest.strip_prefix(')') else {
                    return Err(CliError::InvalidRevset(
                        "expected ')' after heads(...) argument".to_owned(),
                    ));
                };
                self.rest = after;
                Ok(RevsetExpr::Heads(Some(Box::new(inner))))
            }
            "ancestors" => Ok(RevsetExpr::Ancestors(Box::new(
                self.parse_single_expr_arg("ancestors")?,
            ))),
            "descendants" => Ok(RevsetExpr::Descendants(Box::new(
                self.parse_single_expr_arg("descendants")?,
            ))),
            "children" => Ok(RevsetExpr::Children(Box::new(
                self.parse_single_expr_arg("children")?,
            ))),
            "parents" => Ok(RevsetExpr::Parents(Box::new(
                self.parse_single_expr_arg("parents")?,
            ))),
            "conflicts" => {
                self.parse_zero_arg("conflicts")?;
                Ok(RevsetExpr::Conflicts)
            }
            "files" => {
                let raw = self.parse_string_arg("files")?;
                let parts = parse_revset_path(&raw)?;
                Ok(RevsetExpr::Files(parts))
            }
            "empty" => {
                self.parse_zero_arg("empty")?;
                Ok(RevsetExpr::Empty)
            }
            "merges" => {
                self.parse_zero_arg("merges")?;
                Ok(RevsetExpr::Merges)
            }
            "description" => {
                let text = self.parse_string_arg("description")?;
                Ok(RevsetExpr::Description(text))
            }
            "author" => {
                let text = self.parse_string_arg("author")?;
                Ok(RevsetExpr::Author(text))
            }
            "agent" => {
                self.skip_ws();
                if let Some(after) = self.rest.strip_prefix(')') {
                    self.rest = after;
                    return Ok(RevsetExpr::Agent(None));
                }
                let text = self.parse_string_arg("agent")?;
                if text.is_empty() {
                    return Err(CliError::InvalidRevset(
                        "agent(...) query cannot be empty".to_owned(),
                    ));
                }
                Ok(RevsetExpr::Agent(Some(text)))
            }
            "mine" => {
                self.parse_zero_arg("mine")?;
                Ok(RevsetExpr::Mine)
            }
            "after" => {
                let raw = self.parse_string_arg("after")?;
                let spec = parse_date_spec(&raw)?;
                Ok(RevsetExpr::After(spec))
            }
            "before" => {
                let raw = self.parse_string_arg("before")?;
                let spec = parse_date_spec(&raw)?;
                Ok(RevsetExpr::Before(spec))
            }
            other => Err(CliError::InvalidRevset(format!(
                "unknown revset function '{}'",
                escape(other.as_bytes())
            ))),
        }
    }

    /// Parses a single quoted or unquoted text argument up to `)`.
    fn parse_string_arg(&mut self, func_name: &str) -> Result<String, CliError> {
        self.skip_ws();
        if let Some(after_quote) = self.rest.strip_prefix('"') {
            return self.parse_quoted_arg(after_quote, '"', func_name);
        }
        if let Some(after_quote) = self.rest.strip_prefix('\'') {
            return self.parse_quoted_arg(after_quote, '\'', func_name);
        }
        let Some(close_pos) = self.rest.find(')') else {
            return Err(CliError::InvalidRevset(format!(
                "unclosed '(' in {func_name}(...)"
            )));
        };
        let raw = self.rest.get(..close_pos).unwrap_or("").trim();
        if raw.is_empty() {
            return Err(CliError::InvalidRevset(format!(
                "{func_name}(...) requires a text argument"
            )));
        }
        self.rest = self.rest.get(close_pos.saturating_add(1)..).unwrap_or("");
        Ok(raw.to_owned())
    }

    fn parse_quoted_arg(
        &mut self,
        src: &'a str,
        quote: char,
        func_name: &str,
    ) -> Result<String, CliError> {
        let mut out = String::new();
        let mut chars = src.char_indices();
        let mut end_idx: Option<usize> = None;
        while let Some((idx, ch)) = chars.next() {
            if ch == '\\' {
                let Some((_, escaped)) = chars.next() else {
                    return Err(CliError::InvalidRevset(format!(
                        "unterminated escape in {func_name}(...)"
                    )));
                };
                out.push(escaped);
            } else if ch == quote {
                end_idx = Some(idx.saturating_add(ch.len_utf8()));
                break;
            } else {
                out.push(ch);
            }
        }
        let Some(after_quote_idx) = end_idx else {
            return Err(CliError::InvalidRevset(format!(
                "unterminated string literal in {func_name}(...)"
            )));
        };
        self.rest = src.get(after_quote_idx..).unwrap_or("");
        self.skip_ws();
        let Some(after_close) = self.rest.strip_prefix(')') else {
            return Err(CliError::InvalidRevset(format!(
                "expected ')' after {func_name}(...) string argument"
            )));
        };
        self.rest = after_close;
        Ok(out)
    }
}

/// Byte offset where a symbol/function word ends (before whitespace, `(`, `)`,
/// `|`, `&`, or `..`).
fn find_word_end(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_whitespace() || matches!(b, b'(' | b')' | b'|' | b'&') {
            break;
        }
        if b == b'.' && bytes.get(i.saturating_add(1)) == Some(&b'.') {
            break;
        }
        i = i.saturating_add(1);
    }
    i
}

/// Finds the byte index of the first `~` in `word` that is NOT followed by a
/// positive ASCII integer offset (such as `~1` or `~2-`).
fn find_diff_tilde(word: &str) -> Option<usize> {
    let bytes = word.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'~' {
            let mut j = i.saturating_add(1);
            let mut has_digit = false;
            while let Some(&d) = bytes.get(j) {
                if d.is_ascii_digit() {
                    has_digit = true;
                    j = j.saturating_add(1);
                } else {
                    break;
                }
            }
            let valid_offset = has_digit
                && match bytes.get(j) {
                    None => true,
                    Some(b'-' | b'~' | b'^') => true,
                    Some(_) => false,
                };
            if !valid_offset {
                return Some(i);
            }
            i = j;
            continue;
        }
        i = i.saturating_add(1);
    }
    None
}

struct Evaluator<'a, C: RevsetContext> {
    repo: &'a Repo,
    idx: &'a OpIndex,
    ctx: &'a mut C,
    aliases: &'a BTreeMap<String, String>,
    all_cache: Option<HashSet<ObjectId>>,
    children_cache: Option<HashMap<ObjectId, Vec<ObjectId>>>,
    now_ms: u64,
}

impl<C: RevsetContext> Evaluator<'_, C> {
    fn all(&mut self) -> Result<HashSet<ObjectId>, CliError> {
        if let Some(cached) = &self.all_cache {
            return Ok(cached.clone());
        }
        let set = all_reachable(self.repo, self.idx)?;
        self.all_cache = Some(set.clone());
        Ok(set)
    }

    fn children_map(&mut self) -> Result<HashMap<ObjectId, Vec<ObjectId>>, CliError> {
        if let Some(cached) = &self.children_cache {
            return Ok(cached.clone());
        }
        let universe = self.all()?;
        let mut map: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
        for rev in &universe {
            let change = load_change(self.repo, rev)?;
            for parent in change.parents {
                map.entry(parent).or_default().push(rev.clone());
            }
        }
        for kids in map.values_mut() {
            kids.sort_by(|a, b| a.digest().cmp(b.digest()));
            kids.dedup();
        }
        self.children_cache = Some(map.clone());
        Ok(map)
    }

    fn eval(&mut self, expr: &RevsetExpr) -> Result<HashSet<ObjectId>, CliError> {
        match expr {
            RevsetExpr::Symbol(sym) => {
                let mut seen = BTreeSet::new();
                let id =
                    resolve_with_aliases(self.repo, self.idx, sym, self.aliases, &mut seen, 0)?;
                let mut set = HashSet::with_capacity(1);
                set.insert(id);
                Ok(set)
            }
            RevsetExpr::All => self.all(),
            RevsetExpr::Heads(inner) => {
                let base = match inner {
                    Some(sub) => self.eval(sub)?,
                    None => self.all()?,
                };
                let mut non_heads = HashSet::new();
                for id in &base {
                    let change = load_change(self.repo, id)?;
                    for parent in change.parents {
                        if base.contains(&parent) {
                            non_heads.insert(parent);
                        }
                    }
                }
                Ok(base
                    .into_iter()
                    .filter(|id| !non_heads.contains(id))
                    .collect())
            }
            RevsetExpr::Ancestors(inner) => {
                let roots = self.eval(inner)?;
                ancestors_of(self.repo, roots)
            }
            RevsetExpr::Descendants(inner) => {
                let seeds = self.eval(inner)?;
                let children = self.children_map()?.clone();
                let mut out: HashSet<ObjectId> = HashSet::with_capacity(seeds.len());
                let mut queue: VecDeque<ObjectId> = VecDeque::with_capacity(seeds.len());
                for seed in seeds {
                    if out.insert(seed.clone()) {
                        queue.push_back(seed);
                    }
                }
                while let Some(cur) = queue.pop_front() {
                    if let Some(kids) = children.get(&cur) {
                        for kid in kids {
                            if out.insert(kid.clone()) {
                                queue.push_back(kid.clone());
                            }
                        }
                    }
                }
                Ok(out)
            }
            RevsetExpr::Children(inner) => {
                let seeds = self.eval(inner)?;
                let children = self.children_map()?.clone();
                let mut out = HashSet::new();
                for seed in &seeds {
                    if let Some(kids) = children.get(seed) {
                        for kid in kids {
                            out.insert(kid.clone());
                        }
                    }
                }
                Ok(out)
            }
            RevsetExpr::Parents(inner) => {
                let seeds = self.eval(inner)?;
                let mut out = HashSet::new();
                for seed in &seeds {
                    let change = load_change(self.repo, seed)?;
                    for parent in change.parents {
                        out.insert(parent);
                    }
                }
                Ok(out)
            }
            RevsetExpr::Conflicts => {
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let change = load_change(self.repo, &id)?;
                    if tree_merge::first_conflict_path(self.repo.store(), &change.tree)?.is_some() {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Files(path_names) => {
                let universe = self.all()?;
                let mut lookup_cache: HashMap<ObjectId, TreeEntry> = HashMap::new();
                let mut matched = HashSet::new();
                for id in universe {
                    let change = load_change(self.repo, &id)?;
                    let here =
                        cached_tree_lookup(self.repo, &change.tree, path_names, &mut lookup_cache)?;
                    let changed = if change.parents.is_empty() {
                        here.is_some()
                    } else {
                        let mut differs_from_all = true;
                        for parent_id in &change.parents {
                            let parent_tree = load_change(self.repo, parent_id)?.tree;
                            let before = cached_tree_lookup(
                                self.repo,
                                &parent_tree,
                                path_names,
                                &mut lookup_cache,
                            )?;
                            if here == before {
                                differs_from_all = false;
                                break;
                            }
                        }
                        differs_from_all
                    };
                    if changed {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Empty => {
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let change = load_change(self.repo, &id)?;
                    let is_empty = if change.parents.is_empty() {
                        let bytes = self.repo.store().get(&change.tree)?;
                        let tree = Tree::decode(&bytes).map_err(KernelError::from)?;
                        tree.entries().is_empty()
                    } else {
                        let mut matches_parent = false;
                        for parent_id in &change.parents {
                            let parent_tree = load_change(self.repo, parent_id)?.tree;
                            if change.tree == parent_tree {
                                matches_parent = true;
                                break;
                            }
                        }
                        matches_parent
                    };
                    if is_empty {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Merges => {
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let change = load_change(self.repo, &id)?;
                    if change.parents.len() > 1 {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Description(query) => {
                let needle = query.to_lowercase();
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let change = load_change(self.repo, &id)?;
                    let escaped = escape(&change.description);
                    if escaped.to_lowercase().contains(&needle) {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Author(query) => {
                let needle = query.to_lowercase();
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let fields = self.ctx.author_fields(&id)?;
                    if fields
                        .iter()
                        .any(|field| field.to_lowercase().contains(&needle))
                    {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Agent(query) => {
                let needle = query.as_ref().map(|q| q.to_lowercase());
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let Some(fields) = self.ctx.agent_fields(&id)? else {
                        continue;
                    };
                    let ok = match &needle {
                        None => true,
                        Some(n) => fields.iter().any(|field| field.to_lowercase().contains(n)),
                    };
                    if ok {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Mine => {
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    if self.ctx.is_mine(&id)? {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::After(spec) => {
                let threshold = spec.to_millis(self.now_ms, DateBound::Start);
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let change = load_change(self.repo, &id)?;
                    if change.time >= threshold {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Before(spec) => {
                let threshold = spec.to_millis(self.now_ms, DateBound::Start);
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let change = load_change(self.repo, &id)?;
                    if change.time < threshold {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Range { from, to } => {
                let upper = match to {
                    Some(sub) => {
                        let roots = self.eval(sub)?;
                        ancestors_of(self.repo, roots)?
                    }
                    None => self.all()?,
                };
                let lower = match from {
                    Some(sub) => {
                        let roots = self.eval(sub)?;
                        ancestors_of(self.repo, roots)?
                    }
                    None => HashSet::new(),
                };
                Ok(upper.into_iter().filter(|id| !lower.contains(id)).collect())
            }
            RevsetExpr::Union(lhs, rhs) => {
                let mut left = self.eval(lhs)?;
                let right = self.eval(rhs)?;
                left.extend(right);
                Ok(left)
            }
            RevsetExpr::Intersect(lhs, rhs) => {
                let left = self.eval(lhs)?;
                let right = self.eval(rhs)?;
                Ok(left.into_iter().filter(|id| right.contains(id)).collect())
            }
            RevsetExpr::Diff(lhs, rhs) => {
                let left = self.eval(lhs)?;
                let right = self.eval(rhs)?;
                Ok(left.into_iter().filter(|id| !right.contains(id)).collect())
            }
        }
    }
}

fn cached_tree_lookup(
    repo: &Repo,
    root: &ObjectId,
    names: &[Vec<u8>],
    cache: &mut HashMap<ObjectId, TreeEntry>,
) -> Result<TreeEntry, CliError> {
    if let Some(entry) = cache.get(root) {
        return Ok(entry.clone());
    }
    let entry = tree_path::lookup(repo, root, names)?;
    cache.insert(root.clone(), entry.clone());
    Ok(entry)
}

/// Signature-dependent tests: they record signed Operations, so they run in
/// both builds (the `backend_tests` marker of issue #20).
#[cfg(test)]
mod backend_tests {
    use pqvcs_kernel::history::Change;
    use pqvcs_kernel::record::op_type;

    use super::*;
    use crate::ops::record;
    use crate::ops::test_support::*;

    fn change_with_prefix(first: u8) -> ChangeId {
        let mut id = ChangeId::random().unwrap();
        id.0[0] = first;
        id
    }

    #[test]
    fn at_at_minus_and_main() {
        let mut f = fixture();
        init(&mut f);
        let parent = revision(&f.repo, ChangeId::random().unwrap(), None, b"p");
        let wc = revision(&f.repo, ChangeId::random().unwrap(), Some(&parent), b"wc");
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &view(&wc, Some(&parent)),
            &[parent.clone(), wc.clone()],
            None,
        )
        .unwrap();
        assert_eq!(resolve(&f.repo, &f.idx, "@").unwrap(), wc);
        assert_eq!(resolve(&f.repo, &f.idx, "@-").unwrap(), parent);
        assert_eq!(resolve(&f.repo, &f.idx, "main").unwrap(), parent);
    }

    #[test]
    fn at_minus_and_main_unset_are_unknown() {
        let mut f = fixture();
        init(&mut f);
        for expr in ["@-", "main"] {
            let err = resolve(&f.repo, &f.idx, expr).unwrap_err();
            assert!(matches!(err, CliError::UnknownRevision(e) if e == expr));
        }
    }

    #[test]
    fn change_prefix_names_the_latest_revision_including_rescues() {
        let mut f = fixture();
        init(&mut f);
        let c = change_with_prefix(0x12);
        let (_, first) = snapshot(&mut f, c, b"1");
        let (_, second) = snapshot(&mut f, c, b"2");
        assert_ne!(first, second);
        let prefix = &c.render()[..6];
        assert_eq!(resolve(&f.repo, &f.idx, prefix).unwrap(), second);

        // A Rescue_Revision has its own Change_ID and resolves by it.
        let rescued = change_with_prefix(0x34);
        let rescue = revision(&f.repo, rescued, Some(&second), b"rescued");
        let v = f.idx.current_view().cloned().unwrap();
        let v = View::decode(&f.repo.store().get(&v).unwrap()).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::RESCUE,
            &v,
            std::slice::from_ref(&rescue),
            None,
        )
        .unwrap();
        assert_eq!(resolve(&f.repo, &f.idx, &rescued.render()).unwrap(), rescue);
    }

    #[test]
    fn ambiguous_change_prefix_lists_candidates() {
        let mut f = fixture();
        init(&mut f);
        let a = change_with_prefix(0xab);
        let mut b = change_with_prefix(0xab);
        b.0[1] = a.0[1];
        snapshot(&mut f, a, b"a");
        snapshot(&mut f, b, b"b");
        let prefix = &a.render()[..4];
        match resolve(&f.repo, &f.idx, prefix).unwrap_err() {
            CliError::AmbiguousRevision {
                prefix: p,
                candidates,
            } => {
                assert_eq!(p, prefix);
                assert!(candidates.contains(&a.render()));
                assert!(candidates.contains(&b.render()));
            }
            other => panic!("expected ambiguity, got {other}"),
        }
    }

    #[test]
    fn revision_prefix_with_and_without_the_hash_name() {
        let mut f = fixture();
        init(&mut f);
        let (_, rev) = snapshot(&mut f, ChangeId::random().unwrap(), b"r");
        let hex = hex::encode(rev.digest());
        assert_eq!(resolve(&f.repo, &f.idx, &hex[..8]).unwrap(), rev);
        let named = format!("sha384:{}", &hex[..8]);
        assert_eq!(resolve(&f.repo, &f.idx, &named).unwrap(), rev);
        assert_eq!(resolve(&f.repo, &f.idx, &rev.render()).unwrap(), rev);
        for bad in [&hex[..5], "sha512:abcdef12", "ABCDEF12"] {
            let err = resolve(&f.repo, &f.idx, bad).unwrap_err();
            assert!(matches!(err, CliError::UnknownRevision(_)), "{bad}: {err}");
        }
    }

    #[test]
    fn ambiguous_revision_prefix_lists_at_most_five_candidates() {
        let mut f = fixture();
        init(&mut f);
        for i in 0..6u8 {
            snapshot(&mut f, ChangeId::random().unwrap(), &[i]);
        }
        assert_eq!(f.idx.revisions().len(), 7);
        // The empty prefix (below the minimum, so asked of the matcher
        // directly) matches all seven Revisions.
        match by_revision_prefix(&f.idx, "x", "x", "").unwrap_err() {
            CliError::AmbiguousRevision { prefix, candidates } => {
                assert_eq!(prefix, "x");
                let first: Vec<String> =
                    f.idx.revisions()[..5].iter().map(|r| r.render()).collect();
                assert_eq!(candidates, first);
            }
            other => panic!("expected ambiguity, got {other}"),
        }
    }

    #[test]
    fn short_or_unknown_prefixes_are_unknown() {
        let mut f = fixture();
        init(&mut f);
        let c = change_with_prefix(0x56);
        snapshot(&mut f, c, b"x");
        for expr in [&c.render()[..3], "kkkkkkkk", "@@", ""] {
            let err = resolve(&f.repo, &f.idx, expr).unwrap_err();
            assert!(matches!(err, CliError::UnknownRevision(_)), "{expr}: {err}");
        }
    }

    #[test]
    fn resolves_non_main_hyphenated_parked_and_kz_branch_names() {
        let mut f = fixture();
        init(&mut f);
        let r0 = revision(&f.repo, ChangeId::random().unwrap(), None, b"r0");
        let r1 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r0), b"r1");
        let r2 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r1), b"r2");
        let r3 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r2), b"r3");
        // A Change_ID whose rendered prefix starts with "work".
        let nibbles = ChangeId::parse_prefix("work").unwrap();
        let mut work_change = ChangeId::random().unwrap();
        work_change.0[0] = (nibbles[0] << 4) | nibbles[1];
        work_change.0[1] = (nibbles[2] << 4) | nibbles[3];
        assert!(work_change.render().starts_with("work"));
        let r_collision = revision(&f.repo, work_change, Some(&r0), b"collision");
        let wc = revision(&f.repo, ChangeId::random().unwrap(), Some(&r3), b"wc");

        for rev in [&r0, &r1, &r2, &r_collision] {
            record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::SNAPSHOT,
                &view(rev, None),
                std::slice::from_ref(rev),
                None,
            )
            .unwrap();
        }
        let v = View::new(
            wc.clone(),
            vec![
                (b"main".to_vec(), r1.clone()),
                (b"topic".to_vec(), r2.clone()),
                (b"fix-auth".to_vec(), r3.clone()),
                (b"parked:HEAD:1".to_vec(), r2.clone()),
                (b"release/v1~rc1".to_vec(), r1.clone()),
                (b"work".to_vec(), r3.clone()),
            ],
        )
        .unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &v,
            &[r3.clone(), wc.clone()],
            None,
        )
        .unwrap();

        assert_eq!(resolve(&f.repo, &f.idx, "main").unwrap(), r1);
        assert_eq!(resolve(&f.repo, &f.idx, "topic").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "fix-auth").unwrap(), r3);
        assert_eq!(resolve(&f.repo, &f.idx, "parked:HEAD:1").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "release/v1~rc1").unwrap(), r1);
        // Exact branch "work" beats Change_ID prefix "work" (k-z collision).
        assert_eq!(resolve(&f.repo, &f.idx, "work").unwrap(), r3);
        // Full Change_ID still resolves the colliding revision.
        assert_eq!(
            resolve(&f.repo, &f.idx, &work_change.render()).unwrap(),
            r_collision
        );
    }

    #[test]
    fn resolves_chained_parent_and_tilde_offsets_and_rejects_invalid_ones() {
        let mut f = fixture();
        init(&mut f);
        let r0 = revision(&f.repo, ChangeId::random().unwrap(), None, b"r0");
        let r1 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r0), b"r1");
        let r2 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r1), b"r2");
        let r3 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r2), b"r3");
        let c3 = Change::decode(&f.repo.store().get(&r3).unwrap())
            .unwrap()
            .id;
        let wc = revision(&f.repo, ChangeId::random().unwrap(), Some(&r3), b"wc");

        for rev in [&r0, &r1, &r2] {
            record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::SNAPSHOT,
                &view(rev, None),
                std::slice::from_ref(rev),
                None,
            )
            .unwrap();
        }
        let v = View::new(
            wc.clone(),
            vec![
                (b"main".to_vec(), r3.clone()),
                (b"fix-auth".to_vec(), r3.clone()),
                (b"parked:HEAD:1".to_vec(), r2.clone()),
            ],
        )
        .unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &v,
            &[r3.clone(), wc.clone()],
            None,
        )
        .unwrap();

        assert_eq!(resolve(&f.repo, &f.idx, "@-").unwrap(), r3);
        assert_eq!(resolve(&f.repo, &f.idx, "@--").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "@---").unwrap(), r1);
        assert_eq!(resolve(&f.repo, &f.idx, "@----").unwrap(), r0);
        assert_eq!(resolve(&f.repo, &f.idx, "@~1").unwrap(), r3);
        assert_eq!(resolve(&f.repo, &f.idx, "@~2").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "@~4").unwrap(), r0);
        assert_eq!(resolve(&f.repo, &f.idx, "@-~2").unwrap(), r1);
        assert_eq!(resolve(&f.repo, &f.idx, "@~2-").unwrap(), r1);

        assert_eq!(resolve(&f.repo, &f.idx, "main-").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "main~3").unwrap(), r0);
        assert_eq!(resolve(&f.repo, &f.idx, "fix-auth-").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "fix-auth--").unwrap(), r1);
        assert_eq!(resolve(&f.repo, &f.idx, "fix-auth~2").unwrap(), r1);
        assert_eq!(resolve(&f.repo, &f.idx, "parked:HEAD:1~2").unwrap(), r0);

        // Change_ID and Revision prefixes also accept offsets.
        let change_expr = format!("{}~2", &c3.render()[..6]);
        assert_eq!(resolve(&f.repo, &f.idx, &change_expr).unwrap(), r1);
        let rev_expr = format!("{}~2", &hex::encode(r3.digest())[..8]);
        assert_eq!(resolve(&f.repo, &f.idx, &rev_expr).unwrap(), r1);

        // Walking past root and invalid suffixes fail cleanly with UnknownRevision.
        for bad in [
            "@-----",
            "@~5",
            "main~4",
            "parked:HEAD:1~3",
            "@~0",
            "main~0",
            "@~",
            "@~abc",
            "@~-1",
            "@~+1",
            "@~999999999999999999999999999999",
            "~1",
            "-",
            "--",
        ] {
            let err = resolve(&f.repo, &f.idx, bad).unwrap_err();
            assert!(
                matches!(err, CliError::UnknownRevision(ref e) if e == bad),
                "{bad}: {err}"
            );
        }
    }

    fn merge_revision(
        repo: &Repo,
        parents: Vec<ObjectId>,
        description: &[u8],
        time: u64,
    ) -> ObjectId {
        let empty = repo
            .store()
            .put(
                &pqvcs_kernel::history::Tree::new(vec![])
                    .unwrap()
                    .encode()
                    .unwrap(),
            )
            .unwrap();
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents,
            predecessors: vec![],
            tree: empty,
            description: description.to_vec(),
            time,
        };
        repo.store().put(&change.encode().unwrap()).unwrap()
    }

    struct MapAuthorContext(std::collections::HashMap<ObjectId, Vec<String>>);

    impl RevsetContext for MapAuthorContext {
        fn author_fields(&mut self, id: &ObjectId) -> Result<Vec<String>, CliError> {
            Ok(self.0.get(id).cloned().unwrap_or_default())
        }
    }

    #[test]
    fn resolve_set_evaluates_ranges_merges_functions_and_operators() {
        let mut f = fixture();
        init(&mut f);
        // DAG:
        //   r0 (root)
        //   ├─ a1 (desc: "base main")
        //   │   └─ a2 (desc: "fix auth")
        //   └─ b1 (desc: "feature work")
        //   m (parents: [a2, b1], desc: "merge feature fix")
        //   c1 (parent: r0, desc: "side branch")
        let r0 = merge_revision(&f.repo, vec![], b"root", 100);
        let a1 = merge_revision(&f.repo, vec![r0.clone()], b"base main", 200);
        let a2 = merge_revision(&f.repo, vec![a1.clone()], b"fix auth", 300);
        let b1 = merge_revision(&f.repo, vec![r0.clone()], b"feature work", 250);
        let m = merge_revision(
            &f.repo,
            vec![a2.clone(), b1.clone()],
            b"merge feature fix",
            400,
        );
        let c1 = merge_revision(&f.repo, vec![r0.clone()], b"side branch", 350);

        for rev in [&r0, &a1, &a2, &b1, &c1] {
            record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::SNAPSHOT,
                &view(rev, None),
                std::slice::from_ref(rev),
                None,
            )
            .unwrap();
        }
        let v = View::new(
            m.clone(),
            vec![
                (b"main".to_vec(), a1.clone()),
                (b"release/v1~rc1".to_vec(), c1.clone()),
                (b"fix-auth".to_vec(), a2.clone()),
            ],
        )
        .unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &v,
            std::slice::from_ref(&m),
            None,
        )
        .unwrap();

        let mut author_map = std::collections::HashMap::new();
        author_map.insert(r0.clone(), vec!["you 111111111111".to_owned()]);
        author_map.insert(a1.clone(), vec!["you 111111111111".to_owned()]);
        author_map.insert(a2.clone(), vec!["agent a1a1a1a1 ci-bot".to_owned()]);
        author_map.insert(
            b1.clone(),
            vec![
                "other device 222222222222".to_owned(),
                "Alice <alice@example.com>".to_owned(),
            ],
        );
        author_map.insert(m.clone(), vec!["you 111111111111".to_owned()]);
        author_map.insert(c1.clone(), vec!["agent b2b2b2b2 reviewer".to_owned()]);
        let mut ctx = MapAuthorContext(author_map);

        let set = |revs: &[&ObjectId]| -> HashSet<ObjectId> {
            revs.iter().map(|r| (*r).clone()).collect()
        };

        // all() includes everything reachable from @ and all View::branches, including non-first merge parent b1.
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "all()", &mut ctx).unwrap(),
            set(&[&r0, &a1, &a2, &b1, &m, &c1])
        );

        // heads() returns maximal nodes: m and c1 (a1 and a2 are ancestors of m).
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "heads()", &mut ctx).unwrap(),
            set(&[&m, &c1])
        );

        // main..@ includes a2, b1 (non-first merge parent!), and m, excluding a1 and r0.
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "main..@", &mut ctx).unwrap(),
            set(&[&a2, &b1, &m])
        );

        // ancestors(main) = {a1, r0}.
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "ancestors(main)", &mut ctx).unwrap(),
            set(&[&a1, &r0])
        );

        // description(fix) matches a2 and m (case-insensitive).
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "description(FIX)", &mut ctx).unwrap(),
            set(&[&a2, &m])
        );

        // Quoted description with spaces.
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "description(\"feature work\")", &mut ctx).unwrap(),
            set(&[&b1])
        );

        // author(agent) matches a2 and c1; author(alice) matches unverified git author on b1.
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "author(agent)", &mut ctx).unwrap(),
            set(&[&a2, &c1])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "author(alice)", &mut ctx).unwrap(),
            set(&[&b1])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "author(\"other device\")", &mut ctx).unwrap(),
            set(&[&b1])
        );

        // Set operators: &, |, ~, and parentheses.
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "main..@ & description(fix)", &mut ctx).unwrap(),
            set(&[&a2, &m])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "main..@ & author(agent)", &mut ctx).unwrap(),
            set(&[&a2])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "main | fix-auth", &mut ctx).unwrap(),
            set(&[&a1, &a2])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "all() ~ ancestors(@)", &mut ctx).unwrap(),
            set(&[&c1])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "(main | fix-auth) ~ main", &mut ctx).unwrap(),
            set(&[&a2])
        );

        // Exact branch names containing `~`, `-`, `/` resolve cleanly alone and inside expressions.
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "release/v1~rc1", &mut ctx).unwrap(),
            set(&[&c1])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "release/v1~rc1..@", &mut ctx).unwrap(),
            set(&[&a1, &a2, &b1, &m])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "fix-auth~1..fix-auth", &mut ctx).unwrap(),
            set(&[&a2])
        );

        // resolve_log_set expands bare symbols to ancestors(symbol), while keeping compound sets exact.
        assert_eq!(
            resolve_log_set(&f.repo, &f.idx, "main", &mut ctx).unwrap(),
            set(&[&a1, &r0])
        );
        assert_eq!(
            resolve_log_set(&f.repo, &f.idx, "heads()", &mut ctx).unwrap(),
            set(&[&m, &c1])
        );
    }

    #[test]
    fn resolve_set_rejects_invalid_syntax_cleanly() {
        let mut f = fixture();
        init(&mut f);
        let mut ctx = NoAuthorContext;
        for bad in [
            "",
            "   ",
            "..",
            "@..",
            "| @",
            "@ |",
            "@ &",
            "@ ~",
            "(@",
            "@)",
            "a..b..c",
            "all(@)",
            "ancestors()",
            "description()",
            "author()",
            "description(\"unterminated",
            "author('unterminated",
            "description(abc",
            "unknown_fn(@)",
            "@ @",
        ] {
            // Note: `@..` is valid unary range-from; skip it from invalid list below.
            if bad == "@.." {
                assert!(resolve_set(&f.repo, &f.idx, bad, &mut ctx).is_ok());
                continue;
            }
            let err = resolve_set(&f.repo, &f.idx, bad, &mut ctx).unwrap_err();
            assert!(
                matches!(err, CliError::InvalidRevset(_)),
                "expected InvalidRevset for {bad:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn resolves_remote_tracking_refs_with_local_precedence_and_explicit_disambiguation() {
        use pqvcs_kernel::git::{
            git_object_id, GitCommitRecord, GitObjectType, GitSyncRecord, HeadState, ObjectFormat,
            Origin,
        };

        let mut f = fixture();
        init(&mut f);
        let r0 = revision(&f.repo, ChangeId::random().unwrap(), None, b"r0");
        let r_remote = revision(
            &f.repo,
            ChangeId::random().unwrap(),
            Some(&r0),
            b"remote main",
        );
        let r_local_collision = revision(
            &f.repo,
            ChangeId::random().unwrap(),
            Some(&r0),
            b"local collision",
        );
        let wc = revision(&f.repo, ChangeId::random().unwrap(), Some(&r_remote), b"wc");

        for rev in [&r0, &r_remote, &r_local_collision] {
            record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::SNAPSHOT,
                &view(rev, None),
                std::slice::from_ref(rev),
                None,
            )
            .unwrap();
        }
        let v = View::new(
            wc.clone(),
            vec![
                (b"main".to_vec(), r0.clone()),
                (b"origin/clash".to_vec(), r_local_collision.clone()),
            ],
        )
        .unwrap();
        let body_r0 = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
            author Test <test@example.invalid> 0 +0000\n\
            committer Test <test@example.invalid> 0 +0000\n\n\
            r0\n"
            .to_vec();
        let git_r0 = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, &body_r0);
        let rec_r0 = f
            .repo
            .store()
            .put(
                &GitCommitRecord::new(
                    git_r0.clone(),
                    body_r0,
                    r0.clone(),
                    Origin::Observed,
                    Vec::new(),
                )
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
        let body_remote = format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
             parent {}\n\
             author Test <test@example.invalid> 0 +0000\n\
             committer Test <test@example.invalid> 0 +0000\n\n\
             remote main\n",
            hex::encode(git_r0.bytes())
        )
        .into_bytes();
        let remote_main_git =
            git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, &body_remote);
        let rec_main = f
            .repo
            .store()
            .put(
                &GitCommitRecord::new(
                    remote_main_git.clone(),
                    body_remote,
                    r_remote.clone(),
                    Origin::Observed,
                    Vec::new(),
                )
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
        let sync = f
            .repo
            .store()
            .put(
                &GitSyncRecord::new(
                    ObjectFormat::Sha1,
                    HeadState::Attached(b"refs/heads/main".to_vec()),
                    vec![
                        (
                            b"refs/remotes/origin/clash".to_vec(),
                            remote_main_git.clone(),
                        ),
                        (b"refs/remotes/origin/main".to_vec(), remote_main_git),
                    ],
                    vec![rec_r0, rec_main],
                    vec![r0.clone(), r_remote.clone()],
                )
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &v,
            std::slice::from_ref(&wc),
            None,
        )
        .unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::GIT_IMPORT,
            &v,
            &[sync],
            None,
        )
        .unwrap();

        assert_eq!(resolve(&f.repo, &f.idx, "origin/main").unwrap(), r_remote);
        assert_eq!(resolve(&f.repo, &f.idx, "origin/main~1").unwrap(), r0);
        assert_eq!(
            resolve(&f.repo, &f.idx, "remote:origin/main").unwrap(),
            r_remote
        );
        assert_eq!(
            resolve(&f.repo, &f.idx, "refs/remotes/origin/main").unwrap(),
            r_remote
        );

        // Local branch wins on bare collision; explicit remote prefixes disambiguate.
        assert_eq!(
            resolve(&f.repo, &f.idx, "origin/clash").unwrap(),
            r_local_collision
        );
        assert_eq!(
            resolve(&f.repo, &f.idx, "remote:origin/clash").unwrap(),
            r_remote
        );
        assert_eq!(
            resolve(&f.repo, &f.idx, "refs/remotes/origin/clash").unwrap(),
            r_remote
        );

        let mut ctx = NoAuthorContext;
        let range = resolve_set(&f.repo, &f.idx, "origin/main..@", &mut ctx).unwrap();
        assert_eq!(range, [wc].into_iter().collect());
    }

    #[test]
    fn revset_aliases_expand_preserve_branch_priority_and_bound_recursion() {
        let mut f = fixture();
        init(&mut f);
        let r0 = merge_revision(&f.repo, vec![], b"root", 100);
        let r1 = merge_revision(&f.repo, vec![r0.clone()], b"one", 200);
        let r2 = merge_revision(&f.repo, vec![r1.clone()], b"two", 300);
        for rev in [&r0, &r1] {
            record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::SNAPSHOT,
                &view(rev, None),
                std::slice::from_ref(rev),
                None,
            )
            .unwrap();
        }
        let v = View::new(r2.clone(), vec![(b"main".to_vec(), r1.clone())]).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &v,
            std::slice::from_ref(&r2),
            None,
        )
        .unwrap();

        // Isolate global preferences and configure local revset aliases.
        let mut env = crate::env::EnvGuard::new();
        env.set(
            crate::prefs::CONFIG_HOME_ENV,
            f.repo.root().join("isolated-config-home"),
        );
        let mut prefs = crate::prefs::Preferences::new();
        prefs
            .set(
                crate::prefs::PrefKey::RevsetAlias("prev".to_owned()),
                "@-".to_owned(),
            )
            .unwrap();
        // Alias with same name as branch `main` must NOT shadow the branch.
        prefs
            .set(
                crate::prefs::PrefKey::RevsetAlias("main".to_owned()),
                "@".to_owned(),
            )
            .unwrap();
        prefs
            .set(
                crate::prefs::PrefKey::RevsetAlias("cyc1".to_owned()),
                "cyc2".to_owned(),
            )
            .unwrap();
        prefs
            .set(
                crate::prefs::PrefKey::RevsetAlias("cyc2".to_owned()),
                "cyc1".to_owned(),
            )
            .unwrap();
        crate::prefs::write_preferences(
            &crate::prefs::local_preferences_path(f.repo.dir()),
            &prefs,
        )
        .unwrap();

        // Bare alias and offset on alias resolve cleanly.
        assert_eq!(resolve(&f.repo, &f.idx, "prev").unwrap(), r1);
        assert_eq!(resolve(&f.repo, &f.idx, "prev-").unwrap(), r0);

        // Exact branch `main` takes precedence over `revset-alias.main`.
        assert_eq!(resolve(&f.repo, &f.idx, "main").unwrap(), r1);
        let mut ctx = NoAuthorContext;
        let main_set = resolve_set(&f.repo, &f.idx, "main", &mut ctx).unwrap();
        assert_eq!(main_set, HashSet::from([r1.clone()]));

        // Recursive revset alias fails cleanly without stack overflow.
        let err = resolve(&f.repo, &f.idx, "cyc1").unwrap_err();
        assert!(matches!(err, CliError::InvalidRevset(_)), "{err:?}");
        let set_err = resolve_set(&f.repo, &f.idx, "cyc1", &mut ctx).unwrap_err();
        assert!(matches!(set_err, CliError::InvalidRevset(_)), "{set_err:?}");
    }

    #[test]
    fn resolves_caret_parent_selection_and_preserves_exact_branch_priority() {
        let mut f = fixture();
        init(&mut f);
        let r0 = merge_revision(&f.repo, vec![], b"root", 100);
        let a1 = merge_revision(&f.repo, vec![r0.clone()], b"a1", 200);
        let a2 = merge_revision(&f.repo, vec![a1.clone()], b"a2", 300);
        let b1 = merge_revision(&f.repo, vec![r0.clone()], b"b1", 250);
        let b2 = merge_revision(&f.repo, vec![b1.clone()], b"b2", 350);
        let m = merge_revision(&f.repo, vec![a2.clone(), b2.clone()], b"merge", 400);
        let top = merge_revision(&f.repo, vec![m.clone()], b"top", 500);

        for rev in [&r0, &a1, &a2, &b1, &b2, &m] {
            record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::SNAPSHOT,
                &view(rev, None),
                std::slice::from_ref(rev),
                None,
            )
            .unwrap();
        }
        let v = View::new(
            top.clone(),
            vec![
                (b"main".to_vec(), m.clone()),
                (b"feat^1".to_vec(), b2.clone()),
            ],
        )
        .unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &v,
            std::slice::from_ref(&top),
            None,
        )
        .unwrap();

        // Caret parent selection on merge and chained with `-` / `~N`.
        assert_eq!(resolve(&f.repo, &f.idx, "@^").unwrap(), m);
        assert_eq!(resolve(&f.repo, &f.idx, "@^1").unwrap(), m);
        assert_eq!(resolve(&f.repo, &f.idx, "main^").unwrap(), a2);
        assert_eq!(resolve(&f.repo, &f.idx, "main^1").unwrap(), a2);
        assert_eq!(resolve(&f.repo, &f.idx, "main^2").unwrap(), b2);
        assert_eq!(resolve(&f.repo, &f.idx, "main^2-").unwrap(), b1);
        assert_eq!(resolve(&f.repo, &f.idx, "main^2~2").unwrap(), r0);
        assert_eq!(resolve(&f.repo, &f.idx, "@-^2").unwrap(), b2);
        assert_eq!(resolve(&f.repo, &f.idx, "@~1^2").unwrap(), b2);
        assert_eq!(resolve(&f.repo, &f.idx, "@~1^2-").unwrap(), b1);

        // Exact branch containing `^` resolves directly and accepts trailing offsets.
        assert_eq!(resolve(&f.repo, &f.idx, "feat^1").unwrap(), b2);
        assert_eq!(resolve(&f.repo, &f.idx, "feat^1^").unwrap(), b1);
        assert_eq!(resolve(&f.repo, &f.idx, "feat^1-").unwrap(), b1);

        // `resolve_log_set` expands `@-^2` to ancestors(b2) = {b2, b1, r0}.
        let mut ctx = NoAuthorContext;
        let expected: HashSet<ObjectId> =
            [b2.clone(), b1.clone(), r0.clone()].into_iter().collect();
        assert_eq!(
            resolve_log_set(&f.repo, &f.idx, "@-^2", &mut ctx).unwrap(),
            expected
        );
        // `@~1^2` inside compound expressions is not split at `~`.
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "@~1^2 | main^1", &mut ctx).unwrap(),
            [b2, a2].into_iter().collect()
        );

        // Invalid or out-of-bounds caret selectors fail with UnknownRevision.
        for bad in [
            "@^2",
            "main^3",
            "main^0",
            "@^0",
            "^",
            "^1",
            "@^abc",
            "@^-1",
            "@^999999999999999999999999999",
        ] {
            let err = resolve(&f.repo, &f.idx, bad).unwrap_err();
            assert!(
                matches!(err, CliError::UnknownRevision(ref e) if e == bad),
                "expected UnknownRevision for {bad:?}, got {err:?}"
            );
        }
    }

    struct FullTestContext {
        authors: HashMap<ObjectId, Vec<String>>,
        mine: HashSet<ObjectId>,
        agents: HashMap<ObjectId, Vec<String>>,
    }

    impl RevsetContext for FullTestContext {
        fn author_fields(&mut self, id: &ObjectId) -> Result<Vec<String>, CliError> {
            Ok(self.authors.get(id).cloned().unwrap_or_default())
        }

        fn is_mine(&mut self, id: &ObjectId) -> Result<bool, CliError> {
            Ok(self.mine.contains(id))
        }

        fn agent_fields(&mut self, id: &ObjectId) -> Result<Option<Vec<String>>, CliError> {
            Ok(self.agents.get(id).cloned())
        }
    }

    fn tree_with_entries(
        repo: &Repo,
        entries: &[(&[u8], pqvcs_kernel::history::EntryKind, &[u8])],
    ) -> ObjectId {
        let mut flat = std::collections::BTreeMap::new();
        for &(path, kind, content) in entries {
            let target = if kind == pqvcs_kernel::history::EntryKind::Conflict {
                let conflict = pqvcs_kernel::history::Conflict {
                    origin: pqvcs_kernel::history::ConflictOrigin::Merge,
                    base: pqvcs_kernel::history::ConflictSide::absent(),
                    current: pqvcs_kernel::history::ConflictSide::absent(),
                    other: pqvcs_kernel::history::ConflictSide::absent(),
                };
                repo.store().put(&conflict.encode().unwrap()).unwrap()
            } else {
                pqvcs_kernel::chunk::store_file(
                    repo.store(),
                    repo.config().hash,
                    content,
                    &pqvcs_kernel::chunk::ChunkerParams::default(),
                )
                .unwrap()
            };
            flat.insert(path.to_vec(), crate::wc::state::Entry { kind, target });
        }
        crate::wc::build_tree(repo.store(), &flat).unwrap()
    }

    fn rev_with_tree(
        repo: &Repo,
        parents: Vec<ObjectId>,
        tree: ObjectId,
        description: &[u8],
        time: u64,
    ) -> ObjectId {
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents,
            predecessors: vec![],
            tree,
            description: description.to_vec(),
            time,
        };
        repo.store().put(&change.encode().unwrap()).unwrap()
    }

    #[test]
    fn evaluates_new_revset_predicates_and_rejects_bad_args() {
        use pqvcs_kernel::history::EntryKind;

        let mut f = fixture();
        init(&mut f);

        // Timestamps:
        // 2026-11-01T00:00:00Z = 1_793_491_200_000
        // 2026-12-01T00:00:00Z = 1_796_083_200_000
        // 2026-12-10T12:00:00Z = 1_796_904_000_000
        // 2026-12-15T00:00:00Z = 1_797_292_800_000
        let t_nov = parse_date_spec("2026-11-01T00:00:00Z")
            .unwrap()
            .to_millis(0, DateBound::Start);
        let t_dec1 = parse_date_spec("2026-12-01T00:00:00Z")
            .unwrap()
            .to_millis(0, DateBound::Start);
        let t_dec10 = parse_date_spec("2026-12-10T12:00:00Z")
            .unwrap()
            .to_millis(0, DateBound::Start);
        let t_dec15 = parse_date_spec("2026-12-15T00:00:00Z")
            .unwrap()
            .to_millis(0, DateBound::Start);

        let empty_t = tree_with_entries(&f.repo, &[]);
        let t_a = tree_with_entries(&f.repo, &[(b"src/a.txt", EntryKind::File, b"a1\n")]);
        let t_b = tree_with_entries(
            &f.repo,
            &[
                (b"src/a.txt", EntryKind::File, b"a1\n"),
                (b"docs/b.txt", EntryKind::File, b"b1\n"),
            ],
        );
        let t_conflict = tree_with_entries(
            &f.repo,
            &[
                (b"src/a.txt", EntryKind::Conflict, b""),
                (b"docs/b.txt", EntryKind::File, b"b1\n"),
            ],
        );

        let r0 = rev_with_tree(&f.repo, vec![], empty_t.clone(), b"empty root", t_nov);
        let a1 = rev_with_tree(&f.repo, vec![r0.clone()], t_a.clone(), b"add a", t_dec1);
        let a2 = rev_with_tree(
            &f.repo,
            vec![a1.clone()],
            t_a.clone(),
            b"empty child",
            t_dec10,
        );
        let b1 = rev_with_tree(&f.repo, vec![a1.clone()], t_b.clone(), b"add b", t_dec10);
        let m = rev_with_tree(
            &f.repo,
            vec![a2.clone(), b1.clone()],
            t_conflict,
            b"merge conflict",
            t_dec15,
        );

        for rev in [&r0, &a1, &a2, &b1] {
            record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::SNAPSHOT,
                &view(rev, None),
                std::slice::from_ref(rev),
                None,
            )
            .unwrap();
        }
        let v = View::new(m.clone(), vec![(b"main".to_vec(), a1.clone())]).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &v,
            std::slice::from_ref(&m),
            None,
        )
        .unwrap();

        let mut ctx = FullTestContext {
            authors: HashMap::from([
                (r0.clone(), vec!["you 111111111111".to_owned()]),
                (a1.clone(), vec!["you 111111111111".to_owned()]),
                (a2.clone(), vec!["agent a1a1a1a1 run1".to_owned()]),
                (
                    b1.clone(),
                    vec![
                        "other device 222222222222".to_owned(),
                        "agent spoof <agent@example.com>".to_owned(),
                    ],
                ),
                (m.clone(), vec!["you 111111111111".to_owned()]),
            ]),
            mine: [r0.clone(), a1.clone(), m.clone()].into_iter().collect(),
            agents: HashMap::from([(
                a2.clone(),
                vec![
                    "a1a1a1a1".to_owned(),
                    "run1".to_owned(),
                    "agent a1a1a1a1 run1".to_owned(),
                ],
            )]),
        };

        let set = |revs: &[&ObjectId]| -> HashSet<ObjectId> {
            revs.iter().map(|r| (*r).clone()).collect()
        };

        // descendants, children, parents
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "descendants(main)", &mut ctx).unwrap(),
            set(&[&a1, &a2, &b1, &m])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "children(main)", &mut ctx).unwrap(),
            set(&[&a2, &b1])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "parents(@)", &mut ctx).unwrap(),
            set(&[&a2, &b1])
        );

        // conflicts, empty, merges
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "conflicts()", &mut ctx).unwrap(),
            set(&[&m])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "empty()", &mut ctx).unwrap(),
            set(&[&r0, &a2])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "merges()", &mut ctx).unwrap(),
            set(&[&m])
        );

        // files(path) matches both file and directory paths.
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "files(\"src/a.txt\")", &mut ctx).unwrap(),
            set(&[&a1, &m])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "files(docs)", &mut ctx).unwrap(),
            set(&[&b1])
        );

        // mine() and agent([query]) strictly respect verified signer metadata (never spoofed Git author).
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "mine()", &mut ctx).unwrap(),
            set(&[&r0, &a1, &m])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "agent()", &mut ctx).unwrap(),
            set(&[&a2])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "agent(run1)", &mut ctx).unwrap(),
            set(&[&a2])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "agent(spoof)", &mut ctx).unwrap(),
            set(&[])
        );

        // after(date) and before(date)
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "after(2026-12-01)", &mut ctx).unwrap(),
            set(&[&a1, &a2, &b1, &m])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "before(2026-12-01)", &mut ctx).unwrap(),
            set(&[&r0])
        );
        assert_eq!(
            resolve_set(
                &f.repo,
                &f.idx,
                "after(2026-12-02) & before(2026-12-15)",
                &mut ctx
            )
            .unwrap(),
            set(&[&a2, &b1])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "after(2026-12-10T12:00:00Z)", &mut ctx).unwrap(),
            set(&[&a2, &b1, &m])
        );

        // Relative durations parse and resolve cleanly.
        assert!(parse_date_spec("7d").is_ok());
        assert!(parse_date_spec("24h ago").is_ok());
        assert!(parse_date_spec("30m").is_ok());
        assert!(parse_date_spec("2w").is_ok());
        assert!(parse_date_spec("now").is_ok());
        assert!(parse_date_spec("today").is_ok());
        assert!(parse_date_spec("yesterday").is_ok());
        assert_eq!(
            parse_date_spec("2026-12-01")
                .unwrap()
                .to_millis(0, DateBound::End)
                - parse_date_spec("2026-12-01")
                    .unwrap()
                    .to_millis(0, DateBound::Start),
            86_399_999
        );

        // Invalid arguments for all new functions return InvalidRevset.
        for bad in [
            "descendants()",
            "children()",
            "parents()",
            "conflicts(@)",
            "empty(@)",
            "merges(@)",
            "mine(@)",
            "files()",
            "files(\"\")",
            "files(\"../escape\")",
            "files(\"/abs/path\")",
            "agent(\"\")",
            "after()",
            "before()",
            "after(not-a-date)",
            "before(2026-02-30)",
            "after(2026-13-01)",
            "after(2026)",
        ] {
            let err = resolve_set(&f.repo, &f.idx, bad, &mut ctx).unwrap_err();
            assert!(
                matches!(err, CliError::InvalidRevset(_)),
                "expected InvalidRevset for {bad:?}, got {err:?}"
            );
        }
    }
}
