//! Log template rendering and `ord log --help` DSL quick reference.

use std::collections::{HashMap, HashSet};

use pqvcs_cli_core::commit_graph::{AncestorFrontier, CommitGraphCache};
use pqvcs_cli_engine::revset::{self, resolve_immutable_heads_with_cached};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::escape;
use crate::error::CliError;
use crate::prefs::{LogPlaceholder, LogTemplate, TemplateExpr, TemplateSegment, TemplateStyle};
use crate::term::{format_timestamp, strip_ansi, Style};

use super::{hex_prefix, prefix, Listing, CHANGE_PREFIX, HEX_PREFIX};

/// Concise revset and template quick reference appended to `ord log --help`.
pub(super) const LOG_AFTER_HELP: &str = "\
Revset quick reference (-r / --revision):
  Symbols:    @, <ws>@, branch, tag:<name>, remote:<name>, Change_ID / Revision prefix, run:<id>[:before]
  Offsets:    @-, @~N (Nth first-parent), @^ / @^N (Nth parent)
  Operators:  A..B, ..B, A..  |  A::B, ::B, A:: (inclusive DAG)  |  A & B  |  A ~ B  |  A | B  |  (expr)
  Functions:  all(), heads([x]), roots(x), ancestors(x), descendants(x), children(x), parents(x),
              fork_point(x), working_copies(), trunk(), mutable(), immutable(), bookmarks([pat]),
              conflicts(), files(path), diff_contains(pat[, path]), empty(), merges(),
              description(text), author(text), agent([text]), mine(), after(date), before(date)

Template presets & placeholders (-T / --template):
  Presets:     oneline, compact, detailed, full (or custom template-alias.<name>)
  Placeholders: {change_id}, {change_id_short} ({change}), {revision} ({commit_id}),
                {revision_short} ({rev}), {time}, {signer}, {description} ({desc}),
                {description_first_line}, {branches}, {tags}, {git}, {git_author}, {git_committer},
                {op_tag}, {working_copy}, {conflict}, {empty}, {immutable}, {parents}, {workspaces}
  Combinators: if(cond, then[, else]), separate(sep, ...), label(style, expr), truncate_end(width, expr)
  Escapes: {{, }}, \\n, \\t, \\\\

Run 'ord help revsets' or 'ord help templates' for full syntax guides.";

/// Precomputed per-log-invocation metadata required by template rendering and
/// optional status placeholders (`{empty}`, `{immutable}`, `{workspaces}`).
#[derive(Debug)]
pub(super) struct TemplateState<'a> {
    empty_set: HashSet<ObjectId>,
    immutable_checker: Option<AncestorFrontier>,
    workspace_map: HashMap<ObjectId, Vec<String>>,
    branch_map: &'a HashMap<ObjectId, Vec<String>>,
    tag_map: &'a HashMap<ObjectId, Vec<String>>,
    conflict_by_rev: &'a HashMap<ObjectId, bool>,
    working_copy: Option<&'a ObjectId>,
    stream_conflict: Option<bool>,
}

impl TemplateState<'_> {
    pub(super) fn set_stream_conflict(&mut self, has_conflict: bool) {
        self.stream_conflict = Some(has_conflict);
    }

    pub(super) fn mark_empty(&mut self, id: ObjectId) {
        self.empty_set.insert(id);
    }
}

/// Per-revision inputs passed internally when rendering template segments.
struct TemplateRowInput<'a> {
    id: &'a ObjectId,
    change: &'a Change,
    branches: &'a [String],
    tags: &'a [String],
    is_working_copy: bool,
    has_conflict: bool,
    change_unique_len: usize,
    rev_unique_len: usize,
}

/// Borrowed per-log lookup maps needed during template rendering.
pub(super) type TemplateMaps<'a> = (
    &'a HashMap<ObjectId, Vec<String>>,
    &'a HashMap<ObjectId, Vec<String>>,
    &'a HashMap<ObjectId, bool>,
    Option<&'a ObjectId>,
);

impl<S: ObjectStore> Listing<'_, S> {
    /// Precomputes any optional status sets (`{empty}`, `{immutable}`,
    /// `{workspaces}`) referenced by `template`.
    pub(super) fn prepare_template_state<'a>(
        &mut self,
        template: &LogTemplate,
        ordered: &[ObjectId],
        changes: &mut HashMap<ObjectId, Change>,
        view: Option<&View>,
        (branch_map, tag_map, conflict_by_rev, working_copy): TemplateMaps<'a>,
    ) -> Result<TemplateState<'a>, CliError> {
        let mut state = TemplateState {
            empty_set: HashSet::new(),
            immutable_checker: None,
            workspace_map: HashMap::new(),
            branch_map,
            tag_map,
            conflict_by_rev,
            working_copy,
            stream_conflict: None,
        };

        if template.uses_placeholder(LogPlaceholder::Empty) {
            for id in ordered {
                if self.is_revision_empty(id, changes)? {
                    state.empty_set.insert(id.clone());
                }
            }
        }

        if template.uses_placeholder(LogPlaceholder::Immutable) {
            let mut ctx = revset::NoAuthorContext;
            let immutable_heads = resolve_immutable_heads_with_cached(
                self.repo, self.store, self.idx, view, &mut ctx, changes,
            )?;
            let graph = CommitGraphCache::load(self.repo);
            state.immutable_checker = Some(AncestorFrontier::new(
                graph,
                self.store,
                immutable_heads,
                Some(changes),
            )?);
        }

        if template.uses_placeholder(LogPlaceholder::Workspaces)
            && let Some(view) = view
        {
            state
                .workspace_map
                .entry(view.default_working_copy().clone())
                .or_default()
                .push("default@".to_owned());
            for (name, rev) in view.workspaces() {
                state
                    .workspace_map
                    .entry(rev.clone())
                    .or_default()
                    .push(format!("{}@", escape(name)));
            }
        }

        Ok(state)
    }

    pub(super) fn is_revision_empty(
        &self,
        id: &ObjectId,
        changes: &mut HashMap<ObjectId, Change>,
    ) -> Result<bool, CliError> {
        let (tree, parents) = match changes.get(id) {
            Some(c) => (c.tree.clone(), c.parents.clone()),
            None => {
                let bytes = self.store.get(id)?;
                let c = Change::decode(&bytes).map_err(KernelError::from)?;
                let pair = (c.tree.clone(), c.parents.clone());
                changes.insert(id.clone(), c);
                pair
            }
        };
        if parents.is_empty() {
            let bytes = self.store.get(&tree)?;
            let decoded = Tree::decode(&bytes).map_err(KernelError::from)?;
            return Ok(decoded.entries().is_empty());
        }
        for parent_id in &parents {
            let parent_tree = match changes.get(parent_id) {
                Some(c) => c.tree.clone(),
                None => {
                    let bytes = self.store.get(parent_id)?;
                    let c = Change::decode(&bytes).map_err(KernelError::from)?;
                    let t = c.tree.clone();
                    changes.insert(parent_id.clone(), c);
                    t
                }
            };
            if tree == parent_tree {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Renders a revision using a parsed [`LogTemplate`], escaping all
    /// untrusted revision fields with [`crate::display::escape`] before
    /// applying semantic [`Style`] ANSI SGR formatting and presentation
    /// timestamp rules.
    pub(super) fn render_template(
        &mut self,
        template: &LogTemplate,
        state: &mut TemplateState<'_>,
        id: &ObjectId,
        change: &Change,
        change_unique_len: usize,
        rev_unique_len: usize,
    ) -> Result<String, CliError> {
        let row = TemplateRowInput {
            id,
            change,
            branches: state.branch_map.get(id).map_or(&[][..], Vec::as_slice),
            tags: state.tag_map.get(id).map_or(&[][..], Vec::as_slice),
            is_working_copy: state.working_copy == Some(id),
            has_conflict: state
                .stream_conflict
                .unwrap_or_else(|| state.conflict_by_rev.get(id).copied().unwrap_or(false)),
            change_unique_len,
            rev_unique_len,
        };
        let (time, signer, raw_tag) = self.revision_origin(row.id, row.change);
        let style = self.presentation.style();
        let meta = RowMeta {
            time,
            signer,
            raw_tag: raw_tag.to_owned(),
            change_full: row.change.id.render(),
            rev_full: hex::encode(row.id.digest()),
        };
        let mut out = String::new();
        for segment in template.segments() {
            match segment {
                TemplateSegment::Literal(lit) => out.push_str(lit),
                TemplateSegment::Placeholder(placeholder) => {
                    out.push_str(&self.render_placeholder(
                        *placeholder,
                        &row,
                        state,
                        &meta,
                        style,
                    )?);
                }
                TemplateSegment::Expr(expr) => {
                    out.push_str(&self.render_expr(expr, &row, state, &meta, style)?);
                }
            }
        }
        Ok(out)
    }

    fn render_expr(
        &mut self,
        expr: &TemplateExpr,
        row: &TemplateRowInput<'_>,
        state: &mut TemplateState<'_>,
        meta: &RowMeta,
        style: Style,
    ) -> Result<String, CliError> {
        match expr {
            TemplateExpr::Literal(lit) => Ok(lit.clone()),
            TemplateExpr::Placeholder(placeholder) => {
                self.render_placeholder(*placeholder, row, state, meta, style)
            }
            TemplateExpr::Concat(parts) => {
                let mut out = String::new();
                for part in parts {
                    out.push_str(&self.render_expr(part, row, state, meta, style)?);
                }
                Ok(out)
            }
            TemplateExpr::Not(inner) => {
                let val = self.render_expr(inner, row, state, meta, Style::plain())?;
                Ok(if val.is_empty() {
                    "true".to_owned()
                } else {
                    String::new()
                })
            }
            TemplateExpr::If {
                cond,
                then_branch,
                else_branch,
            } => {
                let cond_val = self.render_expr(cond, row, state, meta, Style::plain())?;
                if !cond_val.is_empty() {
                    self.render_expr(then_branch, row, state, meta, style)
                } else if let Some(else_expr) = else_branch {
                    self.render_expr(else_expr, row, state, meta, style)
                } else {
                    Ok(String::new())
                }
            }
            TemplateExpr::Separate { sep, items } => {
                let sep_val = self.render_expr(sep, row, state, meta, style)?;
                let mut parts = Vec::with_capacity(items.len());
                for item in items {
                    let rendered = self.render_expr(item, row, state, meta, style)?;
                    if !strip_ansi(&rendered).is_empty() {
                        parts.push(rendered);
                    }
                }
                Ok(parts.join(&sep_val))
            }
            TemplateExpr::Label {
                style: lbl_style,
                expr,
            } => {
                let inner = self.render_expr(expr, row, state, meta, Style::plain())?;
                if inner.is_empty() {
                    return Ok(String::new());
                }
                Ok(apply_template_style(style, *lbl_style, &inner))
            }
            TemplateExpr::TruncateEnd { width, expr } => {
                let inner = self.render_expr(expr, row, state, meta, style)?;
                Ok(truncate_ansi_end(&inner, *width))
            }
        }
    }

    fn render_placeholder(
        &mut self,
        placeholder: LogPlaceholder,
        row: &TemplateRowInput<'_>,
        state: &mut TemplateState<'_>,
        meta: &RowMeta,
        style: Style,
    ) -> Result<String, CliError> {
        let time_mode = self.presentation.time;
        let now_ms = self.now_ms;
        Ok(match placeholder {
            LogPlaceholder::ChangeId => style.format_unique_prefix(
                &meta.change_full,
                row.change_unique_len,
                Style::change_id_unique,
            ),
            LogPlaceholder::ChangeIdShort => style.format_unique_prefix(
                prefix(&meta.change_full, CHANGE_PREFIX),
                row.change_unique_len,
                Style::change_id_unique,
            ),
            LogPlaceholder::Revision => style.format_unique_prefix(
                &meta.rev_full,
                row.rev_unique_len,
                Style::revision_id_unique,
            ),
            LogPlaceholder::RevisionShort => style.format_unique_prefix(
                prefix(&meta.rev_full, HEX_PREFIX),
                row.rev_unique_len,
                Style::revision_id_unique,
            ),
            LogPlaceholder::Time => {
                let formatted = format_timestamp(meta.time, time_mode, now_ms);
                style.timestamp(&formatted)
            }
            LogPlaceholder::Signer => {
                let escaped = escape(meta.signer.as_bytes());
                style.signer(&escaped)
            }
            LogPlaceholder::Description => escape(&row.change.description),
            LogPlaceholder::DescriptionFirstLine => {
                let raw = &row.change.description;
                let line_end = raw.iter().position(|&b| b == b'\n').unwrap_or(raw.len());
                let first_line = raw
                    .get(..line_end)
                    .unwrap_or(raw)
                    .strip_suffix(b"\r")
                    .unwrap_or_else(|| raw.get(..line_end).unwrap_or(raw));
                escape(first_line)
            }
            LogPlaceholder::Branches => {
                if row.branches.is_empty() {
                    String::new()
                } else {
                    style.branch_badge(&row.branches.join(", "))
                }
            }
            LogPlaceholder::Tags => {
                if row.tags.is_empty() {
                    String::new()
                } else {
                    style.branch_badge(&row.tags.join(", "))
                }
            }
            LogPlaceholder::Git => match self.git_for_revision(row.id)? {
                Some(git) => style.dim(&hex_prefix(git.bytes(), HEX_PREFIX)),
                None => String::new(),
            },
            LogPlaceholder::GitAuthor => match self.observed_identity(row.id)? {
                Some(identity) => escape(&identity.author),
                None => String::new(),
            },
            LogPlaceholder::GitCommitter => match self.observed_identity(row.id)? {
                Some(identity) => escape(&identity.committer),
                None => String::new(),
            },
            LogPlaceholder::OpTag => {
                let trimmed = meta.raw_tag.trim().trim_matches(['[', ']']);
                if trimmed.is_empty() {
                    String::new()
                } else {
                    style.warning(trimmed)
                }
            }
            LogPlaceholder::WorkingCopy => {
                if row.is_working_copy {
                    style.working_copy("@")
                } else {
                    String::new()
                }
            }
            LogPlaceholder::Conflict => {
                if row.has_conflict {
                    style.conflict("conflict")
                } else {
                    String::new()
                }
            }
            LogPlaceholder::Empty => {
                if state.empty_set.contains(row.id) {
                    style.dim("empty")
                } else {
                    String::new()
                }
            }
            LogPlaceholder::Immutable => {
                if state
                    .immutable_checker
                    .as_mut()
                    .is_some_and(|checker| checker.contains(row.id))
                {
                    style.dim("immutable")
                } else {
                    String::new()
                }
            }
            LogPlaceholder::Parents => {
                if row.change.parents.is_empty() {
                    String::new()
                } else {
                    let rendered: Vec<String> = row
                        .change
                        .parents
                        .iter()
                        .map(|p| {
                            let full = hex::encode(p.digest());
                            style.dim(prefix(&full, HEX_PREFIX))
                        })
                        .collect();
                    rendered.join(" ")
                }
            }
            LogPlaceholder::Workspaces => match state.workspace_map.get(row.id) {
                Some(names) if !names.is_empty() => style.working_copy(&names.join(", ")),
                _ => String::new(),
            },
        })
    }
}

struct RowMeta {
    time: u64,
    signer: String,
    raw_tag: String,
    change_full: String,
    rev_full: String,
}

fn apply_template_style(style: Style, kind: TemplateStyle, text: &str) -> String {
    match kind {
        TemplateStyle::Warning => style.warning(text),
        TemplateStyle::Conflict => style.conflict(text),
        TemplateStyle::Ok => style.ok(text),
        TemplateStyle::Dim => style.dim(text),
        TemplateStyle::Branch => style.branch_badge(text),
        TemplateStyle::Header => style.header(text),
        TemplateStyle::Timestamp => style.timestamp(text),
        TemplateStyle::ChangeId => style.change_id_unique(text),
        TemplateStyle::RevisionId => style.revision_id_unique(text),
        TemplateStyle::Added => style.added(text),
        TemplateStyle::Modified => style.modified(text),
        TemplateStyle::Deleted => style.deleted(text),
    }
}

/// Truncates `text` to at most `max_chars` visible Unicode scalar values while
/// preserving ANSI SGR escape sequences and closing any active sequence on cut.
fn truncate_ansi_end(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(text.len());
    let mut visible = 0usize;
    let mut active_ansi = false;
    let mut truncated = false;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            let mut seq = String::from('\x1b');
            for next in chars.by_ref() {
                seq.push(next);
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
            active_ansi = seq != "\x1b[0m";
            out.push_str(&seq);
            continue;
        }
        if visible >= max_chars {
            truncated = true;
            break;
        }
        out.push(ch);
        visible = visible.saturating_add(1);
    }
    if truncated && active_ansi {
        out.push_str("\x1b[0m");
    }
    out
}

#[cfg(test)]
mod immutable_tests;
