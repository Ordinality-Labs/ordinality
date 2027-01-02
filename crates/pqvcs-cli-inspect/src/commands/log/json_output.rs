//! JSON rendering helpers for `ord log --json` (`pqvcs/log/v1`).

use std::collections::{HashMap, HashSet};

use pqvcs_cli_engine::commands::apply_core::parser::HunkLineKind;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_kernel_store::FsStore;

use crate::commands::file_diff;
use crate::commands::sig_verify::write_trust_and_sig_json;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::ops::IndexedOp;
use crate::repo::Repo;
use crate::wc::merge::split_lines;
use crate::wc::state::Entry;
use crate::wc::tree::{EmptyDirs, TreeCache};

use super::follow::{follow_planned_diff_entry, FollowRevInfo};
use super::line_range::LineRangeRevInfo;
use super::{
    collect_conflicts, format_time, normalize_op_type, type_name, ChangeStatus, Listing, OpsQuery,
    RevisionQuery, LOG_JSON_SCHEMA, MAX_STAT_BLOB_BYTES,
};

impl<'a> Listing<'a, FsStore> {
    /// Emits filtered operations as an `ordinality.cli.v1` JSON envelope
    /// with payload schema `pqvcs/log/v1` (`mode: "operations"`).
    pub(super) fn operations_json(&mut self, query: &OpsQuery<'_>) -> Result<String, CliError> {
        let matched = self.matching_ops(query);
        let capacity = 160usize.saturating_add(matched.len().saturating_mul(512));
        json::try_success_stream("log", capacity, |w| {
            w.object(|data| -> Result<(), CliError> {
                data.field_str("schema", LOG_JSON_SCHEMA);
                data.field_str("mode", "operations");
                data.field_array("operations", |arr| -> Result<(), CliError> {
                    for op in &matched {
                        arr.object(|item| {
                            crate::commands::op::write_op_metadata_fields(item, self, op)
                        })?;
                    }
                    Ok(())
                })
            })
        })
    }
}

impl<'a, S: ObjectStore> Listing<'a, S> {
    fn op_matches_query(
        &mut self,
        op: &IndexedOp,
        query: &OpsQuery<'_>,
        want_op_type: Option<&str>,
        author_needle: Option<&str>,
    ) -> bool {
        if let Some(want) = want_op_type
            && normalize_op_type(&type_name(op.op_type)) != want
        {
            return false;
        }
        let time = self.time(op);
        if let Some(since) = query.since_ms
            && time < since
        {
            return false;
        }
        if let Some(until) = query.until_ms
            && time > until
        {
            return false;
        }
        if let Some(needle) = author_needle {
            let signer = self.signer(op);
            let signer_matches = signer.to_lowercase().contains(needle);
            let run_matches = op
                .run
                .as_ref()
                .is_some_and(|run| hex::encode(run).contains(needle));
            if !signer_matches && !run_matches {
                return false;
            }
        }
        true
    }

    /// Returns operations matching `query`, newest first (or oldest first when
    /// `query.reverse` is set), bounded by `query.limit`.
    ///
    /// Uses [`crate::ops::OpIndex::recent_ops`] when the index is lazily backed
    /// and the query can be satisfied from the tail window, falling back to
    /// full index hydration only when older operations must be scanned.
    pub(in crate::commands) fn matching_ops(&mut self, query: &OpsQuery<'_>) -> Vec<IndexedOp> {
        if query.limit == 0 {
            return Vec::new();
        }
        let want_op_type = query.op_type.map(normalize_op_type);
        let author_needle = query.author.map(str::to_lowercase);
        let has_filters = want_op_type.is_some()
            || author_needle.is_some()
            || query.since_ms.is_some()
            || query.until_ms.is_some();

        if let Some((window_cap, total_ops)) = self.idx.lazy_recent_ops_window() {
            if !has_filters && (query.limit <= window_cap || window_cap >= total_ops) {
                let mut matched = self.idx.recent_ops(query.limit);
                if query.reverse {
                    matched.reverse();
                }
                return matched;
            }
            if has_filters {
                let recent = self.idx.recent_ops(window_cap);
                let mut matched = Vec::new();
                for op in recent {
                    if matched.len() >= query.limit {
                        break;
                    }
                    if self.op_matches_query(
                        &op,
                        query,
                        want_op_type.as_deref(),
                        author_needle.as_deref(),
                    ) {
                        matched.push(op);
                    }
                }
                if matched.len() >= query.limit || window_cap >= total_ops {
                    if query.reverse {
                        matched.reverse();
                    }
                    return matched;
                }
            }
        }

        let mut matched = Vec::new();
        for op in self.idx.ops().iter().rev() {
            if matched.len() >= query.limit {
                break;
            }
            if self.op_matches_query(op, query, want_op_type.as_deref(), author_needle.as_deref()) {
                matched.push(op.clone());
            }
        }
        if query.reverse {
            matched.reverse();
        }
        matched
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn print_revisions_json(
        &mut self,
        ordered: &[ObjectId],
        effective_parents: &HashMap<ObjectId, Vec<ObjectId>>,
        changes: &mut HashMap<ObjectId, Change>,
        view: Option<&View>,
        query: &RevisionQuery<'_>,
        follow_info: Option<&HashMap<ObjectId, FollowRevInfo>>,
        line_range_info: Option<&HashMap<ObjectId, LineRangeRevInfo>>,
        ctx: &RunContext,
    ) -> Result<(), CliError> {
        let mut tree_cache = TreeCache::with_local_stats(self.store, self.repo);
        let conflict_by_rev = collect_conflicts(&mut tree_cache, ordered, changes);
        let working_copy = view.map(View::default_working_copy);
        let mut branch_map: HashMap<ObjectId, Vec<String>> = HashMap::new();
        let mut remote_map: HashMap<ObjectId, Vec<String>> = HashMap::new();
        let mut tag_map: HashMap<ObjectId, Vec<String>> = HashMap::new();
        if let Some(view) = view {
            for (name, rev) in view.branches() {
                branch_map
                    .entry(rev.clone())
                    .or_default()
                    .push(escape(name));
            }
            for (name, rev) in view.tags() {
                tag_map.entry(rev.clone()).or_default().push(escape(name));
            }
        }
        for (name, rev) in self.git_remote_branches()? {
            remote_map.entry(rev).or_default().push(escape(&name));
        }

        let want_files = query.stat || query.name_status;
        let mut file_summaries: HashMap<ObjectId, RevisionFileSummary> = HashMap::new();
        if want_files {
            for id in ordered {
                let Some(change) = changes.get(id).cloned() else {
                    continue;
                };
                let summary = if let Some(info) = follow_info.and_then(|map| map.get(id)) {
                    follow_revision_file_summary(
                        self.repo,
                        self.store,
                        &change,
                        changes,
                        &mut tree_cache,
                        info,
                        query.stat,
                        query.whitespace,
                    )?
                } else {
                    revision_file_summary(
                        self.repo,
                        &change,
                        changes,
                        &mut tree_cache,
                        query.stat,
                        query.whitespace,
                    )?
                };
                file_summaries.insert(id.clone(), summary);
            }
        }

        let displayed_set: HashSet<&ObjectId> = ordered.iter().collect();
        json::print_success_stream(ctx, "log", |w| {
            w.object(|data| {
                data.field_str("schema", LOG_JSON_SCHEMA);
                data.field_str("mode", "revisions");
                data.field_array("revisions", |arr| {
                    for id in ordered {
                        let Some(change) = changes.get(id) else {
                            continue;
                        };
                        let (time, signer, raw_tag) = self.revision_origin(id, change);
                        let tag_clean = raw_tag.trim().trim_matches(['[', ']']);
                        let creator = self.idx.creator(id);
                        let signer_key_id = creator.map(|op| hex::encode(op.signer.as_bytes()));
                        let agent_run = creator.and_then(|op| op.run.as_deref()).map(hex::encode);
                        let trust_and_sig =
                            self.evaluate_trust_and_sig(creator, query.show_signature);
                        let is_wc = working_copy == Some(id);
                        let has_conflict = conflict_by_rev.get(id).copied().unwrap_or(false);
                        let branches = branch_map.get(id).map_or(&[][..], Vec::as_slice);
                        let remotes = remote_map.get(id).map_or(&[][..], Vec::as_slice);
                        let tags = tag_map.get(id).map_or(&[][..], Vec::as_slice);
                        let eff_parents = effective_parents.get(id).map_or(&[][..], Vec::as_slice);
                        let file_summary = file_summaries.get(id);

                        arr.object(|item| {
                            item.field_str("change_id", &change.id.render());
                            item.field_str("revision", &id.render());
                            item.field_array("parents", |ps| {
                                for parent in &change.parents {
                                    ps.str(&parent.render());
                                }
                            });
                            item.field_array("effective_parents", |ps| {
                                for parent in eff_parents {
                                    if displayed_set.contains(parent) {
                                        ps.str(&parent.render());
                                    }
                                }
                            });
                            item.field_u64("time", time);
                            item.field_str("timestamp", &format_time(time));
                            item.field_str("signer", &signer);
                            item.field_opt_str("signer_key_id", signer_key_id.as_deref());
                            item.field_opt_str("agent_run", agent_run.as_deref());
                            write_trust_and_sig_json(item, &trust_and_sig);
                            item.field_opt_str("tag", (!tag_clean.is_empty()).then_some(tag_clean));
                            item.field_str("description", &escape(&change.description));
                            item.field_bool("working_copy", is_wc);
                            item.field_bool("has_conflict", has_conflict);
                            item.field_array("branches", |bs| {
                                for b in branches {
                                    bs.str(b);
                                }
                            });
                            item.field_array("remotes", |rs| {
                                for r in remotes {
                                    rs.str(r);
                                }
                            });
                            item.field_array("tags", |ts| {
                                for t in tags {
                                    ts.str(t);
                                }
                            });
                            if let Some(summary) = file_summary {
                                item.field_array("files", |fs| {
                                    for f in &summary.files {
                                        fs.object(|fo| {
                                            fo.field_str("path", &f.path);
                                            if let Some(ref old_path) = f.old_path {
                                                fo.field_str("old_path", old_path);
                                            }
                                            fo.field_str("status", f.status.as_str());
                                            fo.field_str("code", &f.status.code().to_string());
                                            match f.counts {
                                                None => {
                                                    fo.field_null("binary");
                                                    fo.field_null("insertions");
                                                    fo.field_null("deletions");
                                                }
                                                Some(StatCounts::Binary) => {
                                                    fo.field_bool("binary", true);
                                                    fo.field_null("insertions");
                                                    fo.field_null("deletions");
                                                }
                                                Some(StatCounts::Text {
                                                    insertions,
                                                    deletions,
                                                }) => {
                                                    fo.field_bool("binary", false);
                                                    fo.field_u64(
                                                        "insertions",
                                                        u64::try_from(insertions)
                                                            .unwrap_or(u64::MAX),
                                                    );
                                                    fo.field_u64(
                                                        "deletions",
                                                        u64::try_from(deletions)
                                                            .unwrap_or(u64::MAX),
                                                    );
                                                }
                                            }
                                        });
                                    }
                                });
                                if let Some((ins, del)) = summary.stat_totals {
                                    item.field_object("stat", |st| {
                                        st.field_u64(
                                            "files_changed",
                                            u64::try_from(summary.files.len()).unwrap_or(u64::MAX),
                                        );
                                        st.field_u64(
                                            "insertions",
                                            u64::try_from(ins).unwrap_or(u64::MAX),
                                        );
                                        st.field_u64(
                                            "deletions",
                                            u64::try_from(del).unwrap_or(u64::MAX),
                                        );
                                    });
                                } else {
                                    item.field_null("stat");
                                }
                            } else {
                                item.field_null("files");
                                item.field_null("stat");
                            }
                            if let Some(lr_info) = line_range_info.and_then(|map| map.get(id)) {
                                item.field_array("line_ranges", |lrs| {
                                    for file in &lr_info.files {
                                        lrs.object(|fo| {
                                            fo.field_str("path", &escape(&file.path));
                                            if let Some(ref old_path) = file.old_path {
                                                fo.field_str("old_path", &escape(old_path));
                                            }
                                            if let Some(sim) = file.similarity {
                                                fo.field_u64("similarity", u64::from(sim));
                                            }
                                            fo.field_array("ranges", |rs| {
                                                for coord in &file.ranges {
                                                    rs.object(|ro| {
                                                        ro.field_u64(
                                                            "start_line",
                                                            u64::try_from(coord.start_line)
                                                                .unwrap_or(u64::MAX),
                                                        );
                                                        ro.field_u64(
                                                            "end_line",
                                                            u64::try_from(coord.end_line)
                                                                .unwrap_or(u64::MAX),
                                                        );
                                                        if let Some(os) = coord.old_start_line {
                                                            ro.field_u64(
                                                                "old_start_line",
                                                                u64::try_from(os)
                                                                    .unwrap_or(u64::MAX),
                                                            );
                                                        } else {
                                                            ro.field_null("old_start_line");
                                                        }
                                                        if let Some(oe) = coord.old_end_line {
                                                            ro.field_u64(
                                                                "old_end_line",
                                                                u64::try_from(oe)
                                                                    .unwrap_or(u64::MAX),
                                                            );
                                                        } else {
                                                            ro.field_null("old_end_line");
                                                        }
                                                    });
                                                }
                                            });
                                            fo.field_array("hunks", |hs| {
                                                for hunk in &file.hunks {
                                                    hs.object(|ho| {
                                                        ho.field_str("header", &hunk.header);
                                                        ho.field_u64(
                                                            "old_start",
                                                            u64::try_from(hunk.old_start)
                                                                .unwrap_or(u64::MAX),
                                                        );
                                                        ho.field_u64(
                                                            "old_count",
                                                            u64::try_from(hunk.old_count)
                                                                .unwrap_or(u64::MAX),
                                                        );
                                                        ho.field_u64(
                                                            "new_start",
                                                            u64::try_from(hunk.new_start)
                                                                .unwrap_or(u64::MAX),
                                                        );
                                                        ho.field_u64(
                                                            "new_count",
                                                            u64::try_from(hunk.new_count)
                                                                .unwrap_or(u64::MAX),
                                                        );
                                                        ho.field_array("lines", |ls| {
                                                            for line in &hunk.lines {
                                                                ls.object(|lo| {
                                                                    let kind = match line.kind {
                                                                        HunkLineKind::Context => {
                                                                            "context"
                                                                        }
                                                                        HunkLineKind::Delete => {
                                                                            "delete"
                                                                        }
                                                                        HunkLineKind::Add => "add",
                                                                    };
                                                                    lo.field_str("kind", kind);
                                                                    lo.field_str(
                                                                        "content",
                                                                        &String::from_utf8_lossy(
                                                                            &line.content,
                                                                        ),
                                                                    );
                                                                    lo.field_bool(
                                                                        "has_newline",
                                                                        line.has_newline,
                                                                    );
                                                                });
                                                            }
                                                        });
                                                    });
                                                }
                                            });
                                        });
                                    }
                                });
                            }
                        });
                    }
                });
            });
        })
    }
}

pub(super) fn print_empty_revisions_json(ctx: &RunContext) -> Result<(), CliError> {
    json::print_success_stream(ctx, "log", |w| {
        w.object(|data| {
            data.field_str("schema", LOG_JSON_SCHEMA);
            data.field_str("mode", "revisions");
            data.field_array("revisions", |_| {});
        });
    })
}

struct RevisionFileEntry {
    path: String,
    old_path: Option<String>,
    status: ChangeStatus,
    counts: Option<StatCounts>,
}

struct RevisionFileSummary {
    files: Vec<RevisionFileEntry>,
    stat_totals: Option<(usize, usize)>,
}

pub(super) enum StatCounts {
    Text { insertions: usize, deletions: usize },
    Binary,
}

fn revision_file_summary(
    repo: &Repo,
    change: &Change,
    changes: &mut HashMap<ObjectId, Change>,
    tree_cache: &mut TreeCache<'_>,
    include_stat: bool,
    whitespace: super::super::diff::WhitespaceOptions,
) -> Result<RevisionFileSummary, CliError> {
    let diff = if let Some(parent_id) = change.parents.first() {
        let parent_tree = if let Some(parent) = changes.get(parent_id) {
            parent.tree.clone()
        } else {
            let bytes = repo.store().get(parent_id)?;
            let parent = Change::decode(&bytes).map_err(KernelError::from)?;
            let tree = parent.tree.clone();
            changes.insert(parent_id.clone(), parent);
            tree
        };
        if parent_tree == change.tree {
            return Ok(RevisionFileSummary {
                files: Vec::new(),
                stat_totals: include_stat.then_some((0, 0)),
            });
        }
        tree_cache.diff_trees_with(&parent_tree, &change.tree, EmptyDirs::Omit)?
    } else {
        tree_cache.diff_from_empty_with(&change.tree, EmptyDirs::Omit)?
    };

    let mut files = Vec::new();
    let mut total_ins = 0usize;
    let mut total_del = 0usize;
    for (path, entry) in &diff {
        let b = entry.old.as_ref();
        let a = entry.new.as_ref();
        if b == a {
            continue;
        }
        let status = match (b, a) {
            (None, Some(entry)) if entry.kind == EntryKind::Conflict => ChangeStatus::Conflicted,
            (None, Some(_)) => ChangeStatus::Added,
            (Some(_), None) => ChangeStatus::Deleted,
            (Some(_), Some(entry)) if entry.kind == EntryKind::Conflict => ChangeStatus::Conflicted,
            (Some(_), Some(_)) => ChangeStatus::Modified,
            (None, None) => continue,
        };
        let same_kind = b.map(|e| e.kind) == a.map(|e| e.kind);
        let counts = if include_stat
            || (whitespace.is_active() && status == ChangeStatus::Modified && same_kind)
        {
            let c = compute_stat_counts(repo, b, a, whitespace)?;
            if whitespace.is_active()
                && status == ChangeStatus::Modified
                && same_kind
                && matches!(
                    c,
                    StatCounts::Text {
                        insertions: 0,
                        deletions: 0
                    }
                )
            {
                continue;
            }
            if include_stat {
                if let StatCounts::Text {
                    insertions,
                    deletions,
                } = c
                {
                    total_ins = total_ins.saturating_add(insertions);
                    total_del = total_del.saturating_add(deletions);
                }
                Some(c)
            } else {
                None
            }
        } else {
            None
        };
        files.push(RevisionFileEntry {
            path: escape(path),
            old_path: None,
            status,
            counts,
        });
    }
    Ok(RevisionFileSummary {
        files,
        stat_totals: include_stat.then_some((total_ins, total_del)),
    })
}

#[allow(clippy::too_many_arguments)]
fn follow_revision_file_summary(
    repo: &Repo,
    store: &dyn ObjectStore,
    change: &Change,
    changes: &mut HashMap<ObjectId, Change>,
    tree_cache: &mut TreeCache<'_>,
    info: &FollowRevInfo,
    include_stat: bool,
    whitespace: super::super::diff::WhitespaceOptions,
) -> Result<RevisionFileSummary, CliError> {
    let Some(planned) = follow_planned_diff_entry(
        store,
        change,
        changes,
        tree_cache,
        info,
        repo.config().name_folding(),
    )?
    else {
        return Ok(RevisionFileSummary {
            files: Vec::new(),
            stat_totals: include_stat.then_some((0, 0)),
        });
    };
    let status = match planned.change {
        pqvcs_cli_engine::commands::diff_core::DiffChangeKind::Added => ChangeStatus::Added,
        pqvcs_cli_engine::commands::diff_core::DiffChangeKind::Deleted => ChangeStatus::Deleted,
        pqvcs_cli_engine::commands::diff_core::DiffChangeKind::Modified => ChangeStatus::Modified,
        pqvcs_cli_engine::commands::diff_core::DiffChangeKind::Renamed => ChangeStatus::Renamed,
        pqvcs_cli_engine::commands::diff_core::DiffChangeKind::Copied => ChangeStatus::Modified,
    };
    let mut total_ins = 0usize;
    let mut total_del = 0usize;
    let same_kind =
        planned.before.as_ref().map(|e| e.kind) == planned.after.as_ref().map(|e| e.kind);
    let counts = if include_stat
        || (whitespace.is_active() && status == ChangeStatus::Modified && same_kind)
    {
        let c = compute_stat_counts(
            repo,
            planned.before.as_ref(),
            planned.after.as_ref(),
            whitespace,
        )?;
        if whitespace.is_active()
            && status == ChangeStatus::Modified
            && same_kind
            && matches!(
                c,
                StatCounts::Text {
                    insertions: 0,
                    deletions: 0
                }
            )
        {
            return Ok(RevisionFileSummary {
                files: Vec::new(),
                stat_totals: include_stat.then_some((0, 0)),
            });
        }
        if include_stat {
            if let StatCounts::Text {
                insertions,
                deletions,
            } = c
            {
                total_ins = insertions;
                total_del = deletions;
            }
            Some(c)
        } else {
            None
        }
    } else {
        None
    };
    Ok(RevisionFileSummary {
        files: vec![RevisionFileEntry {
            path: escape(&planned.path),
            old_path: planned.old_path.as_deref().map(escape),
            status,
            counts,
        }],
        stat_totals: include_stat.then_some((total_ins, total_del)),
    })
}

fn read_text_blob(repo: &Repo, entry: Option<&Entry>) -> Result<Option<Vec<u8>>, CliError> {
    let Some(entry) = entry else {
        return Ok(Some(Vec::new()));
    };
    if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
        return Ok(None);
    }
    let bytes = read_file(repo.store(), &entry.target)?;
    if bytes.len() > MAX_STAT_BLOB_BYTES
        || bytes.contains(&0)
        || std::str::from_utf8(&bytes).is_err()
    {
        return Ok(None);
    }
    Ok(Some(bytes))
}

pub(super) fn compute_stat_counts(
    repo: &Repo,
    before: Option<&Entry>,
    after: Option<&Entry>,
    whitespace: super::super::diff::WhitespaceOptions,
) -> Result<StatCounts, CliError> {
    let Some(old_bytes) = read_text_blob(repo, before)? else {
        return Ok(StatCounts::Binary);
    };
    let Some(new_bytes) = read_text_blob(repo, after)? else {
        return Ok(StatCounts::Binary);
    };
    if whitespace.is_active() {
        let td = file_diff::diff_text_lines(&old_bytes, &new_bytes, 0, whitespace);
        return Ok(StatCounts::Text {
            insertions: td.insertions,
            deletions: td.deletions,
        });
    }
    let old_refs = split_lines(&old_bytes);
    let new_refs = split_lines(&new_bytes);
    let matched = file_diff::match_lines(&old_refs, &new_refs).len();
    let deletions = old_refs.len().saturating_sub(matched);
    let insertions = new_refs.len().saturating_sub(matched);
    Ok(StatCounts::Text {
        insertions,
        deletions,
    })
}

/// Renders styled unified diff patch lines for one revision relative to its
/// first parent (or an empty tree for root revisions), optionally filtered by
/// `path_filters`.
#[allow(clippy::too_many_arguments)]
pub(super) fn revision_patch_lines(
    repo: &Repo,
    store: &dyn ObjectStore,
    change: &Change,
    changes: &mut HashMap<ObjectId, Change>,
    path_filters: &[Vec<u8>],
    find_renames: Option<u8>,
    whitespace: super::super::diff::WhitespaceOptions,
    style: crate::term::Style,
    patch_mode: super::super::diff::PatchRenderMode,
) -> Result<Vec<String>, CliError> {
    let parent_tree = if let Some(parent_id) = change.parents.first() {
        let tree = if let Some(parent) = changes.get(parent_id) {
            parent.tree.clone()
        } else {
            let bytes = store.get(parent_id)?;
            let parent = Change::decode(&bytes).map_err(KernelError::from)?;
            let tree = parent.tree.clone();
            changes.insert(parent_id.clone(), parent);
            tree
        };
        if tree == change.tree {
            return Ok(Vec::new());
        }
        Some(tree)
    } else {
        None
    };

    let diffs = super::super::diff::compute_tree_diffs(
        store,
        parent_tree.as_ref(),
        &change.tree,
        path_filters,
        repo.config().name_folding(),
        super::super::diff::DiffOptions {
            find_renames,
            whitespace: whitespace.mode,
            ignore_blank_lines: whitespace.ignore_blank_lines,
            ..super::super::diff::DiffOptions::default()
        },
    )?;
    if diffs.is_empty() {
        return Ok(Vec::new());
    }
    let mut rendered = String::new();
    super::super::diff::render_patches_styled(&mut rendered, &diffs, style, patch_mode);
    Ok(rendered.lines().map(str::to_owned).collect())
}
