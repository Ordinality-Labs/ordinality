//! Incremental streaming and bounded lazy collection for forward `ord log` queries.
//!
//! Uses [`crate::revset::plan_log_stream`] and [`GraphRenderer`] to emit
//! formatted text rows one commit at a time without buffering all commits
//! or full output in memory, and collects at most `query.limit` revisions
//! lazily for forward JSON and non-text export formats (`dot`, `mermaid`, `html`).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

mod effective_parents;
mod row;
use effective_parents::resolve_bounded_effective_parents;

use pqvcs_cli_engine::commands::diff_core::DEFAULT_RENAME_THRESHOLD;
use pqvcs_cli_engine::commands::log_graph::GraphRenderer;
use pqvcs_cli_engine::revset::{
    self, plan_log_stream, LazyRevsetStream, LogStreamPlan, RevsetContext, StreamStep,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;

use super::super::rev_order::{
    ensure_change_cached, resolve_effective_parents, topo_sort_revisions,
};
use super::super::tree_path::TreeEntry;
use super::follow::FollowState;
use super::line_range::LineRangeState;
use super::{empty_revisions_output, matches_paths, Listing, LogFormat, RevisionQuery};
use crate::display::{escape, utf8_or_escape};
use crate::error::CliError;
use crate::wc::tree::TreeCache;

pub(super) struct StreamDecorations<'a> {
    pub(super) working_copy: Option<&'a ObjectId>,
    pub(super) branch_map: HashMap<ObjectId, Vec<String>>,
    pub(super) remote_map: HashMap<ObjectId, Vec<String>>,
    pub(super) tag_map: HashMap<ObjectId, Vec<String>>,
    pub(super) patch_filters: Vec<Vec<u8>>,
}

impl<S: ObjectStore> Listing<'_, S> {
    /// Streams revisions matching `query` into `emit` chunk by chunk.
    ///
    /// Forward text queries (`!json && format == Text && !reverse`) use the
    /// lazy revset frontier and incremental [`GraphRenderer`] whenever the
    /// revset is forward-walkable, stopping immediately if `emit` returns
    /// `Ok(false)` (e.g. `BrokenPipe` when quitting a pager or piping to `head`).
    /// Forward JSON and non-text export formats (`Dot`, `Mermaid`, `Html`)
    /// collect at most `query.limit` revisions from the same lazy frontier and
    /// reconstruct `effective_parents` strictly over the visited prefix before
    /// rendering. Reverse queries and reverse-graph revsets fall back to the
    /// eager batch path and emit the complete rendered string.
    pub(super) fn stream_revisions(
        &mut self,
        query: &RevisionQuery<'_>,
        emit: &mut impl FnMut(&str) -> Result<bool, CliError>,
    ) -> Result<(), CliError> {
        let view = self.view()?;
        let is_text_stream = !query.json && !query.shortlog && query.format == LogFormat::Text;
        let empty_aliases = BTreeMap::new();
        let revset_aliases = query.revset_aliases.unwrap_or(&empty_aliases);
        let mut changes: HashMap<ObjectId, Change> = HashMap::new();

        if !query.reverse {
            if query.limit == 0 && query.revision.is_none() {
                let out = empty_revisions_output(query);
                if !out.is_empty() {
                    let _ = emit(&out)?;
                }
                return Ok(());
            }
            let (repo, store, idx) = (self.repo, self.store, self.idx);
            let plan = plan_log_stream(
                repo,
                store,
                idx,
                view.as_ref(),
                query.all,
                query.revision,
                revset_aliases,
                self,
                &mut changes,
            )?;
            if query.limit == 0 {
                let out = empty_revisions_output(query);
                if !out.is_empty() {
                    let _ = emit(&out)?;
                }
                return Ok(());
            }
            match plan {
                LogStreamPlan::Lazy(stream) => {
                    if is_text_stream {
                        return self.run_lazy_stream(
                            *stream,
                            view.as_ref(),
                            query,
                            &mut changes,
                            emit,
                        );
                    }
                    return self.run_lazy_bounded_render(
                        *stream,
                        view.as_ref(),
                        query,
                        &mut changes,
                        emit,
                    );
                }
                LogStreamPlan::Eager(selected) => {
                    let rendered =
                        self.finish_eager_selection(selected, view.as_ref(), query, &mut changes)?;
                    if !rendered.is_empty() {
                        let _ = emit(&rendered)?;
                    }
                    return Ok(());
                }
            }
        }

        // Batch path for --reverse.
        let (repo, store, idx) = (self.repo, self.store, self.idx);
        let selected = if query.all {
            let mut set = revset::all_reachable_cached(repo, store, idx, &mut changes)?;
            if let Some(expr) = query.revision {
                let extra = revset::resolve_log_set_cached(
                    repo,
                    store,
                    idx,
                    expr,
                    revset_aliases,
                    self,
                    &mut changes,
                )?;
                set.extend(extra);
            }
            set
        } else if let Some(expr) = query.revision {
            revset::resolve_log_set_cached(
                repo,
                store,
                idx,
                expr,
                revset_aliases,
                self,
                &mut changes,
            )?
        } else {
            match &view {
                Some(view) => {
                    let active_wc = self.repo.workspace_working_copy(view)?.clone();
                    revset::ancestors_of_cached(store, [active_wc], &mut changes)?
                }
                None => {
                    let out = empty_revisions_output(query);
                    if !out.is_empty() {
                        let _ = emit(&out)?;
                    }
                    return Ok(());
                }
            }
        };

        let rendered = self.finish_eager_selection(selected, view.as_ref(), query, &mut changes)?;
        if !rendered.is_empty() {
            let _ = emit(&rendered)?;
        }
        Ok(())
    }

    fn run_lazy_stream(
        &mut self,
        mut stream: LazyRevsetStream<'_>,
        view: Option<&View>,
        query: &RevisionQuery<'_>,
        changes: &mut HashMap<ObjectId, Change>,
        emit: &mut impl FnMut(&str) -> Result<bool, CliError>,
    ) -> Result<(), CliError> {
        let working_copy = view.and_then(|v| self.repo.workspace_working_copy(v).ok());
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
        if !query.no_graph {
            for (name, rev) in self.git_remote_branches()? {
                remote_map.entry(rev).or_default().push(escape(&name));
            }
        }
        let patch_filters: Vec<Vec<u8>> =
            query.paths.iter().map(|comps| comps.join(&b'/')).collect();
        let decorations = StreamDecorations {
            working_copy,
            branch_map,
            remote_map,
            tag_map,
            patch_filters,
        };
        let empty_conflicts: HashMap<ObjectId, bool> = HashMap::new();
        let mut tpl_state = query
            .template
            .map(|t| {
                self.prepare_template_state(
                    t,
                    &[],
                    changes,
                    view,
                    (
                        &decorations.branch_map,
                        &decorations.tag_map,
                        &empty_conflicts,
                        decorations.working_copy,
                    ),
                )
            })
            .transpose()?;

        let grep_needle = query.grep.map(str::to_lowercase);
        let author_needle = query.author.map(str::to_lowercase);
        let mut path_cache: HashMap<ObjectId, Vec<TreeEntry>> = HashMap::new();
        let mut tree_cache = TreeCache::with_local_stats(self.store, self.repo);
        let mut follow_state = query
            .follow
            .then(|| query.paths.first())
            .flatten()
            .filter(|_| query.paths.len() == 1)
            .map(|path| {
                FollowState::new(
                    path.clone(),
                    query.find_renames.unwrap_or(DEFAULT_RENAME_THRESHOLD),
                    self.repo.config().name_folding(),
                )
            });
        let mut line_range_state = (!query.line_ranges.is_empty()).then(|| {
            LineRangeState::new(
                query.line_ranges,
                query.find_renames.unwrap_or(DEFAULT_RENAME_THRESHOLD),
                self.repo.config().name_folding(),
            )
        });
        let mut graph = (!query.no_graph).then(|| GraphRenderer::new(query.render_options));
        let mut pending: Option<ObjectId> = None;
        let mut pending_skipped: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
        let mut skip_connectors = String::new();
        let mut chunk = String::new();
        let mut emitted_count: usize = 0;

        while emitted_count < query.limit {
            let Some(step) = stream.next_step(self, changes)? else {
                break;
            };
            match step {
                StreamStep::Skipped { id, parents } => {
                    self.observed_identities.remove(&id);
                    if let Some(follow) = follow_state.as_mut() {
                        let _ =
                            follow.evaluate_revision(self.store, &id, changes, &mut tree_cache)?;
                    }
                    if let Some(lr) = line_range_state.as_mut() {
                        let _ = lr.evaluate_revision(self.store, &id, changes, &mut tree_cache)?;
                    }
                    if pending.is_some() {
                        pending_skipped.insert(id.clone(), parents.clone());
                        if let Some(renderer) = graph.as_mut() {
                            renderer.skip_node(&id, &parents, &mut skip_connectors);
                        }
                    }
                }
                StreamStep::Matched(id) => {
                    let keep = self.matches_cli_filters(
                        &id,
                        query,
                        grep_needle.as_deref(),
                        author_needle.as_deref(),
                        changes,
                        &mut path_cache,
                        &mut tree_cache,
                        follow_state.as_mut(),
                        line_range_state.as_mut(),
                    )?;
                    if !keep {
                        self.observed_identities.remove(&id);
                        if pending.is_some() {
                            let parents: Vec<ObjectId> =
                                changes.get(&id).map_or_else(Vec::new, |c| {
                                    c.parents
                                        .iter()
                                        .filter(|p| !stream.is_excluded(p))
                                        .cloned()
                                        .collect()
                                });
                            pending_skipped.insert(id.clone(), parents.clone());
                            if let Some(renderer) = graph.as_mut() {
                                renderer.skip_node(&id, &parents, &mut skip_connectors);
                            }
                        }
                        continue;
                    }

                    if let Some(prev_id) = pending.take() {
                        chunk.clear();
                        if !skip_connectors.is_empty() {
                            chunk.push_str(&skip_connectors);
                            skip_connectors.clear();
                        }
                        let parents =
                            resolve_through_skipped(&prev_id, changes, &pending_skipped, &stream);
                        pending_skipped.clear();
                        let prev_follow = follow_state.as_ref().and_then(|f| f.info(&prev_id));
                        let prev_lr = line_range_state.as_ref().and_then(|lr| lr.info(&prev_id));
                        self.format_stream_row(
                            &prev_id,
                            parents,
                            false,
                            &decorations,
                            prev_follow,
                            prev_lr,
                            tpl_state.as_mut(),
                            query,
                            changes,
                            &mut tree_cache,
                            graph.as_mut(),
                            &mut chunk,
                        )?;
                        self.observed_identities.remove(&prev_id);
                        if !emit(&chunk)? {
                            return Ok(());
                        }
                        emitted_count = emitted_count.saturating_add(1);
                    }

                    if emitted_count.saturating_add(1) >= query.limit || stream.is_exhausted() {
                        chunk.clear();
                        if !skip_connectors.is_empty() {
                            chunk.push_str(&skip_connectors);
                            skip_connectors.clear();
                        }
                        pending_skipped.clear();
                        let cur_follow = follow_state.as_ref().and_then(|f| f.info(&id));
                        let cur_lr = line_range_state.as_ref().and_then(|lr| lr.info(&id));
                        self.format_stream_row(
                            &id,
                            Vec::new(),
                            true,
                            &decorations,
                            cur_follow,
                            cur_lr,
                            tpl_state.as_mut(),
                            query,
                            changes,
                            &mut tree_cache,
                            graph.as_mut(),
                            &mut chunk,
                        )?;
                        self.observed_identities.remove(&id);
                        let _ = emit(&chunk)?;
                        return Ok(());
                    }

                    pending = Some(id);
                }
            }
        }

        if let Some(last_id) = pending.take() {
            chunk.clear();
            if !skip_connectors.is_empty() {
                chunk.push_str(&skip_connectors);
                skip_connectors.clear();
            }
            let last_follow = follow_state.as_ref().and_then(|f| f.info(&last_id));
            let last_lr = line_range_state.as_ref().and_then(|lr| lr.info(&last_id));
            self.format_stream_row(
                &last_id,
                Vec::new(),
                true,
                &decorations,
                last_follow,
                last_lr,
                tpl_state.as_mut(),
                query,
                changes,
                &mut tree_cache,
                graph.as_mut(),
                &mut chunk,
            )?;
            self.observed_identities.remove(&last_id);
            let _ = emit(&chunk)?;
        }

        Ok(())
    }

    fn run_lazy_bounded_render(
        &mut self,
        mut stream: LazyRevsetStream<'_>,
        view: Option<&View>,
        query: &RevisionQuery<'_>,
        changes: &mut HashMap<ObjectId, Change>,
        emit: &mut impl FnMut(&str) -> Result<bool, CliError>,
    ) -> Result<(), CliError> {
        let grep_needle = query.grep.map(str::to_lowercase);
        let author_needle = query.author.map(str::to_lowercase);
        let mut path_cache: HashMap<ObjectId, Vec<TreeEntry>> = HashMap::new();
        let mut tree_cache = TreeCache::new(self.store);
        let mut follow_state = query
            .follow
            .then(|| query.paths.first())
            .flatten()
            .filter(|_| query.paths.len() == 1)
            .map(|path| {
                FollowState::new(
                    path.clone(),
                    query.find_renames.unwrap_or(DEFAULT_RENAME_THRESHOLD),
                    self.repo.config().name_folding(),
                )
            });
        let mut line_range_state = (!query.line_ranges.is_empty()).then(|| {
            LineRangeState::new(
                query.line_ranges,
                query.find_renames.unwrap_or(DEFAULT_RENAME_THRESHOLD),
                self.repo.config().name_folding(),
            )
        });
        let mut ordered: Vec<ObjectId> = Vec::new();
        let mut skipped_parents: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();

        while ordered.len() < query.limit {
            let Some(step) = stream.next_step(self, changes)? else {
                break;
            };
            match step {
                StreamStep::Skipped { id, parents } => {
                    self.observed_identities.remove(&id);
                    if let Some(follow) = follow_state.as_mut() {
                        let _ =
                            follow.evaluate_revision(self.store, &id, changes, &mut tree_cache)?;
                    }
                    if let Some(lr) = line_range_state.as_mut() {
                        let _ = lr.evaluate_revision(self.store, &id, changes, &mut tree_cache)?;
                    }
                    if !ordered.is_empty() {
                        skipped_parents.insert(id, parents);
                    }
                }
                StreamStep::Matched(id) => {
                    let keep = self.matches_cli_filters(
                        &id,
                        query,
                        grep_needle.as_deref(),
                        author_needle.as_deref(),
                        changes,
                        &mut path_cache,
                        &mut tree_cache,
                        follow_state.as_mut(),
                        line_range_state.as_mut(),
                    )?;
                    if keep {
                        ordered.push(id);
                    } else {
                        self.observed_identities.remove(&id);
                        if !ordered.is_empty() {
                            let parents: Vec<ObjectId> =
                                changes.get(&id).map_or_else(Vec::new, |c| {
                                    c.parents
                                        .iter()
                                        .filter(|p| !stream.is_excluded(p))
                                        .cloned()
                                        .collect()
                                });
                            skipped_parents.insert(id, parents);
                        }
                    }
                }
            }
        }

        if ordered.is_empty() {
            let out = empty_revisions_output(query);
            if !out.is_empty() {
                let _ = emit(&out)?;
            }
            return Ok(());
        }

        let effective_parents =
            resolve_bounded_effective_parents(&ordered, changes, &skipped_parents);
        let follow_info = follow_state.map(FollowState::into_info_map);
        let line_range_info = line_range_state.map(LineRangeState::into_info_map);
        let rendered = self.render_revisions(
            &ordered,
            &effective_parents,
            changes,
            view,
            query,
            follow_info.as_ref(),
            line_range_info.as_ref(),
        )?;
        if !rendered.is_empty() {
            let _ = emit(&rendered)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn matches_cli_filters(
        &mut self,
        id: &ObjectId,
        query: &RevisionQuery<'_>,
        grep_needle: Option<&str>,
        author_needle: Option<&str>,
        changes: &mut HashMap<ObjectId, Change>,
        path_cache: &mut HashMap<ObjectId, Vec<TreeEntry>>,
        tree_cache: &mut TreeCache<'_>,
        follow_state: Option<&mut FollowState>,
        line_range_state: Option<&mut LineRangeState<'_>>,
    ) -> Result<bool, CliError> {
        let mut active_follow_segments: Option<Vec<Vec<u8>>> = None;
        if let Some(follow) = follow_state {
            if !follow.evaluate_revision(self.store, id, changes, tree_cache)? {
                return Ok(false);
            }
            active_follow_segments = follow.info(id).map(|info| info.segments.clone());
        }
        let mut active_line_range_segments: Option<Vec<Vec<Vec<u8>>>> = None;
        if let Some(lr) = line_range_state {
            if !lr.evaluate_revision(self.store, id, changes, tree_cache)? {
                return Ok(false);
            }
            active_line_range_segments = lr.info(id).map(|info| info.active_segments.clone());
        }
        if let Some(needle) = grep_needle
            && !changes.get(id).is_some_and(|change| {
                utf8_or_escape(&change.description)
                    .to_lowercase()
                    .contains(needle)
            })
        {
            return Ok(false);
        }
        if let Some(needle) = author_needle {
            let fields = self.author_fields(id)?;
            if !fields
                .iter()
                .any(|field| field.to_lowercase().contains(needle))
            {
                return Ok(false);
            }
        }
        if let Some(since) = query.since_ms
            && !changes.get(id).is_some_and(|change| change.time >= since)
        {
            return Ok(false);
        }
        if let Some(until) = query.until_ms
            && !changes.get(id).is_some_and(|change| change.time <= until)
        {
            return Ok(false);
        }
        if !query.follow
            && query.line_ranges.is_empty()
            && !query.paths.is_empty()
            && !matches_paths(self.repo, self.store, id, query.paths, changes, path_cache)?
        {
            return Ok(false);
        }
        if let Some(diff_filter) = query.diff_filter {
            let active_slice;
            let filter_paths = if let Some(ref segs) = active_follow_segments {
                active_slice = [segs.clone()];
                &active_slice[..]
            } else if let Some(ref lr_segs) = active_line_range_segments {
                lr_segs.as_slice()
            } else {
                query.paths
            };
            if !diff_filter.matches_revision_id(
                self.store,
                id,
                changes,
                tree_cache,
                filter_paths,
                self.repo.config().name_folding(),
            )? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn finish_eager_selection(
        &mut self,
        mut selected: HashSet<ObjectId>,
        view: Option<&View>,
        query: &RevisionQuery<'_>,
        changes: &mut HashMap<ObjectId, Change>,
    ) -> Result<String, CliError> {
        if query.limit == 0 || selected.is_empty() {
            return Ok(empty_revisions_output(query));
        }

        for id in &selected {
            ensure_change_cached(self.store, id, changes)?;
        }

        let working_copy = view.and_then(|v| self.repo.workspace_working_copy(v).ok().cloned());
        let follow_info = if query.follow && query.paths.len() == 1 {
            let pre_parents = resolve_effective_parents(self.store, &selected, None, changes)?;
            let pre_ordered = topo_sort_revisions(
                &selected,
                &pre_parents,
                changes,
                self.idx,
                working_copy.as_ref(),
            );
            let mut tree_cache = TreeCache::new(self.store);
            let Some(initial_path) = query.paths.first() else {
                return Ok(empty_revisions_output(query));
            };
            let mut follow_state = FollowState::new(
                initial_path.clone(),
                query.find_renames.unwrap_or(DEFAULT_RENAME_THRESHOLD),
                self.repo.config().name_folding(),
            );
            let mut kept = HashSet::with_capacity(pre_ordered.len());
            for id in &pre_ordered {
                if follow_state.evaluate_revision(self.store, id, changes, &mut tree_cache)? {
                    kept.insert(id.clone());
                }
            }
            selected = kept;
            Some(follow_state.into_info_map())
        } else {
            None
        };

        let line_range_info = if !query.line_ranges.is_empty() {
            let pre_parents = resolve_effective_parents(self.store, &selected, None, changes)?;
            let pre_ordered = topo_sort_revisions(
                &selected,
                &pre_parents,
                changes,
                self.idx,
                working_copy.as_ref(),
            );
            let mut tree_cache = TreeCache::new(self.store);
            let mut lr_state = LineRangeState::new(
                query.line_ranges,
                query.find_renames.unwrap_or(DEFAULT_RENAME_THRESHOLD),
                self.repo.config().name_folding(),
            );
            let mut kept = HashSet::with_capacity(pre_ordered.len());
            for id in &pre_ordered {
                if lr_state.evaluate_revision(self.store, id, changes, &mut tree_cache)? {
                    kept.insert(id.clone());
                }
            }
            selected = kept;
            Some(lr_state.into_info_map())
        } else {
            None
        };

        if let Some(grep) = query.grep {
            let needle = grep.to_lowercase();
            selected.retain(|id| {
                changes.get(id).is_some_and(|change| {
                    utf8_or_escape(&change.description)
                        .to_lowercase()
                        .contains(&needle)
                })
            });
        }

        if let Some(author) = query.author {
            let needle = author.to_lowercase();
            let mut kept = HashSet::with_capacity(selected.len());
            for id in selected {
                let fields = self.author_fields(&id)?;
                if fields
                    .iter()
                    .any(|field| field.to_lowercase().contains(&needle))
                {
                    kept.insert(id);
                }
            }
            selected = kept;
        }

        if let Some(since) = query.since_ms {
            selected.retain(|id| changes.get(id).is_some_and(|change| change.time >= since));
        }

        if let Some(until) = query.until_ms {
            selected.retain(|id| changes.get(id).is_some_and(|change| change.time <= until));
        }

        if !query.follow
            && query.line_ranges.is_empty()
            && !query.paths.is_empty()
            && !selected.is_empty()
        {
            let mut path_cache: HashMap<ObjectId, Vec<TreeEntry>> = HashMap::new();
            let mut kept = HashSet::with_capacity(selected.len());
            for id in &selected {
                if matches_paths(
                    self.repo,
                    self.store,
                    id,
                    query.paths,
                    changes,
                    &mut path_cache,
                )? {
                    kept.insert(id.clone());
                }
            }
            selected = kept;
        }

        if let Some(df) = query.diff_filter
            && !selected.is_empty()
        {
            let f = self.repo.config().name_folding();
            if let Some(ref follow_map) = follow_info {
                let mut tree_cache = TreeCache::new(self.store);
                let mut kept = HashSet::with_capacity(selected.len());
                for id in &selected {
                    let active_slice;
                    let filter_paths = if let Some(info) = follow_map.get(id) {
                        active_slice = [info.segments.clone()];
                        &active_slice[..]
                    } else {
                        query.paths
                    };
                    if df.matches_revision_id(
                        self.store,
                        id,
                        changes,
                        &mut tree_cache,
                        filter_paths,
                        f,
                    )? {
                        kept.insert(id.clone());
                    }
                }
                selected = kept;
            } else if let Some(ref lr_map) = line_range_info {
                let mut tree_cache = TreeCache::new(self.store);
                let mut kept = HashSet::with_capacity(selected.len());
                for id in &selected {
                    let filter_paths = if let Some(info) = lr_map.get(id) {
                        info.active_segments.as_slice()
                    } else {
                        query.paths
                    };
                    if df.matches_revision_id(
                        self.store,
                        id,
                        changes,
                        &mut tree_cache,
                        filter_paths,
                        f,
                    )? {
                        kept.insert(id.clone());
                    }
                }
                selected = kept;
            } else {
                selected = df.filter_revisions(self.store, &selected, changes, query.paths, f)?;
            }
        }

        if selected.is_empty() {
            return Ok(empty_revisions_output(query));
        }

        let effective_parents = resolve_effective_parents(self.store, &selected, None, changes)?;
        let mut ordered = topo_sort_revisions(
            &selected,
            &effective_parents,
            changes,
            self.idx,
            working_copy.as_ref(),
        );
        ordered.truncate(query.limit);
        if query.reverse {
            ordered.reverse();
        }

        self.render_revisions(
            &ordered,
            &effective_parents,
            changes,
            view,
            query,
            follow_info.as_ref(),
            line_range_info.as_ref(),
        )
    }
}

/// Resolves `id`'s direct parents through any intermediate revisions that were
/// skipped while `id` was held as `pending`, preserving parent order and
/// deduplicating results.
fn resolve_through_skipped(
    id: &ObjectId,
    changes: &HashMap<ObjectId, Change>,
    skipped: &HashMap<ObjectId, Vec<ObjectId>>,
    stream: &LazyRevsetStream<'_>,
) -> Vec<ObjectId> {
    let direct = changes.get(id).map_or_else(Vec::new, |c| c.parents.clone());
    if skipped.is_empty() {
        return direct
            .into_iter()
            .filter(|p| !stream.is_excluded(p))
            .collect();
    }
    let mut visited: HashSet<ObjectId> = HashSet::new();
    let mut queue: VecDeque<ObjectId> = direct.into_iter().collect();
    let mut out = Vec::new();
    while let Some(cand) = queue.pop_front() {
        if stream.is_excluded(&cand) || !visited.insert(cand.clone()) {
            continue;
        }
        if let Some(next_parents) = skipped.get(&cand) {
            for p in next_parents {
                if !visited.contains(p) {
                    queue.push_back(p.clone());
                }
            }
        } else {
            out.push(cand);
        }
    }
    out
}

#[cfg(test)]
mod tests;
