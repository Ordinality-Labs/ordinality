//! Background worker dispatch, debouncing, and response application for [`App`].

use std::time::{Duration, Instant};

use crate::app::{App, Tab, TabLoadState, MAX_WATCH_EVENTS};
use crate::graph::render_graph_prefixes;
use crate::modal::{ActiveModal, ConfirmAction, ConfirmModal};
use crate::worker::{
    CancelSlot, RequestId, RequestKind, WatchStreamMessage, WorkerPayload, WorkerRequest,
    WorkerResponse,
};

impl App {
    fn alloc_request_id(&mut self) -> RequestId {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.saturating_add(1);
        id
    }

    pub(crate) fn dispatch(&mut self, kind: RequestKind) -> RequestId {
        let id = self.alloc_request_id();
        if self.worker.send(WorkerRequest { id, kind }) {
            self.in_flight.insert(id);
        }
        id
    }

    /// Forces a background refresh of `tab`.
    pub fn refresh_tab(&mut self, tab: Tab) {
        self.tab_states[tab.index()] = TabLoadState::Loading;
        self.loaded_tabs[tab.index()] = true;
        match tab {
            Tab::Status => {
                let id = self.dispatch(RequestKind::Status);
                self.latest_tab_req[Tab::Status.index()] = Some(id);
            }
            Tab::Log => {
                let id = self.dispatch(RequestKind::Log {
                    revset: self.log_revset.clone(),
                    limit: 100,
                });
                self.latest_tab_req[Tab::Log.index()] = Some(id);
            }
            Tab::Diff => {
                let id = self.dispatch(RequestKind::Diff {
                    rev: self.diff_rev.clone(),
                    path: self.diff_path.clone(),
                    label: self.diff_target_label.clone(),
                });
                self.latest_tab_req[Tab::Diff.index()] = Some(id);
            }
            Tab::Blame => {
                self.pending_blame_debounce = None;
                let id = self.dispatch(RequestKind::Files);
                self.latest_tab_req[Tab::Blame.index()] = Some(id);
            }
            Tab::Evolog => {
                let id = self.dispatch(RequestKind::Evolog {
                    target: self.evolog_target.clone(),
                });
                self.latest_tab_req[Tab::Evolog.index()] = Some(id);
            }
            Tab::Conflicts => {
                self.pending_conflict_debounce = None;
                let id = self.dispatch(RequestKind::Conflicts);
                self.latest_tab_req[Tab::Conflicts.index()] = Some(id);
            }
            Tab::Agents => {
                self.pending_agent_debounce = None;
                let id = self.dispatch(RequestKind::Agents);
                self.latest_tab_req[Tab::Agents.index()] = Some(id);
            }
            Tab::ProofAndWaves => {
                self.pane_error_counts[Tab::ProofAndWaves.index()] = 0;
                let verify_id = self.dispatch(RequestKind::Verify);
                self.latest_verify_req = Some(verify_id);
                self.latest_proof_show_req = self
                    .proof_bundle_path
                    .clone()
                    .map(|path| self.dispatch(RequestKind::ProofShow { path }));
                let rehearse_id = self.dispatch(RequestKind::RehearsePlan);
                self.latest_rehearse_req = Some(rehearse_id);
                self.latest_tab_req[Tab::ProofAndWaves.index()] = Some(verify_id);
            }
            Tab::PullRequests => {
                // Strictly opt-in: switching to Tab::PullRequests never triggers forge network
                // calls automatically. Users press `r` to fetch from forge or `K` for offline check.
                self.tab_states[Tab::PullRequests.index()] = TabLoadState::Loaded;
            }
            Tab::Workspaces => {
                let id = self.dispatch(RequestKind::Workspaces);
                self.latest_tab_req[Tab::Workspaces.index()] = Some(id);
                if !self.watch_active {
                    self.start_watch();
                }
            }
            Tab::Oplog => {
                self.pending_oplog_debounce = None;
                self.latest_oplog_detail_req = None;
                self.worker.cancel_slot(CancelSlot::OpShow);
                let id = self.dispatch(RequestKind::OpLog { limit: 100 });
                self.latest_tab_req[Tab::Oplog.index()] = Some(id);
            }
        }
    }

    /// Dispatches a background diff request for a specific revision or path.
    pub fn request_diff(&mut self, rev: Option<String>, path: Option<String>, label: String) {
        self.diff_rev = rev.clone();
        self.diff_path = path.clone();
        self.diff_target_label = label.clone();
        self.tab_states[Tab::Diff.index()] = TabLoadState::Loading;
        self.loaded_tabs[Tab::Diff.index()] = true;
        let id = self.dispatch(RequestKind::Diff { rev, path, label });
        self.latest_tab_req[Tab::Diff.index()] = Some(id);
    }

    /// Dispatches a background blame request for `path`, tagging it with a monotonic ID.
    pub fn request_blame(&mut self, path: &str) {
        self.pending_blame_debounce = None;
        let id = self.dispatch(RequestKind::Blame {
            path: path.to_owned(),
        });
        self.latest_blame_req = Some(id);
    }

    /// Schedules a debounced blame fetch for `path`, cancelling any in-flight blame subprocess.
    pub(crate) fn schedule_blame_debounce(&mut self, path: String) {
        self.latest_blame_req = None;
        self.worker.cancel_slot(CancelSlot::Blame);
        self.pending_blame_debounce = Some((path, Instant::now() + self.selection_debounce));
    }

    /// Dispatches a background evolog request for `target`.
    pub fn request_evolog(&mut self, target: &str) {
        self.evolog_target = target.to_owned();
        self.tab_states[Tab::Evolog.index()] = TabLoadState::Loading;
        self.loaded_tabs[Tab::Evolog.index()] = true;
        let id = self.dispatch(RequestKind::Evolog {
            target: target.to_owned(),
        });
        self.latest_tab_req[Tab::Evolog.index()] = Some(id);
    }

    /// Dispatches a background `ord resolve --show` request for the currently selected conflict.
    pub fn request_selected_conflict_preview(&mut self) {
        self.pending_conflict_debounce = None;
        let Some(conflict) = self.selected_conflict() else {
            self.conflict_preview = None;
            self.conflict_scroll = 0;
            self.latest_conflict_preview_req = None;
            self.worker.cancel_slot(CancelSlot::ConflictShow);
            return;
        };
        let path = conflict.path.clone();
        self.request_conflict_preview(path);
    }

    fn request_conflict_preview(&mut self, path: String) {
        let id = self.dispatch(RequestKind::ConflictShow { path });
        self.latest_conflict_preview_req = Some(id);
    }

    /// Schedules a debounced `ord resolve --show` fetch for the selected conflict, cancelling any
    /// superseded in-flight conflict preview subprocess.
    pub(crate) fn schedule_conflict_preview_debounce(&mut self) {
        self.latest_conflict_preview_req = None;
        self.worker.cancel_slot(CancelSlot::ConflictShow);
        let Some(conflict) = self.selected_conflict() else {
            self.pending_conflict_debounce = None;
            self.conflict_preview = None;
            self.conflict_scroll = 0;
            return;
        };
        self.pending_conflict_debounce = Some((
            conflict.path.clone(),
            Instant::now() + self.selection_debounce,
        ));
    }

    /// Dispatches a background `ord agent show` request for the currently selected agent run.
    pub fn request_selected_agent_detail(&mut self) {
        self.pending_agent_debounce = None;
        let Some(run) = self.selected_agent_run() else {
            self.agent_detail = None;
            self.latest_agent_detail_req = None;
            self.worker.cancel_slot(CancelSlot::AgentShow);
            return;
        };
        let run_id = run.run_id.clone();
        self.request_agent_detail(run_id);
    }

    fn request_agent_detail(&mut self, run_id: String) {
        let id = self.dispatch(RequestKind::AgentShow { run_id });
        self.latest_agent_detail_req = Some(id);
    }

    /// Schedules a debounced `ord agent show` fetch for the selected run, cancelling any
    /// superseded in-flight agent detail subprocess.
    pub(crate) fn schedule_agent_detail_debounce(&mut self) {
        self.latest_agent_detail_req = None;
        self.worker.cancel_slot(CancelSlot::AgentShow);
        let Some(run) = self.selected_agent_run() else {
            self.pending_agent_debounce = None;
            self.agent_detail = None;
            return;
        };
        self.pending_agent_debounce =
            Some((run.run_id.clone(), Instant::now() + self.selection_debounce));
    }

    /// Dispatches a background `ord op show` request for the currently selected operation.
    pub fn request_selected_oplog_detail(&mut self) {
        self.pending_oplog_debounce = None;
        let Some(op) = self.selected_op_entry() else {
            self.oplog_detail = None;
            self.latest_oplog_detail_req = None;
            self.worker.cancel_slot(CancelSlot::OpShow);
            return;
        };
        let op_id = op.op_id.clone();
        self.request_oplog_detail(op_id);
    }

    fn request_oplog_detail(&mut self, op_id: String) {
        let id = self.dispatch(RequestKind::OpShow { op_id });
        self.latest_oplog_detail_req = Some(id);
    }

    /// Schedules a debounced `ord op show` fetch for the selected operation, cancelling any
    /// superseded in-flight op detail subprocess.
    pub(crate) fn schedule_oplog_detail_debounce(&mut self) {
        self.latest_oplog_detail_req = None;
        self.worker.cancel_slot(CancelSlot::OpShow);
        let Some(op) = self.selected_op_entry() else {
            self.pending_oplog_debounce = None;
            self.oplog_detail = None;
            return;
        };
        self.pending_oplog_debounce =
            Some((op.op_id.clone(), Instant::now() + self.selection_debounce));
    }

    fn flush_due_debounces(&mut self, now: Instant) -> bool {
        let mut dispatched = false;
        if self
            .pending_blame_debounce
            .as_ref()
            .is_some_and(|(_, due)| now >= *due)
            && let Some((path, _)) = self.pending_blame_debounce.take()
        {
            self.request_blame(&path);
            dispatched = true;
        }
        if self
            .pending_conflict_debounce
            .as_ref()
            .is_some_and(|(_, due)| now >= *due)
            && let Some((path, _)) = self.pending_conflict_debounce.take()
        {
            self.request_conflict_preview(path);
            dispatched = true;
        }
        if self
            .pending_agent_debounce
            .as_ref()
            .is_some_and(|(_, due)| now >= *due)
            && let Some((run_id, _)) = self.pending_agent_debounce.take()
        {
            self.request_agent_detail(run_id);
            dispatched = true;
        }
        if self
            .pending_oplog_debounce
            .as_ref()
            .is_some_and(|(_, due)| now >= *due)
            && let Some((op_id, _)) = self.pending_oplog_debounce.take()
        {
            self.request_oplog_detail(op_id);
            dispatched = true;
        }
        dispatched
    }

    /// Immediately dispatches any pending debounced fetches without waiting for the timer.
    pub fn flush_debounced(&mut self) -> bool {
        let mut dispatched = false;
        if let Some((path, _)) = self.pending_blame_debounce.take() {
            self.request_blame(&path);
            dispatched = true;
        }
        if let Some((path, _)) = self.pending_conflict_debounce.take() {
            self.request_conflict_preview(path);
            dispatched = true;
        }
        if let Some((run_id, _)) = self.pending_agent_debounce.take() {
            self.request_agent_detail(run_id);
            dispatched = true;
        }
        if let Some((op_id, _)) = self.pending_oplog_debounce.take() {
            self.request_oplog_detail(op_id);
            dispatched = true;
        }
        dispatched
    }

    /// Non-blocking drain of due debounce timers, completed worker responses,
    /// and live watch stream messages. Returns `true` if at least one item was processed.
    pub fn poll_worker(&mut self) -> bool {
        self.spinner_tick = self.spinner_tick.wrapping_add(1);
        let mut processed = self.flush_due_debounces(Instant::now());
        while let Ok(resp) = self.worker.try_recv() {
            self.apply_worker_response(resp);
            processed = true;
        }
        while let Ok(msg) = self.worker.try_recv_watch() {
            self.apply_watch_message(msg);
            processed = true;
        }
        processed
    }

    fn apply_watch_message(&mut self, msg: WatchStreamMessage) {
        match msg {
            WatchStreamMessage::Event(ev) => {
                let ended = ev.event == "ended";
                self.watch_error = None;
                if self.watch_events.len() >= MAX_WATCH_EVENTS {
                    self.watch_events.pop_front();
                }
                self.watch_events.push_back(ev);
                if ended && self.active_tab == Tab::Workspaces {
                    let id = self.dispatch(RequestKind::Workspaces);
                    self.latest_tab_req[Tab::Workspaces.index()] = Some(id);
                }
            }
            WatchStreamMessage::Ended => {
                self.watch_active = false;
            }
            WatchStreamMessage::Error(err) => {
                self.watch_active = false;
                self.watch_error = Some(err.to_string());
                self.set_error(Tab::Workspaces, &err);
            }
        }
    }

    /// Flushes any pending debounced fetches and blocks until all in-flight background
    /// requests complete or `timeout` elapses. Returns `true` if idle before the deadline.
    pub fn wait_for_idle(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        self.flush_debounced();
        self.poll_worker();
        while !self.in_flight.is_empty() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            match self.worker.recv_timeout(remaining) {
                Some(resp) => {
                    self.apply_worker_response(resp);
                    self.flush_debounced();
                    self.poll_worker();
                }
                None => return false,
            }
        }
        true
    }

    /// Applies a single [`WorkerResponse`], discarding stale or superseded responses.
    pub fn apply_worker_response(&mut self, resp: WorkerResponse) {
        let id = resp.id;
        self.in_flight.remove(&id);

        match resp.payload {
            WorkerPayload::Skipped => {
                if self.latest_modal_read_req == Some(id) {
                    self.latest_modal_read_req = None;
                }
                if self.latest_undo_dry_run_req == Some(id) {
                    self.latest_undo_dry_run_req = None;
                }
                if self.active_write_mutation == Some(id) {
                    self.active_write_mutation = None;
                }
                if self.latest_undo_confirm_req == Some(id) {
                    self.latest_undo_confirm_req = None;
                }
                self.clear_loading_modal_if_matches(id);
            }
            WorkerPayload::Status(result) => {
                if self.latest_tab_req[Tab::Status.index()] != Some(id) {
                    return;
                }
                self.tab_states[Tab::Status.index()] = TabLoadState::Loaded;
                match result {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Status.index()] = 0;
                        self.status = data;
                        self.clamp_selection(Tab::Status);
                    }
                    Err(err) => self.set_error(Tab::Status, &err),
                }
            }
            WorkerPayload::Log(result) => {
                if self.latest_tab_req[Tab::Log.index()] != Some(id) {
                    return;
                }
                self.tab_states[Tab::Log.index()] = TabLoadState::Loaded;
                match result {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Log.index()] = 0;
                        self.log_graph_prefixes = render_graph_prefixes(&data.revisions);
                        self.log = data;
                        self.clamp_selection(Tab::Log);
                    }
                    Err(err) => self.set_error(Tab::Log, &err),
                }
            }
            WorkerPayload::Diff { label, result } => {
                if self.latest_tab_req[Tab::Diff.index()] != Some(id) {
                    return;
                }
                self.tab_states[Tab::Diff.index()] = TabLoadState::Loaded;
                match result {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Diff.index()] = 0;
                        self.diff = data;
                        self.diff_selected = 0;
                        self.diff_scroll = 0;
                        self.diff_target_label = label;
                    }
                    Err(err) => self.set_error(Tab::Diff, &err),
                }
            }
            WorkerPayload::Files(result) => {
                if self.latest_tab_req[Tab::Blame.index()] != Some(id) {
                    return;
                }
                self.tab_states[Tab::Blame.index()] = TabLoadState::Loaded;
                match result {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Blame.index()] = 0;
                        self.files = data;
                        if let Some(target_path) = self.blame_override_path.take() {
                            let filtered = self.filtered_blame_file_indices();
                            if let Some(pos) = filtered
                                .iter()
                                .position(|&raw_idx| self.files.files[raw_idx] == target_path)
                            {
                                self.blame_file_selected = pos;
                            } else {
                                self.clamp_selection(Tab::Blame);
                            }
                        } else {
                            self.clamp_selection(Tab::Blame);
                            if let Some(path) = self.selected_blame_file().map(str::to_owned) {
                                self.request_blame(&path);
                            }
                        }
                    }
                    Err(err) => self.set_error(Tab::Blame, &err),
                }
            }
            WorkerPayload::Blame(result) => {
                if self.latest_blame_req != Some(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.blame = data;
                        self.blame_scroll = 0;
                    }
                    Err(err) => self.set_error(Tab::Blame, &err),
                }
            }
            WorkerPayload::Evolog { target, result } => {
                if self.latest_tab_req[Tab::Evolog.index()] != Some(id) {
                    return;
                }
                self.tab_states[Tab::Evolog.index()] = TabLoadState::Loaded;
                match result {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Evolog.index()] = 0;
                        self.evolog_target = target;
                        self.evolog = data;
                        self.evolog_selected = 0;
                    }
                    Err(err) => self.set_error(Tab::Evolog, &err),
                }
            }
            WorkerPayload::Conflicts(result) => {
                if self.latest_tab_req[Tab::Conflicts.index()] != Some(id) {
                    return;
                }
                self.tab_states[Tab::Conflicts.index()] = TabLoadState::Loaded;
                match result {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Conflicts.index()] = 0;
                        self.conflicts = data;
                        self.clamp_selection(Tab::Conflicts);
                        self.request_selected_conflict_preview();
                    }
                    Err(err) => self.set_error(Tab::Conflicts, &err),
                }
            }
            WorkerPayload::ConflictShow(result) => {
                if self.latest_conflict_preview_req != Some(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        let selected_path = self.selected_conflict().map(|c| c.path.as_str());
                        let matched = selected_path
                            .and_then(|p| data.conflicts.iter().find(|entry| entry.path == p))
                            .cloned()
                            .or_else(|| data.conflicts.into_iter().next());
                        self.conflict_preview = matched;
                        self.conflict_scroll = 0;
                    }
                    Err(err) => self.set_error(Tab::Conflicts, &err),
                }
            }
            WorkerPayload::Agents(result) => {
                if self.latest_tab_req[Tab::Agents.index()] != Some(id) {
                    return;
                }
                self.tab_states[Tab::Agents.index()] = TabLoadState::Loaded;
                match result {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Agents.index()] = 0;
                        self.agents = data;
                        self.clamp_selection(Tab::Agents);
                        self.request_selected_agent_detail();
                    }
                    Err(err) => self.set_error(Tab::Agents, &err),
                }
            }
            WorkerPayload::AgentShow(result) => {
                if self.latest_agent_detail_req != Some(id) {
                    return;
                }
                match result {
                    Ok(detail) => {
                        self.agent_detail = Some(detail);
                        self.agent_scroll = 0;
                    }
                    Err(err) => self.set_error(Tab::Agents, &err),
                }
            }
            WorkerPayload::OpLog(result) => {
                if self.latest_tab_req[Tab::Oplog.index()] != Some(id) {
                    return;
                }
                self.tab_states[Tab::Oplog.index()] = TabLoadState::Loaded;
                match result {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Oplog.index()] = 0;
                        self.oplog = data;
                        self.clamp_selection(Tab::Oplog);
                        self.request_selected_oplog_detail();
                    }
                    Err(err) => self.set_error(Tab::Oplog, &err),
                }
            }
            WorkerPayload::OpShow(result) => {
                if self.latest_oplog_detail_req != Some(id) {
                    return;
                }
                match result {
                    Ok(detail) => {
                        self.oplog_detail = Some(detail);
                        self.oplog_scroll = 0;
                    }
                    Err(err) => self.set_error(Tab::Oplog, &err),
                }
            }
            WorkerPayload::Verify(result) => {
                if self.latest_verify_req != Some(id) {
                    return;
                }
                match result {
                    Ok(data) => self.verify = Some(data),
                    Err(err) => self.set_error(Tab::ProofAndWaves, &err),
                }
                self.update_proof_and_waves_tab_state();
            }
            WorkerPayload::ProofShow(result) => {
                if self.latest_proof_show_req != Some(id) {
                    return;
                }
                match result {
                    Ok(data) => self.proof_show = Some(data),
                    Err(err) => self.set_error(Tab::ProofAndWaves, &err),
                }
                self.update_proof_and_waves_tab_state();
            }
            WorkerPayload::RehearsePlan(result) => {
                if self.latest_rehearse_req != Some(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.rehearse = Some(data);
                        self.rehearse_error = None;
                    }
                    Err(err) => {
                        self.rehearse = None;
                        let msg = match err.hint() {
                            Some(h) => format!("{err} (hint: {h})"),
                            None => err.to_string(),
                        };
                        self.rehearse_error = Some(msg);
                    }
                }
                self.update_proof_and_waves_tab_state();
            }
            WorkerPayload::UndoDryRun { run_id, result } => {
                if self.latest_undo_dry_run_req != Some(id) {
                    return;
                }
                self.latest_undo_dry_run_req = None;
                if self.latest_modal_read_req == Some(id) {
                    self.latest_modal_read_req = None;
                }
                self.clear_loading_modal_if_matches(id);
                match result {
                    Ok(plan) => {
                        let mut lines = Vec::new();
                        if plan.noop || plan.plans.is_empty() {
                            lines.push("Nothing to undo for this run.".to_owned());
                        } else {
                            lines.push("Planned file actions:".to_owned());
                            for p in &plan.plans {
                                lines.push(format!("  - [{}] {}", p.action, p.path));
                            }
                        }
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Selective Agent Run Undo ".to_owned(),
                            header: format!("Dry-Run Preview: ord undo --run {run_id}"),
                            lines,
                            confirm_prompt:
                                "Press [y] to execute `ord undo --run --yes --json`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::AgentUndo { run_id, plan },
                        }));
                    }
                    Err(err) => self.set_error(Tab::Agents, &err),
                }
            }
            WorkerPayload::UndoConfirm { run_id, result } => {
                if self.latest_undo_confirm_req != Some(id) {
                    return;
                }
                self.latest_undo_confirm_req = None;
                if self.active_write_mutation == Some(id) {
                    self.active_write_mutation = None;
                }
                self.clear_loading_modal_if_matches(id);
                match result {
                    Ok(undo_result) => {
                        let op = undo_result.op_id.as_deref().unwrap_or("-");
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "undid agent run {} (op {})",
                            run_id,
                            crate::model::short_id(op, 12)
                        ));
                    }
                    Err(err) => self.set_error(Tab::Agents, &err),
                }
            }
            WorkerPayload::GitColocate(result) => {
                if self.latest_git_remote_req != Some(id) {
                    return;
                }
                self.latest_git_remote_req = None;
                match result {
                    Ok(data) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "git colocate complete (colocated={}, already_colocated={})",
                            data.colocated, data.already_colocated
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::GitSyncExt(result) => {
                if self.latest_git_remote_req != Some(id) {
                    return;
                }
                self.latest_git_remote_req = None;
                match result {
                    Ok(data) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "git sync complete: imported {}, exported {}, updated {} ref(s)",
                            data.imported_commits,
                            data.exported_commits,
                            data.updated_refs.len()
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::GitFetchExt(result) => {
                if self.latest_git_remote_req != Some(id) {
                    return;
                }
                self.latest_git_remote_req = None;
                match result {
                    Ok(data) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "git fetch complete: imported {} commit(s), {} parked ref(s)",
                            data.imported_commits,
                            data.parked_refs.len()
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::GitPull { options, result } => {
                if self.latest_git_remote_req != Some(id) {
                    return;
                }
                self.latest_git_remote_req = None;
                match result {
                    Ok(plan) if options.dry_run => {
                        let mut lines = vec![
                            format!("Action:   {}", plan.action),
                            format!("Remote:   {}", plan.remote),
                            format!("Upstream: {}", plan.upstream),
                        ];
                        if let Some(branch) = plan.branch.as_deref() {
                            lines.push(format!("Branch:   {branch}"));
                        }
                        if plan.rebased_count > 0 {
                            lines.push(format!("Would rebase {} revision(s).", plan.rebased_count));
                        }
                        if !plan.pruned_branches.is_empty() {
                            lines.push(format!(
                                "Would prune branches: {}",
                                plan.pruned_branches.join(", ")
                            ));
                        }
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Git Pull ".to_owned(),
                            header: format!(
                                "Dry-Run Preview: ord git pull ({})",
                                plan.upstream
                            ),
                            lines,
                            confirm_prompt:
                                "Press [y] to execute `ord git pull --json`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::GitPull { options },
                        }));
                    }
                    Ok(res) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "git pull ({}) complete: {}",
                            res.upstream, res.action
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::GitPushOpts { options, result } => {
                if self.latest_git_remote_req != Some(id) {
                    return;
                }
                self.latest_git_remote_req = None;
                match result {
                    Ok(plan) if options.dry_run => {
                        if plan.up_to_date {
                            self.set_info(format!(
                                "git push: already up to date with {}",
                                plan.remote
                            ));
                            return;
                        }
                        let mut lines = vec![
                            format!("Remote: {}", plan.remote),
                            format!("Exported commits: {}", plan.exported_commits),
                        ];
                        if !plan.refspecs.is_empty() {
                            lines.push(format!("Refspecs: {}", plan.refspecs.join(", ")));
                        }
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Git Push ".to_owned(),
                            header: format!("Dry-Run Preview: ord git push ({})", plan.remote),
                            lines,
                            confirm_prompt:
                                "Press [y] to execute `ord git push --json`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::GitPushOpts { options },
                        }));
                    }
                    Ok(res) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "git push to {} complete ({} commit(s) exported)",
                            res.remote, res.exported_commits
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::Workspaces(result) => {
                if self.latest_tab_req[Tab::Workspaces.index()] != Some(id) {
                    return;
                }
                self.tab_states[Tab::Workspaces.index()] = TabLoadState::Loaded;
                match result {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Workspaces.index()] = 0;
                        self.workspaces = data;
                        self.clamp_selection(Tab::Workspaces);
                    }
                    Err(err) => self.set_error(Tab::Workspaces, &err),
                }
            }
            payload @ (WorkerPayload::GitFetch(_)
            | WorkerPayload::Pull { .. }
            | WorkerPayload::GitPush { .. }
            | WorkerPayload::GitSync(_)
            | WorkerPayload::PrStatus(_)
            | WorkerPayload::PrStackStatus(_)
            | WorkerPayload::PrList(_)
            | WorkerPayload::PrView(_)
            | WorkerPayload::PrChecks(_)
            | WorkerPayload::PrComments(_)
            | WorkerPayload::PrCheck(_)
            | WorkerPayload::PrCreate { .. }
            | WorkerPayload::PrSync { .. }
            | WorkerPayload::PrCheckout { .. }
            | WorkerPayload::PrReady { .. }) => self.apply_remote_worker_payload(id, payload),
            other => self.apply_modal_worker_payload(id, other),
        }
    }

    fn update_proof_and_waves_tab_state(&mut self) {
        if !self.is_verify_loading() && !self.is_proof_show_loading() && !self.is_rehearse_loading()
        {
            self.tab_states[Tab::ProofAndWaves.index()] = TabLoadState::Loaded;
        }
    }
}
