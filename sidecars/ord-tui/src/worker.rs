//! Multi-threaded `std::thread` worker pool for executing `ord --json` subprocesses off the UI thread.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::client::{ClientError, OrdClient, ProcessHandle};
use crate::model::{
    AgentListData, AgentShowData, BlameData, DiffData, EvologData, FileListData, LogData,
    ProofShowData, RehearsePlanData, ResolveListData, StatusData, UndoPlanData, VerifyData,
};
use crate::model_remote::{
    GitFetchData, GitPushData, GitSyncData, PrCheckoutData, PrChecksData, PrCommentsData,
    PrCreateData, PrListData, PrReadinessData, PrReadyData, PrStackStatusData, PrStatusData,
    PrSyncData, PrViewData, PullData,
};

/// Number of background worker threads executing `ord --json` subprocesses concurrently.
/// Four threads allow `Tab::ProofAndWaves` (`verify`, `proof_show`, `rehearse_plan`) to run
/// fully in parallel while leaving a free worker for interactive navigation.
pub const WORKER_POOL_SIZE: usize = 4;

/// Monotonic identifier assigned to every background request.
pub type RequestId = u64;

/// Cancellation slot grouping mutually superseding requests for the same pane or section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CancelSlot {
    Status,
    Log,
    Diff,
    Files,
    Blame,
    Evolog,
    Conflicts,
    Agents,
    AgentShow,
    Verify,
    ProofShow,
    RehearsePlan,
    UndoDryRun,
    UndoConfirm,
    RemoteSync,
    PrStatus,
    PrStackStatus,
    PrList,
    PrDetail,
    PrChecks,
    PrComments,
    PrCheck,
    PrAction,
}

/// Kind of `ord --json` query or action to execute on the background worker pool.
#[derive(Debug, Clone)]
pub enum RequestKind {
    Status,
    Log {
        revset: Option<String>,
        limit: usize,
    },
    Diff {
        rev: Option<String>,
        path: Option<String>,
        label: String,
    },
    Files,
    Blame {
        path: String,
    },
    Evolog {
        target: String,
    },
    Conflicts,
    Agents,
    AgentShow {
        run_id: String,
    },
    Verify,
    ProofShow {
        path: PathBuf,
    },
    RehearsePlan,
    UndoDryRun {
        run_id: String,
    },
    UndoConfirm {
        run_id: String,
    },
    GitFetch {
        prune: bool,
    },
    Pull {
        stack: bool,
        dry_run: bool,
    },
    GitPush {
        dry_run: bool,
        force_with_lease: bool,
    },
    GitSync,
    PrStatus,
    PrStackStatus,
    PrList {
        state: String,
        limit: usize,
    },
    PrView {
        number: u64,
    },
    PrChecks {
        number: u64,
    },
    PrComments {
        number: u64,
    },
    PrCheck {
        stack: bool,
    },
    PrCreate {
        title: Option<String>,
        stack: bool,
        draft: bool,
        push: bool,
        dry_run: bool,
    },
    PrSync {
        dry_run: bool,
    },
    PrCheckout {
        number: u64,
        dry_run: bool,
    },
    PrReady {
        number: u64,
        undo: bool,
        dry_run: bool,
    },
}

impl RequestKind {
    /// Returns the cancellation slot for this request kind.
    pub const fn cancel_slot(&self) -> CancelSlot {
        match self {
            Self::Status => CancelSlot::Status,
            Self::Log { .. } => CancelSlot::Log,
            Self::Diff { .. } => CancelSlot::Diff,
            Self::Files => CancelSlot::Files,
            Self::Blame { .. } => CancelSlot::Blame,
            Self::Evolog { .. } => CancelSlot::Evolog,
            Self::Conflicts => CancelSlot::Conflicts,
            Self::Agents => CancelSlot::Agents,
            Self::AgentShow { .. } => CancelSlot::AgentShow,
            Self::Verify => CancelSlot::Verify,
            Self::ProofShow { .. } => CancelSlot::ProofShow,
            Self::RehearsePlan => CancelSlot::RehearsePlan,
            Self::UndoDryRun { .. } => CancelSlot::UndoDryRun,
            Self::UndoConfirm { .. } => CancelSlot::UndoConfirm,
            Self::GitFetch { .. } | Self::Pull { .. } | Self::GitPush { .. } | Self::GitSync => {
                CancelSlot::RemoteSync
            }
            Self::PrStatus => CancelSlot::PrStatus,
            Self::PrStackStatus => CancelSlot::PrStackStatus,
            Self::PrList { .. } => CancelSlot::PrList,
            Self::PrView { .. } => CancelSlot::PrDetail,
            Self::PrChecks { .. } => CancelSlot::PrChecks,
            Self::PrComments { .. } => CancelSlot::PrComments,
            Self::PrCheck { .. } => CancelSlot::PrCheck,
            Self::PrCreate { .. }
            | Self::PrSync { .. }
            | Self::PrCheckout { .. }
            | Self::PrReady { .. } => CancelSlot::PrAction,
        }
    }
}

/// Request sent from the UI thread to the background worker pool.
#[derive(Debug, Clone)]
pub struct WorkerRequest {
    pub id: RequestId,
    pub kind: RequestKind,
}

/// Result payload returned by the background worker pool for a [`WorkerRequest`].
#[derive(Debug)]
pub enum WorkerPayload {
    Status(Result<StatusData, ClientError>),
    Log(Result<LogData, ClientError>),
    Diff {
        label: String,
        result: Result<DiffData, ClientError>,
    },
    Files(Result<FileListData, ClientError>),
    Blame(Result<BlameData, ClientError>),
    Evolog {
        target: String,
        result: Result<EvologData, ClientError>,
    },
    Conflicts(Result<ResolveListData, ClientError>),
    Agents(Result<AgentListData, ClientError>),
    AgentShow(Result<AgentShowData, ClientError>),
    Verify(Result<VerifyData, ClientError>),
    ProofShow(Result<ProofShowData, ClientError>),
    RehearsePlan(Result<RehearsePlanData, ClientError>),
    UndoDryRun {
        run_id: String,
        result: Result<UndoPlanData, ClientError>,
    },
    UndoConfirm {
        run_id: String,
        result: Result<UndoPlanData, ClientError>,
    },
    GitFetch(Result<GitFetchData, ClientError>),
    Pull {
        stack: bool,
        dry_run: bool,
        result: Result<PullData, ClientError>,
    },
    GitPush {
        dry_run: bool,
        force_with_lease: bool,
        result: Result<GitPushData, ClientError>,
    },
    GitSync(Result<GitSyncData, ClientError>),
    PrStatus(Result<PrStatusData, ClientError>),
    PrStackStatus(Result<PrStackStatusData, ClientError>),
    PrList(Result<PrListData, ClientError>),
    PrView(Result<PrViewData, ClientError>),
    PrChecks(Result<PrChecksData, ClientError>),
    PrComments(Result<PrCommentsData, ClientError>),
    PrCheck(Result<PrReadinessData, ClientError>),
    PrCreate {
        title: Option<String>,
        stack: bool,
        draft: bool,
        push: bool,
        dry_run: bool,
        result: Result<PrCreateData, ClientError>,
    },
    PrSync {
        dry_run: bool,
        result: Result<PrSyncData, ClientError>,
    },
    PrCheckout {
        number: u64,
        dry_run: bool,
        result: Result<PrCheckoutData, ClientError>,
    },
    PrReady {
        number: u64,
        undo: bool,
        dry_run: bool,
        result: Result<PrReadyData, ClientError>,
    },
    /// Request was superseded or cancelled before completing.
    Skipped,
}

/// Response sent from the background worker pool back to the UI thread.
#[derive(Debug)]
pub struct WorkerResponse {
    pub id: RequestId,
    pub payload: WorkerPayload,
}

#[derive(Debug)]
struct ScheduledJob {
    req: WorkerRequest,
    handle: Arc<ProcessHandle>,
}

#[derive(Debug, Default)]
struct CoordinatorState {
    queue: VecDeque<ScheduledJob>,
    shutdown: bool,
    latest_by_slot: HashMap<CancelSlot, (RequestId, Arc<ProcessHandle>)>,
    active_handles: HashMap<RequestId, Arc<ProcessHandle>>,
}

#[derive(Debug, Default)]
struct Coordinator {
    state: Mutex<CoordinatorState>,
    wake: Condvar,
}

/// Handle to the background `std::thread` worker pool communicating over `std::sync::mpsc`.
#[derive(Debug)]
pub struct WorkerHandle {
    coordinator: Option<Arc<Coordinator>>,
    rx: Receiver<WorkerResponse>,
}

impl WorkerHandle {
    /// Spawns a pool of [`WORKER_POOL_SIZE`] background worker threads backed by `client`.
    pub fn spawn(client: OrdClient) -> Self {
        let (resp_tx, resp_rx) = mpsc::channel::<WorkerResponse>();
        let coordinator = Arc::new(Coordinator::default());

        for idx in 0..WORKER_POOL_SIZE {
            let worker_client = client.clone();
            let worker_coord = Arc::clone(&coordinator);
            let worker_tx = resp_tx.clone();
            let _ = thread::Builder::new()
                .name(format!("ord-tui-worker-{idx}"))
                .spawn(move || worker_loop(worker_client, worker_coord, worker_tx));
        }

        Self {
            coordinator: Some(coordinator),
            rx: resp_rx,
        }
    }

    /// Creates a disconnected worker handle for offline unit tests.
    pub fn disconnected() -> Self {
        let (_resp_tx, resp_rx) = mpsc::channel::<WorkerResponse>();
        Self {
            coordinator: None,
            rx: resp_rx,
        }
    }

    /// Enqueues a background request without blocking the UI thread, cancelling any
    /// superseded request in the same [`CancelSlot`].
    /// Returns `true` if the request was enqueued on a live worker pool.
    pub fn send(&self, req: WorkerRequest) -> bool {
        let Some(coord) = &self.coordinator else {
            return false;
        };
        let slot = req.kind.cancel_slot();
        let handle = ProcessHandle::new();

        let superseded = {
            let mut state = coord.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.shutdown {
                return false;
            }
            let prev = state
                .latest_by_slot
                .insert(slot, (req.id, Arc::clone(&handle)));
            state.active_handles.insert(req.id, Arc::clone(&handle));
            state.queue.push_back(ScheduledJob { req, handle });
            coord.wake.notify_one();
            prev
        };

        if let Some((_, old_handle)) = superseded {
            old_handle.cancel();
        }
        true
    }

    /// Immediately cancels any queued or in-flight request in `slot`.
    pub fn cancel_slot(&self, slot: CancelSlot) {
        let Some(coord) = &self.coordinator else {
            return;
        };
        let prev = {
            let mut state = coord.state.lock().unwrap_or_else(|e| e.into_inner());
            state.latest_by_slot.remove(&slot)
        };
        if let Some((_, handle)) = prev {
            handle.cancel();
        }
    }

    /// Shuts down the worker pool, terminating and reaping all active child processes cleanly.
    pub fn shutdown(&self) {
        let Some(coord) = &self.coordinator else {
            return;
        };
        let handles_to_reap: Vec<Arc<ProcessHandle>> = {
            let mut state = coord.state.lock().unwrap_or_else(|e| e.into_inner());
            state.shutdown = true;
            let mut handles = Vec::new();
            while let Some(job) = state.queue.pop_front() {
                handles.push(job.handle);
            }
            for (_, handle) in state.active_handles.drain() {
                handles.push(handle);
            }
            state.latest_by_slot.clear();
            coord.wake.notify_all();
            handles
        };

        for handle in handles_to_reap {
            handle.terminate_and_reap();
        }
    }

    /// Non-blocking poll for the next available worker response.
    pub fn try_recv(&self) -> Result<WorkerResponse, TryRecvError> {
        self.rx.try_recv()
    }

    /// Waits up to `timeout` for the next worker response.
    pub fn recv_timeout(&self, timeout: Duration) -> Option<WorkerResponse> {
        let deadline = Instant::now() + timeout;
        let remaining = deadline.saturating_duration_since(Instant::now());
        self.rx.recv_timeout(remaining).ok()
    }
}

impl Drop for WorkerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn worker_loop(client: OrdClient, coord: Arc<Coordinator>, resp_tx: Sender<WorkerResponse>) {
    loop {
        let job = {
            let mut state = coord.state.lock().unwrap_or_else(|e| e.into_inner());
            while state.queue.is_empty() && !state.shutdown {
                state = coord.wake.wait(state).unwrap_or_else(|e| e.into_inner());
            }
            if state.shutdown {
                break;
            }
            state.queue.pop_front()
        };

        let Some(job) = job else {
            continue;
        };

        let payload = if job.handle.is_cancelled() {
            WorkerPayload::Skipped
        } else {
            execute_request(&client, &job.req, &job.handle)
        };

        {
            let mut state = coord.state.lock().unwrap_or_else(|e| e.into_inner());
            state.active_handles.remove(&job.req.id);
            let slot = job.req.kind.cancel_slot();
            if state
                .latest_by_slot
                .get(&slot)
                .is_some_and(|(id, _)| *id == job.req.id)
            {
                state.latest_by_slot.remove(&slot);
            }
        }

        if resp_tx
            .send(WorkerResponse {
                id: job.req.id,
                payload,
            })
            .is_err()
        {
            break;
        }
    }
}

fn map_cancelled<T>(
    result: Result<T, ClientError>,
    wrap: impl FnOnce(Result<T, ClientError>) -> WorkerPayload,
) -> WorkerPayload {
    match result {
        Err(ClientError::Cancelled { .. }) => WorkerPayload::Skipped,
        other => wrap(other),
    }
}

fn execute_request(
    client: &OrdClient,
    req: &WorkerRequest,
    handle: &Arc<ProcessHandle>,
) -> WorkerPayload {
    match &req.kind {
        RequestKind::Status => {
            map_cancelled(client.status_cancellable(handle), WorkerPayload::Status)
        }
        RequestKind::Log { revset, limit } => map_cancelled(
            client.log_revset_cancellable(revset.as_deref(), *limit, handle),
            WorkerPayload::Log,
        ),
        RequestKind::Diff { rev, path, label } => map_cancelled(
            client.diff_cancellable(rev.as_deref(), path.as_deref(), handle),
            |result| WorkerPayload::Diff {
                label: label.clone(),
                result,
            },
        ),
        RequestKind::Files => {
            map_cancelled(client.file_list_cancellable(handle), WorkerPayload::Files)
        }
        RequestKind::Blame { path } => {
            map_cancelled(client.blame_cancellable(path, handle), WorkerPayload::Blame)
        }
        RequestKind::Evolog { target } => {
            map_cancelled(client.evolog_cancellable(target, handle), |result| {
                WorkerPayload::Evolog {
                    target: target.clone(),
                    result,
                }
            })
        }
        RequestKind::Conflicts => map_cancelled(
            client.conflicts_cancellable(handle),
            WorkerPayload::Conflicts,
        ),
        RequestKind::Agents => {
            map_cancelled(client.agent_list_cancellable(handle), WorkerPayload::Agents)
        }
        RequestKind::AgentShow { run_id } => map_cancelled(
            client.agent_show_cancellable(run_id, handle),
            WorkerPayload::AgentShow,
        ),
        RequestKind::Verify => {
            map_cancelled(client.verify_cancellable(handle), WorkerPayload::Verify)
        }
        RequestKind::ProofShow { path } => map_cancelled(
            client.proof_show_cancellable(path, handle),
            WorkerPayload::ProofShow,
        ),
        RequestKind::RehearsePlan => map_cancelled(
            client.rehearse_plan_cancellable(handle),
            WorkerPayload::RehearsePlan,
        ),
        RequestKind::UndoDryRun { run_id } => map_cancelled(
            client.undo_run_dry_run_cancellable(run_id, handle),
            |result| WorkerPayload::UndoDryRun {
                run_id: run_id.clone(),
                result,
            },
        ),
        RequestKind::UndoConfirm { run_id } => map_cancelled(
            client.undo_run_confirm_cancellable(run_id, handle),
            |result| WorkerPayload::UndoConfirm {
                run_id: run_id.clone(),
                result,
            },
        ),
        RequestKind::GitFetch { prune } => map_cancelled(
            client.git_fetch_cancellable(*prune, handle),
            WorkerPayload::GitFetch,
        ),
        RequestKind::Pull { stack, dry_run } => map_cancelled(
            client.pull_cancellable(*stack, *dry_run, handle),
            |result| WorkerPayload::Pull {
                stack: *stack,
                dry_run: *dry_run,
                result,
            },
        ),
        RequestKind::GitPush {
            dry_run,
            force_with_lease,
        } => map_cancelled(
            client.git_push_cancellable(*dry_run, *force_with_lease, handle),
            |result| WorkerPayload::GitPush {
                dry_run: *dry_run,
                force_with_lease: *force_with_lease,
                result,
            },
        ),
        RequestKind::GitSync => {
            map_cancelled(client.git_sync_cancellable(handle), WorkerPayload::GitSync)
        }
        RequestKind::PrStatus => map_cancelled(
            client.pr_status_cancellable(handle),
            WorkerPayload::PrStatus,
        ),
        RequestKind::PrStackStatus => map_cancelled(
            client.pr_stack_status_cancellable(handle),
            WorkerPayload::PrStackStatus,
        ),
        RequestKind::PrList { state, limit } => map_cancelled(
            client.pr_list_cancellable(state, *limit, handle),
            WorkerPayload::PrList,
        ),
        RequestKind::PrView { number } => map_cancelled(
            client.pr_view_cancellable(*number, handle),
            WorkerPayload::PrView,
        ),
        RequestKind::PrChecks { number } => map_cancelled(
            client.pr_checks_cancellable(*number, handle),
            WorkerPayload::PrChecks,
        ),
        RequestKind::PrComments { number } => map_cancelled(
            client.pr_comments_cancellable(*number, handle),
            WorkerPayload::PrComments,
        ),
        RequestKind::PrCheck { stack } => map_cancelled(
            client.pr_check_cancellable(*stack, handle),
            WorkerPayload::PrCheck,
        ),
        RequestKind::PrCreate {
            title,
            stack,
            draft,
            push,
            dry_run,
        } => map_cancelled(
            client.pr_create_cancellable(title.as_deref(), *stack, *draft, *push, *dry_run, handle),
            |result| WorkerPayload::PrCreate {
                title: title.clone(),
                stack: *stack,
                draft: *draft,
                push: *push,
                dry_run: *dry_run,
                result,
            },
        ),
        RequestKind::PrSync { dry_run } => {
            map_cancelled(client.pr_sync_cancellable(*dry_run, handle), |result| {
                WorkerPayload::PrSync {
                    dry_run: *dry_run,
                    result,
                }
            })
        }
        RequestKind::PrCheckout { number, dry_run } => map_cancelled(
            client.pr_checkout_cancellable(*number, *dry_run, handle),
            |result| WorkerPayload::PrCheckout {
                number: *number,
                dry_run: *dry_run,
                result,
            },
        ),
        RequestKind::PrReady {
            number,
            undo,
            dry_run,
        } => map_cancelled(
            client.pr_ready_cancellable(*number, *undo, *dry_run, handle),
            |result| WorkerPayload::PrReady {
                number: *number,
                undo: *undo,
                dry_run: *dry_run,
                result,
            },
        ),
    }
}
