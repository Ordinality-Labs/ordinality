//! Multi-threaded `std::thread` worker pool for executing `ord --json` subprocesses off the UI thread.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::client::{ClientError, OrdClient, ProcessHandle};
use crate::client_ext::{GitPullOptions, GitPushOptions};
use crate::model::{
    AbandonData, AgentListData, AgentShowData, BlameData, BranchCreateData, BranchDeleteData,
    BranchListData, DescribeData, DiffData, EvologData, FileListData, LogData, OpLogData,
    OpRestoreData, OpShowData, ProofShowData, RebaseData, RedoOpData, RehearsePlanData,
    ResolveApplyData, ResolveListData, ResolveShowData, RestoreData, SaveData, SquashData,
    StatusData, SwitchData, UndoOpData, UndoPlanData, VerifyData, WatchEvent, WorkspaceListData,
};
use crate::model_ext::{
    GitColocateData, GitFetchData as GitFetchExtData, GitPullData, GitPushData as GitPushExtData,
    GitSyncData as GitSyncExtData,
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
    ConflictShow,
    Agents,
    AgentShow,
    Verify,
    ProofShow,
    RehearsePlan,
    OpLog,
    OpShow,
    UndoDryRun,
    UndoConfirm,
    GitRemote,
    Workspaces,
    RemoteSync,
    PrStatus,
    PrStackStatus,
    PrList,
    PrDetail,
    PrChecks,
    PrComments,
    PrCheck,
    PrAction,
    ModalRead,
    ModalDryRun,
    WriteMutation,
}

/// Purpose for which `ord branch list` was requested by a modal workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchListPurpose {
    Switch,
    Delete,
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
    ConflictShow {
        path: String,
    },
    Agents,
    AgentShow {
        run_id: String,
    },
    Verify,
    ProofShow {
        path: PathBuf,
    },
    RehearsePlan,
    OpLog {
        limit: usize,
    },
    OpShow {
        op_id: String,
    },
    UndoDryRun {
        run_id: String,
    },
    UndoConfirm {
        run_id: String,
    },
    GitColocate,
    GitSyncExt,
    GitFetchExt {
        remote: Option<String>,
        prune: bool,
    },
    GitPull {
        options: GitPullOptions,
    },
    GitPushOpts {
        options: GitPushOptions,
    },
    Workspaces,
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
    // Modal read-only loads (5 calls)
    DescribePrefill,
    BranchList {
        purpose: BranchListPurpose,
    },
    LogRevsetFilter {
        revset: Option<String>,
        limit: usize,
    },
    SwitchStatusCheck {
        target: String,
    },
    // Modal dry-run previews (9 calls)
    RestoreDryRun {
        path: String,
    },
    ResolveMarkResolvedDryRun {
        path: String,
    },
    ResolveTakeDryRun {
        path: String,
        side: String,
    },
    UndoOpDryRun,
    RedoOpDryRun,
    OpRestoreDryRun {
        op_id: String,
    },
    SwitchDryRun {
        target: String,
        carry: bool,
        discard: bool,
    },
    SquashDryRun {
        source: String,
        into: String,
    },
    RebaseDryRun {
        revision: String,
        destination: String,
    },
    AbandonDryRun {
        revision: String,
        short_change_id: String,
    },
    // Modal write mutations (13 calls)
    Save {
        message: String,
    },
    Describe {
        revision: Option<String>,
        message: String,
    },
    BranchCreate {
        name: String,
        revision: Option<String>,
    },
    BranchDelete {
        name: String,
    },
    Switch {
        target: String,
        carry: bool,
        discard: bool,
    },
    Restore {
        path: String,
    },
    ResolveTake {
        path: String,
        side: String,
    },
    ResolveMarkResolved {
        path: String,
    },
    Squash {
        source: String,
        into: String,
    },
    Rebase {
        revision: String,
        destination: String,
    },
    Abandon {
        revision: String,
    },
    UndoOp,
    RedoOp,
    OpRestore {
        op_id: String,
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
            Self::ConflictShow { .. } => CancelSlot::ConflictShow,
            Self::Agents => CancelSlot::Agents,
            Self::AgentShow { .. } => CancelSlot::AgentShow,
            Self::Verify => CancelSlot::Verify,
            Self::ProofShow { .. } => CancelSlot::ProofShow,
            Self::RehearsePlan => CancelSlot::RehearsePlan,
            Self::OpLog { .. } => CancelSlot::OpLog,
            Self::OpShow { .. } => CancelSlot::OpShow,
            Self::UndoDryRun { .. } => CancelSlot::UndoDryRun,
            Self::UndoConfirm { .. } => CancelSlot::UndoConfirm,
            Self::GitColocate
            | Self::GitSyncExt
            | Self::GitFetchExt { .. }
            | Self::GitPull { .. }
            | Self::GitPushOpts { .. } => CancelSlot::GitRemote,
            Self::Workspaces => CancelSlot::Workspaces,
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
            Self::DescribePrefill
            | Self::BranchList { .. }
            | Self::LogRevsetFilter { .. }
            | Self::SwitchStatusCheck { .. } => CancelSlot::ModalRead,
            Self::RestoreDryRun { .. }
            | Self::ResolveMarkResolvedDryRun { .. }
            | Self::ResolveTakeDryRun { .. }
            | Self::UndoOpDryRun
            | Self::RedoOpDryRun
            | Self::OpRestoreDryRun { .. }
            | Self::SwitchDryRun { .. }
            | Self::SquashDryRun { .. }
            | Self::RebaseDryRun { .. }
            | Self::AbandonDryRun { .. } => CancelSlot::ModalDryRun,
            Self::Save { .. }
            | Self::Describe { .. }
            | Self::BranchCreate { .. }
            | Self::BranchDelete { .. }
            | Self::Switch { .. }
            | Self::Restore { .. }
            | Self::ResolveTake { .. }
            | Self::ResolveMarkResolved { .. }
            | Self::Squash { .. }
            | Self::Rebase { .. }
            | Self::Abandon { .. }
            | Self::UndoOp
            | Self::RedoOp
            | Self::OpRestore { .. } => CancelSlot::WriteMutation,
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
    ConflictShow(Result<ResolveShowData, ClientError>),
    Agents(Result<AgentListData, ClientError>),
    AgentShow(Result<AgentShowData, ClientError>),
    Verify(Result<VerifyData, ClientError>),
    ProofShow(Result<ProofShowData, ClientError>),
    RehearsePlan(Result<RehearsePlanData, ClientError>),
    OpLog(Result<OpLogData, ClientError>),
    OpShow(Result<OpShowData, ClientError>),
    UndoDryRun {
        run_id: String,
        result: Result<UndoPlanData, ClientError>,
    },
    UndoConfirm {
        run_id: String,
        result: Result<UndoPlanData, ClientError>,
    },
    GitColocate(Result<GitColocateData, ClientError>),
    GitSyncExt(Result<GitSyncExtData, ClientError>),
    GitFetchExt(Result<GitFetchExtData, ClientError>),
    GitPull {
        options: GitPullOptions,
        result: Result<GitPullData, ClientError>,
    },
    GitPushOpts {
        options: GitPushOptions,
        result: Result<GitPushExtData, ClientError>,
    },
    Workspaces(Result<WorkspaceListData, ClientError>),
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
    DescribePrefill(Result<LogData, ClientError>),
    BranchList {
        purpose: BranchListPurpose,
        result: Result<BranchListData, ClientError>,
    },
    LogRevsetFilter {
        revset: Option<String>,
        result: Result<LogData, ClientError>,
    },
    SwitchStatusCheck {
        target: String,
        result: Result<StatusData, ClientError>,
    },
    RestoreDryRun {
        path: String,
        result: Result<RestoreData, ClientError>,
    },
    ResolveMarkResolvedDryRun {
        path: String,
        result: Result<ResolveApplyData, ClientError>,
    },
    ResolveTakeDryRun {
        path: String,
        side: String,
        result: Result<ResolveApplyData, ClientError>,
    },
    UndoOpDryRun(Result<UndoOpData, ClientError>),
    RedoOpDryRun(Result<RedoOpData, ClientError>),
    OpRestoreDryRun {
        op_id: String,
        result: Result<OpRestoreData, ClientError>,
    },
    SwitchDryRun {
        target: String,
        carry: bool,
        discard: bool,
        result: Result<SwitchData, ClientError>,
    },
    SquashDryRun {
        source: String,
        into: String,
        result: Result<SquashData, ClientError>,
    },
    RebaseDryRun {
        revision: String,
        destination: String,
        result: Result<RebaseData, ClientError>,
    },
    AbandonDryRun {
        revision: String,
        short_change_id: String,
        result: Result<AbandonData, ClientError>,
    },
    Save(Result<SaveData, ClientError>),
    Describe(Result<DescribeData, ClientError>),
    BranchCreate(Result<BranchCreateData, ClientError>),
    BranchDelete(Result<BranchDeleteData, ClientError>),
    Switch {
        target: String,
        result: Result<SwitchData, ClientError>,
    },
    Restore {
        path: String,
        result: Result<RestoreData, ClientError>,
    },
    ResolveTake {
        path: String,
        side: String,
        result: Result<ResolveApplyData, ClientError>,
    },
    ResolveMarkResolved {
        path: String,
        result: Result<ResolveApplyData, ClientError>,
    },
    Squash(Result<SquashData, ClientError>),
    Rebase {
        destination: String,
        result: Result<RebaseData, ClientError>,
    },
    Abandon(Result<AbandonData, ClientError>),
    UndoOp(Result<UndoOpData, ClientError>),
    RedoOp(Result<RedoOpData, ClientError>),
    OpRestore(Result<OpRestoreData, ClientError>),
    /// Request was superseded or cancelled before completing.
    Skipped,
}

/// Incremental message emitted by the background `ord agent watch --all --json` stream.
#[derive(Debug)]
pub enum WatchStreamMessage {
    /// One parsed NDJSON watch event from `ord agent watch --all --json`.
    Event(WatchEvent),
    /// The watch stream exited cleanly (e.g., all active runs ended or none were active).
    Ended,
    /// The watch stream terminated with an error.
    Error(ClientError),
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
    watch_client: Option<OrdClient>,
    watch_handle: Mutex<Option<Arc<ProcessHandle>>>,
    watch_generation: AtomicU64,
    watch_tx: Sender<(u64, WatchStreamMessage)>,
    watch_rx: Receiver<(u64, WatchStreamMessage)>,
}

impl WorkerHandle {
    /// Spawns a pool of [`WORKER_POOL_SIZE`] background worker threads backed by `client`.
    pub fn spawn(client: OrdClient) -> Self {
        let (resp_tx, resp_rx) = mpsc::channel::<WorkerResponse>();
        let (watch_tx, watch_rx) = mpsc::channel::<(u64, WatchStreamMessage)>();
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
            watch_client: Some(client),
            watch_handle: Mutex::new(None),
            watch_generation: AtomicU64::new(0),
            watch_tx,
            watch_rx,
        }
    }

    /// Creates a disconnected worker handle for offline unit tests.
    pub fn disconnected() -> Self {
        let (_resp_tx, resp_rx) = mpsc::channel::<WorkerResponse>();
        let (watch_tx, watch_rx) = mpsc::channel::<(u64, WatchStreamMessage)>();
        Self {
            coordinator: None,
            rx: resp_rx,
            watch_client: None,
            watch_handle: Mutex::new(None),
            watch_generation: AtomicU64::new(0),
            watch_tx,
            watch_rx,
        }
    }

    /// Starts (or restarts) a dedicated cancellable `ord agent watch --all --json` stream.
    /// Any previously running watch stream is terminated cleanly first.
    pub fn start_watch_stream(&self, interval: &str) -> bool {
        let Some(client) = self.watch_client.clone() else {
            return false;
        };
        let generation = self.watch_generation.fetch_add(1, Ordering::SeqCst) + 1;
        let handle = ProcessHandle::new();
        let prev = {
            let mut guard = self.watch_handle.lock().unwrap_or_else(|e| e.into_inner());
            guard.replace(Arc::clone(&handle))
        };
        if let Some(old) = prev {
            old.terminate_and_reap();
        }
        let tx = self.watch_tx.clone();
        let interval_owned = interval.to_owned();
        let _ = thread::Builder::new()
            .name("ord-tui-watch".to_owned())
            .spawn(move || {
                let res =
                    client.stream_agent_watch_all_cancellable(&interval_owned, &handle, |event| {
                        let _ = tx.send((generation, WatchStreamMessage::Event(event)));
                    });
                match res {
                    Ok(()) => {
                        let _ = tx.send((generation, WatchStreamMessage::Ended));
                    }
                    Err(ClientError::Cancelled { .. }) => {}
                    Err(err) => {
                        let _ = tx.send((generation, WatchStreamMessage::Error(err)));
                    }
                }
            });
        true
    }

    /// Terminates and reaps any active `ord agent watch --all --json` child process.
    pub fn stop_watch_stream(&self) {
        self.watch_generation.fetch_add(1, Ordering::SeqCst);
        let prev = {
            let mut guard = self.watch_handle.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        if let Some(old) = prev {
            old.terminate_and_reap();
        }
    }

    /// Non-blocking poll for the next watch stream message from the active stream generation.
    pub fn try_recv_watch(&self) -> Result<WatchStreamMessage, TryRecvError> {
        let current_generation = self.watch_generation.load(Ordering::SeqCst);
        loop {
            let (generation, msg) = self.watch_rx.try_recv()?;
            if generation == current_generation {
                return Ok(msg);
            }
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
        self.stop_watch_stream();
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
            crate::worker_exec::execute_request(&client, &job.req, &job.handle)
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
