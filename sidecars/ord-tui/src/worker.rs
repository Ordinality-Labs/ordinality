//! Background worker thread for executing `ord --json` subprocesses off the UI thread.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::client::{ClientError, OrdClient};
use crate::model::{
    AgentListData, AgentShowData, BlameData, DiffData, EvologData, FileListData, LogData,
    ProofShowData, RehearsePlanData, ResolveListData, StatusData, UndoPlanData, VerifyData,
};

/// Monotonic identifier assigned to every background request.
pub type RequestId = u64;

/// Kind of `ord --json` query or action to execute on the background worker.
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
    ProofAndWaves {
        proof_bundle_path: Option<PathBuf>,
    },
    UndoDryRun {
        run_id: String,
    },
    UndoConfirm {
        run_id: String,
    },
}

/// Request sent from the UI thread to the background worker.
#[derive(Debug, Clone)]
pub struct WorkerRequest {
    pub id: RequestId,
    pub kind: RequestKind,
}

/// Combined payload for the Proof & Waves tab.
#[derive(Debug)]
pub struct ProofAndWavesPayload {
    pub verify: Result<VerifyData, ClientError>,
    pub proof_show: Option<Result<ProofShowData, ClientError>>,
    pub rehearse: Result<RehearsePlanData, ClientError>,
}

/// Result payload returned by the background worker for a [`WorkerRequest`].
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
    ProofAndWaves(Box<ProofAndWavesPayload>),
    UndoDryRun {
        run_id: String,
        result: Result<UndoPlanData, ClientError>,
    },
    UndoConfirm {
        run_id: String,
        result: Result<UndoPlanData, ClientError>,
    },
    /// Request was superseded by a newer request before execution started.
    Skipped,
}

/// Response sent from the background worker back to the UI thread.
#[derive(Debug)]
pub struct WorkerResponse {
    pub id: RequestId,
    pub payload: WorkerPayload,
}

/// Handle to the background `std::thread` worker communicating over `std::sync::mpsc`.
#[derive(Debug)]
pub struct WorkerHandle {
    tx: Option<Sender<WorkerRequest>>,
    rx: Receiver<WorkerResponse>,
    latest_blame_id: Arc<AtomicU64>,
    latest_agent_show_id: Arc<AtomicU64>,
}

impl WorkerHandle {
    /// Spawns a background worker thread backed by `client`.
    pub fn spawn(client: OrdClient) -> Self {
        let (req_tx, req_rx) = mpsc::channel::<WorkerRequest>();
        let (resp_tx, resp_rx) = mpsc::channel::<WorkerResponse>();
        let latest_blame_id = Arc::new(AtomicU64::new(0));
        let latest_agent_show_id = Arc::new(AtomicU64::new(0));

        let blame_latest = Arc::clone(&latest_blame_id);
        let agent_latest = Arc::clone(&latest_agent_show_id);

        let _ = thread::Builder::new()
            .name("ord-tui-worker".to_owned())
            .spawn(move || {
                while let Ok(req) = req_rx.recv() {
                    let payload = execute_request(&client, &req, &blame_latest, &agent_latest);
                    if resp_tx
                        .send(WorkerResponse {
                            id: req.id,
                            payload,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            });

        Self {
            tx: Some(req_tx),
            rx: resp_rx,
            latest_blame_id,
            latest_agent_show_id,
        }
    }

    /// Creates a disconnected worker handle for offline unit tests.
    pub fn disconnected() -> Self {
        let (_resp_tx, resp_rx) = mpsc::channel::<WorkerResponse>();
        Self {
            tx: None,
            rx: resp_rx,
            latest_blame_id: Arc::new(AtomicU64::new(0)),
            latest_agent_show_id: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Enqueues a background request without blocking the UI thread.
    /// Returns `true` if the request was sent to a live worker.
    pub fn send(&self, req: WorkerRequest) -> bool {
        match &req.kind {
            RequestKind::Blame { .. } => {
                self.latest_blame_id.store(req.id, Ordering::Release);
            }
            RequestKind::AgentShow { .. } => {
                self.latest_agent_show_id.store(req.id, Ordering::Release);
            }
            _ => {}
        }
        match &self.tx {
            Some(tx) => tx.send(req).is_ok(),
            None => false,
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

fn execute_request(
    client: &OrdClient,
    req: &WorkerRequest,
    latest_blame_id: &AtomicU64,
    latest_agent_show_id: &AtomicU64,
) -> WorkerPayload {
    match &req.kind {
        RequestKind::Status => WorkerPayload::Status(client.status()),
        RequestKind::Log { revset, limit } => {
            WorkerPayload::Log(client.log_revset(revset.as_deref(), *limit))
        }
        RequestKind::Diff { rev, path, label } => WorkerPayload::Diff {
            label: label.clone(),
            result: client.diff(rev.as_deref(), path.as_deref()),
        },
        RequestKind::Files => WorkerPayload::Files(client.file_list()),
        RequestKind::Blame { path } => {
            if req.id < latest_blame_id.load(Ordering::Acquire) {
                return WorkerPayload::Skipped;
            }
            WorkerPayload::Blame(client.blame(path))
        }
        RequestKind::Evolog { target } => WorkerPayload::Evolog {
            target: target.clone(),
            result: client.evolog(target),
        },
        RequestKind::Conflicts => WorkerPayload::Conflicts(client.conflicts()),
        RequestKind::Agents => WorkerPayload::Agents(client.agent_list()),
        RequestKind::AgentShow { run_id } => {
            if req.id < latest_agent_show_id.load(Ordering::Acquire) {
                return WorkerPayload::Skipped;
            }
            WorkerPayload::AgentShow(client.agent_show(run_id))
        }
        RequestKind::ProofAndWaves { proof_bundle_path } => {
            let verify = client.verify();
            let proof_show = proof_bundle_path.as_deref().map(|p| client.proof_show(p));
            let rehearse = client.rehearse_plan();
            WorkerPayload::ProofAndWaves(Box::new(ProofAndWavesPayload {
                verify,
                proof_show,
                rehearse,
            }))
        }
        RequestKind::UndoDryRun { run_id } => WorkerPayload::UndoDryRun {
            run_id: run_id.clone(),
            result: client.undo_run_dry_run(run_id),
        },
        RequestKind::UndoConfirm { run_id } => WorkerPayload::UndoConfirm {
            run_id: run_id.clone(),
            result: client.undo_run_confirm(run_id),
        },
    }
}
