//! Reusable bounded worker pool for fallback/non-Linux file and directory
//! syncs.

#[cfg(windows)]
use std::collections::HashMap;
use std::collections::VecDeque;
use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use pqvcs_cli_core::error::CliError;

use crate::wc::sync_policy;

use super::{SYNC_INLINE_THRESHOLD, SYNC_WORKERS};
#[cfg(windows)]
use crate::wc::checkout::WindowsRecordMetadata;

enum SyncTask {
    File {
        idx: usize,
        abs: PathBuf,
        file: File,
    },
    #[cfg(target_os = "linux")]
    TempPath {
        idx: usize,
        abs: PathBuf,
        temp: PathBuf,
    },
    #[cfg(unix)]
    Dir { idx: usize, dir: PathBuf },
}

impl SyncTask {
    fn idx(&self) -> usize {
        match self {
            Self::File { idx, .. } => *idx,
            #[cfg(target_os = "linux")]
            Self::TempPath { idx, .. } => *idx,
            #[cfg(unix)]
            Self::Dir { idx, .. } => *idx,
        }
    }
}

#[cfg(windows)]
type SyncTaskOutput = (usize, Option<WindowsRecordMetadata>);
#[cfg(not(windows))]
type SyncTaskOutput = ();

#[cfg(windows)]
pub(in crate::wc::checkout) type SyncBatchOutput = HashMap<usize, WindowsRecordMetadata>;
#[cfg(not(windows))]
pub(in crate::wc::checkout) type SyncBatchOutput = ();

fn run_sync_task(task: SyncTask) -> Result<SyncTaskOutput, (usize, CliError)> {
    match task {
        SyncTask::File { idx, abs, file } => {
            let res = sync_policy::wc_sync_file_all(&file);
            #[cfg(windows)]
            let metadata = if res.is_ok() {
                pqvcs_cli_core::windows_file_info::query_record_metadata(&file).ok()
            } else {
                None
            };
            drop(file);
            #[cfg(windows)]
            return res
                .map(|()| (idx, metadata))
                .map_err(|err| (idx, CliError::io(abs, err)));
            #[cfg(not(windows))]
            res.map_err(|err| (idx, CliError::io(abs, err)))
        }
        #[cfg(target_os = "linux")]
        SyncTask::TempPath { idx, abs, temp } => File::open(&temp)
            .and_then(|file| {
                let res = sync_policy::wc_sync_file_all(&file);
                drop(file);
                res
            })
            .map_err(|err| (idx, CliError::io(abs, err))),
        #[cfg(unix)]
        SyncTask::Dir { idx, dir } => sync_policy::wc_flush_dir_raw(&dir).map_err(|err| (idx, err)),
    }
}

struct BatchState {
    remaining: usize,
    first_err: Option<(usize, CliError)>,
    #[cfg(windows)]
    metadata: HashMap<usize, WindowsRecordMetadata>,
}

struct SyncBatch {
    first_err_idx: AtomicUsize,
    state: Mutex<BatchState>,
    done_cv: Condvar,
    force_real_fsync: bool,
}

impl SyncBatch {
    fn new(total: usize) -> Self {
        Self {
            first_err_idx: AtomicUsize::new(usize::MAX),
            state: Mutex::new(BatchState {
                remaining: total,
                first_err: None,
                #[cfg(windows)]
                metadata: HashMap::with_capacity(total),
            }),
            done_cv: Condvar::new(),
            force_real_fsync: sync_policy::capture_force_real_fsync(),
        }
    }

    fn finish_one(&self, result: Result<SyncTaskOutput, (usize, CliError)>) {
        if let Err((idx, _)) = &result {
            self.first_err_idx.fetch_min(*idx, Ordering::AcqRel);
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match result {
            #[cfg(windows)]
            Ok((idx, meta)) => {
                if state.first_err.is_none()
                    && let Some(meta) = meta
                {
                    state.metadata.insert(idx, meta);
                }
            }
            #[cfg(not(windows))]
            Ok(()) => {}
            Err((idx, err)) => {
                if state.first_err.as_ref().is_none_or(|(prev, _)| idx < *prev) {
                    state.first_err = Some((idx, err));
                }
            }
        }
        state.remaining = state.remaining.saturating_sub(1);
        if state.remaining == 0 {
            self.done_cv.notify_one();
        }
    }

    fn wait(&self) -> Result<SyncBatchOutput, CliError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while state.remaining > 0 {
            state = self.done_cv.wait(state).unwrap_or_else(|e| e.into_inner());
        }
        match state.first_err.take() {
            Some((_, err)) => Err(err),
            None => {
                #[cfg(windows)]
                {
                    Ok(std::mem::take(&mut state.metadata))
                }
                #[cfg(not(windows))]
                {
                    Ok(())
                }
            }
        }
    }
}

struct QueuedTask {
    batch: Arc<SyncBatch>,
    task: SyncTask,
}

struct QueueState {
    queue: VecDeque<QueuedTask>,
    shutdown: bool,
}

struct PoolCore {
    queue_lock: Mutex<QueueState>,
    work_cv: Condvar,
}

impl PoolCore {
    fn worker_loop(self: Arc<Self>) {
        loop {
            let queued = {
                let mut state = self.queue_lock.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if state.shutdown {
                        return;
                    }
                    if let Some(queued) = state.queue.pop_front() {
                        break queued;
                    }
                    state = self.work_cv.wait(state).unwrap_or_else(|e| e.into_inner());
                }
            };

            let idx = queued.task.idx();
            if idx > queued.batch.first_err_idx.load(Ordering::Acquire) {
                drop(queued.task);
                #[cfg(windows)]
                queued.batch.finish_one(Ok((idx, None)));
                #[cfg(not(windows))]
                queued.batch.finish_one(Ok(()));
                continue;
            }

            let _real_fsync = sync_policy::restore_force_real_fsync(queued.batch.force_real_fsync);
            let res = run_sync_task(queued.task);
            queued.batch.finish_one(res);
        }
    }
}

struct SharedSyncPool {
    core: Arc<PoolCore>,
    worker_count: AtomicUsize,
    workers: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl SharedSyncPool {
    fn new() -> Self {
        Self {
            core: Arc::new(PoolCore {
                queue_lock: Mutex::new(QueueState {
                    queue: VecDeque::new(),
                    shutdown: false,
                }),
                work_cv: Condvar::new(),
            }),
            worker_count: AtomicUsize::new(0),
            workers: Mutex::new(Vec::new()),
        }
    }

    #[cfg(test)]
    fn worker_count(&self) -> usize {
        self.worker_count.load(Ordering::Acquire)
    }

    fn ensure_workers(&self, needed: usize) -> usize {
        let target = needed.min(SYNC_WORKERS);
        let current = self.worker_count.load(Ordering::Acquire);
        if current >= target {
            return current;
        }
        let mut workers = self.workers.lock().unwrap_or_else(|e| e.into_inner());
        while workers.len() < target {
            let core = Arc::clone(&self.core);
            match std::thread::Builder::new()
                .name(format!("ord-sync-{}", workers.len()))
                .spawn(move || core.worker_loop())
            {
                Ok(handle) => {
                    workers.push(handle);
                    self.worker_count.store(workers.len(), Ordering::Release);
                }
                Err(_) => break,
            }
        }
        workers.len()
    }
}

impl Drop for SharedSyncPool {
    fn drop(&mut self) {
        let handles: Vec<_> = {
            let mut workers = self.workers.lock().unwrap_or_else(|e| e.into_inner());
            workers.drain(..).collect()
        };
        if handles.is_empty() {
            return;
        }
        {
            let mut state = self
                .core
                .queue_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            state.shutdown = true;
            state.queue.clear();
        }
        self.core.work_cv.notify_all();
        for handle in handles {
            let _ = handle.join();
        }
    }
}

static SHARED_SYNC_POOL: OnceLock<Arc<SharedSyncPool>> = OnceLock::new();

fn global_sync_pool() -> Arc<SharedSyncPool> {
    Arc::clone(SHARED_SYNC_POOL.get_or_init(|| Arc::new(SharedSyncPool::new())))
}

/// Handle to a bounded worker pool (up to [`SYNC_WORKERS`] threads) for
/// fallback/non-Linux file and directory syncs.
///
/// Production checkouts share one lazily initialized process-wide pool via
/// [`SyncPool::shared`]. Very small batches (`<=` [`SYNC_INLINE_THRESHOLD`])
/// execute inline on the calling thread without touching the shared queue or
/// spawning background workers. Larger batches spawn workers lazily up to
/// [`SYNC_WORKERS`] and isolate per-batch completion and lowest-index error
/// reporting across concurrent callers.
pub(in crate::wc::checkout) struct SyncPool {
    inner: Arc<SharedSyncPool>,
    #[cfg(test)]
    dispatched_batches: AtomicUsize,
}

impl SyncPool {
    pub(in crate::wc::checkout) fn shared() -> Self {
        Self {
            inner: global_sync_pool(),
            #[cfg(test)]
            dispatched_batches: AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    pub(in crate::wc::checkout) fn new_isolated() -> Self {
        Self {
            inner: Arc::new(SharedSyncPool::new()),
            dispatched_batches: AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    pub(in crate::wc::checkout) fn share_handle(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            dispatched_batches: AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    pub(in crate::wc::checkout) fn shares_pool_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    #[cfg(test)]
    pub(in crate::wc::checkout) fn worker_count(&self) -> usize {
        self.inner.worker_count()
    }

    #[cfg(test)]
    pub(in crate::wc::checkout) fn dispatched_batches(&self) -> usize {
        self.dispatched_batches.load(Ordering::Acquire)
    }

    fn run_inline(mut tasks: Vec<SyncTask>) -> Result<SyncBatchOutput, CliError> {
        if tasks.len() > 1 {
            tasks.sort_by_key(SyncTask::idx);
        }
        #[cfg(windows)]
        let mut metadata = HashMap::with_capacity(tasks.len());
        for task in tasks {
            #[cfg(windows)]
            if let (idx, Some(meta)) = run_sync_task(task).map_err(|(_, err)| err)? {
                metadata.insert(idx, meta);
            }
            #[cfg(not(windows))]
            run_sync_task(task).map_err(|(_, err)| err)?;
        }
        #[cfg(windows)]
        {
            Ok(metadata)
        }
        #[cfg(not(windows))]
        {
            Ok(())
        }
    }

    fn run_tasks(&self, tasks: Vec<SyncTask>) -> Result<SyncBatchOutput, CliError> {
        if tasks.is_empty() {
            #[cfg(windows)]
            return Ok(HashMap::new());
            #[cfg(not(windows))]
            return Ok(());
        }
        if tasks.len() <= SYNC_INLINE_THRESHOLD {
            return Self::run_inline(tasks);
        }
        if self.inner.ensure_workers(tasks.len()) == 0 {
            return Self::run_inline(tasks);
        }

        #[cfg(test)]
        self.dispatched_batches.fetch_add(1, Ordering::AcqRel);

        let batch = Arc::new(SyncBatch::new(tasks.len()));
        {
            let mut state = self
                .inner
                .core
                .queue_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for task in tasks {
                state.queue.push_back(QueuedTask {
                    batch: Arc::clone(&batch),
                    task,
                });
            }
        }
        self.inner.core.work_cv.notify_all();
        batch.wait()
    }

    pub(in crate::wc::checkout) fn sync_files(
        &self,
        pending: Vec<(usize, PathBuf, File)>,
    ) -> Result<SyncBatchOutput, CliError> {
        let tasks = pending
            .into_iter()
            .map(|(idx, abs, file)| SyncTask::File { idx, abs, file })
            .collect();
        self.run_tasks(tasks)
    }

    #[cfg(target_os = "linux")]
    pub(in crate::wc::checkout) fn sync_temp_paths(
        &self,
        pending: Vec<(usize, PathBuf, PathBuf)>,
    ) -> Result<(), CliError> {
        let tasks = pending
            .into_iter()
            .map(|(idx, abs, temp)| SyncTask::TempPath { idx, abs, temp })
            .collect();
        self.run_tasks(tasks)
    }

    #[cfg(unix)]
    pub(in crate::wc::checkout) fn flush_dirs(&self, dirs: Vec<PathBuf>) -> Result<(), CliError> {
        let tasks = dirs
            .into_iter()
            .enumerate()
            .map(|(idx, dir)| SyncTask::Dir { idx, dir })
            .collect();
        self.run_tasks(tasks)
    }
}
