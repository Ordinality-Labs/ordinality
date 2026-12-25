//! Bounded process-wide worker pool for `FsStore` file and directory syncs.
//!
//! Small batches (`<= SYNC_INLINE_THRESHOLD`) run inline on the calling thread
//! to avoid worker wakeups and thread creation on tiny commits; larger batches
//! dispatch to a lazily initialized, bounded set of reusable `ord-fs-sync-N`
//! worker threads.

use std::collections::VecDeque;
use std::fs::File;
use std::io;
#[cfg(any(unix, target_os = "linux", debug_assertions))]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};

#[cfg(target_os = "linux")]
use super::batch;
#[cfg(all(debug_assertions, target_os = "linux"))]
use super::sync_data_hook;
#[cfg(unix)]
use super::sync_dir;
#[cfg(debug_assertions)]
use super::synced;

/// Maximum number of concurrent sync workers used for per-file `sync_data`
/// and targeted `sync_dir` calls.
pub(super) const MAX_SYNC_WORKERS: usize = 8;

/// Maximum number of file or directory sync items executed inline on the
/// calling thread before dispatching to the shared `FsStore` sync worker pool.
pub(super) const SYNC_INLINE_THRESHOLD: usize = 4;

pub(super) enum FsSyncTask {
    File(File),
    #[cfg(target_os = "linux")]
    TempPath(PathBuf),
    #[cfg(unix)]
    Dir(PathBuf),
}

fn run_fs_sync_task(task: FsSyncTask) -> io::Result<()> {
    match task {
        FsSyncTask::File(file) => {
            #[cfg(target_os = "linux")]
            let res = batch::sync_staged_file(&file);
            #[cfg(not(target_os = "linux"))]
            let res = file.sync_data();
            drop(file);
            res
        }
        #[cfg(target_os = "linux")]
        FsSyncTask::TempPath(temp) => {
            let file = File::open(&temp)?;
            let res = batch::sync_staged_file(&file);
            drop(file);
            res
        }
        #[cfg(unix)]
        FsSyncTask::Dir(dir) => sync_dir(&dir),
    }
}

struct FsSyncBatchState {
    remaining: usize,
    first_err: Option<io::Error>,
}

struct FsSyncBatch {
    aborted: AtomicBool,
    state: Mutex<FsSyncBatchState>,
    done_cv: Condvar,
    #[cfg(debug_assertions)]
    synced_ctx: Arc<Mutex<Vec<PathBuf>>>,
    #[cfg(all(debug_assertions, target_os = "linux"))]
    sync_data_ctx: sync_data_hook::Context,
}

impl FsSyncBatch {
    fn new(total: usize) -> Self {
        Self {
            aborted: AtomicBool::new(false),
            state: Mutex::new(FsSyncBatchState {
                remaining: total,
                first_err: None,
            }),
            done_cv: Condvar::new(),
            #[cfg(debug_assertions)]
            synced_ctx: synced::current(),
            #[cfg(all(debug_assertions, target_os = "linux"))]
            sync_data_ctx: sync_data_hook::current(),
        }
    }

    fn finish_one(&self, result: io::Result<()>) {
        if result.is_err() {
            self.aborted.store(true, Ordering::Release);
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(err) = result {
            if state.first_err.is_none() {
                state.first_err = Some(err);
            }
        }
        state.remaining = state.remaining.saturating_sub(1);
        if state.remaining == 0 {
            self.done_cv.notify_one();
        }
    }

    fn wait(&self) -> io::Result<()> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while state.remaining > 0 {
            state = self
                .done_cv
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        match state.first_err.take() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

struct QueuedFsSyncTask {
    batch: Arc<FsSyncBatch>,
    task: FsSyncTask,
}

struct FsSyncQueue {
    queue: VecDeque<QueuedFsSyncTask>,
}

struct FsSyncPoolCore {
    queue_lock: Mutex<FsSyncQueue>,
    work_cv: Condvar,
}

impl FsSyncPoolCore {
    fn worker_loop(self: Arc<Self>) {
        loop {
            let queued = {
                let mut state = self
                    .queue_lock
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                loop {
                    if let Some(queued) = state.queue.pop_front() {
                        break queued;
                    }
                    state = self
                        .work_cv
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            };

            if queued.batch.aborted.load(Ordering::Acquire) {
                drop(queued.task);
                queued.batch.finish_one(Ok(()));
                continue;
            }

            #[cfg(debug_assertions)]
            synced::set_current(Arc::clone(&queued.batch.synced_ctx));
            #[cfg(all(debug_assertions, target_os = "linux"))]
            sync_data_hook::set_current(queued.batch.sync_data_ctx.clone());

            let res = run_fs_sync_task(queued.task);
            queued.batch.finish_one(res);
        }
    }
}

struct SharedFsSyncPool {
    core: Arc<FsSyncPoolCore>,
    worker_count: AtomicUsize,
    workers: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl SharedFsSyncPool {
    fn new() -> Self {
        Self {
            core: Arc::new(FsSyncPoolCore {
                queue_lock: Mutex::new(FsSyncQueue {
                    queue: VecDeque::new(),
                }),
                work_cv: Condvar::new(),
            }),
            worker_count: AtomicUsize::new(0),
            workers: Mutex::new(Vec::new()),
        }
    }

    fn ensure_workers(&self, needed: usize) -> usize {
        let target = needed.min(MAX_SYNC_WORKERS);
        let current = self.worker_count.load(Ordering::Acquire);
        if current >= target {
            return current;
        }
        let mut workers = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
        while workers.len() < target {
            let core = Arc::clone(&self.core);
            match std::thread::Builder::new()
                .name(format!("ord-fs-sync-{}", workers.len()))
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

    fn run_tasks(&self, tasks: Vec<FsSyncTask>) -> io::Result<()> {
        if tasks.is_empty() {
            return Ok(());
        }
        if tasks.len() <= SYNC_INLINE_THRESHOLD || self.ensure_workers(tasks.len()) == 0 {
            for task in tasks {
                run_fs_sync_task(task)?;
            }
            return Ok(());
        }
        let batch = Arc::new(FsSyncBatch::new(tasks.len()));
        {
            let mut state = self
                .core
                .queue_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for task in tasks {
                state.queue.push_back(QueuedFsSyncTask {
                    batch: Arc::clone(&batch),
                    task,
                });
            }
        }
        self.core.work_cv.notify_all();
        batch.wait()
    }
}

static SHARED_FS_SYNC_POOL: OnceLock<SharedFsSyncPool> = OnceLock::new();

pub(super) fn run_fs_sync_tasks(tasks: Vec<FsSyncTask>) -> io::Result<()> {
    SHARED_FS_SYNC_POOL
        .get_or_init(SharedFsSyncPool::new)
        .run_tasks(tasks)
}
