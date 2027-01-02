//! Bounded process-wide worker pool for `FsStore` file and directory syncs.
//!
//! Small batches (`<= SYNC_INLINE_THRESHOLD`) run inline on the calling thread
//! to avoid worker wakeups and thread creation on tiny commits; larger batches
//! dispatch to a lazily initialized, bounded set of reusable `ord-fs-sync-N`
//! worker threads.

use std::any::Any;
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
pub const SYNC_INLINE_THRESHOLD: usize = 4;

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
            let res = pqvcs_kernel::sync_policy::sync_file_data(&file);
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
    #[cfg(debug_assertions)]
    force_real_fsync: bool,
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
            #[cfg(debug_assertions)]
            force_real_fsync: pqvcs_kernel::sync_policy::is_force_real_fsync_active(),
        }
    }

    fn finish_one(&self, result: io::Result<()>) {
        if result.is_err() {
            self.aborted.store(true, Ordering::Release);
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(err) = result
            && state.first_err.is_none()
        {
            state.first_err = Some(err);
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

struct ClosureSyncBatchState<E> {
    remaining: usize,
    first_err: Option<(usize, E)>,
    panic_payload: Option<Box<dyn Any + Send>>,
}

struct ClosureSyncBatch<E> {
    aborted: AtomicBool,
    state: Mutex<ClosureSyncBatchState<E>>,
    done_cv: Condvar,
}

impl<E> ClosureSyncBatch<E> {
    fn new(total: usize) -> Self {
        Self {
            aborted: AtomicBool::new(false),
            state: Mutex::new(ClosureSyncBatchState {
                remaining: total,
                first_err: None,
                panic_payload: None,
            }),
            done_cv: Condvar::new(),
        }
    }

    fn finish_one(&self, result: Result<(), (usize, E)>) {
        if result.is_err() {
            self.aborted.store(true, Ordering::Release);
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err((idx, err)) = result
            && state.first_err.as_ref().is_none_or(|(prev, _)| idx < *prev)
        {
            state.first_err = Some((idx, err));
        }
        state.remaining = state.remaining.saturating_sub(1);
        if state.remaining == 0 {
            self.done_cv.notify_one();
        }
    }

    fn finish_panic(&self, payload: Box<dyn Any + Send>) {
        self.aborted.store(true, Ordering::Release);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.panic_payload.is_none() {
            state.panic_payload = Some(payload);
        }
        state.remaining = state.remaining.saturating_sub(1);
        if state.remaining == 0 {
            self.done_cv.notify_one();
        }
    }

    fn wait(&self) -> Result<(), E> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while state.remaining > 0 {
            state = self
                .done_cv
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if let Some(payload) = state.panic_payload.take() {
            std::panic::resume_unwind(payload);
        }
        match state.first_err.take() {
            Some((_, err)) => Err(err),
            None => Ok(()),
        }
    }
}

enum QueuedWork {
    Fs {
        batch: Arc<FsSyncBatch>,
        task: FsSyncTask,
    },
    Closure(Box<dyn FnOnce() + Send>),
}

struct FsSyncQueue {
    queue: VecDeque<QueuedWork>,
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

            match queued {
                QueuedWork::Fs { batch, task } => {
                    if batch.aborted.load(Ordering::Acquire) {
                        drop(task);
                        batch.finish_one(Ok(()));
                        continue;
                    }

                    #[cfg(debug_assertions)]
                    synced::set_current(Arc::clone(&batch.synced_ctx));
                    #[cfg(all(debug_assertions, target_os = "linux"))]
                    sync_data_hook::set_current(batch.sync_data_ctx.clone());
                    #[cfg(debug_assertions)]
                    let _real_fsync = batch
                        .force_real_fsync
                        .then(pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter);

                    let res = run_fs_sync_task(task);
                    batch.finish_one(res);
                }
                QueuedWork::Closure(work) => work(),
            }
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
                state.queue.push_back(QueuedWork::Fs {
                    batch: Arc::clone(&batch),
                    task,
                });
            }
        }
        self.core.work_cv.notify_all();
        batch.wait()
    }

    fn run_batch<T, E, F>(&self, items: Vec<T>, f: F) -> Result<(), E>
    where
        T: Send + 'static,
        E: Send + 'static,
        F: Fn(T) -> Result<(), E> + Send + Sync + 'static,
    {
        if items.is_empty() {
            return Ok(());
        }
        if items.len() <= SYNC_INLINE_THRESHOLD || self.ensure_workers(items.len()) == 0 {
            for item in items {
                f(item)?;
            }
            return Ok(());
        }
        let batch = Arc::new(ClosureSyncBatch::<E>::new(items.len()));
        let f = Arc::new(f);
        {
            let mut state = self
                .core
                .queue_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for (idx, item) in items.into_iter().enumerate() {
                let batch = Arc::clone(&batch);
                let f = Arc::clone(&f);
                state.queue.push_back(QueuedWork::Closure(Box::new(move || {
                    if batch.aborted.load(Ordering::Acquire) {
                        batch.finish_one(Ok(()));
                        return;
                    }
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(item))) {
                        Ok(Ok(())) => batch.finish_one(Ok(())),
                        Ok(Err(err)) => batch.finish_one(Err((idx, err))),
                        Err(payload) => batch.finish_panic(payload),
                    }
                })));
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

/// Runs a fallible sync operation `f` across `items` using the shared
/// `ord-fs-sync-N` worker pool.
///
/// Batches of at most [`SYNC_INLINE_THRESHOLD`] items execute inline on the
/// calling thread. Larger batches dispatch to up to `MAX_SYNC_WORKERS` (8)
/// reusable worker threads, abort remaining queued items on the first failure,
/// and return the lowest-index error after all in-flight items complete.
pub fn run_sync_batch<T, E, F>(items: Vec<T>, f: F) -> Result<(), E>
where
    T: Send + 'static,
    E: Send + 'static,
    F: Fn(T) -> Result<(), E> + Send + Sync + 'static,
{
    SHARED_FS_SYNC_POOL
        .get_or_init(SharedFsSyncPool::new)
        .run_batch(items, f)
}
