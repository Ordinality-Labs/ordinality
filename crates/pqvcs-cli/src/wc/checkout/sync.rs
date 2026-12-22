//! Working-copy durability barriers for [`super`]: Linux two-phase `syncfs`
//! barriers deduplicated by filesystem device ID (`st_dev`), and the persistent
//! bounded [`SyncPool`] fallback used on non-Linux platforms or when `syncfs`
//! returns `ENOSYS`/`EPERM`.

#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;

use super::{io_err, is_real_dir, Ctx};
use crate::error::CliError;

/// Maximum number of persistent worker threads in `Ctx`'s lazily initialized
/// `SyncPool` used to overlap `sync_all()` calls on non-Linux platforms or
/// when Linux `syncfs` returns `ENOSYS`/`EPERM`.
pub(super) const SYNC_WORKERS: usize = 16;

impl Ctx<'_> {
    /// Flushes every working-copy directory whose entries changed. Until this
    /// barrier and the WC_State write both succeed, the checkout marker stays
    /// in place and recovery remains responsible for the materialization.
    pub(super) fn flush_dirty_dirs(&mut self) -> Result<(), CliError> {
        #[cfg(target_os = "linux")]
        let surviving: Vec<(PathBuf, u64)> = {
            use std::os::unix::fs::MetadataExt;

            let mut out = Vec::with_capacity(self.dirty_dirs.len());
            for dir in &self.dirty_dirs {
                match fs::symlink_metadata(dir) {
                    Ok(metadata) if is_real_dir(&metadata) => {
                        out.push((dir.clone(), metadata.dev()))
                    }
                    // A later checkout step can replace or remove a directory
                    // whose entries changed earlier. Its own parent is recorded
                    // for that later mutation, so only still-existing directories
                    // need a barrier here.
                    Ok(_) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) => {}
                    Err(e) => return Err(io_err(dir, e)),
                }
            }
            out
        };

        #[cfg(not(target_os = "linux"))]
        let surviving: Vec<PathBuf> = {
            let mut out = Vec::with_capacity(self.dirty_dirs.len());
            for dir in &self.dirty_dirs {
                match fs::symlink_metadata(dir) {
                    Ok(metadata) if is_real_dir(&metadata) => out.push(dir.clone()),
                    // A later checkout step can replace or remove a directory
                    // whose entries changed earlier. Its own parent is recorded
                    // for that later mutation, so only still-existing directories
                    // need a barrier here.
                    Ok(_) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) => {}
                    Err(e) => return Err(io_err(dir, e)),
                }
            }
            out
        };

        if surviving.is_empty() {
            return Ok(());
        }

        #[cfg(all(test, target_os = "linux"))]
        for (dir, _) in &surviving {
            crate::repo::dir_flush_log::record(dir);
        }
        #[cfg(all(test, not(target_os = "linux")))]
        for dir in &surviving {
            crate::repo::dir_flush_log::record(dir);
        }

        #[cfg(target_os = "linux")]
        {
            if !self.syncfs_unavailable {
                let mut seen_devs: HashSet<u64> = HashSet::new();
                let mut fell_back = false;
                for (dir, dev) in &surviving {
                    if !seen_devs.insert(*dev) {
                        continue;
                    }
                    let handle = File::open(dir).map_err(|e| io_err(dir, e))?;
                    if let Err(err) = syncfs_dir(&handle) {
                        if is_syncfs_unsupported(&err) {
                            self.syncfs_unavailable = true;
                            fell_back = true;
                            break;
                        }
                        return Err(io_err(dir, err));
                    }
                }
                if !fell_back {
                    return Ok(());
                }
            }
            let dirs: Vec<PathBuf> = surviving.into_iter().map(|(dir, _)| dir).collect();
            self.flush_dirs_pool(dirs)
        }

        #[cfg(not(target_os = "linux"))]
        {
            self.flush_dirs_pool(surviving)
        }
    }

    fn flush_dirs_pool(&mut self, dirs: Vec<PathBuf>) -> Result<(), CliError> {
        if dirs.is_empty() {
            return Ok(());
        }
        if let [only] = dirs.as_slice() {
            return crate::repo::flush_dir_raw(only);
        }
        let tasks: Vec<(usize, SyncTask)> = dirs
            .into_iter()
            .enumerate()
            .map(|(idx, dir)| (idx, SyncTask::Dir { dir }))
            .collect();
        self.run_sync_tasks(tasks)
    }

    fn run_sync_tasks(&mut self, mut tasks: Vec<(usize, SyncTask)>) -> Result<(), CliError> {
        if tasks.is_empty() {
            return Ok(());
        }
        if tasks.len() == 1 {
            if let Some((_, task)) = tasks.pop() {
                return task.run();
            }
            return Ok(());
        }
        let pool = self.sync_pool.get_or_insert_with(SyncPool::new);
        pool.run_batch(tasks)
    }

    /// Runs the Phase 1 durability barrier for a batch of staged temporary
    /// files before any of them are renamed into place.
    pub(super) fn sync_staged_files(
        &mut self,
        pending: Vec<(usize, PathBuf, PendingSync)>,
    ) -> Result<(), CliError> {
        if pending.is_empty() {
            return Ok(());
        }

        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;

            if !self.syncfs_unavailable {
                let mut seen_parents: HashSet<&Path> = HashSet::new();
                let mut seen_devs: HashSet<u64> = HashSet::new();
                let mut unique_fs: Vec<(&Path, &Path)> = Vec::new();
                for (_, abs, item) in &pending {
                    let PendingSync::Path(temp) = item;
                    let parent = temp.parent().unwrap_or_else(|| self.root());
                    if !seen_parents.insert(parent) {
                        continue;
                    }
                    let meta = fs::symlink_metadata(parent).map_err(|e| io_err(abs, e))?;
                    if seen_devs.insert(meta.dev()) {
                        unique_fs.push((abs.as_path(), parent));
                    }
                }
                let mut fell_back = false;
                for (abs, parent) in unique_fs {
                    let dir = File::open(parent).map_err(|e| io_err(abs, e))?;
                    if let Err(err) = syncfs_dir(&dir) {
                        if is_syncfs_unsupported(&err) {
                            self.syncfs_unavailable = true;
                            fell_back = true;
                            break;
                        }
                        return Err(io_err(abs, err));
                    }
                }
                if !fell_back {
                    return Ok(());
                }
            }
        }

        let tasks: Vec<(usize, SyncTask)> = pending
            .into_iter()
            .map(|(idx, abs, item)| (idx, item.into_task(abs)))
            .collect();
        self.run_sync_tasks(tasks)
    }
}

pub(super) enum PendingSync {
    #[cfg(not(target_os = "linux"))]
    Handle(File),
    #[cfg(target_os = "linux")]
    Path(PathBuf),
}

impl PendingSync {
    pub(super) fn sync_one(self, abs: &Path) -> Result<(), CliError> {
        match self {
            #[cfg(not(target_os = "linux"))]
            Self::Handle(file) => {
                let res = file.sync_all();
                drop(file);
                res.map_err(|err| io_err(abs, err))
            }
            #[cfg(target_os = "linux")]
            Self::Path(temp) => File::open(&temp)
                .and_then(|file| file.sync_all())
                .map_err(|err| io_err(abs, err)),
        }
    }

    fn into_task(self, abs: PathBuf) -> SyncTask {
        match self {
            #[cfg(not(target_os = "linux"))]
            Self::Handle(file) => SyncTask::FileHandle { abs, file },
            #[cfg(target_os = "linux")]
            Self::Path(temp) => SyncTask::FilePath { abs, temp },
        }
    }
}

pub(super) enum SyncTask {
    #[cfg(not(target_os = "linux"))]
    FileHandle {
        abs: PathBuf,
        file: File,
    },
    #[cfg(target_os = "linux")]
    FilePath {
        abs: PathBuf,
        temp: PathBuf,
    },
    Dir {
        dir: PathBuf,
    },
}

impl SyncTask {
    fn run(self) -> Result<(), CliError> {
        match self {
            #[cfg(not(target_os = "linux"))]
            Self::FileHandle { abs, file } => {
                let res = file.sync_all();
                drop(file);
                res.map_err(|err| io_err(&abs, err))
            }
            #[cfg(target_os = "linux")]
            Self::FilePath { abs, temp } => File::open(&temp)
                .and_then(|file| file.sync_all())
                .map_err(|err| io_err(&abs, err)),
            Self::Dir { dir } => crate::repo::flush_dir_raw(&dir),
        }
    }
}

struct SyncPoolState {
    queue: Vec<(usize, SyncTask)>,
    in_flight: usize,
    first_err: Option<(usize, CliError)>,
    shutdown: bool,
}

struct SyncPoolShared {
    state: Mutex<SyncPoolState>,
    work_available: Condvar,
    batch_done: Condvar,
}

/// Persistent, lazily grown, bounded worker pool owned by `Ctx` and joined on
/// drop. Reused across all depth slices, write batches, and `flush_dirty_dirs`
/// on non-Linux platforms or when Linux `syncfs` returns `ENOSYS`/`EPERM`.
pub(super) struct SyncPool {
    shared: Arc<SyncPoolShared>,
    workers: Vec<JoinHandle<()>>,
}

impl SyncPool {
    pub(super) fn new() -> Self {
        Self {
            shared: Arc::new(SyncPoolShared {
                state: Mutex::new(SyncPoolState {
                    queue: Vec::new(),
                    in_flight: 0,
                    first_err: None,
                    shutdown: false,
                }),
                work_available: Condvar::new(),
                batch_done: Condvar::new(),
            }),
            workers: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn worker_count(&self) -> usize {
        self.workers.len()
    }

    fn ensure_workers(&mut self, desired: usize) {
        let target = desired.min(SYNC_WORKERS);
        while self.workers.len() < target {
            let shared = Arc::clone(&self.shared);
            match std::thread::Builder::new()
                .name(format!("ord-sync-{}", self.workers.len()))
                .spawn(move || sync_worker_loop(shared))
            {
                Ok(handle) => self.workers.push(handle),
                Err(_) => break,
            }
        }
    }

    pub(super) fn run_batch(&mut self, mut tasks: Vec<(usize, SyncTask)>) -> Result<(), CliError> {
        if tasks.is_empty() {
            return Ok(());
        }
        if tasks.len() == 1 {
            if let Some((_, task)) = tasks.pop() {
                return task.run();
            }
            return Ok(());
        }
        self.ensure_workers(tasks.len());
        if self.workers.is_empty() {
            // Fallback if OS refused all thread spawns: execute inline in
            // ascending index order to preserve deterministic error reporting.
            for (_, task) in tasks {
                task.run()?;
            }
            return Ok(());
        }
        tasks.reverse();
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.queue = tasks;
        state.first_err = None;
        self.shared.work_available.notify_all();
        while !state.queue.is_empty() || state.in_flight > 0 {
            state = self
                .shared
                .batch_done
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if let Some((_, err)) = state.first_err.take() {
            return Err(err);
        }
        Ok(())
    }
}

impl Drop for SyncPool {
    fn drop(&mut self) {
        {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.shutdown = true;
            state.queue.clear();
            self.shared.work_available.notify_all();
        }
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

fn sync_worker_loop(shared: Arc<SyncPoolShared>) {
    loop {
        let item = {
            let mut state = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            loop {
                if state.first_err.is_none() {
                    if let Some(item) = state.queue.pop() {
                        state.in_flight = state.in_flight.saturating_add(1);
                        break Some(item);
                    }
                }
                if state.shutdown {
                    break None;
                }
                state = shared
                    .work_available
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        };
        let Some((idx, task)) = item else {
            break;
        };
        let res = task.run();
        let mut state = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(err) = res {
            if state.first_err.as_ref().is_none_or(|(prev, _)| idx < *prev) {
                state.first_err = Some((idx, err));
            }
            // Stop starting remaining items in this batch and drop any held
            // file handles promptly.
            state.queue.clear();
        }
        state.in_flight = state.in_flight.saturating_sub(1);
        if state.in_flight == 0 && (state.queue.is_empty() || state.first_err.is_some()) {
            shared.batch_done.notify_one();
        }
    }
}

#[cfg(target_os = "linux")]
fn is_syncfs_unsupported(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(code)
            if code == rustix::io::Errno::NOSYS.raw_os_error()
                || code == rustix::io::Errno::PERM.raw_os_error()
    )
}

#[cfg(target_os = "linux")]
fn syncfs_dir(dir: &File) -> io::Result<()> {
    #[cfg(test)]
    syncfs_hook::before_call()?;
    rustix::fs::syncfs(dir).map_err(io::Error::from)
}

#[cfg(all(test, target_os = "linux"))]
pub(super) mod syncfs_hook {
    use std::cell::RefCell;
    use std::io;

    #[derive(Default)]
    struct State {
        calls: usize,
        fail_on_call: Option<(usize, i32)>,
    }

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State::default());
    }

    pub(in super::super) fn reset() {
        STATE.with(|s| *s.borrow_mut() = State::default());
    }

    pub(in super::super) fn fail_on_call(call_index: usize, raw_os_error: i32) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_on_call = Some((call_index, raw_os_error));
        });
    }

    pub(in super::super) fn calls() -> usize {
        STATE.with(|s| s.borrow().calls)
    }

    pub(super) fn before_call() -> io::Result<()> {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = state.calls.saturating_add(1);
            if let Some((target, errno)) = state.fail_on_call {
                if state.calls == target {
                    return Err(io::Error::from_raw_os_error(errno));
                }
            }
            Ok(())
        })
    }
}
