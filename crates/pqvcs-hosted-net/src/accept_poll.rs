//! Event-driven accept loop and cooperative cancellation with lazy OS wakeups.

use std::collections::VecDeque;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(not(unix))]
use std::time::Duration;
use std::time::Instant;

#[cfg(unix)]
use std::os::fd::OwnedFd;

use crate::{io_error, TransportError};

/// A cooperative cancellation flag.
///
/// Constructing a token allocates no OS file descriptors. On Unix, accept loops
/// lazily register a nonblocking wakeup pipe with the token so [`Self::cancel`]
/// wakes blocked `poll(2)` waiters immediately without periodic polling.
#[derive(Clone, Default, Debug)]
pub struct CancellationToken(Arc<CancellationInner>);

#[derive(Default, Debug)]
struct CancellationInner {
    cancelled: AtomicBool,
    parent: Option<Arc<CancellationInner>>,
    #[cfg(unix)]
    wakeups: Mutex<WakeupRegistry>,
}

#[cfg(unix)]
#[derive(Default, Debug)]
struct WakeupRegistry {
    next_id: u64,
    writers: Vec<(u64, Arc<OwnedFd>)>,
}

#[cfg(unix)]
pub(crate) struct WakeupRegistration {
    inner: Arc<CancellationInner>,
    id: u64,
    _parent: Option<Box<WakeupRegistration>>,
}

#[cfg(unix)]
impl Drop for WakeupRegistration {
    fn drop(&mut self) {
        let mut registry = self
            .inner
            .wakeups
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        registry
            .writers
            .retain(|(entry_id, _)| *entry_id != self.id);
    }
}

impl CancellationToken {
    /// Creates a live token.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a child token that observes cancellation of `self` without
    /// propagating child cancellation back to `self`.
    pub fn child(&self) -> Self {
        Self(Arc::new(CancellationInner {
            cancelled: AtomicBool::new(false),
            parent: Some(Arc::clone(&self.0)),
            #[cfg(unix)]
            wakeups: Mutex::new(WakeupRegistry::default()),
        }))
    }

    /// Marks the operation cancelled and wakes any registered Unix accept loops.
    pub fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::Release);
        #[cfg(unix)]
        {
            let writers = {
                let mut registry = self
                    .0
                    .wakeups
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                std::mem::take(&mut registry.writers)
            };
            for (_, fd) in writers {
                write_wakeup_byte(&fd);
            }
        }
    }

    /// Returns whether cancellation was requested on this token or an ancestor.
    pub fn is_cancelled(&self) -> bool {
        let mut current = Some(&self.0);
        while let Some(inner) = current {
            if inner.cancelled.load(Ordering::Acquire) {
                return true;
            }
            current = inner.parent.as_ref();
        }
        false
    }

    /// Registers a wakeup pipe write handle if the token is not yet cancelled.
    ///
    /// Returns `None` if cancellation was already requested, avoiding any
    /// missed-wakeup race between checking [`Self::is_cancelled`] and entering
    /// `poll(2)`.
    #[cfg(all(test, unix))]
    pub(crate) fn register_wakeup(&self, write_end: OwnedFd) -> Option<WakeupRegistration> {
        self.register_wakeup_shared(Arc::new(write_end))
    }

    /// Registers a shared wakeup pipe write handle if the token is not yet
    /// cancelled, allowing worker threads and cancellation to share one pipe.
    #[cfg(unix)]
    pub(crate) fn register_wakeup_shared(
        &self,
        write_end: Arc<OwnedFd>,
    ) -> Option<WakeupRegistration> {
        Self::register_wakeup_inner(&self.0, &write_end)
    }

    #[cfg(unix)]
    fn register_wakeup_inner(
        inner: &Arc<CancellationInner>,
        fd: &Arc<OwnedFd>,
    ) -> Option<WakeupRegistration> {
        let parent = match &inner.parent {
            Some(parent) => Some(Box::new(Self::register_wakeup_inner(parent, fd)?)),
            None => None,
        };
        let mut registry = inner
            .wakeups
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.cancelled.load(Ordering::Acquire) {
            return None;
        }
        let id = registry.next_id;
        registry.next_id = registry.next_id.wrapping_add(1);
        registry.writers.push((id, Arc::clone(fd)));
        Some(WakeupRegistration {
            inner: Arc::clone(inner),
            id,
            _parent: parent,
        })
    }

    #[cfg(all(test, unix))]
    pub(crate) fn registered_wakeup_count(&self) -> usize {
        self.0
            .wakeups
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .writers
            .len()
    }
}

#[cfg(unix)]
fn write_wakeup_byte(fd: &OwnedFd) {
    use rustix::io::{write, Errno};

    loop {
        match write(fd, &[1u8]) {
            Ok(_) => break,
            Err(Errno::INTR) => continue,
            Err(err) if err == Errno::AGAIN || err == Errno::WOULDBLOCK || err == Errno::PIPE => {
                break;
            }
            Err(_) => break,
        }
    }
}

#[cfg(unix)]
pub(crate) fn create_wakeup_pipe() -> Result<(OwnedFd, OwnedFd), TransportError> {
    #[cfg(not(any(
        target_vendor = "apple",
        target_os = "aix",
        target_os = "espidf",
        target_os = "haiku",
        target_os = "nto",
        target_os = "vita",
    )))]
    {
        use rustix::pipe::{pipe_with, PipeFlags};

        pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK)
            .map_err(|err| io_error(std::io::Error::from(err)))
    }
    #[cfg(any(
        target_vendor = "apple",
        target_os = "aix",
        target_os = "espidf",
        target_os = "haiku",
        target_os = "nto",
        target_os = "vita",
    ))]
    {
        use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
        use rustix::io::{fcntl_setfd, FdFlags};

        let (read_end, write_end) =
            rustix::pipe::pipe().map_err(|err| io_error(std::io::Error::from(err)))?;
        for fd in [&read_end, &write_end] {
            fcntl_setfd(fd, FdFlags::CLOEXEC).map_err(|err| io_error(std::io::Error::from(err)))?;
            let flags = fcntl_getfl(fd).map_err(|err| io_error(std::io::Error::from(err)))?;
            fcntl_setfl(fd, flags | OFlags::NONBLOCK)
                .map_err(|err| io_error(std::io::Error::from(err)))?;
        }
        Ok((read_end, write_end))
    }
}

#[cfg(unix)]
fn drain_wakeup_pipe(wakeup_read: &OwnedFd) {
    use rustix::io::{read, Errno};

    let mut buf = [0u8; 64];
    loop {
        match read(wakeup_read, &mut buf) {
            Ok(0) => break,
            Ok(_) => continue,
            Err(Errno::INTR) => continue,
            Err(err) if err == Errno::AGAIN || err == Errno::WOULDBLOCK => break,
            Err(_) => break,
        }
    }
}

#[cfg(all(test, unix))]
fn wait_for_accept_or_wakeup(
    listener: &TcpListener,
    wakeup_read: &OwnedFd,
) -> Result<(), TransportError> {
    use rustix::event::{poll, PollFd, PollFlags};
    use rustix::io::Errno;

    let mut fds = [
        PollFd::new(listener, PollFlags::IN),
        PollFd::new(wakeup_read, PollFlags::IN),
    ];
    loop {
        match poll(&mut fds, None) {
            Ok(_) => break,
            Err(Errno::INTR) => continue,
            Err(err) => return Err(io_error(std::io::Error::from(err))),
        }
    }
    if fds[1].revents().intersects(PollFlags::IN) {
        drain_wakeup_pipe(wakeup_read);
    }
    Ok(())
}

/// A keep-alive session parked in the idle reactor between requests.
pub trait ParkedSession: Send + 'static {
    /// Returns the underlying TCP stream monitored for readability or EOF.
    fn tcp_stream(&self) -> &TcpStream;
    /// Closes the parked session cleanly, releasing OS resources and recording
    /// any clean-close observations.
    fn close_clean(self);
}
/// Work dispatched from the accept/reactor loop to the bounded worker pool.
#[allow(missing_docs)]
pub enum WorkItem<S> {
    /// A newly accepted TCP connection.
    New(TcpStream),
    /// A parked keep-alive session whose socket became readable before expiry.
    Parked { session: S, deadline: Instant },
}
/// Outcome returned by a worker after handling one [`WorkItem`].
#[allow(missing_docs)]
pub enum WorkerOutcome<S> {
    /// Session finished or closed; nothing to park.
    Done,
    /// Session is idle between requests and should be parked until `deadline`.
    Park { session: S, deadline: Instant },
}

struct ParkedEntry<S> {
    session: S,
    deadline: Instant,
}

fn close_work_item<S: ParkedSession>(item: WorkItem<S>) {
    match item {
        WorkItem::New(stream) => {
            let _ = stream.shutdown(std::net::Shutdown::Both);
            drop(stream);
        }
        WorkItem::Parked { session, .. } => {
            session.close_clean();
        }
    }
}

fn dispatch_work<S: ParkedSession>(
    tx: &std::sync::mpsc::SyncSender<WorkItem<S>>,
    item: WorkItem<S>,
) -> bool {
    match tx.try_send(item) {
        Ok(()) => true,
        Err(std::sync::mpsc::TrySendError::Full(item)) => {
            close_work_item(item);
            true
        }
        Err(std::sync::mpsc::TrySendError::Disconnected(item)) => {
            close_work_item(item);
            false
        }
    }
}

fn expire_overdue<S: ParkedSession>(idle: &mut VecDeque<ParkedEntry<S>>, now: Instant) {
    let count = idle.len();
    for _ in 0..count {
        let Some(entry) = idle.pop_front() else {
            break;
        };
        if entry.deadline <= now {
            entry.session.close_clean();
        } else {
            idle.push_back(entry);
        }
    }
}

fn insert_parked<S: ParkedSession>(
    idle: &mut VecDeque<ParkedEntry<S>>,
    entry: ParkedEntry<S>,
    max_idle_connections: usize,
    now: Instant,
) {
    if max_idle_connections == 0 || entry.deadline <= now {
        entry.session.close_clean();
        return;
    }
    if idle.len() >= max_idle_connections {
        expire_overdue(idle, now);
    }
    while idle.len() >= max_idle_connections {
        if let Some(oldest) = idle.pop_front() {
            oldest.session.close_clean();
        } else {
            break;
        }
    }
    #[cfg(not(unix))]
    if entry.session.tcp_stream().set_nonblocking(true).is_err() {
        entry.session.close_clean();
        return;
    }
    idle.push_back(entry);
}

#[cfg(unix)]
fn poll_reactor_once<S: ParkedSession>(
    listener: &TcpListener,
    wakeup_read: &OwnedFd,
    idle: &VecDeque<ParkedEntry<S>>,
    earliest_deadline: Option<Instant>,
    revents_buf: &mut Vec<rustix::event::PollFlags>,
) -> Result<(), TransportError> {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    use rustix::io::Errno;

    let mut fds = Vec::with_capacity(2 + idle.len());
    fds.push(PollFd::new(listener, PollFlags::IN));
    fds.push(PollFd::new(wakeup_read, PollFlags::IN));
    for entry in idle {
        fds.push(PollFd::new(entry.session.tcp_stream(), PollFlags::IN));
    }

    loop {
        let timeout = earliest_deadline.map(|deadline| {
            let remaining = deadline.saturating_duration_since(Instant::now());
            Timespec::try_from(remaining).unwrap_or(Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            })
        });
        match poll(&mut fds, timeout.as_ref()) {
            Ok(_) => break,
            Err(Errno::INTR) => continue,
            Err(err) => return Err(io_error(std::io::Error::from(err))),
        }
    }

    revents_buf.clear();
    revents_buf.extend(fds[2..].iter().map(PollFd::revents));
    Ok(())
}

/// Runs a nonblocking accept loop coupled with a bounded OS-multiplexed idle
/// keep-alive reactor and a fixed worker pool.
///
/// Newly accepted connections and readable parked sessions are dispatched onto
/// the bounded worker queue without blocking the accept/reactor thread. Idle
/// sessions are parked in the reactor until they become readable, close, expire
/// (`idle_timeout` / `max_lifetime`), are evicted by `max_idle_connections`, or
/// are cancelled.
pub fn serve_accept_loop_with_reactor<S, F>(
    listener: &TcpListener,
    cancel: &CancellationToken,
    worker_count: usize,
    queue_capacity: usize,
    max_idle_connections: usize,
    handle_work: F,
) -> Result<(), TransportError>
where
    S: ParkedSession,
    F: Fn(WorkItem<S>, &CancellationToken) -> WorkerOutcome<S> + Send + Sync + 'static,
{
    let worker_count = worker_count.max(1);
    let queue_capacity = queue_capacity.max(1);
    listener.set_nonblocking(true).map_err(io_error)?;
    if cancel.is_cancelled() {
        return Ok(());
    }

    #[cfg(unix)]
    let (wakeup_read, wakeup_write, wakeup_guard) = {
        let (read_end, write_end) = create_wakeup_pipe()?;
        let write_end = Arc::new(write_end);
        let Some(guard) = cancel.register_wakeup_shared(Arc::clone(&write_end)) else {
            return Ok(());
        };
        (read_end, write_end, guard)
    };

    let (tx, rx) = std::sync::mpsc::sync_channel::<WorkItem<S>>(queue_capacity);
    let park_capacity = max_idle_connections
        .max(worker_count.saturating_mul(2))
        .max(16);
    let (park_tx, park_rx) = std::sync::mpsc::sync_channel::<ParkedEntry<S>>(park_capacity);
    let rx = Arc::new(Mutex::new(rx));
    let handler = Arc::new(handle_work);
    let mut workers = Vec::with_capacity(worker_count);
    for index in 0..worker_count {
        let rx = Arc::clone(&rx);
        let handler = Arc::clone(&handler);
        let worker_cancel = cancel.clone();
        let worker_park_tx = park_tx.clone();
        #[cfg(unix)]
        let worker_wakeup = Arc::clone(&wakeup_write);
        match std::thread::Builder::new()
            .name(format!("pqvcs-net-worker-{index}"))
            .spawn(move || loop {
                let item = {
                    let Ok(guard) = rx.lock() else {
                        break;
                    };
                    match guard.recv() {
                        Ok(item) => item,
                        Err(_) => break,
                    }
                };
                if worker_cancel.is_cancelled() {
                    close_work_item(item);
                    break;
                }
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handler(item, &worker_cancel)
                }));
                if let Ok(WorkerOutcome::Park { session, deadline }) = outcome {
                    if worker_cancel.is_cancelled() {
                        session.close_clean();
                        continue;
                    }
                    match worker_park_tx.try_send(ParkedEntry { session, deadline }) {
                        Ok(()) => {
                            #[cfg(unix)]
                            write_wakeup_byte(&worker_wakeup);
                        }
                        Err(
                            std::sync::mpsc::TrySendError::Full(entry)
                            | std::sync::mpsc::TrySendError::Disconnected(entry),
                        ) => {
                            entry.session.close_clean();
                        }
                    }
                }
            }) {
            Ok(handle) => workers.push(handle),
            Err(error) => {
                drop(tx);
                drop(park_tx);
                for handle in workers {
                    let _ = handle.join();
                }
                while let Ok(entry) = park_rx.try_recv() {
                    entry.session.close_clean();
                }
                return Err(io_error(error));
            }
        }
    }
    drop(park_tx);

    let mut idle: VecDeque<ParkedEntry<S>> = VecDeque::with_capacity(max_idle_connections.min(64));
    #[cfg(unix)]
    let mut revents_buf: Vec<rustix::event::PollFlags> =
        Vec::with_capacity(max_idle_connections.min(64));
    let mut accept_result = Ok(());
    let mut workers_alive = true;

    while !cancel.is_cancelled() && workers_alive {
        // Drain wakeup pipe BEFORE draining park_rx and checking cancel so no
        // concurrent park or cancellation wakeup can be missed.
        #[cfg(unix)]
        drain_wakeup_pipe(&wakeup_read);

        let now = Instant::now();
        while let Ok(entry) = park_rx.try_recv() {
            insert_parked(&mut idle, entry, max_idle_connections, now);
        }

        // Accept all pending incoming connections without blocking.
        while !cancel.is_cancelled() {
            match listener.accept() {
                Ok((stream, _)) => {
                    if !dispatch_work(&tx, WorkItem::New(stream)) {
                        workers_alive = false;
                        break;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    accept_result = Err(io_error(error));
                    workers_alive = false;
                    break;
                }
            }
        }
        if !workers_alive || cancel.is_cancelled() {
            break;
        }

        let now = Instant::now();
        expire_overdue(&mut idle, now);
        let earliest_deadline = idle.iter().map(|entry| entry.deadline).min();

        #[cfg(unix)]
        {
            if let Err(error) = poll_reactor_once(
                listener,
                &wakeup_read,
                &idle,
                earliest_deadline,
                &mut revents_buf,
            ) {
                accept_result = Err(error);
                break;
            }
            if cancel.is_cancelled() {
                break;
            }
            let now = Instant::now();
            for revents in revents_buf.drain(..) {
                let Some(entry) = idle.pop_front() else {
                    break;
                };
                if revents.intersects(rustix::event::PollFlags::IN) {
                    if entry.deadline <= now {
                        entry.session.close_clean();
                    } else if !dispatch_work(
                        &tx,
                        WorkItem::Parked {
                            session: entry.session,
                            deadline: entry.deadline,
                        },
                    ) {
                        workers_alive = false;
                        break;
                    }
                } else if revents.intersects(
                    rustix::event::PollFlags::HUP
                        | rustix::event::PollFlags::ERR
                        | rustix::event::PollFlags::NVAL,
                ) || entry.deadline <= now
                {
                    entry.session.close_clean();
                } else {
                    idle.push_back(entry);
                }
            }
        }

        #[cfg(not(unix))]
        {
            let mut dispatched_any = false;
            let count = idle.len();
            let now = Instant::now();
            let mut peek_byte = [0u8; 1];
            for _ in 0..count {
                let Some(entry) = idle.pop_front() else {
                    break;
                };
                if entry.deadline <= now {
                    entry.session.close_clean();
                    continue;
                }
                match entry.session.tcp_stream().peek(&mut peek_byte) {
                    Ok(0) => {
                        entry.session.close_clean();
                    }
                    Ok(_) => {
                        if entry.session.tcp_stream().set_nonblocking(false).is_err() {
                            entry.session.close_clean();
                        } else if !dispatch_work(
                            &tx,
                            WorkItem::Parked {
                                session: entry.session,
                                deadline: entry.deadline,
                            },
                        ) {
                            workers_alive = false;
                            break;
                        } else {
                            dispatched_any = true;
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        idle.push_back(entry);
                    }
                    Err(_) => {
                        entry.session.close_clean();
                    }
                }
            }
            if !workers_alive || cancel.is_cancelled() {
                break;
            }
            if !dispatched_any {
                let sleep_for = earliest_deadline
                    .map(|dl| {
                        dl.saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(2))
                    })
                    .unwrap_or(Duration::from_millis(2));
                if !sleep_for.is_zero() {
                    std::thread::sleep(sleep_for);
                }
            }
        }
    }

    for entry in idle.drain(..) {
        entry.session.close_clean();
    }

    #[cfg(unix)]
    {
        drop(wakeup_guard);
        drop(wakeup_write);
        drop(wakeup_read);
    }

    drop(tx);
    for handle in workers {
        let _ = handle.join();
    }
    while let Ok(entry) = park_rx.try_recv() {
        entry.session.close_clean();
    }
    accept_result
}

/// Runs a nonblocking accept loop dispatching connections to a bounded
/// standard-library worker pool. Excess connections when the bounded queue is
/// full are closed immediately for explicit overload backpressure.
#[cfg(test)]
pub(crate) fn serve_accept_loop<F>(
    listener: &TcpListener,
    cancel: &CancellationToken,
    worker_count: usize,
    queue_capacity: usize,
    handle_stream: F,
) -> Result<(), TransportError>
where
    F: Fn(TcpStream, &CancellationToken) + Send + Sync + 'static,
{
    let worker_count = worker_count.max(1);
    let queue_capacity = queue_capacity.max(1);
    listener.set_nonblocking(true).map_err(io_error)?;
    if cancel.is_cancelled() {
        return Ok(());
    }

    #[cfg(unix)]
    let (wakeup_read, wakeup_guard) = {
        let (read_end, write_end) = create_wakeup_pipe()?;
        let Some(guard) = cancel.register_wakeup(write_end) else {
            return Ok(());
        };
        (read_end, guard)
    };

    let (tx, rx) = std::sync::mpsc::sync_channel::<TcpStream>(queue_capacity);
    let rx = Arc::new(Mutex::new(rx));
    let handler = Arc::new(handle_stream);
    let mut workers = Vec::with_capacity(worker_count);
    for index in 0..worker_count {
        let rx = Arc::clone(&rx);
        let handler = Arc::clone(&handler);
        let worker_cancel = cancel.clone();
        match std::thread::Builder::new()
            .name(format!("pqvcs-net-worker-{index}"))
            .spawn(move || loop {
                let stream = {
                    let Ok(guard) = rx.lock() else {
                        break;
                    };
                    match guard.recv() {
                        Ok(stream) => stream,
                        Err(_) => break,
                    }
                };
                if worker_cancel.is_cancelled() {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    drop(stream);
                    break;
                }
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handler(stream, &worker_cancel);
                }));
            }) {
            Ok(handle) => workers.push(handle),
            Err(error) => {
                drop(tx);
                for handle in workers {
                    let _ = handle.join();
                }
                return Err(io_error(error));
            }
        }
    }

    let mut accept_result = Ok(());
    while !cancel.is_cancelled() {
        match listener.accept() {
            Ok((stream, _)) => match tx.try_send(stream) {
                Ok(()) => {}
                Err(std::sync::mpsc::TrySendError::Full(stream)) => {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    drop(stream);
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(stream)) => {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    drop(stream);
                    break;
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                #[cfg(unix)]
                {
                    if cancel.is_cancelled() {
                        break;
                    }
                    if let Err(error) = wait_for_accept_or_wakeup(listener, &wakeup_read) {
                        accept_result = Err(error);
                        break;
                    }
                }
                #[cfg(not(unix))]
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            Err(error) => {
                accept_result = Err(io_error(error));
                break;
            }
        }
    }

    #[cfg(unix)]
    {
        drop(wakeup_guard);
        drop(wakeup_read);
    }

    drop(tx);
    for handle in workers {
        let _ = handle.join();
    }
    accept_result
}
