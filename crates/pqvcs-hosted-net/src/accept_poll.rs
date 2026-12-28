//! Event-driven accept loop and cooperative cancellation with lazy OS wakeups.

use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(not(unix))]
use std::time::Duration;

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
    #[cfg(unix)]
    pub(crate) fn register_wakeup(&self, write_end: OwnedFd) -> Option<WakeupRegistration> {
        let fd = Arc::new(write_end);
        Self::register_wakeup_inner(&self.0, &fd)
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

#[cfg(unix)]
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

/// Runs a nonblocking accept loop dispatching connections to a bounded
/// standard-library worker pool. Excess connections when the bounded queue is
/// full are closed immediately for explicit overload backpressure.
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
