//! Linux network-namespace loopback setup and TCP-to-Unix allowlist proxy bridge.
//!
//! This small FFI-isolated module is allowed to use `unsafe` for `ioctl`
//! (`SIOCGIFFLAGS`/`SIOCSIFFLAGS`), `socketpair`, `bind`, `listen`, and
//! `sendmsg`/`recvmsg` (`SCM_RIGHTS`) syscalls. All `pre_exec` helpers perform
//! zero heap allocations and use only async-signal-safe syscalls.

#![allow(unsafe_code)]

use std::fs;
use std::io;
use std::mem;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use pqvcs_cli_core::prefs::SandboxMode;

use super::proxy::AllowlistProxy;
use super::{sandbox_unavailable, SandboxConfig};
use crate::error::CliError;

/// Internal environment variable used by `linux-bwrap` in allowlist mode to
/// invoke the in-namespace TCP-to-Unix proxy bridge trampoline.
pub(super) const BWRAP_PROXY_BRIDGE_SOCK_ENV: &str = "ORD_INTERNAL_PROXY_BRIDGE_SOCK";

/// Safe upper bound for Linux `sockaddr_un.sun_path` (108 bytes including NUL).
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;

/// Short filename for the allowlist proxy Unix domain socket.
const PROXY_SOCKET_FILENAME: &str = "p.sock";

/// Chooses a Unix domain socket path that stays safely below Linux's 108-byte
/// `sun_path` limit.
///
/// Prefers `<temp_dir>/p.sock`. When `temp_dir` is too long, creates a short
/// `0o700` directory under `/tmp` and returns it as the second tuple element
/// so the caller can bind-mount it into the child namespace and clean it up
/// when the sandbox guard drops.
pub(super) fn prepare_unix_socket_path(
    temp_dir: &Path,
    run: &[u8; 16],
    mode: SandboxMode,
) -> Result<(PathBuf, Option<PathBuf>), CliError> {
    let preferred = temp_dir.join(PROXY_SOCKET_FILENAME);
    if preferred.as_os_str().as_bytes().len() <= MAX_UNIX_SOCKET_PATH_BYTES {
        return Ok((preferred, None));
    }

    let run_hex = hex::encode(run);
    let prefix = run_hex.get(..8).unwrap_or(run_hex.as_str());
    let fallback_dir = PathBuf::from(format!("/tmp/ord-p-{prefix}-{}", std::process::id()));
    fs::create_dir_all(&fallback_dir).map_err(|e| {
        sandbox_unavailable(
            mode,
            format!(
                "failed to create short runtime directory {} for allowlist proxy socket: {e}",
                fallback_dir.display()
            ),
            "ensure /tmp is writable or pass '--sandbox off' to run unconfined",
        )
    })?;
    let _ = fs::set_permissions(&fallback_dir, fs::Permissions::from_mode(0o700));
    let canonical_dir = fs::canonicalize(&fallback_dir).unwrap_or(fallback_dir);
    let socket_path = canonical_dir.join(PROXY_SOCKET_FILENAME);
    if socket_path.as_os_str().as_bytes().len() > MAX_UNIX_SOCKET_PATH_BYTES {
        let _ = fs::remove_dir_all(&canonical_dir);
        return Err(sandbox_unavailable(
            mode,
            format!(
                "allowlist proxy Unix socket path exceeds Linux sun_path limit: {}",
                socket_path.display()
            ),
            "set TMPDIR to a shorter directory path or pass '--sandbox off' to run unconfined",
        ));
    }
    Ok((socket_path, Some(canonical_dir)))
}

/// Picks an unprivileged ephemeral loopback port (`49152..=65535`) for binding
/// inside a freshly created isolated `CLONE_NEWNET` network namespace.
pub(super) fn pick_isolated_proxy_port() -> u16 {
    let mut buf = [0u8; 2];
    if getrandom::fill(&mut buf).is_ok() {
        let raw = u16::from_le_bytes(buf);
        // 49152..=65535 is 16384 ports (0xC000..=0xFFFF).
        0xC000u16 | (raw & 0x3FFFu16)
    } else {
        53128
    }
}

/// Brings up the `lo` interface inside the current (isolated) network namespace
/// via `ioctl(SIOCGIFFLAGS/SIOCSIFFLAGS)`.
///
/// Async-signal-safe and allocation-free so it may be called inside `pre_exec`.
pub(super) fn bring_up_loopback() -> io::Result<()> {
    // SAFETY: `socket`, `ioctl`, and `close` are async-signal-safe Linux
    // syscalls operating on stack-allocated structs.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut ifr: libc::ifreq = mem::zeroed();
        let name = b"lo\0";
        ptr::copy_nonoverlapping(
            name.as_ptr().cast::<libc::c_char>(),
            ifr.ifr_name.as_mut_ptr(),
            name.len(),
        );
        if libc::ioctl(fd, libc::SIOCGIFFLAGS, &mut ifr) != 0 {
            let err = io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        let rc = libc::ioctl(fd, libc::SIOCSIFFLAGS, &ifr);
        let err = io::Error::last_os_error();
        libc::close(fd);
        if rc != 0 {
            return Err(err);
        }
        Ok(())
    }
}

/// Creates a `CLOEXEC` Unix stream socketpair `(parent_end, child_end)` used to
/// pass the child network namespace's listening TCP socket fd to the parent.
pub(super) fn create_bridge_socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1 as libc::c_int; 2];
    // SAFETY: `socketpair` writes two valid file descriptors into `fds` on success.
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let Some(&parent_raw) = fds.first() else {
        return Err(io::Error::other("missing parent socketpair fd"));
    };
    let Some(&child_raw) = fds.get(1) else {
        unsafe { libc::close(parent_raw) };
        return Err(io::Error::other("missing child socketpair fd"));
    };
    // SAFETY: Both descriptors are freshly created and uniquely owned here.
    unsafe {
        Ok((
            OwnedFd::from_raw_fd(parent_raw),
            OwnedFd::from_raw_fd(child_raw),
        ))
    }
}

/// Runs inside `pre_exec` (after `unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET)`
/// and uid/gid mapping): brings up `lo`, binds `127.0.0.1:<port>` inside the
/// child's network namespace, starts listening, and sends the listening fd to
/// the parent over `child_sock_fd` via `SCM_RIGHTS`.
///
/// Async-signal-safe and performs zero heap allocations.
pub(super) fn setup_child_netns_listener(port: u16, child_sock_fd: RawFd) -> io::Result<()> {
    bring_up_loopback()?;

    // SAFETY: Pure Linux socket/bind/listen/sendmsg/close syscalls on
    // stack-allocated buffers with no heap allocations.
    unsafe {
        let lsock = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if lsock < 0 {
            return Err(io::Error::last_os_error());
        }
        let one: libc::c_int = 1;
        let _ = libc::setsockopt(
            lsock,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&raw const one).cast::<libc::c_void>(),
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        );

        let mut addr: libc::sockaddr_in = mem::zeroed();
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = port.to_be();
        addr.sin_addr = libc::in_addr {
            s_addr: libc::INADDR_LOOPBACK.to_be(),
        };

        if libc::bind(
            lsock,
            (&raw const addr).cast::<libc::sockaddr>(),
            mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) != 0
        {
            let err = io::Error::last_os_error();
            libc::close(lsock);
            return Err(err);
        }

        if libc::listen(lsock, 128) != 0 {
            let err = io::Error::last_os_error();
            libc::close(lsock);
            return Err(err);
        }

        let send_res = send_fd(child_sock_fd, lsock);
        libc::close(lsock);
        send_res
    }
}

#[repr(C)]
union CmsgFdBuf {
    buf: [u8; 64],
    _align: libc::cmsghdr,
}

unsafe fn send_fd(sock: RawFd, fd_to_send: RawFd) -> io::Result<()> {
    let mut byte = [0x50u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: byte.len(),
    };
    let mut cmsg_buf = CmsgFdBuf { buf: [0u8; 64] };
    let space = unsafe { libc::CMSG_SPACE(mem::size_of::<RawFd>() as libc::c_uint) } as usize;
    if space > mem::size_of::<CmsgFdBuf>() {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }

    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = (&raw mut cmsg_buf).cast::<libc::c_void>();
    msg.msg_controllen = space as _;

    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    if cmsg.is_null() {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    unsafe {
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<RawFd>() as libc::c_uint) as _;
        ptr::copy_nonoverlapping(
            (&raw const fd_to_send).cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            mem::size_of::<RawFd>(),
        );
    }

    let n = unsafe { libc::sendmsg(sock, &raw const msg, libc::MSG_NOSIGNAL) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Receives the child network namespace's listening [`TcpListener`] fd sent via
/// [`setup_child_netns_listener`].
pub(super) fn recv_child_netns_listener(parent_sock: OwnedFd) -> io::Result<TcpListener> {
    // Bound wait so a broken child can never wedge the parent.
    let tv = libc::timeval {
        tv_sec: 5,
        tv_usec: 0,
    };
    // SAFETY: `setsockopt` with `SO_RCVTIMEO` on our owned socket fd.
    unsafe {
        let _ = libc::setsockopt(
            parent_sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast::<libc::c_void>(),
            mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: byte.len(),
    };
    let mut cmsg_buf = CmsgFdBuf { buf: [0u8; 64] };
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = (&raw mut cmsg_buf).cast::<libc::c_void>();
    msg.msg_controllen = mem::size_of::<CmsgFdBuf>() as _;

    // SAFETY: `recvmsg` populates `iov` and `cmsg_buf` using valid buffers.
    let n = unsafe {
        libc::recvmsg(
            parent_sock.as_raw_fd(),
            &raw mut msg,
            libc::MSG_CMSG_CLOEXEC,
        )
    };
    if n <= 0 {
        return Err(if n < 0 {
            io::Error::last_os_error()
        } else {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "child closed bridge socket before transferring netns listener",
            )
        });
    }

    // SAFETY: Walk control headers returned by `recvmsg` and extract the first `SCM_RIGHTS` fd.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET
                && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                && ((*cmsg).cmsg_len as usize)
                    >= (libc::CMSG_LEN(mem::size_of::<RawFd>() as libc::c_uint) as usize)
            {
                let mut received_fd: RawFd = -1;
                ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg),
                    (&raw mut received_fd).cast::<u8>(),
                    mem::size_of::<RawFd>(),
                );
                if received_fd >= 0 {
                    return Ok(TcpListener::from_raw_fd(received_fd));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
        }
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "bridge message did not contain a netns listener file descriptor",
    ))
}

/// Lightweight local TCP-to-Unix-socket forwarder bridging a child's isolated
/// `127.0.0.1` loopback listener to the host-side `AllowlistProxy` Unix socket.
pub(crate) struct TcpToUnixBridge {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TcpToUnixBridge {
    /// Starts forwarding accepted connections on `listener` to `socket_path`.
    pub(super) fn start(listener: TcpListener, socket_path: PathBuf) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((tcp_stream, _)) => {
                        let path = socket_path.clone();
                        let _ = thread::spawn(move || {
                            let _ = forward_tcp_to_unix(tcp_stream, &path);
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for TcpToUnixBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn forward_tcp_to_unix(mut tcp: TcpStream, socket_path: &Path) -> io::Result<()> {
    tcp.set_nonblocking(false)?;
    let mut unix = UnixStream::connect(socket_path)?;
    let mut tcp_read = tcp.try_clone()?;
    let mut unix_write = unix.try_clone()?;
    let pump = thread::spawn(move || {
        let _ = io::copy(&mut tcp_read, &mut unix_write);
        let _ = unix_write.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut unix, &mut tcp);
    let _ = tcp.shutdown(Shutdown::Write);
    let _ = pump.join();
    Ok(())
}

/// Prepared host-side Unix proxy and netns bridge handles for a Linux userns
/// allowlist run.
pub(super) struct UsernsAllowlistSetup {
    pub(super) proxy: AllowlistProxy,
    pub(super) proxy_addr: String,
    pub(super) extra_rw: Option<PathBuf>,
    pub(super) plan_net_bridge: Option<(u16, OwnedFd)>,
    parent_sock: OwnedFd,
    socket_path: PathBuf,
}

impl UsernsAllowlistSetup {
    /// Initializes the Unix-socket [`AllowlistProxy`] and bridge socketpair
    /// before `fork()`, failing closed with [`CliError::SandboxUnavailable`].
    pub(super) fn prepare(config: &SandboxConfig, run: &[u8; 16]) -> Result<Self, CliError> {
        let (socket_path, fallback_dir) =
            prepare_unix_socket_path(&config.temp_dir, run, config.mode)?;
        let proxy =
            AllowlistProxy::start_unix(config.network_allowlist.clone(), socket_path.clone())
                .map_err(|e| {
                    if let Some(ref dir) = fallback_dir {
                        let _ = fs::remove_dir_all(dir);
                    }
                    sandbox_unavailable(
                        config.mode,
                        format!("failed to initialize allowlist Unix proxy bridge: {e}"),
                        "ensure the sandbox temp directory is writable or pass '--sandbox off' to run unconfined",
                    )
                })?;
        let (parent_sock, child_sock) = match create_bridge_socketpair() {
            Ok(pair) => pair,
            Err(e) => {
                drop(proxy);
                if let Some(ref dir) = fallback_dir {
                    let _ = fs::remove_dir_all(dir);
                }
                return Err(sandbox_unavailable(
                    config.mode,
                    format!("failed to create allowlist proxy bridge socketpair: {e}"),
                    "pass '--sandbox off' to explicitly run unconfined",
                ));
            }
        };
        let port = pick_isolated_proxy_port();
        Ok(Self {
            proxy,
            proxy_addr: format!("127.0.0.1:{port}"),
            extra_rw: fallback_dir,
            plan_net_bridge: Some((port, child_sock)),
            parent_sock,
            socket_path,
        })
    }

    /// Receives the child's netns listener fd and starts [`TcpToUnixBridge`],
    /// killing `child` and failing closed if bridge initialization fails.
    pub(super) fn finish(
        self,
        child: &mut Child,
        mode: SandboxMode,
    ) -> Result<(AllowlistProxy, TcpToUnixBridge), CliError> {
        match recv_child_netns_listener(self.parent_sock)
            .and_then(|listener| TcpToUnixBridge::start(listener, self.socket_path))
        {
            Ok(bridge) => Ok((self.proxy, bridge)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(sandbox_unavailable(
                    mode,
                    format!("failed to initialize allowlist network-namespace proxy bridge: {e}"),
                    "enable unprivileged user/network namespaces or pass '--sandbox off' to run unconfined",
                ))
            }
        }
    }
}

/// Internal trampoline invoked inside `bwrap --unshare-net` when
/// `ORD_INTERNAL_PROXY_BRIDGE_SOCK` is set.
///
/// Brings up `lo` (best-effort), binds `127.0.0.1:0` inside `bwrap`'s isolated
/// network namespace, forwards traffic to the host-side `AllowlistProxy` Unix
/// socket, sets `HTTP_PROXY`/`HTTPS_PROXY`, and runs the target command.
pub(crate) fn try_run_bwrap_proxy_bridge() -> Option<ExitCode> {
    let sock_os = std::env::var_os(BWRAP_PROXY_BRIDGE_SOCK_ENV)?;
    let socket_path = PathBuf::from(sock_os);

    let mut args = std::env::args_os().skip(1);
    let Some(program) = args.next() else {
        return Some(ExitCode::from(126));
    };
    let operands: Vec<_> = args.collect();

    // `bwrap --unshare-net` usually brings up `lo`; attempt best-effort anyway.
    let _ = bring_up_loopback();

    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return Some(ExitCode::from(126));
    };
    let Ok(local_addr) = listener.local_addr() else {
        return Some(ExitCode::from(126));
    };
    let Ok(_bridge) = TcpToUnixBridge::start(listener, socket_path) else {
        return Some(ExitCode::from(126));
    };

    let proxy_url = format!("http://{local_addr}");
    let mut cmd = Command::new(&program);
    cmd.args(&operands)
        .env_remove(BWRAP_PROXY_BRIDGE_SOCK_ENV)
        .env("HTTP_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("https_proxy", &proxy_url);

    match cmd.status() {
        Ok(status) => {
            if let Some(code) = status.code() {
                Some(ExitCode::from(u8::try_from(code).unwrap_or(1)))
            } else if let Some(sig) = status.signal() {
                let code = 128i32.saturating_add(sig);
                Some(ExitCode::from(u8::try_from(code).unwrap_or(1)))
            } else {
                Some(ExitCode::FAILURE)
            }
        }
        Err(_) => Some(ExitCode::from(127)),
    }
}
