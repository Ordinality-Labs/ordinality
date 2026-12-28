//! Linux namespace and read-only bind-mount isolation via direct `libc` syscalls in `pre_exec`.
//!
//! All path C-strings, `uid_map`/`gid_map` payloads, and mount flags are pre-computed in the
//! parent process before `fork`/`Command::spawn`. Inside `CommandExt::pre_exec`, only
//! async-signal-safe syscalls execute (zero heap allocations, mutex locks, or formatting).

use std::ffi::{CStr, CString};
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::ptr;

use crate::m6_cache::LinuxIsolationMode;
use crate::m6_export::TestDir;

const ROOT_PATH: &CStr = c"/";
const PROC_SETGROUPS: &CStr = c"/proc/self/setgroups";
const PROC_UID_MAP: &CStr = c"/proc/self/uid_map";
const PROC_GID_MAP: &CStr = c"/proc/self/gid_map";
const SETGROUPS_DENY: &[u8] = b"deny";

/// Stack-formatted `"0 <id> 1\n"` mapping payload for `/proc/self/{uid,gid}_map`.
#[derive(Clone, Copy)]
struct IdMapPayload {
    buf: [u8; 32],
    len: usize,
}

impl IdMapPayload {
    fn format_root_map(outside_id: u32) -> Self {
        let mut buf = [0u8; 32];
        let mut pos = 0usize;
        buf[pos] = b'0';
        pos += 1;
        buf[pos] = b' ';
        pos += 1;

        let mut digits = [0u8; 10];
        let mut n = outside_id;
        let mut dlen = 0usize;
        loop {
            digits[dlen] = b'0' + (n % 10) as u8;
            dlen += 1;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        while dlen > 0 {
            dlen -= 1;
            buf[pos] = digits[dlen];
            pos += 1;
        }

        buf[pos] = b' ';
        pos += 1;
        buf[pos] = b'1';
        pos += 1;
        buf[pos] = b'\n';
        pos += 1;
        Self { buf, len: pos }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Parent-prepared isolation parameters consumed inside `CommandExt::pre_exec`.
pub(crate) struct PreparedLinuxIsolation {
    mode: LinuxIsolationMode,
    dir_cstr: CString,
    uid_map: IdMapPayload,
    gid_map: IdMapPayload,
    remount_flags: libc::c_ulong,
}

impl PreparedLinuxIsolation {
    /// Canonicalizes `directory`, queries underlying mount flags, and formats `uid_map`/`gid_map`
    /// in the parent process so `apply_in_child` performs zero allocations.
    pub(crate) fn prepare(directory: &Path, mode: LinuxIsolationMode) -> io::Result<Self> {
        let canonical = fs::canonicalize(directory)?;
        let dir_cstr = CString::new(canonical.as_os_str().as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "replay directory path contains interior NUL byte",
            )
        })?;
        let remount_flags = remount_ro_flags_for(&dir_cstr)?;
        // SAFETY: `geteuid` and `getegid` are always safe to call and never fail.
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        Ok(Self {
            mode,
            dir_cstr,
            uid_map: IdMapPayload::format_root_map(euid),
            gid_map: IdMapPayload::format_root_map(egid),
            remount_flags,
        })
    }

    /// Applies namespace isolation and read-only bind mount strictly via async-signal-safe
    /// syscalls. Must only be called in a forked child process (e.g. `CommandExt::pre_exec`).
    pub(crate) fn apply_in_child(&self) -> io::Result<()> {
        let unshare_flags = if self.mode.uses_user_namespace() {
            libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWNS
        } else {
            libc::CLONE_NEWNET | libc::CLONE_NEWNS
        };
        // SAFETY: `unshare` is async-signal-safe and called in the freshly forked child process.
        if unsafe { libc::unshare(unshare_flags) } != 0 {
            return Err(io::Error::last_os_error());
        }

        if self.mode.uses_user_namespace() {
            if let Err(err) = write_proc_file_async_signal_safe(PROC_SETGROUPS, SETGROUPS_DENY)
                && err.raw_os_error() != Some(libc::ENOENT)
            {
                return Err(err);
            }
            write_proc_file_async_signal_safe(PROC_UID_MAP, self.uid_map.as_bytes())?;
            write_proc_file_async_signal_safe(PROC_GID_MAP, self.gid_map.as_bytes())?;
        }

        // Make `/` mount propagation private so bind mounts never leak to the host namespace.
        // SAFETY: `ROOT_PATH` is a static NUL-terminated C string; `mount` is async-signal-safe.
        if unsafe {
            libc::mount(
                ptr::null(),
                ROOT_PATH.as_ptr(),
                ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                ptr::null(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }

        // Bind-mount the replay directory onto itself, then remount the bind mount read-only.
        // SAFETY: `self.dir_cstr` is a valid NUL-terminated C string pre-allocated in the parent.
        if unsafe {
            libc::mount(
                self.dir_cstr.as_ptr(),
                self.dir_cstr.as_ptr(),
                ptr::null(),
                libc::MS_BIND,
                ptr::null(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `self.dir_cstr` is valid and `self.remount_flags` includes MS_REMOUNT|MS_BIND|MS_RDONLY.
        if unsafe {
            libc::mount(
                ptr::null(),
                self.dir_cstr.as_ptr(),
                ptr::null(),
                self.remount_flags,
                ptr::null(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }

        // Re-enter the directory so `cwd` references the new read-only bind mount rather than
        // the underlying writable mount inherited from before `pre_exec`.
        // SAFETY: `self.dir_cstr` is a valid NUL-terminated C string; `chdir` is async-signal-safe.
        if unsafe { libc::chdir(self.dir_cstr.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(())
    }
}

/// Computes `MS_REMOUNT | MS_BIND | MS_RDONLY` while preserving locked mount flags from the
/// underlying filesystem so remounting succeeds inside unprivileged user namespaces.
fn remount_ro_flags_for(dir_cstr: &CStr) -> io::Result<libc::c_ulong> {
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `dir_cstr` is NUL-terminated and `st` is valid writable storage.
    if unsafe { libc::statvfs(dir_cstr.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut flags = libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY;
    if (st.f_flag & libc::ST_NOSUID) != 0 {
        flags |= libc::MS_NOSUID;
    }
    if (st.f_flag & libc::ST_NODEV) != 0 {
        flags |= libc::MS_NODEV;
    }
    if (st.f_flag & libc::ST_NOEXEC) != 0 {
        flags |= libc::MS_NOEXEC;
    }
    if (st.f_flag & libc::ST_NOATIME) != 0 {
        flags |= libc::MS_NOATIME;
    }
    if (st.f_flag & libc::ST_NODIRATIME) != 0 {
        flags |= libc::MS_NODIRATIME;
    }
    if (st.f_flag & libc::ST_RELATIME) != 0 {
        flags |= libc::MS_RELATIME;
    }
    if (st.f_flag & libc::ST_SYNCHRONOUS) != 0 {
        flags |= libc::MS_SYNCHRONOUS;
    }
    Ok(flags)
}

/// Writes `data` to `path` using only async-signal-safe `open`/`write`/`close` syscalls.
fn write_proc_file_async_signal_safe(path: &CStr, data: &[u8]) -> io::Result<()> {
    // SAFETY: `path` is a valid NUL-terminated C string; `open` is async-signal-safe.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut written = 0usize;
    while written < data.len() {
        // SAFETY: `fd` is open and `data[written..]` is a valid readable slice.
        let rc = unsafe {
            libc::write(
                fd,
                data.as_ptr().add(written).cast::<libc::c_void>(),
                data.len() - written,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            // SAFETY: closing the open descriptor before returning the write error.
            unsafe {
                libc::close(fd);
            }
            return Err(err);
        }
        if rc == 0 {
            // SAFETY: closing the open descriptor before returning EIO.
            unsafe {
                libc::close(fd);
            }
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        written += rc as usize;
    }

    // SAFETY: `fd` is open and owned by this function.
    if unsafe { libc::close(fd) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Attaches the parent-prepared Linux isolation setup to `command` via `CommandExt::pre_exec`.
pub(crate) fn configure_command_isolation(command: &mut Command, prepared: PreparedLinuxIsolation) {
    // SAFETY: `prepared.apply_in_child()` only invokes async-signal-safe syscalls
    // (`unshare`, `open`, `write`, `close`, `mount`, `chdir`) with zero heap allocations or locks.
    unsafe {
        command.pre_exec(move || prepared.apply_in_child());
    }
}

/// Spawns `verifier_command` directly under Linux `pre_exec` namespace + read-only bind-mount
/// isolation, returning `(output, command_display)`.
pub(crate) fn run_isolated_command(
    directory: &Path,
    mode: LinuxIsolationMode,
    verifier_command: &[String],
    command_args_display: &str,
) -> (std::process::Output, String) {
    let prepared = PreparedLinuxIsolation::prepare(directory, mode).unwrap_or_else(|error| {
        panic!(
            "ERR_M6_OFFLINE_ISOLATION_UNAVAILABLE: failed to prepare Linux isolation for {}: {error}",
            directory.display()
        )
    });
    let command_display = format!("{} {command_args_display}", mode.display_prefix());
    let mut command = Command::new(&verifier_command[0]);
    command
        .args(verifier_command.iter().skip(1))
        .current_dir(directory)
        .env_remove("PQVCS_KEY_DIR")
        .env_remove("PQVCS_SIGN_KEY_DIR")
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY");
    configure_command_isolation(&mut command, prepared);
    let output = command.output().unwrap_or_else(|error| {
        panic!(
            "ERR_M6_OFFLINE_ISOLATION_UNAVAILABLE: isolated verifier {} could not start: {error}",
            verifier_command[0]
        )
    });
    (output, command_display)
}

/// Returns `(euid, egid, kernel_osrelease)` used to key the cross-process probe cache.
pub(crate) fn current_linux_probe_identity() -> (u32, u32, String) {
    // SAFETY: `geteuid` and `getegid` are always safe to call.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let os_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "linux-unknown".to_owned());
    (euid, egid, os_release)
}

/// Probes whether Linux namespace + read-only bind-mount isolation is available using direct
/// `fork(2)` + syscalls with zero external helper binaries.
pub(crate) fn probe_linux_isolation_mode() -> Option<LinuxIsolationMode> {
    let probe_dir = TestDir::new("linux-isolation-probe");
    for mode in [
        LinuxIsolationMode::UserNetMount,
        LinuxIsolationMode::NetMount,
    ] {
        let Ok(prepared) = PreparedLinuxIsolation::prepare(probe_dir.path(), mode) else {
            continue;
        };
        if probe_prepared_in_forked_child(&prepared) {
            return Some(mode);
        }
    }
    None
}

fn probe_prepared_in_forked_child(prepared: &PreparedLinuxIsolation) -> bool {
    // SAFETY: In the child branch we immediately invoke only async-signal-safe syscalls and
    // terminate via `libc::_exit` without touching Rust allocator or mutex state.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return false;
    }
    if pid == 0 {
        let exit_code = if prepared.apply_in_child().is_ok() {
            0
        } else {
            1
        };
        // SAFETY: `_exit` is async-signal-safe and avoids running parent destructors/atexit.
        unsafe { libc::_exit(exit_code) };
    }

    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `pid > 0` is our child and `status` is valid writable storage.
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        if waited < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        return libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::os::unix::ffi::OsStrExt;

    use super::{
        configure_command_isolation, probe_linux_isolation_mode, IdMapPayload,
        PreparedLinuxIsolation,
    };
    use crate::m6_export::{offline_runner_setting, ord_binary, TestDir};

    #[test]
    fn id_map_payload_formats_zero_and_non_zero_ids_on_stack() {
        assert_eq!(IdMapPayload::format_root_map(0).as_bytes(), b"0 0 1\n");
        assert_eq!(
            IdMapPayload::format_root_map(1001).as_bytes(),
            b"0 1001 1\n"
        );
        assert_eq!(
            IdMapPayload::format_root_map(u32::MAX).as_bytes(),
            b"0 4294967295 1\n"
        );
    }

    #[test]
    fn linux_pre_exec_enforces_read_only_replay_dir_and_blocks_host_network() {
        let Some(mode) = probe_linux_isolation_mode() else {
            if offline_runner_setting().is_some() {
                eprintln!(
                    "skipping direct pre_exec namespace enforcement probe: direct unshare(2) is unavailable on this host and ORD_M6_OFFLINE_RUNNER/ORD_M5_OFFLINE_RUNNER is configured"
                );
                return;
            }
            panic!(
                "ERR_M6_OFFLINE_ISOLATION_UNAVAILABLE: expected Linux namespace isolation in test environment"
            );
        };

        // Leave the replay directory writable (0o755) so that only the kernel read-only bind
        // mount blocks writes with EROFS.
        let replay = TestDir::new("linux-pre-exec-enforcement");
        let prepared =
            PreparedLinuxIsolation::prepare(replay.path(), mode).expect("prepare Linux isolation");

        // Bind a host loopback TCP listener in the parent network namespace.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind host loopback listener");
        let port = listener.local_addr().expect("listener local_addr").port();

        // Pre-compute test paths and sockaddr in the parent before fork.
        let rel_probe = c"write-probe.tmp";
        let abs_probe = std::ffi::CString::new(
            std::fs::canonicalize(replay.path())
                .expect("canonicalize replay dir")
                .join("abs-write-probe.tmp")
                .as_os_str()
                .as_bytes(),
        )
        .expect("abs probe CString");
        let addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be(),
            },
            sin_zero: [0; 8],
        };

        // SAFETY: Child only performs async-signal-safe syscalls and exits via `_exit`.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            if prepared.apply_in_child().is_err() {
                unsafe { libc::_exit(10) };
            }

            // 1. Relative write in cwd must fail with EROFS.
            let fd_rel = unsafe {
                libc::open(
                    rel_probe.as_ptr(),
                    libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                    0o644,
                )
            };
            if fd_rel >= 0 {
                unsafe {
                    libc::close(fd_rel);
                    libc::_exit(20);
                }
            }
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::EROFS) {
                unsafe { libc::_exit(21) };
            }

            // 2. Absolute write into the canonicalized replay dir must also fail with EROFS.
            let fd_abs = unsafe {
                libc::open(
                    abs_probe.as_ptr(),
                    libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                    0o644,
                )
            };
            if fd_abs >= 0 {
                unsafe {
                    libc::close(fd_abs);
                    libc::_exit(22);
                }
            }
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::EROFS) {
                unsafe { libc::_exit(23) };
            }

            // 3. Connecting to the parent's host loopback TCP listener must fail in CLONE_NEWNET.
            let sock =
                unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            if sock < 0 {
                unsafe { libc::_exit(30) };
            }
            let connect_rc = unsafe {
                libc::connect(
                    sock,
                    (&addr as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            unsafe { libc::close(sock) };
            if connect_rc == 0 {
                unsafe { libc::_exit(31) };
            }

            unsafe { libc::_exit(0) };
        }

        let mut status: libc::c_int = 0;
        loop {
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            if waited < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                panic!("waitpid failed");
            }
            break;
        }
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "isolated enforcement probe failed with status={status}, exit_code={}",
            libc::WEXITSTATUS(status)
        );
        assert!(
            !replay.path().join("write-probe.tmp").exists(),
            "read-only bind mount leaked relative write"
        );
        assert!(
            !replay.path().join("abs-write-probe.tmp").exists(),
            "read-only bind mount leaked absolute write"
        );

        // 4. Verify CommandExt::pre_exec launches `ord` directly in the isolated directory.
        let prepared_cmd = PreparedLinuxIsolation::prepare(replay.path(), mode)
            .expect("prepare Command isolation");
        let mut cmd = std::process::Command::new(ord_binary());
        cmd.arg("--version").current_dir(replay.path());
        configure_command_isolation(&mut cmd, prepared_cmd);
        let output = cmd.output().expect("spawn isolated ord --version");
        assert!(
            output.status.success(),
            "isolated ord --version failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
