//! Minimal Unix PTY runner for interactive terminal integration tests.
//!
//! Spawns `ord` directly on a POSIX pseudoterminal slave descriptor instead of
//! wrapping it in `script -q -e -c` (whose util-linux implementation sleeps
//! 250ms on exit).

use std::ffi::{CStr, OsStr};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::process::{Command, ExitStatus, Stdio};
#[cfg(not(target_os = "linux"))]
use std::sync::Mutex;

use pqvcs_cli_test_support::{binary, OrdHarness};

/// Output and exit status captured from a child process attached to a PTY.
pub(crate) struct PtyOutput {
    pub(crate) status: ExitStatus,
    pub(crate) text: String,
}

#[allow(unsafe_code)]
fn open_pty_pair() -> io::Result<(File, File)> {
    // SAFETY: `posix_openpt`, `grantpt`, `unlockpt`, `ptsname_r`/`ptsname`,
    // `open`, and `close` are standard POSIX PTY interfaces; every raw fd is
    // either closed on error or immediately wrapped in `File::from_raw_fd`.
    unsafe {
        let master_fd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        if master_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let master = File::from_raw_fd(master_fd);

        if libc::grantpt(master_fd) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::unlockpt(master_fd) != 0 {
            return Err(io::Error::last_os_error());
        }

        let slave_name = slave_pty_path(master_fd)?;
        let slave_fd = libc::open(slave_name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
        if slave_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let slave = File::from_raw_fd(slave_fd);
        Ok((master, slave))
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
unsafe fn slave_pty_path(master_fd: libc::c_int) -> io::Result<std::ffi::CString> {
    let mut buf = [0u8; 256];
    let rc = unsafe {
        libc::ptsname_r(
            master_fd,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    let name = unsafe { CStr::from_ptr(buf.as_ptr().cast::<libc::c_char>()) };
    Ok(name.to_owned())
}

#[cfg(not(target_os = "linux"))]
#[allow(unsafe_code)]
unsafe fn slave_pty_path(master_fd: libc::c_int) -> io::Result<std::ffi::CString> {
    static PTSNAME_LOCK: Mutex<()> = Mutex::new(());
    let _guard = PTSNAME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let ptr = unsafe { libc::ptsname(master_fd) };
    if ptr.is_null() {
        return Err(io::Error::last_os_error());
    }
    let name = unsafe { CStr::from_ptr(ptr) };
    Ok(name.to_owned())
}

/// Runs `ord` with `args` attached to a real Unix PTY, sends `input` to the
/// master side, drains all output until EOF/`EIO`, and returns the status and
/// captured transcript.
#[allow(dead_code)]
pub(crate) fn run_ord_in_pty(ord: &OrdHarness, args: &[&str], input: &[u8]) -> PtyOutput {
    run_ord_in_pty_with_env(ord, args, &[], input)
}

/// Variant of [`run_ord_in_pty`] that injects or removes additional environment
/// variables (`Some(val)` sets, `None` removes) in the PTY child process.
pub(crate) fn run_ord_in_pty_with_env(
    ord: &OrdHarness,
    args: &[&str],
    extra_env: &[(&str, Option<&OsStr>)],
    input: &[u8],
) -> PtyOutput {
    let (mut master, slave) = open_pty_pair().expect("open Unix PTY pair");
    let slave_stdout = slave.try_clone().expect("clone PTY slave for stdout");
    let slave_stderr = slave.try_clone().expect("clone PTY slave for stderr");

    let mut cmd = Command::new(binary());
    cmd.current_dir(ord.work())
        .args(args)
        .env_remove("ORD_KEY_DIR")
        .env("PQVCS_KEY_DIR", ord.key_dir())
        .env("PQVCS_SIGN_KEY_DIR", ord.sign_key_dir())
        .env("ORD_CONFIG_HOME", ord.dir().join("config-home"))
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY")
        .stdin(Stdio::from(slave))
        .stdout(Stdio::from(slave_stdout))
        .stderr(Stdio::from(slave_stderr));
    for (k, v) in extra_env {
        match v {
            Some(val) => {
                cmd.env(k, val);
            }
            None => {
                cmd.env_remove(k);
            }
        }
    }
    let mut child = cmd.spawn().expect("spawn ord on PTY slave");
    drop(cmd);

    master.write_all(input).expect("write input to PTY master");
    master.flush().expect("flush PTY master");

    let mut output = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match master.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => output.extend_from_slice(&chunk[..n]),
            // On Linux, closing the last slave fd surfaces as EIO on master.
            Err(err) if err.raw_os_error() == Some(libc::EIO) => break,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => panic!("read from PTY master failed: {err}"),
        }
    }

    let status = child.wait().expect("wait for PTY child");
    PtyOutput {
        status,
        text: String::from_utf8_lossy(&output).into_owned(),
    }
}
