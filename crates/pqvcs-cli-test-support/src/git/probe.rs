//! Git subprocess-counting probe shim for integration tests.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{mpsc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::{
    git_executable, isolate_git_env, ord_command, run_ord_in_process_with_env, test_git_shim,
    try_save_with_git_shim_in_process, try_status_with_git_shim_in_process,
};
use crate::{OrdHarness, TestDir};

static CACHED_PROBE_EXE: OnceLock<(TestDir, PathBuf)> = OnceLock::new();
const PAUSE_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) fn cached_probe_exe() -> &'static Path {
    &CACHED_PROBE_EXE
        .get_or_init(|| {
            let exe_dir = TestDir::new_executable("git-probe");
            let bin = exe_dir.path().join("probe bin");
            fs::create_dir(&bin).unwrap();
            #[cfg(windows)]
            let exe = bin.join("git.exe");
            #[cfg(not(windows))]
            let exe = bin.join("git");
            let shim = test_git_shim("probe_git");
            if fs::hard_link(&shim, &exe).is_err() {
                fs::copy(&shim, &exe).unwrap();
            }
            (exe_dir, exe)
        })
        .1
}

/// Returns `true` when `path` points at a `GitProbe` shim inside a
/// `pqvcs-cli-git-probe-<...>/probe bin/{git,git.exe}` directory.
pub(super) fn is_probe_exe_path(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(OsStr::to_str) else {
        return false;
    };
    let exe_matches = if cfg!(windows) {
        file_name.eq_ignore_ascii_case("git.exe")
    } else {
        file_name == "git"
    };
    if !exe_matches {
        return false;
    }
    let Some(bin_dir) = path.parent() else {
        return false;
    };
    if bin_dir.file_name() != Some(OsStr::new("probe bin")) {
        return false;
    }
    let Some(probe_dir) = bin_dir.parent() else {
        return false;
    };
    let Some(probe_dir_name) = probe_dir.file_name().and_then(OsStr::to_str) else {
        return false;
    };
    probe_dir_name
        .strip_prefix("pqvcs-cli-git-probe-")
        .is_some_and(|suffix| !suffix.is_empty())
}

pub struct GitProbe {
    pub exe: PathBuf,
    _exe_dir: Option<TestDir>,
    real_git: PathBuf,
    trace: PathBuf,
}

pub struct GitProbePause {
    addr: SocketAddr,
    accepted: mpsc::Receiver<io::Result<TcpStream>>,
    listener: Option<JoinHandle<()>>,
    stream: Option<TcpStream>,
}

impl GitProbePause {
    pub fn wait_ready(&mut self) -> io::Result<()> {
        let mut stream = self
            .accepted
            .recv_timeout(PAUSE_TIMEOUT)
            .map_err(io::Error::other)??;
        self.listener.take().unwrap().join().unwrap();
        stream.set_read_timeout(Some(PAUSE_TIMEOUT))?;
        stream.set_write_timeout(Some(PAUSE_TIMEOUT))?;
        let mut ready = [0];
        stream.read_exact(&mut ready)?;
        if ready != *b"R" {
            return Err(io::Error::other("invalid Git probe ready event"));
        }
        self.stream = Some(stream);
        Ok(())
    }

    pub fn release_and_drain(&mut self) -> io::Result<()> {
        if let Some(mut stream) = self.stream.take() {
            stream.write_all(b"G")?;
            let mut done = [0];
            stream.read_exact(&mut done)?;
            if done != *b"D" {
                return Err(io::Error::other("invalid Git probe done event"));
            }
        }
        Ok(())
    }
}

impl Drop for GitProbePause {
    fn drop(&mut self) {
        let _ = self.release_and_drain();
        if let Some(listener) = self.listener.take() {
            let _ = TcpStream::connect(self.addr);
            let _ = listener.join();
        }
    }
}

impl GitProbe {
    pub fn new(ord: &OrdHarness) -> Self {
        let real_git = git_executable().to_path_buf();
        let exe = cached_probe_exe().to_path_buf();
        let trace = ord.dir().join("git-starts");
        fs::write(&trace, "").unwrap();
        Self {
            exe,
            _exe_dir: None,
            real_git,
            trace,
        }
    }

    /// Like [`Self::new`], but places the probe shim at a unique per-test path
    /// so process-wide Git version caching never aliases across parallel
    /// in-process tests.
    pub fn new_isolated(ord: &OrdHarness) -> Self {
        let real_git = git_executable().to_path_buf();
        let exe_dir = TestDir::new_executable("git-probe-isolated");
        let bin = exe_dir.path().join("probe bin");
        fs::create_dir(&bin).unwrap();
        #[cfg(windows)]
        let exe = bin.join("git.exe");
        #[cfg(not(windows))]
        let exe = bin.join("git");
        let shim = cached_probe_exe();
        if fs::hard_link(shim, &exe).is_err() {
            fs::copy(shim, &exe).unwrap();
        }
        let trace = ord.dir().join("git-starts");
        fs::write(&trace, "").unwrap();
        Self {
            exe,
            _exe_dir: Some(exe_dir),
            real_git,
            trace,
        }
    }

    pub fn command(&self, ord: &OrdHarness, args: &[&str]) -> Command {
        let mut command = ord_command(ord, args);
        let path = env::var_os("PATH").unwrap();
        let path = env::join_paths(
            [self.exe.parent().unwrap().to_path_buf()]
                .into_iter()
                .chain(env::split_paths(&path)),
        )
        .unwrap();
        command
            .env("PATH", path)
            .env("ORD_GIT", &self.exe)
            .env("TEST_REAL_GIT", &self.real_git)
            .env("TEST_GIT_STARTS", &self.trace)
            .env_remove("TEST_GIT_MODE")
            .env_remove("TEST_GIT_READY")
            .env_remove("TEST_GIT_RELEASE");
        command
    }

    /// Pause a subprocess's next ref transaction until the test releases it.
    pub fn pause_update_ref(&self, command: &mut Command) -> io::Result<GitProbePause> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let (send, accepted) = mpsc::channel();
        let listener = thread::Builder::new().spawn(move || {
            let _ = send.send(listener.accept().map(|(stream, _)| stream));
        })?;
        command
            .env("TEST_GIT_MODE", "pause-update-ref-loopback")
            .env("TEST_GIT_PAUSE_ADDR", addr.to_string());
        Ok(GitProbePause {
            addr,
            accepted,
            listener: Some(listener),
            stream: None,
        })
    }

    pub fn starts(&self) -> String {
        fs::read_to_string(&self.trace).unwrap()
    }

    pub fn clear(&self) {
        fs::write(&self.trace, "").unwrap();
    }

    fn configure_env(&self, env: &mut pqvcs_cli::test_env::EnvGuard) {
        let path = env::var_os("PATH").unwrap();
        let path = env::join_paths(
            [self.exe.parent().unwrap().to_path_buf()]
                .into_iter()
                .chain(env::split_paths(&path)),
        )
        .unwrap();
        env.set("PATH", path);
        env.set("TEST_REAL_GIT", &self.real_git);
        env.set("TEST_GIT_STARTS", &self.trace);
        env.remove("TEST_GIT_MODE");
        env.remove("TEST_GIT_READY");
        env.remove("TEST_GIT_RELEASE");
    }

    /// Runs `ord` in-process through this probe's Git shim with optional extra environment overrides.
    pub fn run_in_process_with_env<I, S>(
        &self,
        ord: &OrdHarness,
        cwd: &Path,
        args: I,
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let path = env::var_os("PATH").unwrap();
        let path = env::join_paths(
            [self.exe.parent().unwrap().to_path_buf()]
                .into_iter()
                .chain(env::split_paths(&path)),
        )
        .unwrap();
        let mut env_entries: Vec<(&str, Option<&OsStr>)> = vec![
            ("PATH", Some(path.as_os_str())),
            ("ORD_GIT", Some(self.exe.as_os_str())),
            ("TEST_REAL_GIT", Some(self.real_git.as_os_str())),
            ("TEST_GIT_STARTS", Some(self.trace.as_os_str())),
            ("TEST_GIT_MODE", None),
            ("TEST_GIT_READY", None),
            ("TEST_GIT_RELEASE", None),
        ];
        env_entries.extend_from_slice(extra_env);
        run_ord_in_process_with_env(ord, cwd, args, &env_entries)
    }

    /// Runs `ord` in-process in `ord.work()` through this probe's Git shim with
    /// optional extra environment overrides and asserts success.
    pub fn ok_in_process_with_env(
        &self,
        ord: &OrdHarness,
        args: &[&str],
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> Output {
        let out = self.run_in_process_with_env(ord, &ord.work(), args, extra_env);
        assert!(out.status.success(), "probed ord {args:?}: {out:?}");
        out
    }

    /// Runs `ord` in-process in `ord.work()` through this probe's Git shim and asserts success.
    pub fn ok_in_process(&self, ord: &OrdHarness, args: &[&str]) -> Output {
        self.ok_in_process_with_env(ord, args, &[])
    }

    /// Runs default `ord init` (colocated Git enabled) in-process through this
    /// probe's Git shim.
    pub fn init_default_in_process(&self, ord: &OrdHarness) {
        let mut env = isolate_git_env(ord);
        self.configure_env(&mut env);
        let ctx = crate::run_context(ord).with_git_executable(&self.exe);
        pqvcs_cli::commands::init::init(
            &pqvcs_cli::commands::init::InitArgs {
                git: false,
                no_git: false,
                strict: false,
                sha512: false,
                directory: None,
            },
            &ctx,
        )
        .unwrap_or_else(|error| panic!("in-process probed ord init failed: {error}"));
    }

    /// Runs `ord status` in-process through this probe's Git shim.
    pub fn status_in_process(&self, ord: &OrdHarness) {
        try_status_with_git_shim_in_process(
            ord,
            &pqvcs_cli::commands::status::StatusArgs::default(),
            Some(&self.exe),
            |env| self.configure_env(env),
        )
        .unwrap_or_else(|error| panic!("in-process probed ord status failed: {error}"));
    }

    /// Runs `ord save` in-process through this probe's Git shim.
    pub fn save_in_process(&self, ord: &OrdHarness, args: &pqvcs_cli::commands::save::SaveArgs) {
        try_save_with_git_shim_in_process(ord, args, &self.exe, |env| self.configure_env(env))
            .unwrap_or_else(|error| panic!("in-process probed ord save failed: {error}"));
    }
}
