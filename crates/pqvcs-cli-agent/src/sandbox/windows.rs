//! Windows native OS sandbox driver using AppContainer + Windows Job Objects.
//!
//! This module is one of the small FFI-isolated modules allowed to use `unsafe`
//! for Win32 Job Object and AppContainer APIs. All spawned `ord agent` child
//! processes are assigned to a Windows Job Object with
//! `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so `--timeout` terminates the entire
//! process tree including grandchildren.

#![allow(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::mem;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::ptr;

use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};
use pqvcs_kernel::crypto::SecretKey;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, S_OK};
use windows_sys::Win32::Security::Authorization::{
    SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE,
    SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ,
    OBJECT_INHERIT_ACE, PSID,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    ResumeThread, CREATE_NEW_PROCESS_GROUP, CREATE_SUSPENDED,
};

use super::env::apply_sandboxed_env;
use super::proxy::AllowlistProxy;
use super::{sandbox_unavailable, PlatformGuard, SandboxBackend, SandboxConfig, SandboxedChild};
use crate::error::CliError;
use crate::prefs::ScopeViolationAction;

/// RAII handle for a Windows Job Object and optional AppContainer profile.
pub(crate) struct WindowsSandboxGuard {
    job: HANDLE,
    profile_name: Option<Vec<u16>>,
    temp_dirs: Vec<PathBuf>,
    _proxy: Option<AllowlistProxy>,
}

impl WindowsSandboxGuard {
    /// Terminates every process in the Windows Job Object (child + grandchildren).
    pub(crate) fn terminate_job(&self) {
        if !self.job.is_null() {
            // SAFETY: `self.job` is a valid Job Object handle owned by `self`.
            unsafe {
                let _ = TerminateJobObject(self.job, 1);
            }
        }
    }
}

impl Drop for WindowsSandboxGuard {
    fn drop(&mut self) {
        if !self.job.is_null() {
            // SAFETY: `self.job` is owned by `self` and closed once on drop.
            unsafe {
                let _ = CloseHandle(self.job);
            }
            self.job = ptr::null_mut();
        }
        if let Some(ref name) = self.profile_name {
            // SAFETY: `name` is a NUL-terminated UTF-16 AppContainer profile name.
            unsafe {
                let _ = DeleteAppContainerProfile(name.as_ptr());
            }
        }
        for dir in self.temp_dirs.drain(..) {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn to_wide_nul(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn create_kill_on_close_job() -> io::Result<HANDLE> {
    // SAFETY: `CreateJobObjectW` and `SetInformationJobObject` configure an
    // anonymous Job Object that terminates all member processes on close.
    unsafe {
        let job = CreateJobObjectW(ptr::null(), ptr::null());
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const info).cast::<core::ffi::c_void>(),
            u32::try_from(mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(0),
        );
        if ok == 0 {
            let err = io::Error::last_os_error();
            let _ = CloseHandle(job);
            return Err(err);
        }
        Ok(job)
    }
}

fn assign_child_to_job(job: HANDLE, child: &Child) -> io::Result<()> {
    // SAFETY: `child.as_raw_handle()` is a valid process handle for the live child.
    let ok = unsafe { AssignProcessToJobObject(job, child.as_raw_handle() as HANDLE) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Probes Windows AppContainer + Job Object availability.
pub(crate) fn probe_backend(
    mode: SandboxMode,
    _network: NetworkPolicy,
) -> Result<SandboxBackend, CliError> {
    let job = create_kill_on_close_job().map_err(|e| {
        sandbox_unavailable(
            mode,
            format!("Windows Job Objects are unavailable: {e}"),
            "run on Windows 10/11 with Job Object support or pass '--sandbox off' to run unconfined",
        )
    })?;
    unsafe {
        let _ = CloseHandle(job);
    }

    let probe_name = to_wide_nul(OsStr::new("Ordinality.Agent.Probe"));
    let mut sid: PSID = ptr::null_mut();
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(probe_name.as_ptr(), &mut sid) };
    if !sid.is_null() {
        unsafe {
            let _ = LocalFree(sid.cast());
        }
    }
    if hr != S_OK {
        return Err(sandbox_unavailable(
            mode,
            format!("Windows AppContainer isolation is unavailable (HRESULT 0x{hr:08x})"),
            "ensure Windows AppContainer support is enabled or pass '--sandbox off' to run unconfined",
        ));
    }
    Ok(SandboxBackend::WindowsAppContainer)
}

/// Spawns an unconfined child (`--sandbox off`) while still attaching a
/// Windows Job Object so `--timeout` terminates the entire process tree.
pub(crate) fn spawn_unconfined_with_job(
    mut cmd: Command,
    program: &OsStr,
) -> Result<SandboxedChild, CliError> {
    cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
    let job = create_kill_on_close_job().map_err(|e| CliError::io(Path::new(program), e))?;
    let child = cmd.spawn().map_err(|e| {
        unsafe {
            let _ = CloseHandle(job);
        }
        CliError::io(Path::new(program), e)
    })?;
    let _ = assign_child_to_job(job, &child);
    Ok(SandboxedChild {
        child,
        backend: SandboxBackend::None,
        guard: PlatformGuard::Windows(WindowsSandboxGuard {
            job,
            profile_name: None,
            temp_dirs: Vec::new(),
            _proxy: None,
        }),
    })
}

/// Grants the AppContainer SID filesystem permissions on `path`.
fn grant_appcontainer_acl(path: &Path, sid: PSID, writable: bool) {
    let mut wide = to_wide_nul(path.as_os_str());
    let access = if writable {
        GENERIC_ALL
    } else {
        GENERIC_READ | GENERIC_EXECUTE
    };
    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: access,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.cast::<u16>(),
        },
    };
    unsafe {
        let mut new_acl = ptr::null_mut();
        if SetEntriesInAclW(1, &ea, ptr::null_mut(), &mut new_acl) == 0 && !new_acl.is_null() {
            let _ = SetNamedSecurityInfoW(
                wide.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                new_acl,
                ptr::null_mut(),
            );
            let _ = LocalFree(new_acl.cast());
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn(
    program: &OsStr,
    operands: &[OsString],
    run: &[u8; 16],
    secret: SecretKey,
    on_scope_violation: ScopeViolationAction,
    child_dir: Option<&Path>,
    config: &SandboxConfig,
    backend: SandboxBackend,
    allowlist_proxy: Option<AllowlistProxy>,
) -> Result<SandboxedChild, CliError> {
    let run_hex = hex::encode(run);
    let prefix = run_hex.get(..12).unwrap_or(run_hex.as_str());
    let profile_str = format!("Ordinality.Agent.{prefix}.{}", std::process::id());
    let profile_wide = to_wide_nul(OsStr::new(&profile_str));
    let display_wide = to_wide_nul(OsStr::new("Ordinality Agent Sandbox"));
    let mut sid: PSID = ptr::null_mut();
    let hr = unsafe {
        CreateAppContainerProfile(
            profile_wide.as_ptr(),
            display_wide.as_ptr(),
            display_wide.as_ptr(),
            ptr::null(),
            0,
            &mut sid,
        )
    };
    if hr != S_OK && sid.is_null() {
        let hr2 =
            unsafe { DeriveAppContainerSidFromAppContainerName(profile_wide.as_ptr(), &mut sid) };
        if hr2 != S_OK || sid.is_null() {
            return Err(sandbox_unavailable(
                config.mode,
                format!("failed to create AppContainer profile (HRESULT 0x{hr:08x})"),
                "ensure Windows AppContainer support is enabled or pass '--sandbox off' to run unconfined",
            ));
        }
    }

    // Grant AppContainer SID write access strictly to workspace, repo_dir, git_dir, temp_dir, and --allow-write.
    for rw in [&config.workspace_root, &config.repo_dir, &config.temp_dir] {
        if rw.exists() {
            grant_appcontainer_acl(rw, sid, true);
        }
    }
    if let Some(git_dir) = &config.git_dir
        && git_dir.exists()
    {
        grant_appcontainer_acl(git_dir, sid, true);
    }
    for rw in &config.allow_write {
        if rw.exists() {
            grant_appcontainer_acl(rw, sid, true);
        }
    }
    for ro in &config.allow_read {
        if ro.exists() {
            grant_appcontainer_acl(ro, sid, false);
        }
    }
    unsafe {
        let _ = LocalFree(sid.cast());
    }

    let job = create_kill_on_close_job().map_err(|e| CliError::io(Path::new(program), e))?;
    let proxy_addr = allowlist_proxy.as_ref().map(|p| p.addr_string());
    let mut cmd = crate::executable::command_for_script(program, child_dir)
        .map_err(|e| CliError::io(Path::new(program), e))?;
    cmd.args(operands);
    apply_sandboxed_env(
        &mut cmd,
        config.mode,
        &config.allow_env,
        &config.temp_dir,
        &config.workspace_root,
        proxy_addr.as_deref(),
        run,
        &secret,
        on_scope_violation,
        config.budget,
    )?;
    cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
    let _ = (CREATE_SUSPENDED, ResumeThread);

    let child = cmd.spawn().map_err(|e| {
        unsafe {
            let _ = CloseHandle(job);
            let _ = DeleteAppContainerProfile(profile_wide.as_ptr());
        }
        CliError::io(Path::new(program), e)
    })?;
    let _ = assign_child_to_job(job, &child);

    Ok(SandboxedChild {
        child,
        backend,
        guard: PlatformGuard::Windows(WindowsSandboxGuard {
            job,
            profile_name: Some(profile_wide),
            temp_dirs: vec![config.temp_dir.clone()],
            _proxy: allowlist_proxy,
        }),
    })
}
