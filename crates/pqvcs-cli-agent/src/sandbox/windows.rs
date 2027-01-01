//! Windows native OS sandbox driver using AppContainer + Windows Job Objects.
//!
//! This module is one of the small FFI-isolated modules allowed to use `unsafe`
//! for Win32 Job Object, DACL, and AppContainer `CreateProcessW` APIs. All
//! spawned `ord agent` child processes are assigned to a Windows Job Object
//! with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so `--timeout` terminates the
//! entire process tree including grandchildren. Sandboxed runs (`strict` and
//! `workspace`) launch the child inside an AppContainer token via
//! `CreateProcessW` + `STARTUPINFOEXW` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`.

#![allow(unsafe_code)]

use std::ffi::{c_void, OsStr, OsString};
use std::fs;
use std::io;
use std::mem::{self, size_of};
use std::os::windows::io::AsRawHandle as _;
use std::os::windows::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::ptr;

use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};
use pqvcs_kernel::crypto::SecretKey;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, S_OK, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Security::Isolation::{
    DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{PSID, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, ResumeThread, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_NEW_PROCESS_GROUP, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTUPINFOEXW,
};

use super::env::{
    build_sandboxed_env_pairs_windows, build_windows_batch_command_line_utf16,
    build_windows_command_line_utf16, build_windows_env_block_utf16,
};
use super::proxy::AllowlistProxy;
use super::{sandbox_unavailable, PlatformGuard, SandboxBackend, SandboxConfig, SandboxedChild};
use crate::error::CliError;
use crate::prefs::ScopeViolationAction;

mod acl;
#[cfg(test)]
pub(crate) mod test_support;

use self::acl::{
    apply_appcontainer_acl, canonical_win32_path, create_appcontainer_sid, is_under_system_root,
    network_capability_sids, path_within_any, protect_deny_path, restore_deny_path,
    sort_ancestors_first, to_wide_nul, to_wide_units, AclMode, LocalBuf, ProtectedDenyAcl, Sid,
};

/// `SE_GROUP_ENABLED` from `winnt.h` for `SID_AND_ATTRIBUTES.Attributes`.
const SE_GROUP_ENABLED: u32 = 0x0000_0004;

/// Owned Win32 kernel handle, released via `CloseHandle` on drop.
#[derive(Debug)]
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn from_raw(handle: HANDLE, api_name: &str) -> io::Result<Self> {
        if handle.is_null() {
            return Err(io::Error::other(format!(
                "{api_name} succeeded but returned a null handle"
            )));
        }
        Ok(Self(handle))
    }

    fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a valid non-null handle exclusively owned by `self`.
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

/// RAII wrapper around an initialized `PROC_THREAD_ATTRIBUTE_LIST`.
struct ProcThreadAttributeList {
    _buf: Vec<u64>,
    ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
}

impl ProcThreadAttributeList {
    fn new(attribute_count: u32) -> io::Result<Self> {
        let mut size: usize = 0;
        // SAFETY: First call queries required buffer size with null list pointer.
        unsafe {
            let _ =
                InitializeProcThreadAttributeList(ptr::null_mut(), attribute_count, 0, &mut size);
        }
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let word_count = size.div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; word_count];
        let list_ptr: LPPROC_THREAD_ATTRIBUTE_LIST = buf.as_mut_ptr().cast();
        // SAFETY: `buf` is 8-byte aligned and holds at least `size` bytes.
        if unsafe { InitializeProcThreadAttributeList(list_ptr, attribute_count, 0, &mut size) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            _buf: buf,
            ptr: list_ptr,
        })
    }

    fn as_ptr(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.ptr
    }

    /// Attaches `security_caps` to this attribute list.
    ///
    /// # Safety
    /// `security_caps` and all SIDs it references must remain alive and at
    /// stable addresses until after this `ProcThreadAttributeList` is dropped.
    unsafe fn set_security_capabilities(
        &mut self,
        security_caps: &mut SECURITY_CAPABILITIES,
    ) -> io::Result<()> {
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.ptr,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                (&raw mut *security_caps).cast(),
                size_of::<SECURITY_CAPABILITIES>(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for ProcThreadAttributeList {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` was initialized by `InitializeProcThreadAttributeList`.
            unsafe {
                DeleteProcThreadAttributeList(self.ptr);
            }
            self.ptr = ptr::null_mut();
        }
    }
}

/// Owned child process launched via Win32 `CreateProcessW`.
#[derive(Debug)]
pub(crate) struct WindowsChild {
    process: OwnedHandle,
    pid: u32,
    status: Option<ExitStatus>,
}

impl WindowsChild {
    pub(crate) fn id(&self) -> u32 {
        self.pid
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.status {
            return Ok(Some(status));
        }
        // SAFETY: `self.process` is a valid process handle owned by `self`.
        let wait = unsafe { WaitForSingleObject(self.process.as_raw(), 0) };
        if wait == WAIT_TIMEOUT {
            return Ok(None);
        }
        if wait != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let status = self.read_exit_status()?;
        self.status = Some(status);
        Ok(Some(status))
    }

    pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
        if let Some(status) = self.status {
            return Ok(status);
        }
        // SAFETY: `self.process` is a valid process handle owned by `self`.
        let wait = unsafe { WaitForSingleObject(self.process.as_raw(), INFINITE) };
        if wait != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let status = self.read_exit_status()?;
        self.status = Some(status);
        Ok(status)
    }

    pub(crate) fn kill(&mut self) -> io::Result<()> {
        if self.status.is_some() {
            return Ok(());
        }
        // SAFETY: `self.process` is a valid process handle owned by `self`.
        if unsafe { TerminateProcess(self.process.as_raw(), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn read_exit_status(&self) -> io::Result<ExitStatus> {
        let mut code: u32 = 0;
        // SAFETY: `self.process` is a valid exited process handle.
        if unsafe { GetExitCodeProcess(self.process.as_raw(), &mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(ExitStatus::from_raw(code))
    }
}

/// RAII handle for a Windows Job Object, AppContainer profile, and temporary ACLs.
pub(crate) struct WindowsSandboxGuard {
    job: Option<OwnedHandle>,
    profile_name: Option<Vec<u16>>,
    appcontainer_sid: Option<Sid>,
    acl_paths: Vec<PathBuf>,
    protected_deny_acls: Vec<ProtectedDenyAcl>,
    temp_dirs: Vec<PathBuf>,
    _proxy: Option<AllowlistProxy>,
}

impl WindowsSandboxGuard {
    /// Terminates every process in the Windows Job Object (child + grandchildren).
    pub(crate) fn terminate_job(&self) {
        if let Some(ref job) = self.job {
            // SAFETY: `job` is a valid Job Object handle owned by `self`.
            unsafe {
                let _ = TerminateJobObject(job.as_raw(), 1);
            }
        }
    }

    fn record_acl_path(&mut self, path: &Path) {
        if !self.acl_paths.iter().any(|p| p == path) {
            self.acl_paths.push(path.to_path_buf());
        }
    }
}

impl Drop for WindowsSandboxGuard {
    fn drop(&mut self) {
        // 1. Close Job Object first so `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
        //    terminates any surviving child/grandchild processes before cleanup.
        drop(self.job.take());

        // 2. Revoke temporary AppContainer SID ACEs before restoring denied
        //    subtrees (so re-inheriting from ancestors never re-exposes the SID).
        if let Some(sid) = self.appcontainer_sid {
            for path in self.acl_paths.drain(..).rev() {
                let _ = apply_appcontainer_acl(&path, &sid, AclMode::Revoke);
            }
        }
        for saved in self.protected_deny_acls.drain(..).rev() {
            let _ = restore_deny_path(&saved);
        }

        // 3. Delete the temporary AppContainer profile.
        if let Some(ref name) = self.profile_name {
            // SAFETY: `name` is a NUL-terminated UTF-16 AppContainer profile name.
            unsafe {
                let _ = DeleteAppContainerProfile(name.as_ptr());
            }
        }

        // 4. Remove per-run scratch directories.
        for dir in self.temp_dirs.drain(..) {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn create_kill_on_close_job() -> io::Result<OwnedHandle> {
    // SAFETY: `CreateJobObjectW` and `SetInformationJobObject` configure an
    // anonymous Job Object that terminates all member processes on close.
    unsafe {
        let raw = CreateJobObjectW(ptr::null(), ptr::null());
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = OwnedHandle::from_raw(raw, "CreateJobObjectW")?;
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job.as_raw(),
            JobObjectExtendedLimitInformation,
            (&raw const info).cast::<c_void>(),
            u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(0),
        );
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }
}

fn assign_handle_to_job(job: &OwnedHandle, process: HANDLE) -> io::Result<()> {
    // SAFETY: `job` is a valid Job Object handle and `process` is a valid process handle.
    let ok = unsafe { AssignProcessToJobObject(job.as_raw(), process) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Probes Windows AppContainer + Job Object availability.
pub(crate) fn probe_backend(
    mode: SandboxMode,
    network: NetworkPolicy,
) -> Result<SandboxBackend, CliError> {
    if network == NetworkPolicy::Allowlist {
        return Err(sandbox_unavailable(
            mode,
            "Windows AppContainer cannot enforce per-port loopback-only isolation for '--network allowlist' without administrator-privileged WFP filters",
            "use '--network off' or '--network host', or pass '--sandbox off' to run unconfined",
        ));
    }

    let _job = create_kill_on_close_job().map_err(|e| {
        sandbox_unavailable(
            mode,
            format!("Windows Job Objects are unavailable: {e}"),
            "run on Windows 10/11 with Job Object support or pass '--sandbox off' to run unconfined",
        )
    })?;

    let probe_name = to_wide_nul(OsStr::new("Ordinality.Agent.Probe"))?;
    let mut sid: PSID = ptr::null_mut();
    // SAFETY: `probe_name` is NUL-terminated UTF-16 and `sid` receives an `HLOCAL` SID.
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(probe_name.as_ptr(), &mut sid) };
    let _sid_guard = if sid.is_null() {
        None
    } else {
        LocalBuf::new(sid.cast(), "DeriveAppContainerSidFromAppContainerName").ok()
    };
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
    let child = cmd
        .spawn()
        .map_err(|e| CliError::io(Path::new(program), e))?;
    let _ = assign_handle_to_job(&job, child.as_raw_handle());
    Ok(SandboxedChild::from_std(
        child,
        SandboxBackend::None,
        PlatformGuard::Windows(WindowsSandboxGuard {
            job: Some(job),
            profile_name: None,
            appcontainer_sid: None,
            acl_paths: Vec::new(),
            protected_deny_acls: Vec::new(),
            temp_dirs: Vec::new(),
            _proxy: None,
        }),
    ))
}

struct PreparedLaunch {
    app_name: Option<Vec<u16>>,
    command_line: Vec<u16>,
    exec_paths: Vec<PathBuf>,
}

fn prepare_windows_launch(
    program: &OsStr,
    operands: &[OsString],
    child_dir: Option<&Path>,
) -> Result<PreparedLaunch, CliError> {
    let mut cmd = crate::executable::command_for_script(program, child_dir)
        .map_err(|e| CliError::io(Path::new(program), e))?;
    cmd.args(operands);

    let exe_os = cmd.get_program().to_os_string();
    let exe_path = PathBuf::from(&exe_os);
    let mut exec_paths = Vec::new();
    if exe_path.is_file() {
        exec_paths.push(canonical_win32_path(&exe_path));
    }
    if let Some(resolved_prog) = crate::executable::resolve_executable(program, child_dir)
        && resolved_prog.is_file()
    {
        let canon_prog = canonical_win32_path(&resolved_prog);
        if !exec_paths.iter().any(|p| p == &canon_prog) {
            exec_paths.push(canon_prog);
        }
    }

    let is_batch = exe_path
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"));

    if is_batch {
        let comspec = pqvcs_cli_core::env::var_os("COMSPEC")
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .or_else(|| crate::executable::find_on_path(OsStr::new("cmd.exe")))
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        let batch_path = canonical_win32_path(&exe_path);
        let exe_units = to_wide_units(batch_path.as_os_str())?;
        let mut batch_args = Vec::new();
        for arg in cmd.get_args() {
            batch_args.push(to_wide_units(arg)?);
        }
        let comspec_units = to_wide_units(comspec.as_os_str())?;
        let command_line =
            build_windows_batch_command_line_utf16(&comspec_units, &exe_units, &batch_args)?;
        let app_name = comspec
            .is_file()
            .then(|| to_wide_nul(comspec.as_os_str()))
            .transpose()?;
        return Ok(PreparedLaunch {
            app_name,
            command_line,
            exec_paths,
        });
    }

    let resolved_exe = if exe_path.is_file() {
        canonical_win32_path(&exe_path)
    } else {
        exe_path
    };
    let exe_units = to_wide_units(resolved_exe.as_os_str())?;
    let mut arg_units = Vec::new();
    for arg in cmd.get_args() {
        arg_units.push(to_wide_units(arg)?);
    }
    let command_line = build_windows_command_line_utf16(&exe_units, &arg_units)?;
    let app_name = resolved_exe
        .is_file()
        .then(|| to_wide_nul(resolved_exe.as_os_str()))
        .transpose()?;
    Ok(PreparedLaunch {
        app_name,
        command_line,
        exec_paths,
    })
}

#[allow(clippy::too_many_arguments)]
fn spawn_in_appcontainer(
    launch: &mut PreparedLaunch,
    env_block: &[u16],
    child_dir: Option<&Path>,
    appcontainer_sid: &Sid,
    capability_sids: &[Sid],
    job: &OwnedHandle,
    program: &OsStr,
    mode: SandboxMode,
) -> Result<WindowsChild, CliError> {
    let mut cap_attrs: Vec<SID_AND_ATTRIBUTES> = capability_sids
        .iter()
        .map(|sid| SID_AND_ATTRIBUTES {
            Sid: sid.as_psid(),
            Attributes: SE_GROUP_ENABLED,
        })
        .collect();
    let mut security_caps = SECURITY_CAPABILITIES {
        AppContainerSid: appcontainer_sid.as_psid(),
        Capabilities: if cap_attrs.is_empty() {
            ptr::null_mut()
        } else {
            cap_attrs.as_mut_ptr()
        },
        CapabilityCount: u32::try_from(cap_attrs.len()).unwrap_or(0),
        Reserved: 0,
    };

    let mut attr_list = ProcThreadAttributeList::new(1).map_err(|e| {
        sandbox_unavailable(
            mode,
            format!("failed to initialize PROC_THREAD_ATTRIBUTE_LIST: {e}"),
            "ensure Windows AppContainer support is enabled or pass '--sandbox off' to run unconfined",
        )
    })?;
    // SAFETY: `security_caps`, `cap_attrs`, `capability_sids`, and
    // `appcontainer_sid` all outlive `attr_list` (dropped below).
    unsafe { attr_list.set_security_capabilities(&mut security_caps) }.map_err(|e| {
        sandbox_unavailable(
            mode,
            format!("failed to attach SECURITY_CAPABILITIES attribute: {e}"),
            "ensure Windows AppContainer support is enabled or pass '--sandbox off' to run unconfined",
        )
    })?;

    let mut startup_ex: STARTUPINFOEXW = unsafe { mem::zeroed() };
    startup_ex.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(0);
    startup_ex.lpAttributeList = attr_list.as_ptr();

    let cwd_wide = child_dir
        .map(|dir| {
            let resolved = canonical_win32_path(dir);
            to_wide_nul(resolved.as_os_str())
        })
        .transpose()?;
    let mut pi: PROCESS_INFORMATION = unsafe { mem::zeroed() };
    let flags = EXTENDED_STARTUPINFO_PRESENT
        | CREATE_NEW_PROCESS_GROUP
        | CREATE_SUSPENDED
        | CREATE_UNICODE_ENVIRONMENT;

    // SAFETY: All pointers (`app_name`, `command_line`, `env_block`, `cwd_wide`,
    // `startup_ex`, `pi`) are valid for the duration of `CreateProcessW`.
    let ok = unsafe {
        CreateProcessW(
            launch
                .app_name
                .as_deref()
                .map_or(ptr::null(), <[u16]>::as_ptr),
            launch.command_line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            flags,
            env_block.as_ptr().cast(),
            cwd_wide.as_deref().map_or(ptr::null(), <[u16]>::as_ptr),
            &raw const startup_ex.StartupInfo,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(CliError::io(Path::new(program), io::Error::last_os_error()));
    }

    let process = OwnedHandle::from_raw(pi.hProcess, "CreateProcessW")
        .map_err(|e| CliError::io(Path::new(program), e))?;
    let thread = OwnedHandle::from_raw(pi.hThread, "CreateProcessW")
        .map_err(|e| CliError::io(Path::new(program), e))?;

    if let Err(e) = assign_handle_to_job(job, process.as_raw()) {
        // SAFETY: `process` is a valid suspended process handle owned by us.
        unsafe {
            let _ = TerminateProcess(process.as_raw(), 1);
        }
        return Err(sandbox_unavailable(
            mode,
            format!("failed to assign AppContainer child to Windows Job Object: {e}"),
            "run on Windows 10/11 with Job Object support or pass '--sandbox off' to run unconfined",
        ));
    }

    // SAFETY: `thread` is the valid suspended primary thread handle of `process`.
    if unsafe { ResumeThread(thread.as_raw()) } == u32::MAX {
        let err = io::Error::last_os_error();
        // SAFETY: `process` is a valid process handle owned by us.
        unsafe {
            let _ = TerminateProcess(process.as_raw(), 1);
        }
        return Err(CliError::io(Path::new(program), err));
    }

    drop(thread);
    drop(attr_list);
    Ok(WindowsChild {
        process,
        pid: pi.dwProcessId,
        status: None,
    })
}

fn grant_dir_acl(
    path: &Path,
    sid: &Sid,
    mode: AclMode,
    sandbox_mode: SandboxMode,
    guard: &mut WindowsSandboxGuard,
    allowed_paths: &mut Vec<PathBuf>,
) -> Result<(), CliError> {
    if !path.exists() {
        return Ok(());
    }
    let resolved = canonical_win32_path(path);
    apply_appcontainer_acl(&resolved, sid, mode).map_err(|e| {
        sandbox_unavailable(
            sandbox_mode,
            format!(
                "failed to grant AppContainer ACL on '{}': {e}",
                resolved.display()
            ),
            "ensure target directories are on an NTFS volume with modifiable ACLs or pass '--sandbox off' to run unconfined",
        )
    })?;
    guard.record_acl_path(&resolved);
    allowed_paths.push(resolved);
    Ok(())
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
    let capability_sids = network_capability_sids(config.mode, config.network)?;

    let run_hex = hex::encode(run);
    let prefix = run_hex.get(..12).unwrap_or(run_hex.as_str());
    let profile_str = format!("Ordinality.Agent.{prefix}.{}", std::process::id());
    let profile_wide = to_wide_nul(OsStr::new(&profile_str))?;
    let appcontainer_sid = create_appcontainer_sid(&profile_wide, config.mode)?;

    // Construct the RAII guard immediately so any subsequent ACL, Job Object,
    // or CreateProcessW failure revokes granted ACEs and deletes the profile.
    let mut guard = WindowsSandboxGuard {
        job: None,
        profile_name: Some(profile_wide),
        appcontainer_sid: Some(appcontainer_sid),
        acl_paths: Vec::new(),
        protected_deny_acls: Vec::new(),
        temp_dirs: vec![config.temp_dir.clone()],
        _proxy: allowlist_proxy,
    };

    let mut allowed_paths = Vec::new();
    let rw_dirs = sort_ancestors_first(
        [
            config.workspace_root.as_path(),
            config.repo_dir.as_path(),
            config.temp_dir.as_path(),
        ]
        .into_iter()
        .chain(config.git_dir.as_deref())
        .chain(config.allow_write.iter().map(PathBuf::as_path)),
    );
    for rw in &rw_dirs {
        grant_dir_acl(
            rw,
            &appcontainer_sid,
            AclMode::GrantReadWrite,
            config.mode,
            &mut guard,
            &mut allowed_paths,
        )?;
    }
    for ro in &sort_ancestors_first(config.allow_read.iter().map(PathBuf::as_path)) {
        grant_dir_acl(
            ro,
            &appcontainer_sid,
            AclMode::GrantReadExecute,
            config.mode,
            &mut guard,
            &mut allowed_paths,
        )?;
    }

    // Block `deny_paths` (and `key_store_dir`) inside allowed directories by
    // breaking DACL inheritance and stripping `appcontainer_sid` (Windows
    // ignores `ACCESS_DENIED_ACE` for AppContainer SIDs). Nonexistent deny
    // paths are skipped; existing ones fail closed if protection fails.
    let mut deny_targets = config.deny_paths.clone();
    if path_within_any(&config.key_store_dir, &allowed_paths) {
        deny_targets.push(config.key_store_dir.clone());
    }
    for resolved in sort_ancestors_first(deny_targets.iter().map(PathBuf::as_path)) {
        if !path_within_any(&resolved, &allowed_paths) {
            continue;
        }
        let saved = protect_deny_path(&resolved, &appcontainer_sid).map_err(|e| {
            sandbox_unavailable(
                config.mode,
                format!(
                    "failed to protect AppContainer deny path '{}': {e}",
                    resolved.display()
                ),
                "ensure denied paths support NTFS ACLs or pass '--sandbox off' to run unconfined",
            )
        })?;
        guard.protected_deny_acls.push(saved);
    }

    let effective_cwd = child_dir.unwrap_or(&config.workspace_root);
    let mut launch = prepare_windows_launch(program, operands, Some(effective_cwd))?;

    // Best-effort RX ACL on user-owned child executables/shims outside
    // `%SystemRoot%` and `allowed_paths` (plus parent dir), unless denied.
    for exe_path in &launch.exec_paths {
        if is_under_system_root(exe_path)
            || path_within_any(exe_path, &deny_targets)
            || path_within_any(exe_path, &allowed_paths)
        {
            continue;
        }
        let canon_exe = canonical_win32_path(exe_path);
        if apply_appcontainer_acl(&canon_exe, &appcontainer_sid, AclMode::GrantReadExecute).is_ok()
        {
            guard.record_acl_path(&canon_exe);
        }
        if let Some(parent) = canon_exe.parent()
            && !is_under_system_root(parent)
            && !path_within_any(parent, &allowed_paths)
            && !guard
                .acl_paths
                .iter()
                .any(|p| canonical_win32_path(p) == parent)
            && !path_within_any(parent, &deny_targets)
            && apply_appcontainer_acl(parent, &appcontainer_sid, AclMode::GrantReadExecute).is_ok()
        {
            guard.record_acl_path(parent);
        }
    }

    let job = create_kill_on_close_job().map_err(|e| {
        sandbox_unavailable(
            config.mode,
            format!("Windows Job Objects are unavailable: {e}"),
            "run on Windows 10/11 with Job Object support or pass '--sandbox off' to run unconfined",
        )
    })?;
    guard.job = Some(job);

    let canon_temp_dir = canonical_win32_path(&config.temp_dir);
    let canon_workspace_root = canonical_win32_path(&config.workspace_root);
    let env_pairs = build_sandboxed_env_pairs_windows(
        config.mode,
        &config.allow_env,
        &canon_temp_dir,
        &canon_workspace_root,
        None,
        run,
        &secret,
        on_scope_violation,
        config.budget,
    )?;
    let mut wide_env_pairs = Vec::with_capacity(env_pairs.len());
    for (k, v) in env_pairs {
        wide_env_pairs.push((to_wide_units(OsStr::new(&k))?, to_wide_units(&v)?));
    }
    let env_block = build_windows_env_block_utf16(&wide_env_pairs)?;

    let job_ref = guard.job.as_ref().ok_or_else(|| {
        sandbox_unavailable(
            config.mode,
            "Windows Job Object missing during launch",
            "pass '--sandbox off' to run unconfined",
        )
    })?;
    let child = spawn_in_appcontainer(
        &mut launch,
        &env_block,
        Some(effective_cwd),
        &appcontainer_sid,
        &capability_sids,
        job_ref,
        program,
        config.mode,
    )?;

    Ok(SandboxedChild::from_windows(
        child,
        backend,
        PlatformGuard::Windows(guard),
    ))
}
