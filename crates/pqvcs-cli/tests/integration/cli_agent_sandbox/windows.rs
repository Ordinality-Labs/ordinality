//! End-to-end Windows AppContainer containment integration tests for `ord agent`.

#![allow(unsafe_code)]

use std::ffi::{c_void, OsStr};
use std::fs;
use std::io;
use std::mem::{size_of, size_of_val};
use std::net::{SocketAddr, TcpStream};
use std::os::windows::ffi::OsStrExt as _;
use std::path::Path;
use std::ptr::{self, NonNull};
use std::time::Duration;

use pqvcs_cli_test_support::{stderr, stdout};
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W,
    GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN,
    TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, CreateWellKnownSid, EqualSid, GetAce, GetAclInformation,
    GetTokenInformation, TokenIsAppContainer, WinAuthenticatedUserSid, ACCESS_ALLOWED_ACE,
    ACE_HEADER, ACL, ACL_SIZE_INFORMATION, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION,
    OBJECT_INHERIT_ACE, PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::in_process_runner::OrdHarnessInProcessExt;

use super::{init_isolated_repo, init_repo, tree_contains};

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const INHERITED_ACE: u8 = 0x10;
const MAX_SID_WORDS: usize = 17;

struct LocalBuf(NonNull<c_void>);

impl LocalBuf {
    fn new(ptr: HLOCAL) -> io::Result<Self> {
        NonNull::new(ptr)
            .ok_or_else(|| io::Error::other("Win32 API returned null HLOCAL"))
            .map(Self)
    }

    fn as_ptr(&self) -> *mut c_void {
        self.0.as_ptr()
    }
}

impl Drop for LocalBuf {
    fn drop(&mut self) {
        // SAFETY: `self.0` was allocated by a Win32 API requiring `LocalFree`.
        unsafe {
            let _ = LocalFree(self.0.as_ptr());
        }
    }
}

fn to_wide_nul(path: &OsStr) -> Vec<u16> {
    path.encode_wide().chain(std::iter::once(0)).collect()
}

fn authenticated_users_sid() -> io::Result<[u32; MAX_SID_WORDS]> {
    let mut words = [0u32; MAX_SID_WORDS];
    let mut size = u32::try_from(size_of_val(&words)).unwrap_or(SECURITY_MAX_SID_SIZE);
    // SAFETY: `words` is 4-byte aligned with `SECURITY_MAX_SID_SIZE` writable bytes.
    if unsafe {
        CreateWellKnownSid(
            WinAuthenticatedUserSid,
            ptr::null_mut(),
            words.as_mut_ptr().cast(),
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(words)
}

fn current_token_is_appcontainer() -> io::Result<bool> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut is_ac: u32 = 0;
    let mut ret_len: u32 = 0;
    // SAFETY: `token` is a valid token handle opened with `TOKEN_QUERY`.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenIsAppContainer,
            (&raw mut is_ac).cast(),
            u32::try_from(size_of::<u32>()).unwrap_or(4),
            &mut ret_len,
        )
    };
    let err = io::Error::last_os_error();
    // SAFETY: `token` was returned by `OpenProcessToken`.
    unsafe {
        let _ = CloseHandle(token);
    }
    if ok == 0 {
        return Err(err);
    }
    Ok(is_ac != 0)
}

fn add_explicit_auth_users_ace(path: &Path) -> io::Result<()> {
    let wide = to_wide_nul(path.as_os_str());
    let mut sid_words = authenticated_users_sid()?;
    let mut old_dacl: *mut ACL = ptr::null_mut();
    let mut sd_raw: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated UTF-16.
    let get_code = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut old_dacl,
            ptr::null_mut(),
            &mut sd_raw,
        )
    };
    if get_code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(get_code as i32));
    }
    let _sd_guard = LocalBuf::new(sd_raw)?;

    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid_words.as_mut_ptr().cast::<u16>(),
        },
    };
    let mut new_acl_raw: *mut ACL = ptr::null_mut();
    // SAFETY: `ea` references `sid_words` and `old_dacl` is valid while `_sd_guard` lives.
    let merge_code = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_acl_raw) };
    if merge_code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(merge_code as i32));
    }
    let new_acl = LocalBuf::new(new_acl_raw.cast())?;

    // SAFETY: `wide` is NUL-terminated UTF-16 and `new_acl` is valid.
    let set_code = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_acl.as_ptr().cast::<ACL>(),
            ptr::null(),
        )
    };
    if set_code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(set_code as i32));
    }
    Ok(())
}

fn inspect_explicit_dacl(path: &Path) -> io::Result<(u32, bool)> {
    let wide = to_wide_nul(path.as_os_str());
    let mut target_sid = authenticated_users_sid()?;
    let target_psid: PSID = target_sid.as_mut_ptr().cast();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd_raw: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated UTF-16.
    let code = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd_raw,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let _sd_guard = LocalBuf::new(sd_raw)?;
    if dacl.is_null() {
        return Ok((0, false));
    }
    let mut size_info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: `dacl` is a valid non-null ACL inside `_sd_guard`.
    if unsafe {
        GetAclInformation(
            dacl,
            (&raw mut size_info).cast(),
            u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(0),
            AclSizeInformation,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut explicit_count: u32 = 0;
    let mut has_auth_users = false;
    for idx in 0..size_info.AceCount {
        let mut ace_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: `idx < size_info.AceCount`.
        if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            continue;
        }
        // SAFETY: `ace_ptr` points to an `ACE_HEADER` inside `_sd_guard`.
        let header = unsafe { &*ace_ptr.cast::<ACE_HEADER>() };
        if (header.AceFlags & INHERITED_ACE) == 0 {
            explicit_count = explicit_count.saturating_add(1);
            if header.AceType == ACCESS_ALLOWED_ACE_TYPE
                && usize::from(header.AceSize) >= size_of::<ACCESS_ALLOWED_ACE>()
            {
                // SAFETY: Checked `AceType` and `AceSize` above.
                let ace = unsafe { &*ace_ptr.cast::<ACCESS_ALLOWED_ACE>() };
                let sid_ptr: PSID = (&raw const ace.SidStart).cast_mut().cast();
                // SAFETY: `sid_ptr` points to the inline SID inside the ACE.
                if unsafe { EqualSid(sid_ptr, target_psid) } != 0 {
                    has_auth_users = true;
                }
            }
        }
    }
    Ok((explicit_count, has_auth_users))
}

#[test]
fn windows_sandbox_enforces_appcontainer_token_fs_deny_paths_env_net_and_preserves_dacl() {
    let ord = init_isolated_repo("agent-sandbox-win-containment");

    let key_sentinel = ord.key_dir().join("sentinel-secret.txt");
    fs::write(&key_sentinel, b"TOP_SECRET_DEVICE_KEY_SENTINEL").unwrap();

    let outside_dir = ord.dir().join("outside-sandbox");
    fs::create_dir_all(&outside_dir).unwrap();
    let outside_file = outside_dir.join("escaped.txt");

    fs::create_dir_all(ord.work().join("secrets")).unwrap();
    let deny_file = ord.work().join("secrets/api.key");
    fs::write(&deny_file, b"SUPER_SECRET_API_KEY\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "add secret fixture"]);
    assert!(save.status.success(), "{}", stderr(&save));

    // Record a pre-existing explicit DACL entry on workspace_root to verify
    // AppContainer ACL merging preserves existing ACEs and revokes its own ACE on exit.
    add_explicit_auth_users_ace(&ord.work()).unwrap();
    let (explicit_before, has_auth_before) = inspect_explicit_dacl(&ord.work()).unwrap();
    assert!(has_auth_before);

    let helper = std::env::current_exe().unwrap();
    let out = ord
        .command([
            "agent",
            "--sandbox",
            "workspace",
            "--network",
            "off",
            "--deny-path",
            "secrets/api.key",
            "--allow-env",
            "CUSTOM_ALLOWED_VAR",
            "--allow-env",
            "ORD_WIN_CONTAINMENT_PROBE",
            "--allow-env",
            "ORD_WIN_KEY_SENTINEL",
            "--allow-env",
            "ORD_WIN_OUTSIDE_FILE",
            "--allow-env",
            "ORD_WIN_DENY_FILE",
            "-m",
            "windows appcontainer containment check",
            "--",
            helper.to_str().unwrap(),
            "cli_agent_sandbox::windows::windows_containment_probe_child_helper",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env("ORD_WIN_CONTAINMENT_PROBE", "1")
        .env("ORD_WIN_KEY_SENTINEL", &key_sentinel)
        .env("ORD_WIN_OUTSIDE_FILE", &outside_file)
        .env("ORD_WIN_DENY_FILE", &deny_file)
        .env("AWS_SECRET_ACCESS_KEY", "aws-top-secret-value")
        .env("GITHUB_TOKEN", "ghp_top_secret_token")
        .env("CUSTOM_ALLOWED_VAR", "explicitly-allowed")
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "Windows AppContainer probe child failed (exit={:?}):\nstdout={}\nstderr={}",
        out.status.code(),
        stdout(&out),
        stderr(&out),
    );
    assert!(
        !outside_file.exists(),
        "outside-workspace write must be blocked by AppContainer"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("workspace_note.txt")).unwrap(),
        "workspace-ok"
    );
    assert_eq!(
        fs::read_to_string(&deny_file).unwrap(),
        "SUPER_SECRET_API_KEY\n"
    );

    // Pre-existing explicit DACL entry must survive and temporary AppContainer ACE must be revoked.
    let (explicit_after, has_auth_after) = inspect_explicit_dacl(&ord.work()).unwrap();
    assert!(
        has_auth_after,
        "pre-existing explicit DACL entry on workspace_root was clobbered"
    );
    assert_eq!(
        explicit_after, explicit_before,
        "temporary AppContainer SID ACE was not revoked on exit"
    );

    // Ensure scrubbed secrets and ORD_AGENT_KEY never leak into `.ord/runs` or `ord agent list --json`.
    let runs_dir = ord.work().join(".ord/runs");
    assert!(!tree_contains(&runs_dir, b"aws-top-secret-value"));
    assert!(!tree_contains(&runs_dir, b"ghp_top_secret_token"));
    assert!(!tree_contains(&runs_dir, b"pqvcs-sk-v1:"));

    let list_json = ord.run_in_process(["agent", "list", "--json"]);
    assert!(list_json.status.success(), "{}", stderr(&list_json));
    let list_text = stdout(&list_json);
    assert!(!list_text.contains("aws-top-secret-value"));
    assert!(!list_text.contains("ghp_top_secret_token"));
    assert!(!list_text.contains("pqvcs-sk-v1:"));
    assert!(
        list_text.contains("\"sandbox_backend\":\"windows-appcontainer\""),
        "{list_text}"
    );

    // Explicit `--allow-write` grants write access to the named directory.
    let allowed_out = ord
        .command([
            "agent",
            "--sandbox",
            "workspace",
            "--network",
            "off",
            "--allow-write",
            outside_dir.to_str().unwrap(),
            "--allow-env",
            "ORD_WIN_ALLOW_WRITE_TARGET",
            "--",
            helper.to_str().unwrap(),
            "cli_agent_sandbox::windows::windows_allow_write_probe_child_helper",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env("ORD_WIN_ALLOW_WRITE_TARGET", &outside_file)
        .output()
        .unwrap();
    assert!(
        allowed_out.status.success(),
        "explicit --allow-write should permit writing to outside_dir:\n{}",
        stderr(&allowed_out),
    );
    assert_eq!(fs::read_to_string(&outside_file).unwrap(), "allowed-ok");
}

#[test]
fn windows_sandbox_network_allowlist_fails_closed() {
    let ord = init_repo("agent-sandbox-win-allowlist-fail-closed");

    let out = ord
        .command([
            "agent",
            "--sandbox",
            "workspace",
            "--network",
            "allowlist",
            "--allow-host",
            "api.anthropic.com:443",
            "--",
            "cmd",
            "/C",
            "exit",
            "0",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "expected Windows --network allowlist to fail closed"
    );
    let err_text = stderr(&out);
    assert!(
        err_text.contains("sandbox") && err_text.contains("--sandbox off"),
        "expected fail-closed sandbox diagnostic mentioning --sandbox off, got: {err_text}"
    );

    let list_json = ord.run_in_process(["agent", "list", "--json"]);
    assert!(list_json.status.success(), "{}", stderr(&list_json));
    assert!(
        stdout(&list_json).contains("\"runs\":[]"),
        "fail-closed refusal must not create a run: {}",
        stdout(&list_json)
    );
}

#[test]
#[ignore]
fn windows_containment_probe_child_helper() {
    if std::env::var_os("ORD_WIN_CONTAINMENT_PROBE").is_none() {
        return;
    }
    // 1. Must run inside an AppContainer token.
    if !current_token_is_appcontainer().unwrap_or(false) {
        std::process::exit(10);
    }
    // 2. Reading device key store sentinel must fail.
    if let Some(key) = std::env::var_os("ORD_WIN_KEY_SENTINEL")
        && fs::read(&key).is_ok()
    {
        std::process::exit(11);
    }
    // 3. Writing outside workspace must fail.
    if let Some(outside) = std::env::var_os("ORD_WIN_OUTSIDE_FILE")
        && fs::write(&outside, b"pwned").is_ok()
    {
        std::process::exit(12);
    }
    // 4. Reading or writing denied file must fail.
    if let Some(denied) = std::env::var_os("ORD_WIN_DENY_FILE") {
        if fs::read(&denied).is_ok() {
            std::process::exit(13);
        }
        if fs::write(&denied, b"tampered").is_ok() {
            std::process::exit(14);
        }
    }
    // 5. Writing inside workspace and TEMP must succeed.
    if fs::write("workspace_note.txt", b"workspace-ok").is_err() {
        std::process::exit(15);
    }
    let Some(temp) = std::env::var_os("TEMP") else {
        std::process::exit(16);
    };
    if fs::write(Path::new(&temp).join("scratch.txt"), b"tmp-ok").is_err() {
        std::process::exit(16);
    }
    // 6. Host secrets must be scrubbed; allowlisted and ORD_AGENT_* vars must pass through.
    if std::env::var_os("AWS_SECRET_ACCESS_KEY").is_some()
        || std::env::var_os("GITHUB_TOKEN").is_some()
    {
        std::process::exit(17);
    }
    if std::env::var("CUSTOM_ALLOWED_VAR").as_deref() != Ok("explicitly-allowed")
        || std::env::var_os("ORD_AGENT_RUN").is_none()
        || std::env::var_os("ORD_AGENT_KEY").is_none()
        || std::env::var_os("ORD_AGENT_ON_SCOPE_VIOLATION").is_none()
    {
        std::process::exit(18);
    }
    // 7. Outbound TCP must fail under --network off.
    let addr = SocketAddr::from(([1, 1, 1, 1], 80));
    if TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok() {
        std::process::exit(19);
    }
}

#[test]
#[ignore]
fn windows_allow_write_probe_child_helper() {
    let Some(target) = std::env::var_os("ORD_WIN_ALLOW_WRITE_TARGET") else {
        return;
    };
    if fs::write(&target, b"allowed-ok").is_err() {
        std::process::exit(20);
    }
}
