//! Linux native OS sandbox driver using Landlock LSM + unprivileged user,
//! mount, and network namespaces, with `bwrap` (`bubblewrap`) fallback.
//!
//! This module is one of the small FFI-isolated modules allowed to use `unsafe`
//! for Linux namespace, mount, `pivot_root`, and Landlock syscalls. All mount
//! paths and `CString` buffers are prepared before `fork()` so the `pre_exec`
//! hook performs zero heap allocations.

#![allow(unsafe_code)]

use std::ffi::{CString, OsStr, OsString};
use std::fs;
use std::io;
use std::mem;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;

use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};
use pqvcs_kernel::crypto::SecretKey;

use super::env::apply_sandboxed_env;
use super::proxy::AllowlistProxy;
use super::{sandbox_unavailable, PlatformGuard, SandboxBackend, SandboxConfig, SandboxedChild};
use crate::error::CliError;
use crate::prefs::ScopeViolationAction;

/// Unified Linux syscall numbers for Landlock (Linux 5.13+ across x86_64/aarch64/riscv64).
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

const LANDLOCK_FS_READ: u64 =
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
const LANDLOCK_FS_WRITE_V1: u64 = LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: libc::c_int,
}

/// Probes the kernel's Landlock ABI version, returning `0` if unsupported.
fn probe_landlock_abi() -> i32 {
    // SAFETY: `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`
    // is a read-only kernel feature query with no side effects.
    let res = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if res > 0 {
        i32::try_from(res).unwrap_or(1)
    } else {
        0
    }
}

/// Probes whether unprivileged `unshare(CLONE_NEWUSER | CLONE_NEWNS [| CLONE_NEWNET])`
/// works in a short-lived forked child so the parent's namespaces are untouched.
fn probe_userns(network: NetworkPolicy) -> bool {
    let mut flags = libc::CLONE_NEWUSER | libc::CLONE_NEWNS;
    if network == NetworkPolicy::Off {
        flags |= libc::CLONE_NEWNET;
    }
    // SAFETY: `fork` followed immediately by `unshare` and `_exit` in the child
    // is async-signal-safe and leaves the parent process state unchanged.
    unsafe {
        let pid = libc::fork();
        if pid < 0 {
            return false;
        }
        if pid == 0 {
            let rc = libc::unshare(flags);
            libc::_exit(if rc == 0 { 0 } else { 1 });
        }
        let mut status: libc::c_int = 0;
        let waited = libc::waitpid(pid, &mut status, 0);
        waited == pid && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
    }
}

/// Probes whether `bwrap` (`bubblewrap`) is installed on `PATH` and functional.
fn probe_bwrap(network: NetworkPolicy) -> bool {
    let Some(bwrap) = crate::executable::find_on_path(OsStr::new("bwrap")) else {
        return false;
    };
    let mut cmd = Command::new(bwrap);
    cmd.args(["--ro-bind", "/", "/"]);
    if network == NetworkPolicy::Off {
        cmd.arg("--unshare-net");
    }
    cmd.args(["--", "/bin/true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.status().is_ok_and(|s| s.success())
}

/// Probes the best available Linux native sandbox backend or fails closed.
pub(crate) fn probe_backend(
    mode: SandboxMode,
    network: NetworkPolicy,
) -> Result<SandboxBackend, CliError> {
    if probe_userns(network) {
        if probe_landlock_abi() >= 1 {
            return Ok(SandboxBackend::LinuxLandlockUserns);
        }
        return Ok(SandboxBackend::LinuxMountUserns);
    }
    if probe_bwrap(network) {
        return Ok(SandboxBackend::LinuxBwrap);
    }
    Err(sandbox_unavailable(
        mode,
        "unprivileged user namespaces and bubblewrap (bwrap) are unavailable on this Linux host",
        "enable unprivileged user namespaces (sysctl kernel.unprivileged_userns_clone=1 or on Ubuntu 24.04+ sysctl -w kernel.apparmor_restrict_unprivileged_userns=0), install bubblewrap (bwrap), or pass '--sandbox off' to explicitly run unconfined",
    ))
}

fn to_cstring(path: &Path) -> Result<CString, CliError> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| CliError::BadAgentArgs("sandbox path must not contain NUL bytes"))
}

/// Reads existing mount flags for `path` via `statvfs` so `MS_BIND | MS_REMOUNT | MS_RDONLY`
/// preserves locked flags in unprivileged user namespaces.
fn read_mount_flags(path: &CString) -> libc::c_ulong {
    let mut vfs: libc::statvfs = unsafe { mem::zeroed() };
    let rc = unsafe { libc::statvfs(path.as_ptr(), &mut vfs) };
    if rc != 0 {
        return 0;
    }
    let preserve = (libc::MS_NOSUID
        | libc::MS_NODEV
        | libc::MS_NOEXEC
        | libc::MS_NOATIME
        | libc::MS_NODIRATIME
        | libc::MS_RELATIME) as libc::c_ulong;
    (vfs.f_flag as libc::c_ulong) & preserve
}

/// Joins an absolute host `path` underneath `staging_dir`.
fn staged_path(staging_dir: &Path, abs_path: &Path) -> PathBuf {
    let mut out = staging_dir.to_path_buf();
    for comp in abs_path.components() {
        if let Component::Normal(part) = comp {
            out.push(part);
        }
    }
    out
}

/// Collects every ancestor directory inside `staging_dir` needed before
/// mounting onto `abs_path`.
fn push_staged_ancestors(
    staging_dir: &Path,
    abs_path: &Path,
    include_leaf: bool,
    out: &mut Vec<CString>,
) -> Result<(), CliError> {
    let mut cur = staging_dir.to_path_buf();
    let comps: Vec<&OsStr> = abs_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p),
            _ => None,
        })
        .collect();
    let limit = if include_leaf {
        comps.len()
    } else {
        comps.len().saturating_sub(1)
    };
    for part in comps.iter().take(limit) {
        cur.push(part);
        let cstr = to_cstring(&cur)?;
        if !out.contains(&cstr) {
            out.push(cstr);
        }
    }
    Ok(())
}

struct MountBind {
    src: CString,
    dst: CString,
    ro_flags: Option<libc::c_ulong>,
}

struct SymlinkEntry {
    target: CString,
    linkpath: CString,
}

struct LinuxMountPlan {
    unshare_flags: libc::c_int,
    uid_map: CString,
    gid_map: CString,
    staging_dir: CString,
    old_root: CString,
    deny_file_src: CString,
    mkdir_dirs: Vec<CString>,
    symlinks: Vec<SymlinkEntry>,
    top_mounts: Vec<MountBind>,
    extra_ro_mounts: Vec<MountBind>,
    rw_mounts: Vec<MountBind>,
    deny_dirs: Vec<CString>,
    deny_files: Vec<CString>,
    target_cwd: CString,
    landlock_abi: i32,
    landlock_rw: Vec<CString>,
}

pub(super) const STRICT_SYSTEM_DIRS: &[&str] = &[
    "usr", "bin", "sbin", "lib", "lib64", "lib32", "etc", "opt", "run",
];

fn build_mount_plan(
    program: &OsStr,
    child_dir: Option<&Path>,
    config: &SandboxConfig,
    staging_dir: &Path,
    landlock_abi: i32,
) -> Result<LinuxMountPlan, CliError> {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let uid_map = CString::new(format!("{uid} {uid} 1\n"))
        .map_err(|_| CliError::BadAgentArgs("invalid uid map"))?;
    let gid_map = CString::new(format!("{gid} {gid} 1\n"))
        .map_err(|_| CliError::BadAgentArgs("invalid gid map"))?;

    let mut unshare_flags = libc::CLONE_NEWUSER | libc::CLONE_NEWNS;
    if config.network == NetworkPolicy::Off {
        unshare_flags |= libc::CLONE_NEWNET;
    }

    let mut mkdir_dirs: Vec<CString> = Vec::new();
    let mut symlinks: Vec<SymlinkEntry> = Vec::new();
    let mut top_mounts: Vec<MountBind> = Vec::new();
    let mut extra_ro_mounts: Vec<MountBind> = Vec::new();
    let mut rw_mounts: Vec<MountBind> = Vec::new();
    let mut deny_dirs: Vec<CString> = Vec::new();
    let mut deny_files: Vec<CString> = Vec::new();
    let mut landlock_rw: Vec<CString> = Vec::new();

    // Enumerate host `/` entries.
    let root_entries = fs::read_dir("/").map_err(|e| CliError::io(Path::new("/"), e))?;
    for entry in root_entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let host_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&host_path) else {
            continue;
        };
        let dst_path = staging_dir.join(&name);

        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(&host_path)
                && (config.mode == SandboxMode::Workspace
                    || STRICT_SYSTEM_DIRS.contains(&name_str.as_ref()))
            {
                symlinks.push(SymlinkEntry {
                    target: to_cstring(&target)?,
                    linkpath: to_cstring(&dst_path)?,
                });
            }
            continue;
        }
        if !meta.is_dir() {
            continue;
        }
        if name_str == "dev" || name_str == "proc" {
            let src = to_cstring(&host_path)?;
            let dst = to_cstring(&dst_path)?;
            mkdir_dirs.push(dst.clone());
            top_mounts.push(MountBind {
                src,
                dst,
                ro_flags: None,
            });
            continue;
        }
        let include = match config.mode {
            SandboxMode::Workspace => true,
            SandboxMode::Strict => STRICT_SYSTEM_DIRS.contains(&name_str.as_ref()),
            SandboxMode::Off => true,
        };
        if include {
            let src = to_cstring(&host_path)?;
            let dst = to_cstring(&staged_path(staging_dir, &host_path))?;
            let flags = read_mount_flags(&src);
            mkdir_dirs.push(dst.clone());
            top_mounts.push(MountBind {
                src,
                dst,
                ro_flags: Some(flags),
            });
        }
    }

    // Keep /dev/shm read-only even though /dev is writable for /dev/null and /dev/pts.
    let dev_shm = Path::new("/dev/shm");
    if dev_shm.is_dir() {
        let src = to_cstring(dev_shm)?;
        let dst = to_cstring(&staged_path(staging_dir, dev_shm))?;
        let flags = read_mount_flags(&src);
        extra_ro_mounts.push(MountBind {
            src,
            dst,
            ro_flags: Some(flags),
        });
    }

    // In strict mode, also bind-mount read-only the executable parent, current_exe parent,
    // and any explicit --allow-read paths.
    if config.mode == SandboxMode::Strict {
        let mut ro_candidates: Vec<PathBuf> = config.allow_read.clone();
        if let Ok(exe) = std::env::current_exe()
            && let Some(parent) = exe.parent()
        {
            ro_candidates.push(parent.to_path_buf());
        }
        let prog_path = Path::new(program);
        if prog_path.is_absolute()
            && let Some(parent) = prog_path.parent()
        {
            ro_candidates.push(parent.to_path_buf());
        }
        for path in ro_candidates {
            let canonical = fs::canonicalize(&path).unwrap_or(path);
            if !canonical.is_dir() {
                continue;
            }
            push_staged_ancestors(staging_dir, &canonical, true, &mut mkdir_dirs)?;
            let src = to_cstring(&canonical)?;
            let dst = to_cstring(&staged_path(staging_dir, &canonical))?;
            let flags = read_mount_flags(&src);
            extra_ro_mounts.push(MountBind {
                src,
                dst,
                ro_flags: Some(flags),
            });
        }
    }

    // Read-write mounts: workspace_root, repo_dir, optional git_dir, temp_dir, and --allow-write.
    let mut rw_candidates = vec![
        config.workspace_root.clone(),
        config.repo_dir.clone(),
        config.temp_dir.clone(),
    ];
    if let Some(git_dir) = &config.git_dir {
        rw_candidates.push(git_dir.clone());
    }
    rw_candidates.extend(config.allow_write.iter().cloned());

    for path in rw_candidates {
        let canonical = fs::canonicalize(&path).unwrap_or(path);
        if !canonical.exists() {
            continue;
        }
        let is_dir = canonical.is_dir();
        push_staged_ancestors(staging_dir, &canonical, is_dir, &mut mkdir_dirs)?;
        let src = to_cstring(&canonical)?;
        let dst = to_cstring(&staged_path(staging_dir, &canonical))?;
        rw_mounts.push(MountBind {
            src: src.clone(),
            dst,
            ro_flags: None,
        });
        if !landlock_rw.contains(&src) {
            landlock_rw.push(src);
        }
    }

    // Denied locations: local device key store + concrete --deny-path targets.
    let mut denied_targets = vec![config.key_store_dir.clone()];
    denied_targets.extend(config.deny_paths.iter().cloned());
    for target in denied_targets {
        let resolved = fs::canonicalize(&target).unwrap_or(target);
        if !resolved.exists() {
            continue;
        }
        let dst = staged_path(staging_dir, &resolved);
        if resolved.is_dir() {
            push_staged_ancestors(staging_dir, &resolved, true, &mut mkdir_dirs)?;
            deny_dirs.push(to_cstring(&dst)?);
        } else {
            push_staged_ancestors(staging_dir, &resolved, false, &mut mkdir_dirs)?;
            deny_files.push(to_cstring(&dst)?);
        }
    }

    let cwd_path = child_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| config.workspace_root.clone());
    let cwd_canonical = fs::canonicalize(&cwd_path).unwrap_or(cwd_path);

    let old_root = to_cstring(&staging_dir.join(".ord_old_root"))?;
    let deny_file_src = to_cstring(&staging_dir.join(".ord_deny_file"))?;

    Ok(LinuxMountPlan {
        unshare_flags,
        uid_map,
        gid_map,
        staging_dir: to_cstring(staging_dir)?,
        old_root,
        deny_file_src,
        mkdir_dirs,
        symlinks,
        top_mounts,
        extra_ro_mounts,
        rw_mounts,
        deny_dirs,
        deny_files,
        target_cwd: to_cstring(&cwd_canonical)?,
        landlock_abi,
        landlock_rw,
    })
}

fn write_proc_file(path: &CStr, data: &[u8]) -> io::Result<()> {
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let written = unsafe { libc::write(fd, data.as_ptr().cast::<libc::c_void>(), data.len()) };
    let err = io::Error::last_os_error();
    unsafe {
        libc::close(fd);
    }
    if written < 0 {
        return Err(err);
    }
    Ok(())
}

use std::ffi::CStr;

/// Applies the precomputed Linux user/mount/network namespace and optional
/// Landlock restrictions inside `CommandExt::pre_exec`.
fn apply_mount_plan(plan: &LinuxMountPlan) -> io::Result<()> {
    unsafe {
        if libc::unshare(plan.unshare_flags) != 0 {
            return Err(io::Error::last_os_error());
        }
        write_proc_file(c"/proc/self/setgroups", b"deny")?;
        write_proc_file(c"/proc/self/uid_map", plan.uid_map.as_bytes())?;
        write_proc_file(c"/proc/self/gid_map", plan.gid_map.as_bytes())?;

        // Make all existing mounts private so changes never propagate to host.
        if libc::mount(
            ptr::null(),
            c"/".as_ptr(),
            ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            ptr::null(),
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }

        // Mount fresh tmpfs at staging_dir as the new root.
        if libc::mount(
            c"tmpfs".as_ptr(),
            plan.staging_dir.as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            c"size=64m,mode=0755".as_ptr().cast::<libc::c_void>(),
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }

        // Create precomputed directory tree inside staging_dir.
        for dir in &plan.mkdir_dirs {
            let _ = libc::mkdir(dir.as_ptr(), 0o755);
        }
        for sym in &plan.symlinks {
            let _ = libc::symlink(sym.target.as_ptr(), sym.linkpath.as_ptr());
        }

        // Mount top-level host directories (read-only except /dev and /proc).
        for m in &plan.top_mounts {
            let _ = libc::mount(
                m.src.as_ptr(),
                m.dst.as_ptr(),
                ptr::null(),
                libc::MS_BIND | libc::MS_REC,
                ptr::null(),
            );
            if let Some(flags) = m.ro_flags {
                let _ = libc::mount(
                    ptr::null(),
                    m.dst.as_ptr(),
                    ptr::null(),
                    libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | flags,
                    ptr::null(),
                );
            }
        }

        // Extra read-only binds (strict mode).
        for m in &plan.extra_ro_mounts {
            let _ = libc::mount(
                m.src.as_ptr(),
                m.dst.as_ptr(),
                ptr::null(),
                libc::MS_BIND | libc::MS_REC,
                ptr::null(),
            );
            if let Some(flags) = m.ro_flags {
                let _ = libc::mount(
                    ptr::null(),
                    m.dst.as_ptr(),
                    ptr::null(),
                    libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | flags,
                    ptr::null(),
                );
            }
        }

        // Read-write binds (workspace_root, repo_dir, git_dir, temp_dir, --allow-write).
        for m in &plan.rw_mounts {
            if libc::mount(
                m.src.as_ptr(),
                m.dst.as_ptr(),
                ptr::null(),
                libc::MS_BIND | libc::MS_REC,
                ptr::null(),
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }

        // Overmount denied directories with an unreadable 0000 tmpfs.
        for dir in &plan.deny_dirs {
            if libc::mount(
                c"tmpfs".as_ptr(),
                dir.as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                c"size=4k,mode=0000".as_ptr().cast::<libc::c_void>(),
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }

        // Overmount denied regular files with a 0000 empty file.
        if !plan.deny_files.is_empty() {
            let fd = libc::open(
                plan.deny_file_src.as_ptr(),
                libc::O_CREAT | libc::O_RDWR | libc::O_TRUNC,
                0o000 as libc::c_uint,
            );
            if fd >= 0 {
                let _ = libc::fchmod(fd, 0o000);
                libc::close(fd);
            }
            for file in &plan.deny_files {
                // Ensure mountpoint file exists if parent was freshly created.
                let mfd = libc::open(
                    file.as_ptr(),
                    libc::O_CREAT | libc::O_RDONLY,
                    0o600 as libc::c_uint,
                );
                if mfd >= 0 {
                    libc::close(mfd);
                }
                if libc::mount(
                    plan.deny_file_src.as_ptr(),
                    file.as_ptr(),
                    ptr::null(),
                    libc::MS_BIND,
                    ptr::null(),
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
        }

        // Pivot root into staging_dir and detach old root.
        let _ = libc::mkdir(plan.old_root.as_ptr(), 0o700);
        if libc::syscall(
            libc::SYS_pivot_root,
            plan.staging_dir.as_ptr(),
            plan.old_root.as_ptr(),
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        if libc::chdir(plan.target_cwd.as_ptr()) != 0 {
            let _ = libc::chdir(c"/".as_ptr());
        }
        let _ = libc::umount2(c"/.ord_old_root".as_ptr(), libc::MNT_DETACH);
        let _ = libc::rmdir(c"/.ord_old_root".as_ptr());
        let _ = libc::unlink(c"/.ord_deny_file".as_ptr());

        // Defense-in-depth: apply Landlock LSM ruleset if the kernel supports it.
        if plan.landlock_abi >= 1 {
            apply_landlock(plan)?;
        }
    }
    Ok(())
}

unsafe fn apply_landlock(plan: &LinuxMountPlan) -> io::Result<()> {
    let mut handled = LANDLOCK_FS_READ | LANDLOCK_FS_WRITE_V1;
    if plan.landlock_abi >= 2 {
        handled |= LANDLOCK_ACCESS_FS_REFER;
    }
    if plan.landlock_abi >= 3 {
        handled |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    let attr = LandlockRulesetAttr {
        handled_access_fs: handled,
    };
    let ruleset_fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            (&raw const attr).cast::<libc::c_void>(),
            mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    };
    if ruleset_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let ruleset_fd = ruleset_fd as libc::c_int;

    // Allow read-only across the already-pivoted root (denied paths are already 0000 tmpfs).
    let rw_access = handled;
    unsafe {
        add_landlock_path_rule(ruleset_fd, c"/", LANDLOCK_FS_READ);
        // Allow read-write only on approved writable roots and /dev/null.
        add_landlock_path_rule(ruleset_fd, c"/dev", rw_access);
        for rw in &plan.landlock_rw {
            add_landlock_path_rule(ruleset_fd, rw.as_c_str(), rw_access);
        }
    }

    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(ruleset_fd) };
        return Err(err);
    }
    let res = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
    let err = io::Error::last_os_error();
    unsafe { libc::close(ruleset_fd) };
    if res != 0 {
        return Err(err);
    }
    Ok(())
}

unsafe fn add_landlock_path_rule(ruleset_fd: libc::c_int, path: &CStr, access: u64) {
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return;
    }
    let rule = LandlockPathBeneathAttr {
        allowed_access: access,
        parent_fd: fd,
    };
    let _ = unsafe {
        libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            (&raw const rule).cast::<libc::c_void>(),
            0u32,
        )
    };
    unsafe { libc::close(fd) };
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
    if backend == SandboxBackend::LinuxBwrap {
        return super::linux_bwrap::spawn_bwrap(
            program,
            operands,
            run,
            secret,
            on_scope_violation,
            child_dir,
            config,
            allowlist_proxy,
        );
    }

    let run_hex = hex::encode(run);
    let prefix = run_hex.get(..12).unwrap_or(run_hex.as_str());
    let staging_dir =
        std::env::temp_dir().join(format!("ord-agent-root-{prefix}-{}", std::process::id()));
    fs::create_dir_all(&staging_dir).map_err(|e| CliError::io(staging_dir.as_path(), e))?;
    let _ = fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700));
    let staging_canonical = fs::canonicalize(&staging_dir).unwrap_or(staging_dir);

    let landlock_abi = (backend == SandboxBackend::LinuxLandlockUserns)
        .then(probe_landlock_abi)
        .unwrap_or(0);
    let plan = build_mount_plan(program, child_dir, config, &staging_canonical, landlock_abi)?;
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
    cmd.process_group(0);

    // SAFETY: `apply_mount_plan` uses only precomputed `CString`s and raw
    // Linux syscalls (`unshare`, `mount`, `pivot_root`, `chdir`, `umount2`,
    // `prctl`, `landlock_*`) without heap allocation after `fork()`.
    unsafe {
        cmd.pre_exec(move || apply_mount_plan(&plan));
    }

    let child = cmd
        .spawn()
        .map_err(|e| CliError::io(Path::new(program), e))?;
    let temp_dirs = vec![config.temp_dir.clone(), staging_canonical];
    let guard = match allowlist_proxy {
        Some(proxy) => PlatformGuard::Proxy {
            _proxy: proxy,
            temp_dirs,
        },
        None => PlatformGuard::TempDirs(temp_dirs),
    };
    Ok(SandboxedChild {
        child,
        backend,
        guard,
    })
}
