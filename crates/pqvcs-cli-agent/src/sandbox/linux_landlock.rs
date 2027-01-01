//! Linux Landlock LSM filesystem restriction helpers for `ord agent`.
//!
//! This small FFI-isolated module is allowed to use `unsafe` for raw Landlock
//! syscalls (`landlock_create_ruleset`, `landlock_add_rule`,
//! `landlock_restrict_self`, and `prctl(PR_SET_NO_NEW_PRIVS)`). All functions
//! perform zero heap allocations so they are safe to invoke inside `pre_exec`.

#![allow(unsafe_code)]

use std::ffi::{CStr, CString};
use std::io;
use std::mem;
use std::ptr;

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
pub(super) fn probe_landlock_abi() -> i32 {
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

/// Applies the Landlock LSM filesystem ruleset for `landlock_abi` and
/// `landlock_rw` writable roots inside `pre_exec`.
pub(super) unsafe fn apply_landlock(landlock_abi: i32, landlock_rw: &[CString]) -> io::Result<()> {
    let mut handled = LANDLOCK_FS_READ | LANDLOCK_FS_WRITE_V1;
    if landlock_abi >= 2 {
        handled |= LANDLOCK_ACCESS_FS_REFER;
    }
    if landlock_abi >= 3 {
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
        for rw in landlock_rw {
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
