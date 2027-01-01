use std::ffi::{OsStr, OsString};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};

use super::linux::STRICT_SYSTEM_DIRS;
use super::linux_bwrap::build_bwrap_args;
use super::SandboxConfig;

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn bwrap_strict_mode_omits_root_ro_bind_and_includes_system_dirs_and_allow_read() {
    let base = std::env::temp_dir().join(format!("ord-bwrap-strict-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("work/.ord")).unwrap();
    std::fs::create_dir_all(base.join("tmp")).unwrap();
    std::fs::create_dir_all(base.join("allow-read-dir")).unwrap();
    std::fs::create_dir_all(base.join("custom-bin")).unwrap();
    std::fs::create_dir_all(base.join("proxy-fallback")).unwrap();
    let _cleanup = TempDirGuard(base.clone());

    let canonical_base = std::fs::canonicalize(&base).unwrap();
    let allow_read_dir = canonical_base.join("allow-read-dir");
    let custom_bin_dir = canonical_base.join("custom-bin");
    let custom_prog = custom_bin_dir.join("agent-tool");
    let proxy_fallback_dir = canonical_base.join("proxy-fallback");

    let strict_cfg = SandboxConfig {
        mode: SandboxMode::Strict,
        network: NetworkPolicy::Off,
        network_allowlist: Vec::new(),
        workspace_root: canonical_base.join("work"),
        repo_dir: canonical_base.join("work/.ord"),
        git_dir: None,
        key_store_dir: canonical_base.join("nonexistent-keys"),
        deny_paths: Vec::new(),
        allow_read: vec![allow_read_dir.clone()],
        allow_write: Vec::new(),
        allow_env: Vec::new(),
        temp_dir: canonical_base.join("tmp"),
        budget: Default::default(),
    };

    let args = build_bwrap_args(&strict_cfg, custom_prog.as_os_str(), None, None, None).unwrap();

    // Must NOT emit `--ro-bind / /` in strict mode.
    let has_root_ro_bind = args
        .windows(3)
        .any(|w| w[0] == "--ro-bind" && w[1] == "/" && w[2] == "/");
    assert!(
        !has_root_ro_bind,
        "strict mode must not emit `--ro-bind / /`: {args:?}"
    );

    // Every present STRICT_SYSTEM_DIRS entry on `/` must be emitted as `--ro-bind` (dir)
    // or `--symlink` (symlink).
    for name in STRICT_SYSTEM_DIRS {
        let host_path = Path::new("/").join(name);
        let Ok(meta) = std::fs::symlink_metadata(&host_path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(&host_path).unwrap();
            let has_symlink = args.windows(3).any(|w| {
                w[0] == "--symlink" && w[1] == target.as_os_str() && w[2] == host_path.as_os_str()
            });
            assert!(
                has_symlink,
                "expected `--symlink {target:?} {host_path:?}` in strict args: {args:?}"
            );
        } else if meta.is_dir() {
            let has_ro = args.windows(3).any(|w| {
                w[0] == "--ro-bind"
                    && w[1] == host_path.as_os_str()
                    && w[2] == host_path.as_os_str()
            });
            assert!(
                has_ro,
                "expected `--ro-bind {host_path:?} {host_path:?}` in strict args: {args:?}"
            );
        }
    }

    // Must include `allow_read`, `current_exe()` parent, and absolute `program` parent.
    let mut expected_ro = vec![allow_read_dir, custom_bin_dir];
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        expected_ro.push(std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf()));
    }
    for dir in expected_ro {
        let has_ro = args
            .windows(3)
            .any(|w| w[0] == "--ro-bind" && w[1] == dir.as_os_str() && w[2] == dir.as_os_str());
        assert!(
            has_ro,
            "expected `--ro-bind {dir:?} {dir:?}` in strict args: {args:?}"
        );
    }

    // Allowlist mode in strict mode must emit `--unshare-net` and bind `extra_bind_dir`.
    let mut allowlist_cfg = strict_cfg.clone();
    allowlist_cfg.network = NetworkPolicy::Allowlist;
    let allowlist_args = build_bwrap_args(
        &allowlist_cfg,
        OsStr::new("/bin/true"),
        None,
        None,
        Some(proxy_fallback_dir.as_path()),
    )
    .unwrap();
    assert!(allowlist_args.contains(&OsString::from("--unshare-net")));
    let has_extra_bind = allowlist_args.windows(3).any(|w| {
        w[0] == "--bind"
            && w[1] == proxy_fallback_dir.as_os_str()
            && w[2] == proxy_fallback_dir.as_os_str()
    });
    assert!(
        has_extra_bind,
        "allowlist mode must bind extra proxy socket dir: {allowlist_args:?}"
    );

    // Workspace mode must still emit `--ro-bind / /`.
    let mut workspace_cfg = strict_cfg;
    workspace_cfg.mode = SandboxMode::Workspace;
    let ws_args =
        build_bwrap_args(&workspace_cfg, OsStr::new("/bin/true"), None, None, None).unwrap();
    let ws_has_root_ro_bind = ws_args
        .windows(3)
        .any(|w| w[0] == "--ro-bind" && w[1] == "/" && w[2] == "/");
    assert!(
        ws_has_root_ro_bind,
        "workspace mode must keep `--ro-bind / /`: {ws_args:?}"
    );
    assert!(ws_args.contains(&OsString::from("--unshare-net")));
}

#[test]
fn bwrap_overmounts_denied_directories_and_regular_files_including_symlinks() {
    let base = std::env::temp_dir().join(format!("ord-bwrap-deny-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let _cleanup = TempDirGuard(base.clone());

    let real_root = std::fs::canonicalize(&base).unwrap().join("real");
    let link_root = base.join("link");
    std::fs::create_dir_all(real_root.join("work/.ord")).unwrap();
    std::fs::create_dir_all(real_root.join("work/secret-dir")).unwrap();
    std::fs::write(real_root.join("work/secret.env"), b"TOP_SECRET=1\n").unwrap();
    std::fs::create_dir_all(real_root.join("keys")).unwrap();
    std::fs::create_dir_all(real_root.join("tmp")).unwrap();
    symlink(&real_root, &link_root).unwrap();

    let deny_file_src = real_root.join(".ord_deny_file");
    std::fs::write(&deny_file_src, b"").unwrap();

    let cfg = SandboxConfig {
        mode: SandboxMode::Strict,
        network: NetworkPolicy::Off,
        network_allowlist: Vec::new(),
        workspace_root: link_root.join("work"),
        repo_dir: link_root.join("work/.ord"),
        git_dir: None,
        key_store_dir: link_root.join("keys"),
        deny_paths: vec![
            link_root.join("work/secret.env"),
            link_root.join("work/secret-dir"),
        ],
        allow_read: Vec::new(),
        allow_write: Vec::new(),
        allow_env: Vec::new(),
        temp_dir: link_root.join("tmp"),
        budget: Default::default(),
    };

    let args = build_bwrap_args(
        &cfg,
        OsStr::new("/bin/true"),
        Some(&link_root.join("work")),
        Some(&deny_file_src),
        None,
    )
    .unwrap();

    let canon_work = real_root.join("work");
    let canon_keys = real_root.join("keys");
    let canon_secret_dir = real_root.join("work/secret-dir");
    let canon_secret_file = real_root.join("work/secret.env");

    let work_bind_pos = args
        .windows(3)
        .position(|w| {
            w[0] == "--bind" && w[1] == canon_work.as_os_str() && w[2] == canon_work.as_os_str()
        })
        .unwrap_or_else(|| panic!("missing canonical workspace `--bind`: {args:?}"));

    let keys_deny_pos = args
        .windows(4)
        .position(|w| {
            w[0] == "--perms"
                && w[1] == "0000"
                && w[2] == "--tmpfs"
                && w[3] == canon_keys.as_os_str()
        })
        .unwrap_or_else(|| panic!("missing key_store_dir `--perms 0000 --tmpfs`: {args:?}"));

    let dir_deny_pos = args
        .windows(4)
        .position(|w| {
            w[0] == "--perms"
                && w[1] == "0000"
                && w[2] == "--tmpfs"
                && w[3] == canon_secret_dir.as_os_str()
        })
        .unwrap_or_else(|| panic!("missing secret-dir `--perms 0000 --tmpfs`: {args:?}"));

    let file_deny_pos = args
        .windows(3)
        .position(|w| {
            w[0] == "--ro-bind"
                && w[1] == deny_file_src.as_os_str()
                && w[2] == canon_secret_file.as_os_str()
        })
        .unwrap_or_else(|| panic!("missing secret.env `--ro-bind <deny_file_src>`: {args:?}"));

    assert!(
        keys_deny_pos > work_bind_pos
            && dir_deny_pos > work_bind_pos
            && file_deny_pos > work_bind_pos,
        "all deny overmounts must appear after workspace `--bind`: {args:?}"
    );

    let has_canon_chdir = args
        .windows(2)
        .any(|w| w[0] == "--chdir" && w[1] == canon_work.as_os_str());
    assert!(
        has_canon_chdir,
        "expected canonical `--chdir {canon_work:?}`: {args:?}"
    );
}
