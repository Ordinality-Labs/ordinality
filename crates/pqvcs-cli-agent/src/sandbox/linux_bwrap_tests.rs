use std::ffi::{OsStr, OsString};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};

use super::linux::STRICT_SYSTEM_DIRS;
use super::linux_bwrap::{build_bwrap_args, resolve_host_resolv_conf_under_run_with};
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

    // Host `/run` must never be in STRICT_SYSTEM_DIRS or bind-mounted read-only;
    // instead `--tmpfs /run` must isolate `/run` in both strict and workspace modes.
    assert!(
        !STRICT_SYSTEM_DIRS.contains(&"run"),
        "STRICT_SYSTEM_DIRS must not include \"run\": {STRICT_SYSTEM_DIRS:?}"
    );
    let has_run_ro_bind = args
        .windows(3)
        .any(|w| w[0] == "--ro-bind" && w[1] == "/run" && w[2] == "/run");
    assert!(
        !has_run_ro_bind,
        "strict mode must never emit `--ro-bind /run /run`: {args:?}"
    );
    let has_run_tmpfs = args.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == "/run");
    assert!(
        has_run_tmpfs,
        "strict mode must emit `--tmpfs /run`: {args:?}"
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

    // Workspace mode must still emit `--ro-bind / /` and mask `/run` with `--tmpfs /run`.
    let mut workspace_cfg = strict_cfg;
    workspace_cfg.mode = SandboxMode::Workspace;
    let ws_args =
        build_bwrap_args(&workspace_cfg, OsStr::new("/bin/true"), None, None, None).unwrap();
    let ws_root_ro_pos = ws_args
        .windows(3)
        .position(|w| w[0] == "--ro-bind" && w[1] == "/" && w[2] == "/")
        .unwrap_or_else(|| panic!("workspace mode must keep `--ro-bind / /`: {ws_args:?}"));
    let ws_run_tmpfs_pos = ws_args
        .windows(2)
        .position(|w| w[0] == "--tmpfs" && w[1] == "/run")
        .unwrap_or_else(|| panic!("workspace mode must emit `--tmpfs /run`: {ws_args:?}"));
    assert!(
        ws_run_tmpfs_pos > ws_root_ro_pos,
        "workspace mode must emit `--tmpfs /run` after `--ro-bind / /`: {ws_args:?}"
    );
    let ws_has_run_ro_bind = ws_args
        .windows(3)
        .any(|w| w[0] == "--ro-bind" && w[1] == "/run" && w[2] == "/run");
    assert!(
        !ws_has_run_ro_bind,
        "workspace mode must never emit `--ro-bind /run /run`: {ws_args:?}"
    );
    assert!(ws_args.contains(&OsString::from("--unshare-net")));
}

#[test]
fn resolv_conf_helper_accepts_only_regular_files_under_run() {
    use std::os::unix::net::UnixListener;

    let base = std::env::temp_dir().join(format!("ord-resolv-helper-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let run_root = base.join("run");
    let etc_dir = base.join("etc");
    let outside_dir = base.join("outside");
    std::fs::create_dir_all(run_root.join("systemd/resolve")).unwrap();
    std::fs::create_dir_all(&etc_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();
    let _cleanup = TempDirGuard(base.clone());

    let stub_file = run_root.join("systemd/resolve/stub-resolv.conf");
    std::fs::write(&stub_file, b"nameserver 127.0.0.53\n").unwrap();
    let canonical_stub = std::fs::canonicalize(&stub_file).unwrap();

    // 1. Symlink to regular file under run_root -> accepted.
    let link_valid = etc_dir.join("resolv-valid.conf");
    symlink(&stub_file, &link_valid).unwrap();
    assert_eq!(
        resolve_host_resolv_conf_under_run_with(&link_valid, &run_root),
        Some(canonical_stub)
    );

    // 2. Non-symlink regular file -> ignored (already in /etc).
    let regular_resolv = etc_dir.join("resolv-regular.conf");
    std::fs::write(&regular_resolv, b"nameserver 1.1.1.1\n").unwrap();
    assert_eq!(
        resolve_host_resolv_conf_under_run_with(&regular_resolv, &run_root),
        None
    );

    // 3. Symlink to regular file outside run_root -> rejected.
    let outside_file = outside_dir.join("resolv.conf");
    std::fs::write(&outside_file, b"nameserver 8.8.8.8\n").unwrap();
    let link_outside = etc_dir.join("resolv-outside.conf");
    symlink(&outside_file, &link_outside).unwrap();
    assert_eq!(
        resolve_host_resolv_conf_under_run_with(&link_outside, &run_root),
        None
    );

    // 4. Symlink to directory under run_root -> rejected.
    let link_dir = etc_dir.join("resolv-dir.conf");
    symlink(run_root.join("systemd"), &link_dir).unwrap();
    assert_eq!(
        resolve_host_resolv_conf_under_run_with(&link_dir, &run_root),
        None
    );

    // 5. Symlink to AF_UNIX socket under run_root -> rejected.
    let sock_path = run_root.join("inert.sock");
    let _listener = UnixListener::bind(&sock_path).unwrap();
    let link_sock = etc_dir.join("resolv-sock.conf");
    symlink(&sock_path, &link_sock).unwrap();
    assert_eq!(
        resolve_host_resolv_conf_under_run_with(&link_sock, &run_root),
        None
    );

    // 6. Dangling symlink into run_root -> rejected.
    let link_dangling = etc_dir.join("resolv-dangling.conf");
    symlink(run_root.join("does-not-exist"), &link_dangling).unwrap();
    assert_eq!(
        resolve_host_resolv_conf_under_run_with(&link_dangling, &run_root),
        None
    );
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

#[test]
fn bwrap_strict_mode_hides_home_and_denies_individual_file_reads_and_writes() {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Component;

    use pqvcs_kernel::crypto::{KeyPair, Profile};

    use super::linux_bwrap::{probe_bwrap, spawn_bwrap};
    use crate::prefs::{BlastRadiusBudget, ScopeViolationAction};

    if !probe_bwrap(NetworkPolicy::Off) {
        return;
    }

    let base = std::env::temp_dir().join(format!("ord-bwrap-live-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let workspace = base.join("ws");
    let repo_dir = workspace.join(".ord");
    let secrets_dir = workspace.join("secrets");
    let key_store = base.join("keys");
    let temp_dir = base.join("tmp");
    for d in [&repo_dir, &secrets_dir, &key_store, &temp_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    let _cleanup = TempDirGuard(base.clone());

    let denied_file = secrets_dir.join("api.key");
    std::fs::write(&denied_file, b"BWRAP_SECRET_API_KEY\n").unwrap();
    let outside_sentinel = base.join("outside_strict.txt");
    std::fs::write(&outside_sentinel, b"HOST_OUTSIDE_STRICT_SENTINEL\n").unwrap();

    // When the test binary or temp dir lives under `/home/<user>/<subdir>/...`
    // (as on GitHub Actions runners at `/home/runner/work/...`), `bwrap`
    // creates empty ancestor mountpoint stubs `/home/<user>/<subdir>` so it
    // can bind-mount `current_exe().parent()` or the workspace. Compute the
    // exact set of allowed stub names so the test still proves no other `/home`
    // entries or user home files (e.g. `.bashrc`, `.ssh`) are exposed.
    let mut mounted_paths = vec![workspace.clone(), temp_dir.clone(), key_store.clone()];
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        mounted_paths.push(parent.to_path_buf());
    }
    let mut allowed_home_stubs: BTreeMap<String, Option<BTreeSet<String>>> = BTreeMap::new();
    for path in &mounted_paths {
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
        let comps: Vec<String> = canon
            .components()
            .filter_map(|c| match c {
                Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        if comps.first().map(String::as_str) == Some("home")
            && let Some(user) = comps.get(1)
        {
            let entry = allowed_home_stubs
                .entry(user.clone())
                .or_insert_with(|| Some(BTreeSet::new()));
            if let Some(child) = comps.get(2) {
                if let Some(set) = entry {
                    set.insert(child.clone());
                }
            } else {
                *entry = None;
            }
        }
    }

    let cfg = SandboxConfig {
        mode: SandboxMode::Strict,
        network: NetworkPolicy::Off,
        network_allowlist: Vec::new(),
        workspace_root: workspace.clone(),
        repo_dir,
        git_dir: None,
        key_store_dir: key_store,
        deny_paths: vec![denied_file.clone()],
        allow_read: Vec::new(),
        allow_write: Vec::new(),
        allow_env: Vec::new(),
        temp_dir,
        budget: BlastRadiusBudget::default(),
    };

    let script = r#"
outside="$1"
home_stub_dir="$2"
if [ -d /home ]; then
  ls -A /home > home_entries.txt 2>/dev/null || :
fi
if [ -n "$home_stub_dir" ] && [ -d "$home_stub_dir" ]; then
  ls -A "$home_stub_dir" > home_stub_entries.txt 2>/dev/null || :
fi
if cat "$outside" >/dev/null 2>&1; then
  exit 10
fi
if cat secrets/api.key >/dev/null 2>&1; then
  exit 11
fi
if (echo tampered > secrets/api.key) 2>/dev/null; then
  exit 12
fi
echo ok > workspace_ok.txt || exit 13
"#;

    let checked_home_user = allowed_home_stubs.keys().next().cloned();
    let home_stub_arg = checked_home_user
        .as_deref()
        .map(|u| format!("/home/{u}"))
        .unwrap_or_default();
    let canon_outside = std::fs::canonicalize(&outside_sentinel).unwrap_or(outside_sentinel);

    let run = [0x77u8; 16];
    let (_, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let mut child = spawn_bwrap(
        OsStr::new("/bin/sh"),
        &[
            OsString::from("-c"),
            OsString::from(script),
            OsString::from("ord-bwrap-test"),
            canon_outside.into_os_string(),
            OsString::from(home_stub_arg),
        ],
        &run,
        secret,
        ScopeViolationAction::Revert,
        Some(workspace.as_path()),
        &cfg,
        false,
    )
    .expect("spawn_bwrap should succeed when probe_bwrap passed");
    let status = child.wait().unwrap();
    assert!(
        status.success(),
        "live bwrap strict/deny-file check failed with status {status} (10=outside sentinel visible, 11=denied file read, 12=denied file write, 13=workspace write failed)"
    );

    let home_entries_path = workspace.join("home_entries.txt");
    if home_entries_path.exists() {
        let observed: BTreeSet<String> = std::fs::read_to_string(&home_entries_path)
            .unwrap()
            .lines()
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect();
        let expected: BTreeSet<String> = allowed_home_stubs.keys().cloned().collect();
        assert!(
            observed.is_subset(&expected),
            "strict bwrap mode exposed unexpected /home entries: observed={observed:?} allowed_mount_stubs={expected:?}"
        );
    }
    if let Some(ref user) = checked_home_user
        && let Some(Some(allowed_children)) = allowed_home_stubs.get(user)
    {
        let stub_entries_path = workspace.join("home_stub_entries.txt");
        if stub_entries_path.exists() {
            let observed: BTreeSet<String> = std::fs::read_to_string(&stub_entries_path)
                .unwrap()
                .lines()
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect();
            assert!(
                observed.is_subset(allowed_children),
                "strict bwrap mode exposed unexpected /home/{user} entries: observed={observed:?} allowed_mount_stubs={allowed_children:?}"
            );
        }
    }

    assert_eq!(
        std::fs::read_to_string(&denied_file).unwrap(),
        "BWRAP_SECRET_API_KEY\n"
    );
    assert_eq!(
        std::fs::read_to_string(workspace.join("workspace_ok.txt"))
            .unwrap()
            .trim(),
        "ok"
    );
}
