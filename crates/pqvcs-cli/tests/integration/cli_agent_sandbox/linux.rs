//! End-to-end Linux namespace mount-flag and fail-closed remount integration tests for `ord agent`.

use std::fs;
use std::process::Command;

use pqvcs_cli_test_support::{binary, stderr, stdout};

use super::init_isolated_repo;

#[test]
fn sandbox_strict_allow_read_strictatime_nodiratime_mount_stays_read_only() {
    // Skip gracefully when unprivileged user+mount namespaces are blocked by the host.
    let probe = Command::new("unshare").args(["-Urm", "true"]).output();
    let Ok(probe_out) = probe else {
        return;
    };
    if !probe_out.status.success() {
        return;
    }

    let ord = init_isolated_repo("agent-sandbox-strictatime-nodiratime");
    let ro_mnt = ord.dir().join("strictatime-ro-mnt");
    fs::create_dir_all(&ro_mnt).unwrap();

    let ord_bin = binary();

    // Mount a `strictatime,nodiratime` tmpfs inside `unshare -Urm` (which sets
    // MNT_LOCK_ATIME in nested user namespaces), run `ord agent --sandbox strict
    // --allow-read <mnt>`, and verify:
    // 1. Writing a canary file fails and `canary.txt` does NOT exist (either the
    //    remount succeeded as read-only or startup failed closed).
    // 2. Reading a seeded file succeeds, confirming `MS_STRICTATIME | MS_NODIRATIME`
    //    preserves locked atime flags so the read-only remount succeeds.
    let script = r#"
set -eu
mount -t tmpfs -o strictatime,nodiratime tmpfs "$RO_MNT"
printf 'seed-ok\n' > "$RO_MNT/seed.txt"

if "$ORD_BIN" -C "$REPO_DIR" agent --sandbox strict --allow-read "$RO_MNT" -- \
    sh -c 'echo canary-marker > "$1/canary.txt"' _ "$RO_MNT"; then
    echo "ERROR: write to --allow-read strictatime,nodiratime mount unexpectedly succeeded" >&2
    exit 10
fi

if [ -e "$RO_MNT/canary.txt" ]; then
    echo "ERROR: canary.txt was created on --allow-read strictatime,nodiratime mount" >&2
    exit 11
fi

read_out=$("$ORD_BIN" -C "$REPO_DIR" agent --sandbox strict --allow-read "$RO_MNT" -- \
    sh -c 'cat "$1/seed.txt"' _ "$RO_MNT")
if [ "$read_out" != "seed-ok" ]; then
    echo "ERROR: unexpected read output from --allow-read mount: $read_out" >&2
    exit 12
fi
"#;

    let out = Command::new("unshare")
        .args(["-Urm", "sh", "-c", script])
        .env("ORD_BIN", &ord_bin)
        .env("REPO_DIR", ord.work())
        .env("RO_MNT", &ro_mnt)
        .env("ORD_KEY_DIR", ord.key_dir())
        .env("HOME", ord.dir())
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "strictatime,nodiratime --allow-read regression test failed (exit={:?}):\nstdout={}\nstderr={}",
        out.status.code(),
        stdout(&out),
        stderr(&out),
    );
}
