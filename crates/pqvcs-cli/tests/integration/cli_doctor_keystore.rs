//! Integration tests for `ord doctor` keystore diagnostics when the configured
//! keystore path is not a directory.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_test_support::OrdHarness;

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let rel = path.strip_prefix(root).unwrap().to_path_buf();
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    out
}

fn assert_ok(out: &std::process::Output, label: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{label} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn doctor_continues_diagnostics_when_keystore_path_is_not_a_directory() {
    let run_with_file_keystore =
        |ord: &OrdHarness, key_file: &Path, args: &[&str]| -> std::process::Output {
            ord.run_in_process_with_env(
                &ord.work(),
                args,
                &[
                    ("PQVCS_KEY_DIR", None),
                    ("ORD_KEY_DIR", Some(key_file.as_os_str())),
                ],
            )
        };

    // 1. Inside a healthy repository with `ORD_KEY_DIR` pointing to a regular file.
    let ord_healthy = OrdHarness::new("doctor-nondir-keystore-healthy");
    assert_ok(&ord_healthy.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord_healthy.work().join("hello.txt"), b"hello\n").unwrap();
    assert_ok(
        &ord_healthy.run_in_process(["save", "-m", "initial"]),
        "save",
    );

    let healthy_key_file = ord_healthy.dir().join("keystore-regular-file");
    fs::write(&healthy_key_file, b"not a directory\n").unwrap();

    let healthy_ord_dir = ord_healthy.work().join(".ord");
    let before_healthy = snapshot_tree(&healthy_ord_dir);

    let healthy_human = run_with_file_keystore(&ord_healthy, &healthy_key_file, &["doctor"]);
    assert_eq!(
        healthy_human.status.code(),
        Some(1),
        "expected exit 1 on non-directory keystore inside healthy repo"
    );
    assert!(
        healthy_human.stderr.is_empty(),
        "expected empty stderr on doctor exit 1, got: {}",
        String::from_utf8_lossy(&healthy_human.stderr)
    );
    let healthy_human_stdout = String::from_utf8(healthy_human.stdout).unwrap();
    assert!(
        healthy_human_stdout.contains("doctor: unhealthy"),
        "expected doctor: unhealthy header:\n{healthy_human_stdout}"
    );
    assert!(
        !healthy_human_stdout.contains("doctor: healthy"),
        "must not print doctor: healthy when keystore check errors:\n{healthy_human_stdout}"
    );
    assert!(
        healthy_human_stdout.contains("[error] keystore:")
            && healthy_human_stdout.contains("[ok] repository:")
            && healthy_human_stdout.contains("preferences:")
            && healthy_human_stdout.contains("git:"),
        "expected all four checks in human output:\n{healthy_human_stdout}"
    );

    let healthy_json =
        run_with_file_keystore(&ord_healthy, &healthy_key_file, &["doctor", "--json"]);
    assert_eq!(
        healthy_json.status.code(),
        Some(1),
        "expected exit 1 on doctor --json with non-directory keystore inside healthy repo"
    );
    assert!(
        healthy_json.stderr.is_empty(),
        "expected empty stderr on doctor --json exit 1, got: {}",
        String::from_utf8_lossy(&healthy_json.stderr)
    );
    let healthy_json_stdout = String::from_utf8(healthy_json.stdout).unwrap();
    assert_eq!(
        healthy_json_stdout.lines().count(),
        1,
        "expected single complete JSON envelope on stdout:\n{healthy_json_stdout}"
    );
    assert_eq!(
        healthy_json_stdout.matches("\"name\":\"keystore\"").count(),
        1,
        "expected exactly one keystore check entry:\n{healthy_json_stdout}"
    );
    assert!(
        healthy_json_stdout.contains("\"schema\":\"ordinality.cli.v1\"")
            && healthy_json_stdout.contains("\"command\":\"doctor\"")
            && healthy_json_stdout.contains("\"ok\":true")
            && healthy_json_stdout.contains("\"schema\":\"ordinality.doctor.v1\"")
            && healthy_json_stdout.contains("\"healthy\":false")
            && healthy_json_stdout.contains("\"in_repository\":true")
            && healthy_json_stdout.contains("\"name\":\"keystore\",\"status\":\"error\"")
            && healthy_json_stdout.contains("\"name\":\"repository\",\"status\":\"ok\"")
            && healthy_json_stdout.contains("\"name\":\"preferences\",\"status\":\"ok\"")
            && healthy_json_stdout.contains("\"name\":\"git\""),
        "unexpected doctor --json payload inside healthy repo:\n{healthy_json_stdout}"
    );
    assert_eq!(
        before_healthy,
        snapshot_tree(&healthy_ord_dir),
        "ord doctor must not mutate .ord inside healthy repo"
    );

    // 2. Inside a corrupt repository with `ORD_KEY_DIR` pointing to a regular file.
    let ord_corrupt = OrdHarness::new("doctor-nondir-keystore-corrupt");
    assert_ok(&ord_corrupt.run_in_process(["init", "--no-git"]), "init");
    fs::write(
        ord_corrupt.work().join(".ord/config"),
        b"profile = invalid_value\n",
    )
    .unwrap();

    let corrupt_key_file = ord_corrupt.dir().join("keystore-regular-file");
    fs::write(&corrupt_key_file, b"not a directory\n").unwrap();

    let corrupt_ord_dir = ord_corrupt.work().join(".ord");
    let before_corrupt = snapshot_tree(&corrupt_ord_dir);

    let corrupt_human = run_with_file_keystore(&ord_corrupt, &corrupt_key_file, &["doctor"]);
    assert_eq!(
        corrupt_human.status.code(),
        Some(1),
        "expected exit 1 on non-directory keystore inside corrupt repo"
    );
    assert!(
        corrupt_human.stderr.is_empty(),
        "expected empty stderr on doctor exit 1, got: {}",
        String::from_utf8_lossy(&corrupt_human.stderr)
    );
    let corrupt_human_stdout = String::from_utf8(corrupt_human.stdout).unwrap();
    assert!(
        corrupt_human_stdout.contains("doctor: unhealthy"),
        "expected doctor: unhealthy header:\n{corrupt_human_stdout}"
    );
    assert!(
        !corrupt_human_stdout.contains("doctor: healthy"),
        "must not print doctor: healthy on concurrent errors:\n{corrupt_human_stdout}"
    );
    assert!(
        corrupt_human_stdout.contains("[error] keystore:")
            && corrupt_human_stdout.contains("[error] repository:")
            && corrupt_human_stdout.contains("preferences:")
            && corrupt_human_stdout.contains("git:"),
        "expected all four checks including both errors in human output:\n{corrupt_human_stdout}"
    );

    let corrupt_json =
        run_with_file_keystore(&ord_corrupt, &corrupt_key_file, &["doctor", "--json"]);
    assert_eq!(
        corrupt_json.status.code(),
        Some(1),
        "expected exit 1 on doctor --json with non-directory keystore inside corrupt repo"
    );
    assert!(
        corrupt_json.stderr.is_empty(),
        "expected empty stderr on doctor --json exit 1, got: {}",
        String::from_utf8_lossy(&corrupt_json.stderr)
    );
    let corrupt_json_stdout = String::from_utf8(corrupt_json.stdout).unwrap();
    assert_eq!(
        corrupt_json_stdout.lines().count(),
        1,
        "expected single complete JSON envelope on stdout:\n{corrupt_json_stdout}"
    );
    assert_eq!(
        corrupt_json_stdout.matches("\"name\":\"keystore\"").count(),
        1,
        "expected exactly one keystore check entry:\n{corrupt_json_stdout}"
    );
    assert!(
        corrupt_json_stdout.contains("\"healthy\":false")
            && corrupt_json_stdout.contains("\"in_repository\":true")
            && corrupt_json_stdout.contains("\"name\":\"keystore\",\"status\":\"error\"")
            && corrupt_json_stdout.contains("\"name\":\"repository\",\"status\":\"error\"")
            && corrupt_json_stdout.contains("\"name\":\"preferences\",\"status\":\"ok\"")
            && corrupt_json_stdout.contains("\"name\":\"git\""),
        "unexpected doctor --json payload inside corrupt repo:\n{corrupt_json_stdout}"
    );
    assert_eq!(
        before_corrupt,
        snapshot_tree(&corrupt_ord_dir),
        "ord doctor must not mutate .ord inside corrupt repo"
    );

    // 3. Outside any repository with `ORD_KEY_DIR` pointing to a regular file.
    let ord_outside = OrdHarness::new("doctor-nondir-keystore-outside");
    let outside_key_file = ord_outside.dir().join("keystore-regular-file");
    fs::write(&outside_key_file, b"not a directory\n").unwrap();

    let outside_human = run_with_file_keystore(&ord_outside, &outside_key_file, &["doctor"]);
    assert_eq!(
        outside_human.status.code(),
        Some(1),
        "expected exit 1 on non-directory keystore outside repo"
    );
    assert!(
        outside_human.stderr.is_empty(),
        "expected empty stderr on doctor exit 1, got: {}",
        String::from_utf8_lossy(&outside_human.stderr)
    );
    let outside_human_stdout = String::from_utf8(outside_human.stdout).unwrap();
    assert!(
        outside_human_stdout.contains("doctor: unhealthy"),
        "expected doctor: unhealthy header:\n{outside_human_stdout}"
    );
    assert!(
        outside_human_stdout.contains("[error] keystore:")
            && outside_human_stdout.contains("[info] repository: not inside an ord repository")
            && outside_human_stdout.contains("preferences:")
            && outside_human_stdout.contains("git:"),
        "expected all four checks in human output outside repo:\n{outside_human_stdout}"
    );

    let outside_json =
        run_with_file_keystore(&ord_outside, &outside_key_file, &["doctor", "--json"]);
    assert_eq!(
        outside_json.status.code(),
        Some(1),
        "expected exit 1 on doctor --json with non-directory keystore outside repo"
    );
    assert!(
        outside_json.stderr.is_empty(),
        "expected empty stderr on doctor --json exit 1, got: {}",
        String::from_utf8_lossy(&outside_json.stderr)
    );
    let outside_json_stdout = String::from_utf8(outside_json.stdout).unwrap();
    assert_eq!(
        outside_json_stdout.lines().count(),
        1,
        "expected single complete JSON envelope on stdout:\n{outside_json_stdout}"
    );
    assert_eq!(
        outside_json_stdout.matches("\"name\":\"keystore\"").count(),
        1,
        "expected exactly one keystore check entry:\n{outside_json_stdout}"
    );
    assert!(
        outside_json_stdout.contains("\"healthy\":false")
            && outside_json_stdout.contains("\"in_repository\":false")
            && outside_json_stdout.contains("\"name\":\"keystore\",\"status\":\"error\"")
            && outside_json_stdout.contains(
                "\"name\":\"repository\",\"status\":\"info\",\"message\":\"not inside an ord repository\""
            )
            && outside_json_stdout.contains("\"name\":\"preferences\",\"status\":\"ok\"")
            && outside_json_stdout.contains("\"name\":\"git\""),
        "unexpected doctor --json payload outside repo:\n{outside_json_stdout}"
    );
}
