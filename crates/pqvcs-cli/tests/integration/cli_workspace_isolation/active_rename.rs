use std::fs;
use std::path::Path;
use std::process::Command;

use crate::in_process_runner::{ok_ord_in_process, ok_ord_in_process_in};
use pqvcs_cli_test_support::git::colocated_repo;
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

use super::canonical_root;

#[test]
fn workspace_rename_active_secondary_in_native_repo() {
    let ord = OrdHarness::shared("ws-rename-active-native");
    ok_ord_in_process(&ord, &["init", "--no-git"]);
    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "v1"]);

    let ws_a = ord.work().parent().unwrap().join("ws-active-native");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_a.to_str().unwrap(),
            "--name",
            "alpha",
        ],
    );

    // Run `ord workspace rename` from inside the active secondary workspace.
    let rename_out = ok_ord_in_process_in(
        &ord,
        &ws_a,
        &["workspace", "rename", "alpha", "beta", "--json"],
    );
    assert!(
        stderr(&rename_out).is_empty(),
        "unexpected stderr: {}",
        stderr(&rename_out)
    );
    let rename_json = stdout(&rename_out);
    assert!(
        rename_json.contains("\"command\":\"workspace rename\"")
            && rename_json.contains("\"old_name\":\"alpha\"")
            && rename_json.contains("\"new_name\":\"beta\""),
        "{rename_json}"
    );
    assert!(!ord.work().join(".ord/workspaces/alpha").exists());
    assert!(ord.work().join(".ord/workspaces/beta/root").is_file());
    let pointer = fs::read_to_string(ws_a.join(".ord/workspace")).unwrap();
    assert!(pointer.contains("name = beta\n"), "{pointer}");

    let root_beta = stdout(&ok_ord_in_process_in(&ord, &ws_a, &["workspace", "root"]));
    assert_eq!(Path::new(root_beta.trim()), canonical_root(&ws_a));

    let list_json = stdout(&ok_ord_in_process_in(
        &ord,
        &ws_a,
        &["workspace", "list", "--json"],
    ));
    assert!(
        list_json.contains("\"name\":\"beta\"") && !list_json.contains("\"name\":\"alpha\""),
        "{list_json}"
    );

    // Subsequent writes from the renamed active workspace succeed cleanly.
    fs::write(ws_a.join("file.txt"), b"v2\n").unwrap();
    ok_ord_in_process_in(&ord, &ws_a, &["save", "-m", "v2 from beta"]);
    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn workspace_rename_active_secondary_in_colocated_repo() {
    let ord = colocated_repo("ws-rename-active-colocated");
    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "initial"]);

    let ws_wt = ord.work().parent().unwrap().join("ws-active-colocated");
    ok_ord_in_process(
        &ord,
        &["workspace", "add", ws_wt.to_str().unwrap(), "--name", "wt1"],
    );
    assert!(ws_wt.join(".git").is_file());

    // Run `ord workspace rename` from inside the active colocated secondary workspace.
    let rename_out = ok_ord_in_process_in(&ord, &ws_wt, &["workspace", "rename", "wt1", "wt2"]);
    assert!(
        stderr(&rename_out).is_empty(),
        "unexpected stderr: {}",
        stderr(&rename_out)
    );
    assert!(
        stdout(&rename_out).contains("renamed workspace"),
        "{}",
        stdout(&rename_out)
    );

    assert!(!ord.work().join(".ord/workspaces/wt1").exists());
    assert!(ord.work().join(".ord/workspaces/wt2/root").is_file());
    let pointer = fs::read_to_string(ws_wt.join(".ord/workspace")).unwrap();
    assert!(pointer.contains("name = wt2\n"), "{pointer}");

    let root_wt2 = stdout(&ok_ord_in_process(&ord, &["workspace", "root", "wt2"]));
    assert_eq!(Path::new(root_wt2.trim()), canonical_root(&ws_wt));

    // Verify Git bridge export completed cleanly and subsequent saves in the
    // renamed active worktree export to Git without errors.
    assert!(
        !ws_wt.join(".ord/git-export-pending").exists(),
        "expected colocated Git export to complete during rename"
    );
    let status = ok_ord_in_process_in(&ord, &ws_wt, &["status"]);
    assert!(
        stderr(&status).is_empty(),
        "unexpected stderr: {}",
        stderr(&status)
    );
    fs::write(ws_wt.join("file.txt"), b"v2\n").unwrap();
    ok_ord_in_process_in(&ord, &ws_wt, &["save", "-m", "save in wt2"]);

    let head_msg = Command::new("git")
        .args(["log", "-1", "--pretty=%s"])
        .current_dir(&ws_wt)
        .output()
        .unwrap();
    assert_eq!(stdout(&head_msg).trim(), "save in wt2");

    ok_ord_in_process(&ord, &["verify"]);
}
