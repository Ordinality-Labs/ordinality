use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use super::generate_man_pages;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-cli-assets-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn generates_recursive_man1_pages_for_ord_and_ordinality() {
    let man_dir = unique_temp_dir("man1");
    let ord_count = generate_man_pages("ord", &man_dir).unwrap();
    assert!(ord_count > 1, "expected recursive man pages for ord");

    assert!(man_dir.join("ord.1").is_file());
    assert!(man_dir.join("ord-git.1").is_file());
    assert!(man_dir.join("ord-rebase.1").is_file());
    assert!(!man_dir.join("ord-sparse.1").exists());
    assert!(man_dir.join("ord-stash.1").is_file());
    assert!(man_dir.join("ord-git-push.1").is_file());
    assert!(man_dir.join("ord-proof-create.1").is_file());
    assert!(!man_dir.join("ord-help.1").exists());
    assert!(!man_dir.join("ord-git-help.1").exists());
    let ord_man = fs::read_to_string(man_dir.join("ord.1")).unwrap();
    assert!(ord_man.contains(".TH ORD 1"), "{ord_man}");
    let ord_git_man = fs::read_to_string(man_dir.join("ord-git.1")).unwrap();
    assert!(ord_git_man.contains("sparse"), "{ord_git_man}");
    let git_push_man = fs::read_to_string(man_dir.join("ord-git-push.1")).unwrap();
    assert!(
        git_push_man.contains(".TH ORD-GIT-PUSH 1"),
        "{git_push_man}"
    );
    assert!(git_push_man.contains("ord git push"), "{git_push_man}");

    let ordinality_count = generate_man_pages("ordinality", &man_dir).unwrap();
    assert_eq!(ordinality_count, ord_count);
    assert!(man_dir.join("ordinality.1").is_file());
    assert!(man_dir.join("ordinality-rebase.1").is_file());
    assert!(man_dir.join("ordinality-git-push.1").is_file());
    assert!(man_dir.join("ordinality-proof-create.1").is_file());
    let full_man = fs::read_to_string(man_dir.join("ordinality.1")).unwrap();
    assert!(full_man.contains(".TH ORDINALITY 1"), "{full_man}");

    let _ = fs::remove_dir_all(&man_dir);
}

#[test]
fn rejects_invalid_command_names() {
    let man_dir = unique_temp_dir("invalid");
    for bad in ["", "../ord", "ord/sub", "ord sub"] {
        assert!(
            generate_man_pages(bad, &man_dir).is_err(),
            "expected command name {bad:?} to be rejected"
        );
    }
    let _ = fs::remove_dir_all(&man_dir);
}
