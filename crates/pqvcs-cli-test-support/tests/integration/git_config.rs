//! Tests for in-process `.git/config` parsing via `read_git_local_config`.

use std::fs;

use pqvcs_cli_test_support::git::read_git_local_config;
use pqvcs_cli_test_support::TestDir;

#[test]
fn read_git_local_config_matches_git_section_subsection_and_value_semantics() {
    let dir = TestDir::new("git-config-in-process");
    let git_dir = dir.path().join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(
        git_dir.join("config"),
        concat!(
            "# leading comment\n",
            "[core]\n",
            "\trepositoryformatversion = 0\n",
            "\tfilemode = true ; trailing comment\n",
            "\tbare\n",
            "[branch \"main\"]\n",
            "\tremote = origin\n",
            "\tmerge = refs/heads/main\n",
            "[branch \"feat/main\"]\n",
            "\tremote = origin\n",
            "\tmerge = \"refs/heads/main\"\n",
            "[branch \"feat.v1\"]\n",
            "\tremote = upstream # inline comment\n",
            "[BRANCH \"main\"]\n",
            "\tREMOTE = origin-override\n",
        ),
    )
    .unwrap();

    assert_eq!(
        read_git_local_config(dir.path(), "core.repositoryformatversion").as_deref(),
        Some("0")
    );
    assert_eq!(
        read_git_local_config(dir.path(), "core.filemode").as_deref(),
        Some("true")
    );
    assert_eq!(
        read_git_local_config(dir.path(), "core.bare").as_deref(),
        Some("true")
    );
    // Last value wins, section and key names are ASCII case-insensitive.
    assert_eq!(
        read_git_local_config(dir.path(), "branch.main.remote").as_deref(),
        Some("origin-override")
    );
    assert_eq!(
        read_git_local_config(dir.path(), "branch.main.merge").as_deref(),
        Some("refs/heads/main")
    );
    // Branch names containing slashes (`feat/main`) and dots (`feat.v1`).
    assert_eq!(
        read_git_local_config(dir.path(), "branch.feat/main.remote").as_deref(),
        Some("origin")
    );
    assert_eq!(
        read_git_local_config(dir.path(), "branch.feat/main.merge").as_deref(),
        Some("refs/heads/main")
    );
    assert_eq!(
        read_git_local_config(dir.path(), "branch.feat.v1.remote").as_deref(),
        Some("upstream")
    );
    // Subsection names are case-sensitive.
    assert!(read_git_local_config(dir.path(), "branch.Feat/Main.remote").is_none());
    assert!(read_git_local_config(dir.path(), "branch.missing.remote").is_none());
}
