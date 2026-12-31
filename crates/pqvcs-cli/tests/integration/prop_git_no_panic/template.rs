use std::fs;

use pqvcs_cli::commands::status::StatusArgs;
use pqvcs_cli_test_support::git::{
    git_ok, init_default_in_process, init_git, status_in_process, RepoTemplate,
};
use pqvcs_cli_test_support::OrdHarness;

use super::sync_objects;

pub(super) struct Template {
    repo: RepoTemplate,
    pub(super) commit_hex: String,
}

impl Template {
    pub(super) fn build() -> Self {
        let (repo, commit_hex) = RepoTemplate::cached_with_metadata(
            "prop-git-no-panic",
            |ord| {
                init_git(ord, "false");
                init_default_in_process(ord);
                fs::write(ord.work().join("probe.txt"), b"template\n").unwrap();
                git_ok(ord, &["add", "probe.txt"]);
                git_ok(ord, &["commit", "-m", "template"]);
                let commit_hex = String::from_utf8(git_ok(ord, &["rev-parse", "HEAD"]))
                    .unwrap()
                    .trim()
                    .to_owned();
                status_in_process(ord, &StatusArgs::default());
                assert!(
                    !sync_objects(&ord.work()).is_empty(),
                    "template did not record a Git import or export"
                );
                commit_hex
            },
            |hex| hex.as_bytes().to_vec(),
            |bytes| String::from_utf8(bytes.to_vec()).unwrap(),
        );
        Self { repo, commit_hex }
    }

    pub(super) fn instantiate(&self, seed: u64) -> OrdHarness {
        self.repo.instantiate(&format!("git-no-panic-case-{seed}"))
    }
}
