use pqvcs_cli::commands::save::SaveArgs;
use pqvcs_cli_test_support::fixture::copy_dir_linking_objects;
use pqvcs_cli_test_support::git::{git_ok, init_git, rebase_config_cache, GitProbe, RepoTemplate};

use super::{head_hex, write_worktree, BASE_CONTENT};

pub(super) struct ShardTemplates {
    pub(super) raw: RepoTemplate,
    pub(super) imported: RepoTemplate,
    pub(super) exported: RepoTemplate,
    pub(super) base_tip: String,
    pub(super) exported_tip: String,
}

impl ShardTemplates {
    pub(super) fn new() -> Self {
        let mut base_tip = None;
        let raw = RepoTemplate::new("git-import-template", |ord| {
            init_git(ord, "false");
            let probe = GitProbe::new(ord);
            probe.init_default_in_process(ord);
            write_worktree(ord, "base.txt", BASE_CONTENT);
            git_ok(ord, &["add", "--", "base.txt"]);
            git_ok(ord, &["commit", "-q", "-m", "base"]);
            base_tip = Some(head_hex(ord));
        });
        let base_tip = base_tip.expect("base template recorded HEAD");

        let imported =
            RepoTemplate::sharing_keys("git-import-template-imported", raw.ord(), |ord| {
                copy_dir_linking_objects(&raw.ord().work(), &ord.work());
                rebase_config_cache(raw.ord(), ord);
                let probe = GitProbe::new(ord);
                probe.status_in_process(ord);
            });

        let mut exported_tip = None;
        let exported =
            RepoTemplate::sharing_keys("git-import-template-exported", raw.ord(), |ord| {
                copy_dir_linking_objects(&raw.ord().work(), &ord.work());
                rebase_config_cache(raw.ord(), ord);
                let probe = GitProbe::new(ord);
                probe.save_in_process(
                    ord,
                    &SaveArgs {
                        message: (Some("setup export".to_owned())).into(),
                        include: Vec::new(),
                        allow_empty: true,
                        amend: false,
                        no_rebase: false,
                        no_verify: false,
                        verbose: false,
                        patch: false,
                        dry_run: false,
                        paths: Vec::new(),
                    },
                );
                exported_tip = Some(head_hex(ord));
            });
        let exported_tip = exported_tip.expect("exported template recorded HEAD");

        Self {
            raw,
            imported,
            exported,
            base_tip,
            exported_tip,
        }
    }
}
