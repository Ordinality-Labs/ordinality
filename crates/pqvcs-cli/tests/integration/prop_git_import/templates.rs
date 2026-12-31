use std::collections::HashMap;

use pqvcs_cli::commands::save::SaveArgs;
use pqvcs_cli_test_support::fixture::copy_dir_linking_objects;
use pqvcs_cli_test_support::git::{
    git_ok, init_git, read_loose_objects_in_process, rebase_config_cache_paths, GitProbe,
    RepoTemplate,
};

use super::{head_hex, write_worktree, BASE_CONTENT};

pub(super) type LooseObjectMap = HashMap<String, (String, Vec<u8>)>;

pub(super) struct ShardTemplates {
    pub(super) raw: RepoTemplate,
    pub(super) imported: RepoTemplate,
    pub(super) exported: RepoTemplate,
    pub(super) base_tip: String,
    pub(super) exported_tip: String,
    pub(super) raw_objects: LooseObjectMap,
    pub(super) imported_objects: LooseObjectMap,
    pub(super) exported_objects: LooseObjectMap,
}

fn encode_string(value: &String) -> Vec<u8> {
    value.as_bytes().to_vec()
}

fn decode_string(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

impl ShardTemplates {
    pub(super) fn new() -> Self {
        let (raw, base_tip) = RepoTemplate::cached_with_metadata(
            "prop-git-import-raw",
            |ord| {
                init_git(ord, "false");
                let probe = GitProbe::new(ord);
                probe.init_default_in_process(ord);
                write_worktree(ord, "base.txt", BASE_CONTENT);
                git_ok(ord, &["add", "--", "base.txt"]);
                git_ok(ord, &["commit", "-q", "-m", "base"]);
                head_hex(ord)
            },
            encode_string,
            decode_string,
        );

        let imported = RepoTemplate::cached_sharing_keys("prop-git-import-imported", &raw, |ord| {
            let raw_work = raw.work();
            copy_dir_linking_objects(&raw_work, &ord.work());
            rebase_config_cache_paths(&raw_work, &ord.work(), raw.dir(), ord.dir());
            let probe = GitProbe::new(ord);
            probe.status_in_process(ord);
        });

        let (exported, exported_tip) = RepoTemplate::cached_with_metadata_sharing_keys(
            "prop-git-import-exported",
            &raw,
            |ord| {
                let raw_work = raw.work();
                copy_dir_linking_objects(&raw_work, &ord.work());
                rebase_config_cache_paths(&raw_work, &ord.work(), raw.dir(), ord.dir());
                let probe = GitProbe::new(ord);
                probe.save_in_process(
                    ord,
                    &SaveArgs {
                        message: (Some("setup export".to_owned())).into(),
                        include: Vec::new(),
                        allow_empty: true,
                        amend: false,
                        fixup: None,
                        squash: None,
                        no_rebase: false,
                        no_verify: false,
                        verbose: false,
                        patch: false,
                        dry_run: false,
                        paths: Vec::new(),
                    },
                );
                head_hex(ord)
            },
            encode_string,
            decode_string,
        );

        let raw_objects = read_loose_objects_in_process(&raw.work().join(".git"))
            .expect("prop-git-import-raw template has only loose Git objects");
        let imported_objects = read_loose_objects_in_process(&imported.work().join(".git"))
            .expect("prop-git-import-imported template has only loose Git objects");
        let exported_objects = read_loose_objects_in_process(&exported.work().join(".git"))
            .expect("prop-git-import-exported template has only loose Git objects");

        Self {
            raw,
            imported,
            exported,
            base_tip,
            exported_tip,
            raw_objects,
            imported_objects,
            exported_objects,
        }
    }
}
