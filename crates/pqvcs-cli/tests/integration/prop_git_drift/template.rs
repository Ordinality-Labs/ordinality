//! Run-scoped shared template repository for `prop_git_drift`.

use std::path::PathBuf;
use std::sync::LazyLock;

use pqvcs_cli::git::objects::LooseWriter;
use pqvcs_cli_test_support::git::{
    git_executable, git_id_from_hex as git_id, git_ok, init_default_in_process, init_git,
    save_message_in_process, test_git_shim, try_git_sync_with_git_shim_in_process,
    write_loose_commit, RepoTemplate,
};
use pqvcs_cli_test_support::{trimmed_text as text, OrdHarness};
use pqvcs_kernel::git::ObjectFormat;

use super::{write, MAIN_REF, PARKED_REF, UNMANAGED_REF};

/// One synchronized repository with a head branch, a second branch, a
/// historical parked branch, and an unmanaged `refs/ord/` ref. Cached once per
/// run scope across all shards.
pub(super) struct Template {
    pub(super) repo: RepoTemplate,
    pub(super) race_git: PathBuf,
    pub(super) base: String,
    pub(super) parked: String,
    pub(super) unmanaged: String,
    pub(super) base_tree: String,
    pub(super) object_format: ObjectFormat,
}

static TEMPLATE: LazyLock<Template> = LazyLock::new(build_template);

pub(super) fn template() -> &'static Template {
    &TEMPLATE
}

fn build_template() -> Template {
    let race_git = test_git_shim("race_git");
    let (repo, (base, parked, unmanaged, base_tree)) = RepoTemplate::cached_with_metadata(
        "prop-git-drift",
        |ord| {
            init_git(ord, "false");
            init_default_in_process(ord);
            write(ord, "story.txt", b"base\n");
            save_message_in_process(ord, "base", false);
            let base = text(&git_ok(ord, &["rev-parse", "--verify", MAIN_REF]));
            let base_tree = text(&git_ok(
                ord,
                &["rev-parse", "--verify", &format!("{base}^{{tree}}")],
            ));
            let object_format = git_id(&base).format();
            git_ok(ord, &["branch", "topic", &base]);
            let writer = LooseWriter::new(ord.work().join(".git/objects"), object_format);
            let parked = write_loose_commit(&writer, &base_tree, None, "historical parked commit");
            let unmanaged = write_loose_commit(&writer, &base_tree, None, "unmanaged ord ref");
            writer.flush().unwrap();
            git_ok(ord, &["update-ref", PARKED_REF, &parked]);
            git_ok(ord, &["update-ref", UNMANAGED_REF, &unmanaged]);
            try_git_sync_with_git_shim_in_process(ord, &race_git, |env| {
                env.set("TEST_REAL_GIT", git_executable());
                env.remove("TEST_DONE");
            })
            .unwrap_or_else(|error| panic!("template ord git sync with race_git failed: {error}"));
            assert_eq!(
                text(&git_ok(ord, &["rev-parse", "--verify", MAIN_REF])),
                base
            );
            assert_eq!(
                text(&git_ok(ord, &["rev-parse", "--verify", PARKED_REF])),
                parked
            );
            (base, parked, unmanaged, base_tree)
        },
        |(base, parked, unmanaged, base_tree)| {
            format!("{base}\n{parked}\n{unmanaged}\n{base_tree}\n").into_bytes()
        },
        |bytes| {
            let mut lines = std::str::from_utf8(bytes).unwrap().lines();
            let mut next = || lines.next().unwrap().to_owned();
            (next(), next(), next(), next())
        },
    );
    let object_format = git_id(&base).format();
    Template {
        repo,
        race_git,
        base,
        parked,
        unmanaged,
        base_tree,
        object_format,
    }
}

pub(super) fn copy_template(template: &Template, seed: u64) -> OrdHarness {
    template
        .repo
        .instantiate(&format!("git-drift-case-{seed:016x}"))
}

#[test]
fn cached_template_has_no_sample_hooks_and_disables_maintenance() {
    let work = template().repo.work();
    let hooks_dir = work.join(".git/hooks");
    if hooks_dir.is_dir() {
        let sample_hooks: Vec<_> = std::fs::read_dir(&hooks_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.ends_with(".sample"))
            })
            .map(|entry| entry.file_name())
            .collect();
        assert!(
            sample_hooks.is_empty(),
            "prop_git_drift template must contain zero .git/hooks/*.sample files, found: {sample_hooks:?}"
        );
    }
    let config = std::fs::read_to_string(work.join(".git/config")).unwrap();
    assert!(
        config.contains("[maintenance]\n\tauto = false\n"),
        "expected maintenance.auto = false in template .git/config: {config}"
    );
    assert!(
        config.contains("[gc]\n\tauto = 0\n"),
        "expected gc.auto = 0 in template .git/config: {config}"
    );
}
