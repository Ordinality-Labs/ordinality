//! Cached, config-cache-warmed repository templates for `prop_git_ignore`.

use std::fs;

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_test_support::fixture::copy_dir_linking_objects;
use pqvcs_cli_test_support::git::{
    append_git_config, init_default_in_process, init_git, isolate_git_env,
    rebase_config_cache_paths, RepoTemplate,
};
use pqvcs_cli_test_support::OrdHarness;

use super::{Excludes, MARK_CONFIG};

pub(super) struct IgnoreTemplates {
    default: RepoTemplate,
    local: RepoTemplate,
    global: RepoTemplate,
    off: RepoTemplate,
}

fn warm_config_cache(ord: &OrdHarness, label: &str) {
    let cache = ord.work().join(".ord").join("git").join("config-cache");
    if cache.exists() {
        fs::remove_file(&cache).expect("remove stale config-cache");
    }
    let _env = isolate_git_env(ord);
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let found = pqvcs_cli::git::config::find_and_read(&repo).unwrap();
    assert!(
        matches!(found, pqvcs_cli::git::config::FoundGitConfig::Ready(..)),
        "failed to warm config-cache for ignore template {label}"
    );
}

impl IgnoreTemplates {
    pub(super) fn new(ignorecase: bool) -> Self {
        let tag = if ignorecase { "ci" } else { "cs" };
        let ic = if ignorecase { "true" } else { "false" };
        let default = RepoTemplate::cached(&format!("prop-git-ignore-{tag}-default"), |ord| {
            init_git(ord, "false");
            // Pin case folding explicitly so neither side depends on the disk.
            append_git_config(ord, &format!("\n[core]\n\tignorecase = {ic}\n"));
            init_default_in_process(ord);
            let mark = ord.work().join(".ord").join("git");
            fs::create_dir_all(&mark).expect("create .ord/git");
            fs::write(mark.join("config"), MARK_CONFIG).expect("write .ord/git/config");
            warm_config_cache(ord, "default");
        });
        let derive = |suffix: &str, configure: fn(&OrdHarness)| {
            RepoTemplate::cached_sharing_keys(
                &format!("prop-git-ignore-{tag}-{suffix}"),
                &default,
                |ord| {
                    copy_dir_linking_objects(&default.work(), &ord.work());
                    configure(ord);
                    warm_config_cache(ord, suffix);
                },
            )
        };
        let local = derive("local", |ord| {
            append_git_config(ord, "\n[core]\n\texcludesFile = \"~/local-excludes\"\n");
        });
        let global = derive("global", |ord| {
            let config_path = ord.dir().join(".config").join("git").join("config");
            if let Some(parent) = config_path.parent() {
                fs::create_dir_all(parent).expect("create isolated XDG git config directory");
            }
            fs::write(
                &config_path,
                "\n[core]\n\texcludesFile = \"~/global-excludes\"\n",
            )
            .expect("write isolated XDG git config");
        });
        let off = derive("off", |ord| {
            append_git_config(ord, "\n[core]\n\texcludesFile = \"\"\n");
        });
        Self {
            default,
            local,
            global,
            off,
        }
    }

    pub(super) fn instantiate(&self, excludes: &Excludes) -> OrdHarness {
        let template = match excludes {
            Excludes::Absent | Excludes::Default(_) => &self.default,
            Excludes::Local(_) => &self.local,
            Excludes::Global(_) => &self.global,
            Excludes::Off(_) => &self.off,
        };
        let ord = template.instantiate("git-ignore-prop");
        if matches!(excludes, Excludes::Global(_)) {
            let src = template.dir().join(".config").join("git").join("config");
            let dst = ord.dir().join(".config").join("git").join("config");
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).expect("create case XDG git config directory");
            }
            fs::copy(&src, &dst).expect("copy template XDG git config");
            rebase_config_cache_paths(&template.work(), &ord.work(), template.dir(), ord.dir());
        }
        ord
    }
}
