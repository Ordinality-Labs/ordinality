use std::collections::{HashMap, HashSet};
use std::fs;

use pqvcs_cli_core::env::EnvGuard;
use pqvcs_cli_core::prefs::{
    local_preferences_path, write_preferences, LayeredPreferences, PrefKey, Preferences,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{ChangeId, View};
use pqvcs_kernel::record::op_type;

use crate::error::CliError;
use crate::ops::record;
use crate::ops::test_support::{fixture, init, revision, Fixture};
use crate::revset::{
    resolve_log_set, resolve_set_with_cached, resolve_with_metadata,
    resolve_with_metadata_with_prefs, RevsetContext,
};

struct EmptyRevsetContext;

impl RevsetContext for EmptyRevsetContext {
    fn author_fields(&mut self, _id: &ObjectId) -> Result<Vec<String>, CliError> {
        Ok(Vec::new())
    }

    fn is_mine(&mut self, _id: &ObjectId) -> Result<bool, CliError> {
        Ok(false)
    }

    fn agent_fields(&mut self, _id: &ObjectId) -> Result<Option<Vec<String>>, CliError> {
        Ok(None)
    }
}

fn build_linear_chain(f: &mut Fixture) -> (ObjectId, ObjectId, ObjectId, View) {
    let first = init(f);
    let second = revision(
        &f.repo,
        ChangeId::random().unwrap(),
        Some(&first),
        b"second",
    );
    let view_second = View::new(second.clone(), Vec::new()).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &view_second,
        std::slice::from_ref(&second),
        None,
    )
    .unwrap();
    let third = revision(
        &f.repo,
        ChangeId::random().unwrap(),
        Some(&second),
        b"third",
    );
    let view = View::new_with_workspaces(
        third.clone(),
        vec![(b"main".to_vec(), second.clone())],
        vec![(b"v1".to_vec(), first.clone())],
        Vec::new(),
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &view,
        std::slice::from_ref(&third),
        None,
    )
    .unwrap();
    (first, second, third, view)
}

#[test]
fn builtin_tokens_resolve_without_loading_preferences_from_disk() {
    let mut f = fixture();
    let cfg_home = f.repo.root().join("cfg_home");
    fs::create_dir_all(&cfg_home).unwrap();
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);

    let (first, second, third, view) = build_linear_chain(&mut f);

    // Write deliberately corrupt syntax to `.ord/preferences`: any disk load would fail.
    let local_path = local_preferences_path(f.repo.dir());
    fs::write(&local_path, "this is not valid preference syntax\n").unwrap();
    assert!(LayeredPreferences::load(Some(f.repo.dir())).is_err());

    // `@`, `@-`, `@~2`, `@^1`, exact branch `main`, `main~1`, and tag `v1` / `tag:v1`
    // must all resolve without reading `.ord/preferences`.
    let at = resolve_with_metadata(&f.repo, f.repo.store(), &f.idx, Some(&view), "@").unwrap();
    assert_eq!(at.id, third);
    assert!(at.targets_working_copy);

    let at_minus =
        resolve_with_metadata(&f.repo, f.repo.store(), &f.idx, Some(&view), "@-").unwrap();
    assert_eq!(at_minus.id, second);
    assert!(!at_minus.targets_working_copy);

    let at_tilde =
        resolve_with_metadata(&f.repo, f.repo.store(), &f.idx, Some(&view), "@~2").unwrap();
    assert_eq!(at_tilde.id, first);

    let at_caret =
        resolve_with_metadata(&f.repo, f.repo.store(), &f.idx, Some(&view), "@^1").unwrap();
    assert_eq!(at_caret.id, second);

    let main_rev =
        resolve_with_metadata(&f.repo, f.repo.store(), &f.idx, Some(&view), "main").unwrap();
    assert_eq!(main_rev.id, second);

    let main_parent =
        resolve_with_metadata(&f.repo, f.repo.store(), &f.idx, Some(&view), "main~1").unwrap();
    assert_eq!(main_parent.id, first);

    let tag_rev =
        resolve_with_metadata(&f.repo, f.repo.store(), &f.idx, Some(&view), "v1").unwrap();
    assert_eq!(tag_rev.id, first);

    let explicit_tag =
        resolve_with_metadata(&f.repo, f.repo.store(), &f.idx, Some(&view), "tag:v1").unwrap();
    assert_eq!(explicit_tag.id, first);

    // `resolve_set_with_cached` and `resolve_log_set` also skip disk reads for built-ins.
    let mut ctx = EmptyRevsetContext;
    let mut cache = HashMap::new();
    let set_at = resolve_set_with_cached(
        &f.repo,
        f.repo.store(),
        &f.idx,
        Some(&view),
        "@",
        &mut ctx,
        &mut cache,
    )
    .unwrap();
    assert_eq!(set_at, HashSet::from([third.clone()]));

    let set_main = resolve_set_with_cached(
        &f.repo,
        f.repo.store(),
        &f.idx,
        Some(&view),
        "main~1",
        &mut ctx,
        &mut cache,
    )
    .unwrap();
    assert_eq!(set_main, HashSet::from([first.clone()]));

    let log_at = resolve_log_set(&f.repo, &f.idx, "@", &mut ctx).unwrap();
    assert!(log_at.contains(&third));
    assert!(log_at.contains(&second));
    assert!(log_at.contains(&first));
}

#[test]
fn custom_revset_aliases_expand_and_preloaded_prefs_avoid_disk() {
    let mut f = fixture();
    let cfg_home = f.repo.root().join("cfg_home");
    fs::create_dir_all(&cfg_home).unwrap();
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);

    let (_first, second, _third, view) = build_linear_chain(&mut f);

    // Write valid revset alias `prev = @~1`.
    let local_path = local_preferences_path(f.repo.dir());
    let mut prefs = Preferences::new();
    prefs
        .set(PrefKey::RevsetAlias("prev".to_owned()), "@~1".to_owned())
        .unwrap();
    write_preferences(&local_path, &prefs).unwrap();

    // Standard `resolve_with_metadata` loads the alias from disk and expands it.
    let resolved =
        resolve_with_metadata(&f.repo, f.repo.store(), &f.idx, Some(&view), "prev").unwrap();
    assert_eq!(resolved.id, second);

    // Preloaded preferences resolve the alias without touching disk, even if disk is later corrupted.
    let preloaded = LayeredPreferences::load(Some(f.repo.dir())).unwrap();
    fs::write(&local_path, "corrupt preference file\n").unwrap();
    let resolved_preloaded = resolve_with_metadata_with_prefs(
        &f.repo,
        f.repo.store(),
        &f.idx,
        Some(&view),
        "prev",
        &preloaded,
    )
    .unwrap();
    assert_eq!(resolved_preloaded.id, second);
}

#[test]
fn lazy_prefs_loader_skips_builtins_and_loads_once_for_aliases() {
    use std::cell::Cell;

    let mut f = fixture();
    let cfg_home = f.repo.root().join("cfg_home");
    fs::create_dir_all(&cfg_home).unwrap();
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);

    let (_first, second, third, view) = build_linear_chain(&mut f);

    let local_path = local_preferences_path(f.repo.dir());
    let mut prefs = Preferences::new();
    prefs
        .set(PrefKey::RevsetAlias("prev".to_owned()), "@~1".to_owned())
        .unwrap();
    write_preferences(&local_path, &prefs).unwrap();

    // Built-in tokens (`@`, `@-`, `main`, `v1`) must never invoke the lazy loader.
    for expr in ["@", "@-", "main", "v1"] {
        let loads = Cell::new(0usize);
        let res = crate::revset::resolve_with_metadata_lazy_prefs(
            &f.repo,
            f.repo.store(),
            &f.idx,
            Some(&view),
            expr,
            || {
                loads.set(loads.get().saturating_add(1));
                LayeredPreferences::load(Some(f.repo.dir()))
            },
        )
        .unwrap();
        assert_eq!(
            loads.get(),
            0,
            "lazy prefs loader must not run for built-in revset '{expr}'"
        );
        if expr == "@" {
            assert_eq!(res.id, third);
            assert!(res.targets_working_copy);
        }
    }

    // Custom alias invokes the lazy loader exactly once and resolves accurately.
    let alias_loads = Cell::new(0usize);
    let resolved = crate::revset::resolve_with_metadata_lazy_prefs(
        &f.repo,
        f.repo.store(),
        &f.idx,
        Some(&view),
        "prev",
        || {
            alias_loads.set(alias_loads.get().saturating_add(1));
            LayeredPreferences::load(Some(f.repo.dir()))
        },
    )
    .unwrap();
    assert_eq!(resolved.id, second);
    assert!(!resolved.targets_working_copy);
    assert_eq!(alias_loads.get(), 1);
}
