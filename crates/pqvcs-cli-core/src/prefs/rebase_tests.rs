use std::fs;

use super::{
    local_preferences_path, write_preferences, LayeredPreferences, PrefKey, Preferences,
    CONFIG_HOME_ENV,
};
use crate::env::EnvGuard;

#[test]
fn rebase_auto_squash_pref_defaults_false_and_layers_local_over_global() {
    let base = crate::test_tmp::temp_root().join(format!(
        "pqvcs-cli-prefs-rebase-autosquash-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let config_home = base.join("cfg");
    let repo_dir = base.join("repo");
    fs::create_dir_all(&config_home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    let mut env = EnvGuard::new();
    env.set(CONFIG_HOME_ENV, &config_home);
    let global = config_home.join("preferences");
    let local = local_preferences_path(&repo_dir);

    assert_eq!(
        PrefKey::parse("rebase.auto_squash").unwrap(),
        PrefKey::RebaseAutoSquash
    );
    assert_eq!(
        PrefKey::RebaseAutoSquash.as_key_string(),
        "rebase.auto_squash"
    );
    assert_eq!(PrefKey::RebaseAutoSquash.builtin_default(), Some("false"));

    assert!(!LayeredPreferences::load(Some(&repo_dir))
        .unwrap()
        .rebase_auto_squash());

    let mut g = Preferences::new();
    g.set(PrefKey::RebaseAutoSquash, "true".to_owned()).unwrap();
    write_preferences(&global, &g).unwrap();
    assert!(LayeredPreferences::load(Some(&repo_dir))
        .unwrap()
        .rebase_auto_squash());

    let mut l = Preferences::new();
    l.set(PrefKey::RebaseAutoSquash, "false".to_owned())
        .unwrap();
    write_preferences(&local, &l).unwrap();
    assert!(!LayeredPreferences::load(Some(&repo_dir))
        .unwrap()
        .rebase_auto_squash());

    let _ = fs::remove_dir_all(&base);
}
