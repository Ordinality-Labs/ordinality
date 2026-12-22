use super::*;
use crate::env::EnvGuard;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p =
            std::env::temp_dir().join(format!("pqvcs-cli-prefs-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn preferences_parse_render_and_roundtrip() {
    let mut prefs = Preferences::new();
    prefs.set(PrefKey::MergeTool, "meld".to_owned()).unwrap();
    prefs
        .set(PrefKey::LogDefaultRevset, "@-".to_owned())
        .unwrap();
    prefs
        .set(
            PrefKey::LogTemplate,
            "{change_id_short} {description}".to_owned(),
        )
        .unwrap();
    prefs
        .set(PrefKey::Alias("st".to_owned()), "status".to_owned())
        .unwrap();
    prefs
        .set(PrefKey::RevsetAlias("prev".to_owned()), "@-".to_owned())
        .unwrap();

    let rendered = prefs.render();
    let parsed = Preferences::parse(rendered.as_bytes()).unwrap();
    assert_eq!(parsed, prefs);
}

#[test]
fn preferences_reject_invalid_utf8_duplicates_unknowns_and_shadowing() {
    assert!(Preferences::parse(&[0xff, 0xfe, b'\n']).is_err());
    assert!(Preferences::parse(b"unknown.key = 1\n").is_err());
    assert!(Preferences::parse(b"merge.tool = meld\nmerge.tool = vimdiff\n").is_err());
    assert!(Preferences::parse(b"alias.status = log\n").is_err());
    assert!(Preferences::parse(b"revset-alias.all = @\n").is_err());
    assert!(Preferences::parse(b"merge.tool=meld\n").is_err());
}

#[test]
fn preferences_atomic_write_and_size_limit() {
    let dir = TestDir::new("atomic");
    let path = dir.0.join("nested").join("preferences");
    let mut prefs = Preferences::new();
    prefs.set(PrefKey::MergeTool, "meld".to_owned()).unwrap();
    write_preferences(&path, &prefs).unwrap();

    let loaded = read_preferences_if_exists(&path).unwrap();
    assert_eq!(loaded, prefs);

    // No leftover temp files.
    let entries: Vec<_> = fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["preferences".to_owned()]);

    // Oversized file is refused unread.
    let huge = format!("log.template = {}\n", "a".repeat(MAX_PREFS_LEN as usize));
    fs::write(&path, huge).unwrap();
    assert!(read_preferences_if_exists(&path).is_err());
}

#[test]
fn layered_precedence_local_overrides_global_and_default() {
    let mut global = Preferences::new();
    global.set(PrefKey::MergeTool, "meld".to_owned()).unwrap();
    global
        .set(PrefKey::LogTemplate, "{change_id_short}".to_owned())
        .unwrap();

    let mut local = Preferences::new();
    local.set(PrefKey::MergeTool, "vimdiff".to_owned()).unwrap();

    let layered = LayeredPreferences::from_layers(global, local);
    assert_eq!(
        layered.effective_get(&PrefKey::MergeTool),
        Some(("vimdiff".to_owned(), PrefScope::Local))
    );
    assert_eq!(
        layered.effective_get(&PrefKey::LogTemplate),
        Some(("{change_id_short}".to_owned(), PrefScope::Global))
    );
    assert_eq!(
        layered.effective_get(&PrefKey::LogDefaultRevset),
        Some(("@".to_owned(), PrefScope::Default))
    );
}

#[test]
fn global_path_honors_ord_config_home_and_xdg() {
    let dir = TestDir::new("env");
    let mut env = EnvGuard::new();
    env.set(CONFIG_HOME_ENV, dir.0.join("ord-home"));
    assert_eq!(
        global_preferences_path().unwrap(),
        dir.0.join("ord-home").join("preferences")
    );

    #[cfg(not(windows))]
    {
        env.remove(CONFIG_HOME_ENV);
        env.set("XDG_CONFIG_HOME", dir.0.join("xdg"));
        assert_eq!(
            global_preferences_path().unwrap(),
            dir.0.join("xdg").join("ord").join("preferences")
        );
        env.remove("XDG_CONFIG_HOME");
        env.set("HOME", dir.0.join("home"));
        assert_eq!(
            global_preferences_path().unwrap(),
            dir.0
                .join("home")
                .join(".config")
                .join("ord")
                .join("preferences")
        );
    }
}

#[test]
fn command_alias_expansion_handles_chaining_cycles_and_depth() {
    let mut aliases = BTreeMap::new();
    aliases.insert("st".to_owned(), "status".to_owned());
    aliases.insert("ll".to_owned(), "log -n 5 --no-graph".to_owned());
    aliases.insert("l2".to_owned(), "ll -r @-".to_owned());
    aliases.insert("cyc1".to_owned(), "cyc2".to_owned());
    aliases.insert("cyc2".to_owned(), "cyc1".to_owned());

    assert_eq!(
        expand_command_alias("st", &aliases).unwrap(),
        Some(vec!["status".to_owned()])
    );
    assert_eq!(
        expand_command_alias("l2", &aliases).unwrap(),
        Some(vec![
            "log".to_owned(),
            "-n".to_owned(),
            "5".to_owned(),
            "--no-graph".to_owned(),
            "-r".to_owned(),
            "@-".to_owned(),
        ])
    );
    assert_eq!(expand_command_alias("status", &aliases).unwrap(), None);
    assert!(expand_command_alias("cyc1", &aliases).is_err());

    // Depth limit check.
    let mut deep = BTreeMap::new();
    for i in 0..=MAX_COMMAND_ALIAS_DEPTH {
        deep.insert(format!("a{i}"), format!("a{}", i + 1));
    }
    deep.insert(
        format!("a{}", MAX_COMMAND_ALIAS_DEPTH + 1),
        "status".to_owned(),
    );
    assert!(expand_command_alias("a0", &deep).is_err());
}

#[test]
fn log_template_parses_placeholders_escapes_and_rejects_unknown() {
    let tpl = LogTemplate::parse("{change_id_short} {{lit}} {description}\\n").unwrap();
    assert_eq!(
        tpl.segments(),
        &[
            TemplateSegment::Placeholder(LogPlaceholder::ChangeIdShort),
            TemplateSegment::Literal(" {lit} ".to_owned()),
            TemplateSegment::Placeholder(LogPlaceholder::Description),
            TemplateSegment::Literal("\n".to_owned()),
        ]
    );
    assert!(LogTemplate::parse("").is_err());
    assert!(LogTemplate::parse("{unknown}").is_err());
    assert!(LogTemplate::parse("{change_id").is_err());
    assert!(LogTemplate::parse("bad}").is_err());
}
