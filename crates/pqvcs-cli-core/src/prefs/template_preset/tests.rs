use super::{BTreeMap, BUILTIN_LOG_TEMPLATES, MAX_TEMPLATE_ALIAS_DEPTH};
use crate::error::CliError;
use crate::prefs::{LayeredPreferences, LogTemplate, PrefKey, Preferences, TemplateSegment};

#[test]
fn all_builtin_presets_parse_cleanly() {
    let empty = BTreeMap::new();
    for preset in BUILTIN_LOG_TEMPLATES {
        let parsed_direct = LogTemplate::parse_cli(preset.template)
            .unwrap_or_else(|e| panic!("preset '{}' failed to parse: {e}", preset.name));
        let resolved_cli = LogTemplate::resolve_cli(preset.name, &empty)
            .unwrap_or_else(|e| panic!("preset '{}' failed resolve_cli: {e}", preset.name));
        let resolved_cfg = LogTemplate::resolve_config(preset.name, &empty)
            .unwrap_or_else(|e| panic!("preset '{}' failed resolve_config: {e}", preset.name));
        assert_eq!(resolved_cli, parsed_direct);
        assert_eq!(resolved_cfg, parsed_direct);
    }
}

#[test]
fn template_alias_key_parses_renders_and_blocks_shadowing() {
    let key = PrefKey::parse("template-alias.my_short").unwrap();
    assert_eq!(key, PrefKey::TemplateAlias("my_short".to_owned()));
    assert_eq!(key.as_key_string(), "template-alias.my_short");

    let mut prefs = Preferences::new();
    prefs
        .set(
            PrefKey::TemplateAlias("short".to_owned()),
            "{change_id_short} {desc}".to_owned(),
        )
        .unwrap();
    let rendered = prefs.render();
    let reparsed = Preferences::parse(rendered.as_bytes()).unwrap();
    assert_eq!(reparsed, prefs);

    // Built-in presets cannot be shadowed.
    for preset in BUILTIN_LOG_TEMPLATES {
        let err = PrefKey::parse(&format!("template-alias.{}", preset.name)).unwrap_err();
        assert!(
            err.to_string().contains("built-in log template preset"),
            "unexpected error for {}: {err}",
            preset.name
        );
    }
    // Invalid alias identifiers are rejected.
    assert!(PrefKey::parse("template-alias.").is_err());
    assert!(PrefKey::parse("template-alias.-bad").is_err());
    assert!(PrefKey::parse("template-alias.bad space").is_err());
}

#[test]
fn layered_template_aliases_prefer_local_over_global() {
    let mut global = Preferences::new();
    global
        .set(
            PrefKey::TemplateAlias("shared".to_owned()),
            "oneline".to_owned(),
        )
        .unwrap();
    global
        .set(
            PrefKey::TemplateAlias("global_only".to_owned()),
            "compact".to_owned(),
        )
        .unwrap();

    let mut local = Preferences::new();
    local
        .set(
            PrefKey::TemplateAlias("shared".to_owned()),
            "detailed".to_owned(),
        )
        .unwrap();
    local
        .set(
            PrefKey::TemplateAlias("local_only".to_owned()),
            "full".to_owned(),
        )
        .unwrap();

    let layered = LayeredPreferences::from_layers(global, local);
    let aliases = layered.template_aliases();
    assert_eq!(aliases.get("shared").map(String::as_str), Some("detailed"));
    assert_eq!(
        aliases.get("global_only").map(String::as_str),
        Some("compact")
    );
    assert_eq!(aliases.get("local_only").map(String::as_str), Some("full"));
}

#[test]
fn resolve_supports_chaining_cycles_depth_cap_and_literal_fallback() {
    let mut aliases = BTreeMap::new();
    aliases.insert("step1".to_owned(), "step2".to_owned());
    aliases.insert("step2".to_owned(), "oneline".to_owned());
    aliases.insert("custom".to_owned(), "{change_id_short}: {desc}".to_owned());
    aliases.insert("self_loop".to_owned(), "self_loop".to_owned());
    aliases.insert("cyc_a".to_owned(), "cyc_b".to_owned());
    aliases.insert("cyc_b".to_owned(), "cyc_a".to_owned());

    // Chained alias -> preset
    let chained = LogTemplate::resolve_cli("step1", &aliases).unwrap();
    let oneline = LogTemplate::resolve_cli("oneline", &BTreeMap::new()).unwrap();
    assert_eq!(chained, oneline);

    // Alias -> template string
    let custom = LogTemplate::resolve_config("custom", &aliases).unwrap();
    assert_eq!(
        custom,
        LogTemplate::parse("{change_id_short}: {desc}").unwrap()
    );

    // Self-cycle via CLI -> InvalidTemplate
    let self_err = LogTemplate::resolve_cli("self_loop", &aliases).unwrap_err();
    assert!(matches!(self_err, CliError::InvalidTemplate(_)));
    assert!(self_err.to_string().contains("recursive template alias"));

    // Multi-hop cycle via config -> Config { key: "log.template", .. }
    let cyc_err = LogTemplate::resolve_config("cyc_a", &aliases).unwrap_err();
    assert!(matches!(cyc_err, CliError::Config { ref key, .. } if key == "log.template"));
    assert!(cyc_err.to_string().contains("recursive template alias"));

    // Exceeding MAX_TEMPLATE_ALIAS_DEPTH fails cleanly.
    let mut deep = BTreeMap::new();
    for i in 0..=MAX_TEMPLATE_ALIAS_DEPTH {
        deep.insert(format!("d{i}"), format!("d{}", i.saturating_add(1)));
    }
    let deep_err = LogTemplate::resolve_cli("d0", &deep).unwrap_err();
    assert!(matches!(deep_err, CliError::InvalidTemplate(_)));
    assert!(deep_err.to_string().contains("maximum depth"));

    // Unknown bare word preserves literal text fallback.
    let literal = LogTemplate::resolve_cli("plain_word", &aliases).unwrap();
    assert_eq!(
        literal.segments(),
        &[TemplateSegment::Literal("plain_word".to_owned())]
    );
}
