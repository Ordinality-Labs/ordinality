use super::*;

fn map_env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
    move |name: &str| {
        pairs
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| OsString::from(v))
    }
}

#[test]
fn user_config_round_trip_and_comments() {
    let raw = b"# personal settings\n\ncolor = always\npager = less -FRX\neditor = vim\nmergetool = vimdiff\nalias.co = restore\nalias.ll = log -n 10 --no-graph\n";
    let cfg = UserConfig::parse(raw).unwrap();
    assert_eq!(cfg.color, Some(ColorChoice::Always));
    assert_eq!(cfg.pager.as_deref(), Some("less -FRX"));
    assert_eq!(cfg.editor.as_deref(), Some("vim"));
    assert_eq!(cfg.mergetool.as_deref(), Some("vimdiff"));
    assert_eq!(cfg.aliases.get("co").map(String::as_str), Some("restore"));
    assert_eq!(
        cfg.aliases.get("ll").map(String::as_str),
        Some("log -n 10 --no-graph")
    );

    let rendered = cfg.render();
    let reparsed = UserConfig::parse(rendered.as_bytes()).unwrap();
    assert_eq!(cfg, reparsed);
}

#[test]
fn user_config_rejects_malformed_and_builtin_shadowing() {
    assert!(UserConfig::parse(b"\xff\xfe").is_err());
    assert!(UserConfig::parse(b"color = rainbow\n").is_err());
    assert!(UserConfig::parse(b"unknown_key = 1\n").is_err());
    assert!(UserConfig::parse(b"color = auto\ncolor = never\n").is_err());
    assert!(UserConfig::parse(b"alias.status = log\n").is_err());
    assert!(UserConfig::parse(b"alias.st = log\n").is_err());
    assert!(UserConfig::parse(b"alias.lg = status\n").is_err());
    assert!(UserConfig::parse(b"alias.-bad = log\n").is_err());
    assert!(UserConfig::parse(b"alias.bad = \"unterminated\n").is_err());
}

#[test]
fn path_resolution_honors_ord_config_and_platform_defaults() {
    let p = user_config_path_with(map_env(&[("ORD_CONFIG", "/custom/ord.cfg")])).unwrap();
    assert_eq!(p, PathBuf::from("/custom/ord.cfg"));

    #[cfg(not(windows))]
    {
        let xdg =
            user_config_path_with(map_env(&[("XDG_CONFIG_HOME", "/xdg"), ("HOME", "/h")])).unwrap();
        assert_eq!(xdg, PathBuf::from("/xdg/ord/config"));

        let home = user_config_path_with(map_env(&[("HOME", "/h")])).unwrap();
        assert_eq!(home, PathBuf::from("/h/.config/ord/config"));
    }

    #[cfg(windows)]
    {
        let appdata =
            user_config_path_with(map_env(&[("APPDATA", r"C:\Users\dev\AppData\Roaming")]))
                .unwrap();
        assert_eq!(
            appdata,
            PathBuf::from(r"C:\Users\dev\AppData\Roaming\ord\config")
        );
    }
}

#[test]
fn alias_expansion_supports_quotes_global_flags_chaining_and_cycle_detection() {
    let mut cfg = UserConfig::default();
    cfg.aliases.insert("co".to_owned(), "restore".to_owned());
    cfg.aliases
        .insert("ll".to_owned(), "log -n 5 --grep \"fix bug\"".to_owned());
    cfg.aliases.insert("c1".to_owned(), "c2 --ops".to_owned());
    cfg.aliases.insert("c2".to_owned(), "log".to_owned());
    cfg.aliases.insert("loop_a".to_owned(), "loop_b".to_owned());
    cfg.aliases.insert("loop_b".to_owned(), "loop_a".to_owned());

    let expanded = expand_aliases_with(
        vec![
            "ord".into(),
            "-C".into(),
            "/repo".into(),
            "co".into(),
            "a.txt".into(),
        ],
        &cfg,
    )
    .unwrap();
    assert_eq!(
        expanded,
        vec![
            OsString::from("ord"),
            OsString::from("-C"),
            OsString::from("/repo"),
            OsString::from("restore"),
            OsString::from("a.txt"),
        ]
    );

    let quoted = expand_aliases_with(vec!["ord".into(), "ll".into()], &cfg).unwrap();
    assert_eq!(
        quoted,
        vec![
            OsString::from("ord"),
            OsString::from("log"),
            OsString::from("-n"),
            OsString::from("5"),
            OsString::from("--grep"),
            OsString::from("fix bug"),
        ]
    );

    let chained = expand_aliases_with(vec!["ord".into(), "c1".into()], &cfg).unwrap();
    assert_eq!(
        chained,
        vec![
            OsString::from("ord"),
            OsString::from("log"),
            OsString::from("--ops"),
        ]
    );

    let err = expand_aliases_with(vec!["ord".into(), "loop_a".into()], &cfg).unwrap_err();
    assert!(
        err.to_string().contains("cyclic alias expansion"),
        "unexpected error: {err}"
    );
}

#[test]
fn preference_precedence_and_json_or_non_tty_suppression() {
    let cfg = UserConfig {
        color: Some(ColorChoice::Always),
        pager: Some("less -FRX".to_owned()),
        editor: Some("nano".to_owned()),
        mergetool: Some("vimdiff".to_owned()),
        aliases: BTreeMap::new(),
    };

    // Color: disabled on --json or NO_COLOR, enabled on always otherwise.
    assert!(should_use_color_with(false, false, &cfg, map_env(&[])));
    assert!(!should_use_color_with(true, true, &cfg, map_env(&[])));
    assert!(!should_use_color_with(
        false,
        true,
        &cfg,
        map_env(&[("NO_COLOR", "1")])
    ));

    let auto_cfg = UserConfig {
        color: Some(ColorChoice::Auto),
        ..Default::default()
    };
    assert!(should_use_color_with(false, true, &auto_cfg, map_env(&[])));
    assert!(!should_use_color_with(
        false,
        false,
        &auto_cfg,
        map_env(&[])
    ));
    assert!(!should_use_color_with(
        false,
        true,
        &auto_cfg,
        map_env(&[("TERM", "dumb")])
    ));

    // Pager: disabled on --json or non-TTY; PAGER overrides user config.
    assert_eq!(
        resolve_pager_with(false, true, &cfg, map_env(&[])).as_deref(),
        Some("less -FRX")
    );
    assert_eq!(
        resolve_pager_with(false, true, &cfg, map_env(&[("PAGER", "more")])).as_deref(),
        Some("more")
    );
    assert_eq!(
        resolve_pager_with(false, true, &cfg, map_env(&[("PAGER", "")])),
        None
    );
    assert_eq!(resolve_pager_with(false, false, &cfg, map_env(&[])), None);
    assert_eq!(resolve_pager_with(true, true, &cfg, map_env(&[])), None);

    // Editor: VISUAL > EDITOR > user config.
    assert_eq!(
        resolve_editor_with(&cfg, map_env(&[])).as_deref(),
        Some("nano")
    );
    assert_eq!(
        resolve_editor_with(&cfg, map_env(&[("EDITOR", "vi")])).as_deref(),
        Some("vi")
    );
    assert_eq!(
        resolve_editor_with(
            &cfg,
            map_env(&[("EDITOR", "vi"), ("VISUAL", "code --wait")])
        )
        .as_deref(),
        Some("code --wait")
    );

    // Mergetool: ORD_MERGETOOL > user config.
    assert_eq!(
        resolve_mergetool_with(&cfg, map_env(&[])).as_deref(),
        Some("vimdiff")
    );
    assert_eq!(
        resolve_mergetool_with(&cfg, map_env(&[("ORD_MERGETOOL", "meld")])).as_deref(),
        Some("meld")
    );
}
