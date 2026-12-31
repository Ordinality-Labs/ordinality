use super::{
    parse_agent_env_list, parse_agent_host_list, parse_agent_path_list, NetworkPolicy, SandboxMode,
};

#[test]
fn sandbox_mode_round_trip_and_validation() {
    assert_eq!(SandboxMode::DEFAULT, SandboxMode::Workspace);
    for (raw, expected) in [
        ("strict", SandboxMode::Strict),
        ("workspace", SandboxMode::Workspace),
        ("off", SandboxMode::Off),
    ] {
        assert_eq!(SandboxMode::parse(raw), Some(expected));
        assert_eq!(expected.as_str(), raw);
        assert_eq!(
            SandboxMode::parse_pref("agent.sandbox", raw).unwrap(),
            expected
        );
    }
    assert!(SandboxMode::Strict.is_enabled());
    assert!(SandboxMode::Workspace.is_enabled());
    assert!(!SandboxMode::Off.is_enabled());
    assert!(SandboxMode::parse_pref("agent.sandbox", "docker").is_err());
}

#[test]
fn network_policy_round_trip_and_validation() {
    assert_eq!(NetworkPolicy::DEFAULT, NetworkPolicy::Off);
    for (raw, expected) in [
        ("off", NetworkPolicy::Off),
        ("allowlist", NetworkPolicy::Allowlist),
        ("host", NetworkPolicy::Host),
    ] {
        assert_eq!(NetworkPolicy::parse(raw), Some(expected));
        assert_eq!(expected.as_str(), raw);
        assert_eq!(
            NetworkPolicy::parse_pref("agent.network", raw).unwrap(),
            expected
        );
    }
    assert!(NetworkPolicy::parse_pref("agent.network", "none").is_err());
}

#[test]
fn env_path_and_host_lists_validate_and_deduplicate() {
    assert_eq!(
        parse_agent_env_list("agent.allow_env", "FOO_BAR, BAZ, FOO_BAR").unwrap(),
        vec!["FOO_BAR".to_owned(), "BAZ".to_owned()]
    );
    assert!(parse_agent_env_list("agent.allow_env", "BAD=NAME").is_err());
    assert!(parse_agent_env_list("agent.allow_env", "").is_err());

    assert_eq!(
        parse_agent_path_list("agent.allow_read", "/opt/tools, ./cache, /opt/tools").unwrap(),
        vec!["/opt/tools".to_owned(), "./cache".to_owned()]
    );
    assert!(parse_agent_path_list("agent.allow_read", "").is_err());

    assert_eq!(
        parse_agent_host_list(
            "agent.network_allowlist",
            "api.anthropic.com:443, API.OPENAI.COM, api.anthropic.com:443"
        )
        .unwrap(),
        vec![
            "api.anthropic.com:443".to_owned(),
            "api.openai.com".to_owned()
        ]
    );
    assert!(parse_agent_host_list("agent.network_allowlist", "https://example.com").is_err());
    assert!(parse_agent_host_list("agent.network_allowlist", "example.com:0").is_err());
}
