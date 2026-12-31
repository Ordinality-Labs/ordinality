use crate::resources::{
    catalog, resolve_uri, template_catalog, JSON_MIME_TYPE, TEMPLATE_AGENT_POLICY,
    TEMPLATE_BRANCHES, TEMPLATE_CONFLICTS, TEMPLATE_CONTEXT, TEMPLATE_LOG_RECENT, TEMPLATE_STATUS,
    URI_AGENT_POLICY, URI_BRANCHES, URI_CONFLICTS, URI_CONTEXT, URI_LOG_RECENT, URI_STATUS,
};

#[test]
fn catalog_exposes_all_six_read_only_resources() {
    let items = catalog();
    assert_eq!(items.len(), 6);
    for item in &items {
        assert_eq!(item.mime_type, JSON_MIME_TYPE);
        assert!(
            resolve_uri(&item.uri).is_some_and(|r| r.workspace.is_none()),
            "resource `{}` missing resolver",
            item.uri
        );
    }
}

#[test]
fn template_catalog_exposes_all_six_workspace_templates() {
    let templates = template_catalog();
    assert_eq!(templates.len(), 6);
    let expected = [
        TEMPLATE_CONTEXT,
        TEMPLATE_STATUS,
        TEMPLATE_BRANCHES,
        TEMPLATE_CONFLICTS,
        TEMPLATE_AGENT_POLICY,
        TEMPLATE_LOG_RECENT,
    ];
    for template in &templates {
        assert_eq!(template.mime_type, JSON_MIME_TYPE);
        assert!(
            expected.contains(&template.uri_template.as_str()),
            "unexpected template {}",
            template.uri_template
        );
        let concrete = template.uri_template.replace("{workspace}", "ws-alpha");
        let resolved = resolve_uri(&concrete)
            .unwrap_or_else(|| panic!("template URI `{concrete}` failed to resolve"));
        assert_eq!(resolved.workspace.as_deref(), Some("ws-alpha"));
    }
}

#[test]
fn resolve_uri_maps_known_static_uris_and_rejects_unknown() {
    let static_args = |uri: &str| {
        resolve_uri(uri)
            .filter(|r| r.workspace.is_none())
            .map(|r| r.ord_args)
    };
    assert_eq!(static_args(URI_CONTEXT), Some(vec!["context".to_owned()]));
    assert_eq!(
        static_args(URI_STATUS),
        Some(vec!["status".to_owned(), "--no-snapshot".to_owned()])
    );
    assert_eq!(
        static_args(URI_BRANCHES),
        Some(vec!["branch".to_owned(), "list".to_owned()])
    );
    assert_eq!(
        static_args(URI_CONFLICTS),
        Some(vec!["resolve".to_owned(), "--list".to_owned()])
    );
    assert_eq!(
        static_args(URI_AGENT_POLICY),
        Some(vec!["agent".to_owned(), "policy".to_owned()])
    );
    assert_eq!(
        static_args(URI_LOG_RECENT),
        Some(vec![
            "log".to_owned(),
            "--all".to_owned(),
            "-n".to_owned(),
            "20".to_owned()
        ])
    );
    assert_eq!(resolve_uri("ord://unknown"), None);
    assert_eq!(static_args("ord://workspace/ws2/status"), None);
}

#[test]
fn resolve_uri_handles_static_workspace_and_traversal_uris() {
    let static_status = resolve_uri(URI_STATUS).expect("static status");
    assert_eq!(static_status.workspace, None);
    assert_eq!(static_status.ord_args, vec!["status", "--no-snapshot"]);

    let ws_policy = resolve_uri("ord://workspace/agent-1/agent/policy").expect("ws policy");
    assert_eq!(ws_policy.workspace.as_deref(), Some("agent-1"));
    assert_eq!(ws_policy.ord_args, vec!["agent", "policy"]);

    let ws_log = resolve_uri("ord://workspace/agent-1/log/recent").expect("ws log");
    assert_eq!(ws_log.workspace.as_deref(), Some("agent-1"));
    assert_eq!(ws_log.ord_args, vec!["log", "--all", "-n", "20"]);

    // Path traversal URI extracts the raw segment so workspace validation rejects it with a hint.
    let traversal = resolve_uri("ord://workspace/../outside/status").expect("traversal parsed");
    assert_eq!(traversal.workspace.as_deref(), Some("../outside"));
    assert_eq!(traversal.ord_args, vec!["status", "--no-snapshot"]);

    assert_eq!(resolve_uri("ord://workspace/agent-1/unknown"), None);
    assert_eq!(resolve_uri("ord://workspace/"), None);
}
