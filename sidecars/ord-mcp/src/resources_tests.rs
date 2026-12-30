use crate::resources::{
    catalog, resolve_uri_args, JSON_MIME_TYPE, URI_AGENT_POLICY, URI_BRANCHES, URI_CONFLICTS,
    URI_CONTEXT, URI_LOG_RECENT, URI_STATUS,
};

#[test]
fn catalog_exposes_all_six_read_only_resources() {
    let items = catalog();
    assert_eq!(items.len(), 6);
    for item in &items {
        assert_eq!(item.mime_type, JSON_MIME_TYPE);
        assert!(
            resolve_uri_args(&item.uri).is_some(),
            "resource `{}` missing resolver",
            item.uri
        );
    }
}

#[test]
fn resolve_uri_args_maps_known_uris_and_rejects_unknown() {
    assert_eq!(
        resolve_uri_args(URI_CONTEXT),
        Some(vec!["context".to_owned()])
    );
    assert_eq!(
        resolve_uri_args(URI_STATUS),
        Some(vec!["status".to_owned(), "--no-snapshot".to_owned()])
    );
    assert_eq!(
        resolve_uri_args(URI_BRANCHES),
        Some(vec!["branch".to_owned(), "list".to_owned()])
    );
    assert_eq!(
        resolve_uri_args(URI_CONFLICTS),
        Some(vec!["resolve".to_owned(), "--list".to_owned()])
    );
    assert_eq!(
        resolve_uri_args(URI_AGENT_POLICY),
        Some(vec!["agent".to_owned(), "policy".to_owned()])
    );
    assert_eq!(
        resolve_uri_args(URI_LOG_RECENT),
        Some(vec![
            "log".to_owned(),
            "--all".to_owned(),
            "-n".to_owned(),
            "20".to_owned()
        ])
    );
    assert_eq!(resolve_uri_args("ord://unknown"), None);
}
