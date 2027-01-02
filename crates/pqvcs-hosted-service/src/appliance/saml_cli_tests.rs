use std::path::PathBuf;

use super::saml_cli::{next_arg, parse_group_binding_spec, RemoteFlags};

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn next_arg_advances_index_and_errors_when_missing() {
    let cli_args = args(&["--admin-endpoint", "https://appliance.example:8448"]);
    let mut idx = 0;
    let val = next_arg(&cli_args, &mut idx, "--admin-endpoint").expect("present value");
    assert_eq!(val, "https://appliance.example:8448");
    assert_eq!(idx, 1);

    let err = next_arg(&cli_args, &mut idx, "--ca-cert").expect_err("missing value");
    assert_eq!(err, "missing value for --ca-cert");
    assert_eq!(idx, 2);
}

#[test]
fn parse_group_binding_spec_parses_grants_and_optional_repos() {
    let without_repos =
        parse_group_binding_spec(" eng ,  = enrolled-reader , , enrolled-writer ").expect("valid");
    assert_eq!(without_repos.group, "eng ,");
    assert_eq!(
        without_repos.grants,
        vec!["enrolled-reader".to_owned(), "enrolled-writer".to_owned()]
    );
    assert!(without_repos.repository_ids.is_empty());

    let with_repos =
        parse_group_binding_spec("  sec-ops = audit-reader , admin : repo-a , , repo-b ")
            .expect("valid with repos");
    assert_eq!(with_repos.group, "sec-ops");
    assert_eq!(
        with_repos.grants,
        vec!["audit-reader".to_owned(), "admin".to_owned()]
    );
    assert_eq!(
        with_repos.repository_ids,
        vec!["repo-a".to_owned(), "repo-b".to_owned()]
    );
}

#[test]
fn parse_group_binding_spec_rejects_missing_equals() {
    let err = parse_group_binding_spec("eng:repo-a").expect_err("missing equals");
    assert_eq!(
        err,
        "invalid --group-binding `eng:repo-a`; expected GROUP=GRANT1,GRANT2[:REPO1,REPO2]"
    );
}

#[test]
fn remote_flags_try_parse_handles_known_unknown_and_missing_values() {
    let cli_args = args(&[
        "--admin-endpoint",
        "https://appliance.example:8448",
        "--credentials",
        "/etc/ord/operator.conf",
        "--ca-cert",
        "/etc/ord/ca.der",
        "--admin-token",
        "secret-token",
        "--server-name",
        "appliance.ordinality.local",
        "--unknown-flag",
    ]);
    let mut flags = RemoteFlags::default();
    let mut i = 0;
    let mut unknown = Vec::new();
    while i < cli_args.len() {
        if !flags.try_parse(&cli_args, &mut i).expect("parse") {
            unknown.push(cli_args[i].clone());
        }
        i += 1;
    }
    assert_eq!(unknown, vec!["--unknown-flag".to_owned()]);

    let cfg = flags
        .into_client_config()
        .expect("valid config")
        .expect("remote config present");
    assert_eq!(cfg.admin_endpoint, "https://appliance.example:8448");
    assert_eq!(
        cfg.operator_credentials_file,
        Some(PathBuf::from("/etc/ord/operator.conf"))
    );
    assert_eq!(cfg.ca_cert_file, Some(PathBuf::from("/etc/ord/ca.der")));
    assert_eq!(cfg.admin_token.as_deref(), Some("secret-token"));
    assert_eq!(
        cfg.server_name.as_deref(),
        Some("appliance.ordinality.local")
    );

    let missing_val = args(&["--admin-token-env"]);
    let mut idx = 0;
    let err = RemoteFlags::default()
        .try_parse(&missing_val, &mut idx)
        .expect_err("missing value");
    assert_eq!(err, "missing value for --admin-token-env");
}

#[test]
fn remote_flags_into_client_config_returns_none_without_endpoint() {
    let cfg = RemoteFlags::default()
        .into_client_config()
        .expect("no error without endpoint");
    assert!(cfg.is_none());
}

#[test]
fn remote_flags_into_client_config_rejects_conflicting_token_flags() {
    let cli_args = args(&[
        "--admin-endpoint",
        "https://appliance.example:8448",
        "--admin-token",
        "direct-token",
        "--admin-token-env",
        "SOME_ENV",
    ]);
    let mut flags = RemoteFlags::default();
    let mut i = 0;
    while i < cli_args.len() {
        assert!(flags.try_parse(&cli_args, &mut i).expect("parse"));
        i += 1;
    }
    let err = flags
        .into_client_config()
        .expect_err("conflicting token flags");
    assert_eq!(
        err,
        "specify either --admin-token or --admin-token-env, not both"
    );
}

#[test]
fn remote_flags_into_client_config_rejects_unset_token_env() {
    let env_name = "PQVCS_TEST_UNSET_ADMIN_TOKEN_ENV_9F8E7D";
    let cli_args = args(&[
        "--admin-endpoint",
        "https://appliance.example:8448",
        "--admin-token-env",
        env_name,
    ]);
    let mut flags = RemoteFlags::default();
    let mut i = 0;
    while i < cli_args.len() {
        assert!(flags.try_parse(&cli_args, &mut i).expect("parse"));
        i += 1;
    }
    let err = flags.into_client_config().expect_err("unset env var");
    assert_eq!(err, format!("environment variable `{env_name}` is not set"));
}

#[test]
fn remote_flags_into_client_config_reads_set_token_env_and_requires_auth() {
    if let Ok(path_val) = std::env::var("PATH") {
        let cli_args = args(&[
            "--admin-endpoint",
            "https://appliance.example:8448",
            "--admin-token-env",
            "PATH",
        ]);
        let mut flags = RemoteFlags::default();
        let mut i = 0;
        while i < cli_args.len() {
            assert!(flags.try_parse(&cli_args, &mut i).expect("parse"));
            i += 1;
        }
        let cfg = flags
            .into_client_config()
            .expect("valid env token")
            .expect("remote config present");
        assert_eq!(cfg.admin_token, Some(path_val));
    }

    if std::env::var("PQVCS_ADMIN_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .is_none()
    {
        let cli_args = args(&["--admin-endpoint", "https://appliance.example:8448"]);
        let mut flags = RemoteFlags::default();
        let mut i = 0;
        assert!(flags.try_parse(&cli_args, &mut i).expect("parse"));
        let err = flags.into_client_config().expect_err("missing credentials");
        assert_eq!(
            err,
            "remote admin calls require --credentials <FILE>, --admin-token, --admin-token-env, or PQVCS_ADMIN_TOKEN"
        );
    }
}

#[test]
fn remote_flags_usage_lists_all_accepted_remote_flags() {
    let usage = RemoteFlags::usage();
    for flag in [
        "--admin-endpoint",
        "--credentials",
        "--ca-cert",
        "--admin-token",
        "--admin-token-env",
        "--server-name",
    ] {
        assert!(
            usage.contains(flag),
            "RemoteFlags::usage() missing `{flag}`: {usage}"
        );
    }
}
