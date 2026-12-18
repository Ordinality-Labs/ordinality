//! `pqvcs-sign --version` in each build (Requirements 11.1, 11.5). Task 5.5.

use crate::common;

use common::Tool;

fn version_line() -> String {
    let tool = Tool::new("version");
    let out = tool.run(["--version"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    String::from_utf8(out.stdout).unwrap()
}

#[cfg(feature = "mldsa-context")]
#[test]
fn version_reports_a_default_build() {
    assert_eq!(
        version_line(),
        format!(
            "pqvcs-sign {} (default build; signs with id-MLDSA87-ECDSA-P384-SHA512)\n",
            env!("CARGO_PKG_VERSION")
        )
    );
}

#[cfg(not(feature = "mldsa-context"))]
#[test]
fn version_reports_an_interim_build() {
    assert_eq!(
        version_line(),
        format!(
            "pqvcs-sign {} (interim build; signs with pqvcs-interim-MLDSA87-ECDSA-P384-SHA512; \
             can't verify RFC 10073 signatures)\n",
            env!("CARGO_PKG_VERSION")
        )
    );
}

#[test]
fn short_flag_matches_long_flag() {
    let tool = Tool::new("version-short");
    let short = tool.run(["-V"]);
    assert_eq!(short.status.code(), Some(0));
    assert_eq!(String::from_utf8(short.stdout).unwrap(), version_line());
}

#[test]
fn version_subcommand_matches_flag_and_supports_json() {
    let tool = Tool::new("version-subcommand");
    let sub = tool.run(["version"]);
    assert_eq!(sub.status.code(), Some(0));
    assert!(sub.stderr.is_empty());
    assert_eq!(String::from_utf8(sub.stdout).unwrap(), version_line());

    let json = tool.run(["version", "--json"]);
    assert_eq!(json.status.code(), Some(0));
    assert!(json.stderr.is_empty());
    let text = String::from_utf8(json.stdout).unwrap();
    let expected_build = if cfg!(feature = "mldsa-context") {
        "default"
    } else {
        "interim"
    };
    let expected_alg = if cfg!(feature = "mldsa-context") {
        "id-MLDSA87-ECDSA-P384-SHA512"
    } else {
        "pqvcs-interim-MLDSA87-ECDSA-P384-SHA512"
    };
    assert_eq!(
        text,
        format!(
            "{{\"schema\":\"ordinality.cli.v1\",\"command\":\"version\",\"ok\":true,\"data\":{{\"product\":\"Ordinality\",\"binary\":\"pqvcs-sign\",\"version\":\"{}\",\"package\":\"pqvcs-sign\",\"build\":\"{expected_build}\",\"composite_algorithm\":\"{expected_alg}\"}}}}\n",
            env!("CARGO_PKG_VERSION")
        )
    );
}
