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

fn expected_https_status() -> &'static str {
    if cfg!(feature = "https-transport") {
        "https-transport enabled"
    } else {
        "https-transport disabled"
    }
}

#[cfg(feature = "mldsa-context")]
#[test]
fn version_reports_a_default_build() {
    assert_eq!(
        version_line(),
        format!(
            "pqvcs-sign {} (default build; signs with id-MLDSA87-ECDSA-P384-SHA512; {})\n",
            env!("CARGO_PKG_VERSION"),
            expected_https_status()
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
             can't verify RFC 10073 signatures; {})\n",
            env!("CARGO_PKG_VERSION"),
            expected_https_status()
        )
    );
}

#[test]
fn version_json_reports_https_transport_feature_status() {
    let tool = Tool::new("version-https-json");
    let out = tool.run(["--version", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let expected = if cfg!(feature = "https-transport") {
        "\"https_transport\":true"
    } else {
        "\"https_transport\":false"
    };
    assert!(stdout.contains(expected), "expected {expected} in {stdout}");
}

#[test]
fn cli_help_documents_https_transport_feature_gate() {
    let tool = Tool::new("help-https-gate");
    for args in [&["--help"][..], &["sign", "--help"], &["verify", "--help"]] {
        let out = tool.run(args);
        assert_eq!(out.status.code(), Some(0), "pqvcs-sign {args:?}");
        assert!(out.stderr.is_empty(), "pqvcs-sign {args:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("--features https-transport"),
            "pqvcs-sign {args:?} missing --features https-transport:\n{stdout}"
        );
        if args == ["--help"] {
            assert!(
                stdout.contains("Official prebuilt binaries include"),
                "pqvcs-sign --help should state official prebuilt binaries include https-transport:\n{stdout}"
            );
            assert!(
                !stdout.contains("Default and prebuilt binaries are"),
                "pqvcs-sign --help still claims prebuilt binaries are offline-only:\n{stdout}"
            );
        }
    }
}

#[test]
fn short_flag_matches_long_flag() {
    let tool = Tool::new("version-short");
    let short = tool.run(["-V"]);
    assert_eq!(short.status.code(), Some(0));
    assert_eq!(String::from_utf8(short.stdout).unwrap(), version_line());
}

#[test]
fn fast_path_version_json_and_quiet_orderings_match() {
    let tool = Tool::new("version-fast-path");
    let baseline_json = tool.run(["--version", "--json"]);
    assert_eq!(baseline_json.status.code(), Some(0));
    assert!(baseline_json.stderr.is_empty());
    let json_stdout = String::from_utf8(baseline_json.stdout).unwrap();
    assert!(
        json_stdout.contains("\"command\":\"version\""),
        "{json_stdout}"
    );
    assert!(json_stdout.contains("\"ok\":true"), "{json_stdout}");

    for args in [
        &["--json", "--version"][..],
        &["-V", "--json"],
        &["--json", "-V"],
    ] {
        let out = tool.run(args);
        assert_eq!(out.status.code(), Some(0), "pqvcs-sign {args:?}");
        assert!(out.stderr.is_empty(), "pqvcs-sign {args:?}");
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            json_stdout,
            "pqvcs-sign {args:?}"
        );
    }

    for args in [
        &["--version", "-q"][..],
        &["-q", "--version"],
        &["--version", "--quiet"],
        &["--quiet", "--version"],
        &["-V", "-q"],
        &["-q", "-V"],
        &["-V", "--quiet"],
        &["--quiet", "-V"],
    ] {
        let out = tool.run(args);
        assert_eq!(out.status.code(), Some(0), "pqvcs-sign {args:?}");
        assert!(out.stdout.is_empty(), "pqvcs-sign {args:?}");
        assert!(out.stderr.is_empty(), "pqvcs-sign {args:?}");
    }
}

#[test]
fn usage_errors_and_help_fall_through_to_clap() {
    let tool = Tool::new("version-usage");

    for conflict_args in [
        &["--version", "--json", "--quiet"][..],
        &["--version", "--json", "-q"],
        &["-V", "--json", "-q"],
        &["--version", "key"],
        &["--json"],
        &["--quiet"],
    ] {
        let out = tool.run(conflict_args);
        assert_eq!(out.status.code(), Some(2), "pqvcs-sign {conflict_args:?}");
        assert!(!out.stderr.is_empty(), "pqvcs-sign {conflict_args:?}");
    }

    for help_args in [&["--help"][..], &["--version", "--help"]] {
        let out = tool.run(help_args);
        assert_eq!(out.status.code(), Some(0), "pqvcs-sign {help_args:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("pqvcs-sign"),
            "pqvcs-sign {help_args:?}: {stdout}"
        );
        assert!(out.stderr.is_empty(), "pqvcs-sign {help_args:?}");
    }
}
