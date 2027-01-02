//! Integration tests verifying `--help` / `-h` handling and flag parity for
//! every `pqvcs-appliance` subcommand.

use std::path::PathBuf;
use std::process::Command;

const REMOTE_FLAGS: &[&str] = &[
    "--admin-endpoint",
    "--credentials",
    "--ca-cert",
    "--admin-token",
    "--admin-token-env",
    "--server-name",
];

const SUBCOMMANDS: &[(&str, &[&str], bool)] = &[
    (
        "bootstrap",
        &[
            "--output-dir",
            "--postgres-url",
            "--postgres-env",
            "--skip-db",
            "--service-bind",
            "--service-endpoint",
            "--service-identity",
            "--witness1-bind",
            "--witness2-bind",
            "--backup-bind",
            "--telemetry-bind",
            "--target",
            "--team-id",
            "--repository-id",
            "--repository-hash",
            "--repository-profile",
            "--client-identity",
            "--operator-identity",
            "--license-file",
            "--license-issuer-key",
            "--local-evaluation-pilot",
            "--deployment-mode",
        ],
        false,
    ),
    (
        "repo-add",
        &[
            "--appliance-dir",
            "--repository-id",
            "--target",
            "--repository-hash",
            "--repository-profile",
        ],
        true,
    ),
    (
        "oidc-configure",
        &[
            "--appliance-dir",
            "--issuer",
            "--audience",
            "--groups-claim",
            "--cert-ttl-secs",
            "--jwks-file",
            "--jwks-uri",
            "--jwks-refresh-secs",
            "--jwks-ca-cert",
            "--group-binding",
        ],
        true,
    ),
    (
        "saml-configure",
        &[
            "--appliance-dir",
            "--sp-entity-id",
            "--acs-url",
            "--idp-entity-id",
            "--idp-sso-url",
            "--idp-cert-file",
            "--groups-attribute",
            "--email-attribute",
            "--cert-ttl-secs",
            "--clock-skew-secs",
            "--disallow-idp-initiated",
            "--group-binding",
        ],
        true,
    ),
    (
        "oidc-serve",
        &[
            "--appliance-dir",
            "--bind",
            "--admin-token-env",
            "--scim-token-env",
            "--siem-webhook-url",
            "--siem-auth-header-env",
            "--siem-ca-cert",
            "--siem-state-file",
            "--siem-format",
            "--siem-dead-letter-file",
            "--siem-max-retries",
            "--jwks-allow-private-host",
        ],
        false,
    ),
    ("user-revoke", &["--appliance-dir", "--subject"], true),
    ("audit-export", &["--appliance-dir", "--output"], true),
    (
        "policy-publish",
        &[
            "--bundle",
            "--credentials",
            "--publisher-key",
            "--policy-file",
            "--epoch",
            "--version",
            "--endpoint",
        ],
        false,
    ),
    (
        "witness-record",
        &[
            "--bundle",
            "--credentials",
            "--endpoint",
            "--identity",
            "--leaf-digest",
            "--roster-digest",
            "--epoch",
            "--note",
        ],
        false,
    ),
    (
        "export",
        &[
            "--bundle",
            "--credentials",
            "--out-dir",
            "--proof-id",
            "--endpoint",
        ],
        false,
    ),
    (
        "license-status",
        &[
            "--appliance-dir",
            "--license",
            "--issuer-key",
            "--now-ms",
            "--json",
        ],
        false,
    ),
    (
        "license-install",
        &[
            "--license-file",
            "--license",
            "--appliance-dir",
            "--promote-production",
            "--json",
        ],
        true,
    ),
    (
        "doctor",
        &["--appliance-dir", "--now-ms", "--json", "--strict"],
        false,
    ),
    (
        "bugreport",
        &["--appliance-dir", "--output", "--now-ms", "--json"],
        false,
    ),
];

fn appliance_binary() -> PathBuf {
    std::env::var_os("NEXTEST_BIN_EXE_pqvcs-appliance")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-appliance"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-appliance")))
}

fn run_appliance(args: &[&str]) -> std::process::Output {
    Command::new(appliance_binary())
        .args(args)
        .output()
        .expect("spawn pqvcs-appliance binary")
}

#[test]
fn top_level_help_lists_all_subcommands_and_exits_zero() {
    for help_arg in ["--help", "-h", "help"] {
        let out = run_appliance(&[help_arg]);
        assert!(
            out.status.success(),
            "`pqvcs-appliance {help_arg}` exited with {:?}",
            out.status
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for (subcmd, _, _) in SUBCOMMANDS {
            assert!(
                stdout.contains(subcmd),
                "top-level help (`{help_arg}`) missing subcommand `{subcmd}`:\n{stdout}"
            );
        }
    }
}

#[test]
fn every_subcommand_handles_help_and_prints_all_parsed_flags() {
    assert_eq!(SUBCOMMANDS.len(), 14);
    for (subcmd, flags, uses_remote) in SUBCOMMANDS {
        let long_out = run_appliance(&[subcmd, "--help"]);
        assert!(
            long_out.status.success(),
            "`pqvcs-appliance {subcmd} --help` failed: status={:?} stderr={}",
            long_out.status,
            String::from_utf8_lossy(&long_out.stderr)
        );
        let short_out = run_appliance(&[subcmd, "-h"]);
        assert!(
            short_out.status.success(),
            "`pqvcs-appliance {subcmd} -h` failed: status={:?} stderr={}",
            short_out.status,
            String::from_utf8_lossy(&short_out.stderr)
        );

        let long_stdout = String::from_utf8_lossy(&long_out.stdout);
        let short_stdout = String::from_utf8_lossy(&short_out.stdout);
        assert_eq!(
            long_stdout, short_stdout,
            "`pqvcs-appliance {subcmd}` --help and -h output diverged"
        );
        assert!(
            long_stdout.contains(&format!("pqvcs-appliance {subcmd}")),
            "`pqvcs-appliance {subcmd} --help` missing command prefix:\n{long_stdout}"
        );

        for flag in *flags {
            assert!(
                long_stdout.contains(flag),
                "`pqvcs-appliance {subcmd} --help` missing flag `{flag}`:\n{long_stdout}"
            );
        }
        if *uses_remote {
            for flag in REMOTE_FLAGS {
                assert!(
                    long_stdout.contains(flag),
                    "`pqvcs-appliance {subcmd} --help` missing remote flag `{flag}`:\n{long_stdout}"
                );
            }
        }
    }
}
