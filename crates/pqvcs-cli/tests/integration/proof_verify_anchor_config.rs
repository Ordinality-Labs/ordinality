//! Verifier trust-anchor, config refusal, JSON I/O exit-1, and human-mode exit-74 contract integration tests.

use std::ffi::OsStr;
use std::fs;

use crate::in_process_runner::{run_in_process_in, run_in_process_with_env};
use pqvcs_cli_test_support::TestDir;

const POSITIVE_BUNDLE: &[u8] = include_bytes!("../fixtures/positive-agent-change.ocp");

fn assert_structured_refusal(
    out: &std::process::Output,
    legacy: bool,
    expected_code: &str,
    expected_field: &str,
    expected_cause_needles: &[&str],
) {
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit 1, stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let payload = if legacy {
        assert!(
            out.stderr.is_empty(),
            "legacy refusal must not write to stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout.clone()).unwrap()
    } else {
        assert!(
            out.stdout.is_empty(),
            "default --json refusal must not write to stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        String::from_utf8(out.stderr.clone()).unwrap()
    };
    if legacy {
        assert!(
            payload.contains("\"schema\":\"pqvcs/proof-refusal/v1\""),
            "missing legacy refusal schema: {payload}"
        );
    } else {
        for needle in [
            "\"schema\":\"ordinality.cli.v1\"",
            "\"command\":\"proof verify\"",
            "\"ok\":false",
            "\"kind\":\"proof_refused\"",
        ] {
            assert!(payload.contains(needle), "missing {needle}: {payload}");
        }
    }
    let code_needle = format!("\"code\":\"{expected_code}\"");
    let field_needle = format!("\"field\":\"{expected_field}\"");
    for needle in [
        "\"contract\":\"pqvcs/read-only-verifier-contract/v1\"",
        "\"accepted\":false",
        "\"status\":\"refused\"",
        code_needle.as_str(),
        field_needle.as_str(),
        "\"next_action\":\"",
        "\"evidence\":{",
        "\"resource_budget\":{",
        "\"cause\":{",
    ] {
        assert!(payload.contains(needle), "missing {needle}: {payload}");
    }
    for needle in expected_cause_needles {
        assert!(
            payload.contains(needle),
            "missing cause {needle}: {payload}"
        );
    }
}

fn run_verify_both_modes(
    dir: &std::path::Path,
    args: &[&OsStr],
) -> (std::process::Output, std::process::Output) {
    let mut full_args = Vec::with_capacity(args.len() + 3);
    full_args.push(OsStr::new("proof"));
    full_args.push(OsStr::new("verify"));
    full_args.extend_from_slice(args);
    full_args.push(OsStr::new("--json"));
    let default_out = run_in_process_with_env(dir, &full_args, &[("ORD_LEGACY_PROOF_JSON", None)]);
    let legacy_out = run_in_process_with_env(
        dir,
        &full_args,
        &[("ORD_LEGACY_PROOF_JSON", Some(OsStr::new("1")))],
    );
    (default_out, legacy_out)
}

#[test]
fn proof_verify_anchor_and_config_failures_emit_structured_refusals_in_both_json_modes() {
    use std::ffi::OsStr;

    let dir = TestDir::new("proof-verify-anchor-config-refusals");
    let bundle = dir.path().join("positive.ocp");
    fs::write(&bundle, POSITIVE_BUNDLE).unwrap();

    // 1. Malformed --trust-anchors file.
    let bad_anchor = dir.path().join("bad-anchor.pub");
    fs::write(&bad_anchor, b"not a canonical public key file").unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--trust-anchors"),
            bad_anchor.as_os_str(),
        ],
    );
    assert_structured_refusal(
        &def,
        false,
        "ERR_PCC_NONCANONICAL",
        "trustAnchors.publicKey",
        &[
            "\"category\":\"trust_anchors\"",
            "\"ERR_TRUST_ANCHOR_MALFORMED\"",
        ],
    );
    assert_structured_refusal(
        &leg,
        true,
        "ERR_PCC_NONCANONICAL",
        "trustAnchors.publicKey",
        &[
            "\"category\":\"trust_anchors\"",
            "\"ERR_TRUST_ANCHOR_MALFORMED\"",
        ],
    );

    // 2. Oversized --trust-anchors file (> 65_536 bytes).
    let oversized_anchor = dir.path().join("oversized-anchor.pub");
    fs::write(&oversized_anchor, vec![b'x'; 65_537]).unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--trust-anchors"),
            oversized_anchor.as_os_str(),
        ],
    );
    assert_structured_refusal(
        &def,
        false,
        "ERR_PCC_RESOURCE_LIMIT",
        "trustAnchors.bytes",
        &["\"category\":\"resource_limit\""],
    );
    assert_structured_refusal(
        &leg,
        true,
        "ERR_PCC_RESOURCE_LIMIT",
        "trustAnchors.bytes",
        &["\"category\":\"resource_limit\""],
    );

    // 3. Malformed and oversized .ord/signers inside --repo.
    let bad_signers_repo = dir.path().join("repo-bad-signers");
    fs::create_dir_all(bad_signers_repo.join(".ord").join("signers")).unwrap();
    fs::write(
        bad_signers_repo
            .join(".ord")
            .join("signers")
            .join("bad.pub"),
        b"corrupt signer key",
    )
    .unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--repo"),
            bad_signers_repo.as_os_str(),
        ],
    );
    assert_structured_refusal(
        &def,
        false,
        "ERR_PCC_NONCANONICAL",
        "repository.signers.publicKey",
        &[
            "\"category\":\"trust_anchors\"",
            "\"ERR_TRUST_ANCHOR_MALFORMED\"",
        ],
    );
    assert_structured_refusal(
        &leg,
        true,
        "ERR_PCC_NONCANONICAL",
        "repository.signers.publicKey",
        &[
            "\"category\":\"trust_anchors\"",
            "\"ERR_TRUST_ANCHOR_MALFORMED\"",
        ],
    );

    let big_signers_repo = dir.path().join("repo-big-signers");
    fs::create_dir_all(big_signers_repo.join(".ord").join("signers")).unwrap();
    fs::write(
        big_signers_repo
            .join(".ord")
            .join("signers")
            .join("big.pub"),
        vec![b'y'; 65_537],
    )
    .unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--repo"),
            big_signers_repo.as_os_str(),
        ],
    );
    assert_structured_refusal(
        &def,
        false,
        "ERR_PCC_RESOURCE_LIMIT",
        "repository.signers.bytes",
        &["\"category\":\"resource_limit\""],
    );
    assert_structured_refusal(
        &leg,
        true,
        "ERR_PCC_RESOURCE_LIMIT",
        "repository.signers.bytes",
        &["\"category\":\"resource_limit\""],
    );

    // 4. Malformed and oversized --witness-trust-anchors.
    let bad_witness = dir.path().join("bad-witness.bin");
    fs::write(&bad_witness, b"not witness trust anchors").unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--witness-trust-anchors"),
            bad_witness.as_os_str(),
        ],
    );
    assert_structured_refusal(
        &def,
        false,
        "ERR_PCC_NONCANONICAL",
        "witnessTrustAnchors.format",
        &[
            "\"category\":\"witness\"",
            "\"ERR_WITNESS_TRUST_ANCHORS_MALFORMED\"",
        ],
    );
    assert_structured_refusal(
        &leg,
        true,
        "ERR_PCC_NONCANONICAL",
        "witnessTrustAnchors.format",
        &[
            "\"category\":\"witness\"",
            "\"ERR_WITNESS_TRUST_ANCHORS_MALFORMED\"",
        ],
    );

    let big_witness = dir.path().join("big-witness.bin");
    fs::write(&big_witness, vec![b'w'; 262_145]).unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--witness-trust-anchors"),
            big_witness.as_os_str(),
        ],
    );
    assert_structured_refusal(
        &def,
        false,
        "ERR_PCC_RESOURCE_LIMIT",
        "witnessTrustAnchors.bytes",
        &["\"category\":\"resource_limit\""],
    );
    assert_structured_refusal(
        &leg,
        true,
        "ERR_PCC_RESOURCE_LIMIT",
        "witnessTrustAnchors.bytes",
        &["\"category\":\"resource_limit\""],
    );

    // 5. Malformed and oversized .ord/config inside --repo.
    let bad_cfg_repo = dir.path().join("repo-bad-config");
    fs::create_dir_all(bad_cfg_repo.join(".ord").join("signers")).unwrap();
    fs::write(
        bad_cfg_repo.join(".ord").join("config"),
        b"garbage without eq",
    )
    .unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--repo"),
            bad_cfg_repo.as_os_str(),
        ],
    );
    assert_structured_refusal(
        &def,
        false,
        "ERR_PCC_NONCANONICAL",
        "repository.config",
        &["\"category\":\"config\"", "\"ERR_CONFIG_INVALID\""],
    );
    assert_structured_refusal(
        &leg,
        true,
        "ERR_PCC_NONCANONICAL",
        "repository.config",
        &["\"category\":\"config\"", "\"ERR_CONFIG_INVALID\""],
    );

    let big_cfg_repo = dir.path().join("repo-big-config");
    fs::create_dir_all(big_cfg_repo.join(".ord").join("signers")).unwrap();
    fs::write(big_cfg_repo.join(".ord").join("config"), vec![b'c'; 4097]).unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--repo"),
            big_cfg_repo.as_os_str(),
        ],
    );
    assert_structured_refusal(
        &def,
        false,
        "ERR_PCC_RESOURCE_LIMIT",
        "repository.config",
        &["\"category\":\"resource_limit\""],
    );
    assert_structured_refusal(
        &leg,
        true,
        "ERR_PCC_RESOURCE_LIMIT",
        "repository.config",
        &["\"category\":\"resource_limit\""],
    );

    // 6. Symlinked --trust-anchors, .ord/signers, --witness-trust-anchors, and .ord/config.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let link_anchor = dir.path().join("anchor.link");
        symlink(&bad_anchor, &link_anchor).unwrap();
        let (def, leg) = run_verify_both_modes(
            dir.path(),
            &[
                bundle.as_os_str(),
                OsStr::new("--trust-anchors"),
                link_anchor.as_os_str(),
            ],
        );
        assert_structured_refusal(
            &def,
            false,
            "ERR_PCC_NONCANONICAL",
            "trustAnchors.path",
            &[
                "\"category\":\"trust_anchors\"",
                "\"ERR_TRUST_ANCHOR_SYMLINK\"",
            ],
        );
        assert_structured_refusal(
            &leg,
            true,
            "ERR_PCC_NONCANONICAL",
            "trustAnchors.path",
            &[
                "\"category\":\"trust_anchors\"",
                "\"ERR_TRUST_ANCHOR_SYMLINK\"",
            ],
        );

        let link_signers_repo = dir.path().join("repo-link-signers");
        fs::create_dir_all(link_signers_repo.join(".ord")).unwrap();
        let ext_signers = dir.path().join("ext-signers");
        fs::create_dir(&ext_signers).unwrap();
        symlink(&ext_signers, link_signers_repo.join(".ord").join("signers")).unwrap();
        let (def, leg) = run_verify_both_modes(
            dir.path(),
            &[
                bundle.as_os_str(),
                OsStr::new("--repo"),
                link_signers_repo.as_os_str(),
            ],
        );
        assert_structured_refusal(
            &def,
            false,
            "ERR_PCC_NONCANONICAL",
            "repository.signers",
            &[
                "\"category\":\"trust_anchors\"",
                "\"ERR_TRUST_ANCHOR_SYMLINK\"",
            ],
        );
        assert_structured_refusal(
            &leg,
            true,
            "ERR_PCC_NONCANONICAL",
            "repository.signers",
            &[
                "\"category\":\"trust_anchors\"",
                "\"ERR_TRUST_ANCHOR_SYMLINK\"",
            ],
        );

        let link_witness = dir.path().join("witness.link");
        symlink(&bad_witness, &link_witness).unwrap();
        let (def, leg) = run_verify_both_modes(
            dir.path(),
            &[
                bundle.as_os_str(),
                OsStr::new("--witness-trust-anchors"),
                link_witness.as_os_str(),
            ],
        );
        assert_structured_refusal(
            &def,
            false,
            "ERR_PCC_NONCANONICAL",
            "witnessTrustAnchors.path",
            &[
                "\"category\":\"witness\"",
                "\"ERR_WITNESS_TRUST_ANCHORS_SYMLINK\"",
            ],
        );
        assert_structured_refusal(
            &leg,
            true,
            "ERR_PCC_NONCANONICAL",
            "witnessTrustAnchors.path",
            &[
                "\"category\":\"witness\"",
                "\"ERR_WITNESS_TRUST_ANCHORS_SYMLINK\"",
            ],
        );

        let link_cfg_repo = dir.path().join("repo-link-config");
        fs::create_dir_all(link_cfg_repo.join(".ord").join("signers")).unwrap();
        let ext_cfg = dir.path().join("ext-config");
        fs::write(&ext_cfg, b"format = 1\n").unwrap();
        symlink(&ext_cfg, link_cfg_repo.join(".ord").join("config")).unwrap();
        let (def, leg) = run_verify_both_modes(
            dir.path(),
            &[
                bundle.as_os_str(),
                OsStr::new("--repo"),
                link_cfg_repo.as_os_str(),
            ],
        );
        assert_structured_refusal(
            &def,
            false,
            "ERR_PCC_NONCANONICAL",
            "repository.config",
            &["\"category\":\"config\"", "\"ERR_CONFIG_SYMLINK\""],
        );
        assert_structured_refusal(
            &leg,
            true,
            "ERR_PCC_NONCANONICAL",
            "repository.config",
            &["\"category\":\"config\"", "\"ERR_CONFIG_SYMLINK\""],
        );
    }

    // 7. Empty --trust-anchors directory still fails closed with standard cryptographic refusal.
    let empty_anchors = dir.path().join("empty-anchors");
    fs::create_dir(&empty_anchors).unwrap();
    let (def, leg) = run_verify_both_modes(
        dir.path(),
        &[
            bundle.as_os_str(),
            OsStr::new("--trust-anchors"),
            empty_anchors.as_os_str(),
        ],
    );
    assert_eq!(def.status.code(), Some(1));
    assert!(def.stdout.is_empty());
    let def_text = String::from_utf8(def.stderr).unwrap();
    assert!(
        def_text.contains("\"kind\":\"proof_refused\""),
        "{def_text}"
    );
    assert!(def_text.contains("\"cause\":null"), "{def_text}");
    assert_eq!(leg.status.code(), Some(1));
    assert!(leg.stderr.is_empty());
    let leg_text = String::from_utf8(leg.stdout).unwrap();
    assert!(
        leg_text.contains("\"schema\":\"pqvcs/proof-refusal/v1\""),
        "{leg_text}"
    );
    assert!(leg_text.contains("\"cause\":null"), "{leg_text}");
}

#[test]
fn proof_verify_missing_or_unreadable_inputs_exit_1_with_io_envelope_in_json_modes() {
    use std::ffi::OsStr;

    let dir = TestDir::new("proof-verify-io-exit-1-json");
    let bundle = dir.path().join("positive.ocp");
    fs::write(&bundle, POSITIVE_BUNDLE).unwrap();

    let assert_json_io_error = |args: &[&OsStr]| {
        let (def, leg) = run_verify_both_modes(dir.path(), args);
        for (label, out) in [("default", def), ("legacy", leg)] {
            assert_eq!(
                out.status.code(),
                Some(1),
                "{label} expected exit 1, stdout={}, stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
            assert!(
                out.stdout.is_empty(),
                "{label} must leave stdout empty on JSON I/O error: {}",
                String::from_utf8_lossy(&out.stdout)
            );
            let err_text = String::from_utf8(out.stderr).unwrap();
            assert!(
                err_text.ends_with('\n') && !err_text.trim_end_matches('\n').contains('\n'),
                "{label} must emit a single-line JSON envelope on stderr: {err_text:?}"
            );
            for needle in [
                "\"schema\":\"ordinality.cli.v1\"",
                "\"command\":\"proof verify\"",
                "\"ok\":false",
                "\"kind\":\"io\"",
            ] {
                assert!(
                    err_text.contains(needle),
                    "{label} missing {needle} in JSON I/O envelope: {err_text}"
                );
            }
        }
    };

    // Missing bundle file.
    let missing_bundle = dir.path().join("missing.ocp");
    assert_json_io_error(&[missing_bundle.as_os_str()]);

    // Missing --trust-anchors path.
    let missing_anchor = dir.path().join("missing-anchor.pub");
    assert_json_io_error(&[
        bundle.as_os_str(),
        OsStr::new("--trust-anchors"),
        missing_anchor.as_os_str(),
    ]);

    // Missing --witness-trust-anchors path.
    let missing_witness = dir.path().join("missing-witness.bin");
    assert_json_io_error(&[
        bundle.as_os_str(),
        OsStr::new("--witness-trust-anchors"),
        missing_witness.as_os_str(),
    ]);

    // Missing .ord directory inside --repo.
    let missing_ord_repo = dir.path().join("repo-without-ord");
    fs::create_dir(&missing_ord_repo).unwrap();
    assert_json_io_error(&[
        bundle.as_os_str(),
        OsStr::new("--repo"),
        missing_ord_repo.as_os_str(),
    ]);

    // Unreadable bundle file (chmod 000 on non-root Unix).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let unreadable = dir.path().join("unreadable.ocp");
        fs::write(&unreadable, POSITIVE_BUNDLE).unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&unreadable).is_err() {
            assert_json_io_error(&[unreadable.as_os_str()]);
        }
        let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600));
    }
}

#[test]
fn proof_verify_missing_bundle_in_human_mode_exits_74_with_plain_stderr() {
    let dir = TestDir::new("proof-verify-io-exit-74-human");
    let missing_bundle = dir.path().join("missing.ocp");

    let out = run_in_process_in(
        dir.path(),
        [
            OsStr::new("proof"),
            OsStr::new("verify"),
            missing_bundle.as_os_str(),
        ],
    );

    assert_eq!(
        out.status.code(),
        Some(74),
        "human mode expected exit 74, stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        out.stdout.is_empty(),
        "human mode must leave stdout empty on exit 74: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let err_text = String::from_utf8(out.stderr).unwrap();
    assert!(
        !err_text.trim().is_empty(),
        "human mode must write plain-text I/O diagnostic to stderr on exit 74"
    );
    assert!(
        !err_text.contains("\"schema\":\"ordinality.cli.v1\""),
        "human mode must not emit a JSON envelope on stderr: {err_text}"
    );
}
