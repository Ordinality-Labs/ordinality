#![cfg(test)]

use super::*;

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn as_str_vec(args: &[OsString]) -> Vec<String> {
    args.iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect()
}

#[test]
fn parse_cli_args_defaults_to_package_scope_and_all_server_core_tests() {
    let (options, cargo_args) = parse_cli_args(&[]).unwrap();
    assert_eq!(
        options,
        ExecutionOptions {
            workspace_build: false,
            e5_only: false,
            nextest_profile: None,
            archive_file: None,
            extract_to: None,
            extracted_archive_dir: None,
        }
    );
    assert!(cargo_args.is_empty());
}

#[test]
fn parse_cli_args_extracts_adapter_flags_and_preserves_cargo_args() {
    let input = strings(&[
        "--workspace-build",
        "--e5-only",
        "--profile",
        "ci",
        "--config",
        "build.rustc-wrapper=''",
        "--features",
        "pqvcs-kernel/mldsa-context",
    ]);
    let (options, cargo_args) = parse_cli_args(&input).unwrap();
    assert_eq!(
        options,
        ExecutionOptions {
            workspace_build: true,
            e5_only: true,
            nextest_profile: Some("ci".to_owned()),
            archive_file: None,
            extract_to: None,
            extracted_archive_dir: None,
        }
    );
    assert_eq!(
        cargo_args,
        strings(&[
            "--config",
            "build.rustc-wrapper=''",
            "--features",
            "pqvcs-kernel/mldsa-context",
        ])
    );
}

#[test]
fn parse_cli_args_parses_equals_profile_flag() {
    let input = strings(&["--profile=ci", "--features", "pqvcs-kernel/mldsa-context"]);
    let (options, cargo_args) = parse_cli_args(&input).unwrap();
    assert_eq!(
        options,
        ExecutionOptions {
            workspace_build: false,
            e5_only: false,
            nextest_profile: Some("ci".to_owned()),
            archive_file: None,
            extract_to: None,
            extracted_archive_dir: None,
        }
    );
    assert_eq!(
        cargo_args,
        strings(&["--features", "pqvcs-kernel/mldsa-context"])
    );
}

#[test]
fn parse_cli_args_rejects_missing_or_empty_profile_value() {
    assert!(parse_cli_args(&strings(&["--profile"])).is_err());
    assert!(parse_cli_args(&strings(&["--profile", ""])).is_err());
    assert!(parse_cli_args(&strings(&["--profile", "--", "--features", "x"])).is_err());
    assert!(parse_cli_args(&strings(&["--profile", "--e5-only"])).is_err());
    assert!(parse_cli_args(&strings(&["--profile="])).is_err());
    assert!(parse_cli_args(&strings(&["--profile=-bad"])).is_err());
}

#[test]
fn parse_cli_args_parses_archive_file_and_extract_to_flags() {
    let input = strings(&[
        "--profile",
        "ci",
        "--e5-only",
        "--archive-file",
        "/tmp/linux-nextest-archive.tar.zst",
        "--extract-to",
        "/tmp/extract",
    ]);
    let (options, cargo_args) = parse_cli_args(&input).unwrap();
    assert_eq!(
        options,
        ExecutionOptions {
            workspace_build: false,
            e5_only: true,
            nextest_profile: Some("ci".to_owned()),
            archive_file: Some(PathBuf::from("/tmp/linux-nextest-archive.tar.zst")),
            extract_to: Some(PathBuf::from("/tmp/extract")),
            extracted_archive_dir: None,
        }
    );
    assert!(cargo_args.is_empty());

    let eq_input = strings(&[
        "--archive-file=/tmp/a.tar.zst",
        "--extract-to=/tmp/out",
        "--e5-only",
    ]);
    let (eq_options, eq_cargo_args) = parse_cli_args(&eq_input).unwrap();
    assert_eq!(
        eq_options.archive_file,
        Some(PathBuf::from("/tmp/a.tar.zst"))
    );
    assert_eq!(eq_options.extract_to, Some(PathBuf::from("/tmp/out")));
    assert_eq!(eq_options.extracted_archive_dir, None);
    assert!(eq_cargo_args.is_empty());
}

#[test]
fn parse_cli_args_parses_extracted_archive_dir_flag() {
    let input = strings(&["--extracted-archive-dir", "/tmp/extracted", "--e5-only"]);
    let (options, cargo_args) = parse_cli_args(&input).unwrap();
    assert_eq!(
        options,
        ExecutionOptions {
            workspace_build: false,
            e5_only: true,
            nextest_profile: None,
            archive_file: None,
            extract_to: None,
            extracted_archive_dir: Some(PathBuf::from("/tmp/extracted")),
        }
    );
    assert!(cargo_args.is_empty());

    let eq_input = strings(&["--extracted-archive-dir=/tmp/extracted"]);
    let (eq_options, _) = parse_cli_args(&eq_input).unwrap();
    assert_eq!(
        eq_options.extracted_archive_dir,
        Some(PathBuf::from("/tmp/extracted"))
    );
}

#[test]
fn parse_cli_args_rejects_invalid_archive_flag_combinations() {
    assert!(parse_cli_args(&strings(&["--archive-file"])).is_err());
    assert!(parse_cli_args(&strings(&["--archive-file="])).is_err());
    assert!(parse_cli_args(&strings(&["--extract-to"])).is_err());
    assert!(parse_cli_args(&strings(&["--extract-to="])).is_err());
    assert!(parse_cli_args(&strings(&["--extracted-archive-dir"])).is_err());
    assert!(parse_cli_args(&strings(&["--extracted-archive-dir="])).is_err());
    // --extract-to without --archive-file
    assert!(parse_cli_args(&strings(&["--extract-to", "/tmp/out"])).is_err());
    // mutually exclusive archive flags
    assert!(parse_cli_args(&strings(&[
        "--archive-file",
        "/tmp/a.tar.zst",
        "--extracted-archive-dir",
        "/tmp/extracted",
    ]))
    .is_err());
    // duplicate flags
    assert!(parse_cli_args(&strings(&[
        "--archive-file",
        "/tmp/a.tar.zst",
        "--archive-file",
        "/tmp/b.tar.zst",
    ]))
    .is_err());
    assert!(parse_cli_args(&strings(&[
        "--archive-file",
        "/tmp/a.tar.zst",
        "--extract-to",
        "/tmp/1",
        "--extract-to",
        "/tmp/2",
    ]))
    .is_err());
    assert!(parse_cli_args(&strings(&[
        "--extracted-archive-dir",
        "/tmp/1",
        "--extracted-archive-dir",
        "/tmp/2",
    ]))
    .is_err());
    // archive flags cannot combine with --workspace-build or cargo args
    assert!(parse_cli_args(&strings(&[
        "--workspace-build",
        "--archive-file",
        "/tmp/a.tar.zst",
    ]))
    .is_err());
    assert!(parse_cli_args(&strings(&[
        "--archive-file",
        "/tmp/a.tar.zst",
        "--features",
        "pqvcs-kernel/mldsa-context",
    ]))
    .is_err());
    assert!(parse_cli_args(&strings(&[
        "--extracted-archive-dir",
        "/tmp/extracted",
        "--",
        "--features",
        "x",
    ]))
    .is_err());
}

#[test]
fn parse_cli_args_stops_parsing_adapter_flags_after_double_dash() {
    let input = strings(&[
        "--e5-only",
        "--",
        "--workspace-build",
        "--profile",
        "ci",
        "--profile=other",
        "--features",
        "x",
    ]);
    let (options, cargo_args) = parse_cli_args(&input).unwrap();
    assert_eq!(
        options,
        ExecutionOptions {
            workspace_build: false,
            e5_only: true,
            nextest_profile: None,
            archive_file: None,
            extract_to: None,
            extracted_archive_dir: None,
        }
    );
    assert_eq!(
        cargo_args,
        strings(&[
            "--workspace-build",
            "--profile",
            "ci",
            "--profile=other",
            "--features",
            "x",
        ])
    );
}

#[test]
fn build_args_default_uses_package_scope_for_list_and_run() {
    let inventory = m4_e5_test_inventory().unwrap();
    let cargo_args = strings(&["--features", "pqvcs-kernel/mldsa-context"]);
    let options = ExecutionOptions::default();

    let mut expected_list = vec!["nextest", "list", "--locked"];
    for package in PACKAGES {
        expected_list.push("-p");
        expected_list.push(package);
    }
    expected_list.extend([
        "--ignore-default-filter",
        "--message-format",
        "json",
        "--features",
        "pqvcs-kernel/mldsa-context",
    ]);
    assert_eq!(
        as_str_vec(&build_list_args(&options, &cargo_args)),
        strings(&expected_list)
    );
    let filter = package_filter();
    let mut expected_run = vec!["nextest", "run", "--locked"];
    for package in PACKAGES {
        expected_run.push("-p");
        expected_run.push(package);
    }
    expected_run.extend([
        "--ignore-default-filter",
        "-E",
        filter.as_str(),
        "--retries",
        "0",
        "--no-fail-fast",
        "--message-format",
        "libtest-json-plus",
        "--message-format-version",
        "0.1",
        "--features",
        "pqvcs-kernel/mldsa-context",
    ]);
    assert_eq!(
        as_str_vec(&build_run_args(&options, &inventory, &cargo_args)),
        strings(&expected_run)
    );
}

#[test]
fn build_args_archive_file_and_extract_to_emit_archive_flags_without_cargo_build_flags() {
    let inventory = m4_e5_test_inventory().unwrap();
    let options = ExecutionOptions {
        workspace_build: false,
        e5_only: true,
        nextest_profile: Some("ci".to_owned()),
        archive_file: Some(PathBuf::from("/tmp/archive.tar.zst")),
        extract_to: Some(PathBuf::from("/tmp/extract")),
        extracted_archive_dir: None,
    };

    assert_eq!(
        as_str_vec(&build_list_args(&options, &[])),
        strings(&[
            "nextest",
            "list",
            "--archive-file",
            "/tmp/archive.tar.zst",
            "--extract-to",
            "/tmp/extract",
            "--workspace-remap",
            ".",
            "--ignore-default-filter",
            "--message-format",
            "json",
        ])
    );

    let filter = build_run_filter(&options, &inventory);
    assert_eq!(
        as_str_vec(&build_run_args(&options, &inventory, &[])),
        strings(&[
            "nextest",
            "run",
            "--profile",
            "ci",
            "--archive-file",
            "/tmp/archive.tar.zst",
            "--extract-to",
            "/tmp/extract",
            "--workspace-remap",
            ".",
            "--ignore-default-filter",
            "-E",
            filter.as_str(),
            "--retries",
            "0",
            "--no-fail-fast",
            "--message-format",
            "libtest-json-plus",
            "--message-format-version",
            "0.1",
        ])
    );
}

#[test]
fn build_args_extracted_archive_dir_emits_metadata_and_remap_flags() {
    let inventory = m4_e5_test_inventory().unwrap();
    let extracted_dir = PathBuf::from("/tmp/extracted");
    let options = ExecutionOptions {
        workspace_build: false,
        e5_only: true,
        nextest_profile: Some("ci".to_owned()),
        archive_file: None,
        extract_to: None,
        extracted_archive_dir: Some(extracted_dir.clone()),
    };

    let target_dir = extracted_dir.join("target");
    let nextest_dir = target_dir.join("nextest");
    let cargo_meta = nextest_dir
        .join("cargo-metadata.json")
        .to_string_lossy()
        .into_owned();
    let binaries_meta = nextest_dir
        .join("binaries-metadata.json")
        .to_string_lossy()
        .into_owned();
    let target_remap = target_dir.to_string_lossy().into_owned();

    assert_eq!(
        as_str_vec(&build_list_args(&options, &[])),
        strings(&[
            "nextest",
            "list",
            "--cargo-metadata",
            &cargo_meta,
            "--binaries-metadata",
            &binaries_meta,
            "--target-dir-remap",
            &target_remap,
            "--workspace-remap",
            ".",
            "--ignore-default-filter",
            "--message-format",
            "json",
        ])
    );

    let filter = build_run_filter(&options, &inventory);
    assert_eq!(
        as_str_vec(&build_run_args(&options, &inventory, &[])),
        strings(&[
            "nextest",
            "run",
            "--profile",
            "ci",
            "--cargo-metadata",
            &cargo_meta,
            "--binaries-metadata",
            &binaries_meta,
            "--target-dir-remap",
            &target_remap,
            "--workspace-remap",
            ".",
            "--ignore-default-filter",
            "-E",
            filter.as_str(),
            "--retries",
            "0",
            "--no-fail-fast",
            "--message-format",
            "libtest-json-plus",
            "--message-format-version",
            "0.1",
        ])
    );
}

#[test]
fn archive_source_into_reused_converts_extract_with_dir_into_extracted() {
    let extract = ArchiveSource::Extract {
        archive_file: Path::new("/tmp/archive.tar.zst"),
        extract_to: Some(Path::new("/tmp/extract")),
        workspace_root: Path::new("/workspace"),
    };
    assert_eq!(
        extract.into_reused(),
        ArchiveSource::Extracted {
            extracted_dir: Path::new("/tmp/extract"),
            workspace_root: Path::new("/workspace"),
        }
    );
}

#[test]
fn build_args_profile_is_emitted_only_for_run_and_keeps_explicit_retry_flags() {
    let inventory = m4_e5_test_inventory().unwrap();
    let options = ExecutionOptions {
        workspace_build: false,
        e5_only: false,
        nextest_profile: Some("ci".to_owned()),
        archive_file: None,
        extract_to: None,
        extracted_archive_dir: None,
    };

    let list_args = as_str_vec(&build_list_args(&options, &[]));
    assert!(!list_args.contains(&"--profile".to_owned()));
    assert!(!list_args.contains(&"ci".to_owned()));

    let filter = package_filter();
    let mut expected_run = vec!["nextest", "run", "--locked", "--profile", "ci"];
    for package in PACKAGES {
        expected_run.push("-p");
        expected_run.push(package);
    }
    expected_run.extend([
        "--ignore-default-filter",
        "-E",
        filter.as_str(),
        "--retries",
        "0",
        "--no-fail-fast",
        "--message-format",
        "libtest-json-plus",
        "--message-format-version",
        "0.1",
    ]);
    assert_eq!(
        as_str_vec(&build_run_args(&options, &inventory, &[])),
        strings(&expected_run)
    );
}

#[test]
fn resolve_nextest_profile_follows_explicit_then_nextest_profile_then_ci() {
    assert_eq!(
        resolve_nextest_profile(Some("custom"), Some("env-profile"), Some("true")),
        Some("custom".to_owned())
    );
    assert_eq!(
        resolve_nextest_profile(None, Some("env-profile"), Some("true")),
        Some("env-profile".to_owned())
    );
    assert_eq!(
        resolve_nextest_profile(Some(""), Some(""), Some("true")),
        Some("ci".to_owned())
    );
    assert_eq!(
        resolve_nextest_profile(None, None, Some("1")),
        Some("ci".to_owned())
    );
    assert_eq!(resolve_nextest_profile(None, None, Some("")), None);
    assert_eq!(resolve_nextest_profile(None, None, None), None);
}

#[test]
fn build_args_workspace_build_uses_workspace_flag_for_list_and_run() {
    let inventory = m4_e5_test_inventory().unwrap();
    let options = ExecutionOptions {
        workspace_build: true,
        e5_only: false,
        nextest_profile: None,
        archive_file: None,
        extract_to: None,
        extracted_archive_dir: None,
    };

    let list_args = as_str_vec(&build_list_args(&options, &[]));
    assert!(list_args.contains(&"--workspace".to_owned()));
    assert!(!list_args.contains(&"-p".to_owned()));

    let run_args = as_str_vec(&build_run_args(&options, &inventory, &[]));
    assert!(run_args.contains(&"--workspace".to_owned()));
    assert!(!run_args.contains(&"-p".to_owned()));
    assert!(run_args.contains(&package_filter()));
}

#[test]
fn build_run_filter_e5_only_unions_all_inventory_feature_modules_and_keeps_list_unfiltered() {
    let inventory = m4_e5_test_inventory().unwrap();
    let options = ExecutionOptions {
        workspace_build: true,
        e5_only: true,
        nextest_profile: None,
        archive_file: None,
        extract_to: None,
        extracted_archive_dir: None,
    };

    let list_args = as_str_vec(&build_list_args(&options, &[]));
    assert!(list_args.contains(&"--ignore-default-filter".to_owned()));
    assert!(!list_args.contains(&"-E".to_owned()));

    let filter = build_run_filter(&options, &inventory);
    let modules: Vec<&str> = inventory
        .features()
        .map(|(_, feature)| feature.module)
        .collect();
    assert_eq!(modules.len(), 7);
    let expected_clauses: Vec<String> = modules
        .iter()
        .map(|module| format!("test(/^{module}::/)"))
        .collect();
    assert_eq!(
        filter,
        format!(
            "({}) & ({})",
            package_filter(),
            expected_clauses.join(" | ")
        )
    );

    let run_args = as_str_vec(&build_run_args(&options, &inventory, &[]));
    let filter_index = run_args
        .iter()
        .position(|arg| arg == "-E")
        .expect("run args must include -E");
    assert_eq!(run_args[filter_index + 1], filter);
}

fn synthetic_list_json(extra_suite: Option<&str>, count_delta: usize) -> String {
    let mut suites = Vec::new();
    let mut total = 0usize;
    if let Some(extra) = extra_suite {
        suites.push(extra.to_owned());
        total += 2;
    }
    for (idx, package) in PACKAGES.iter().enumerate() {
        let testcases = if *package == "pqvcs-server-identity" {
            total += 2;
            r#""agentrun::tests::kinds_roundtrip":{"ignored":false},"agentrun_boundary::tests::order_preimage_keeps_execution_order":{"ignored":false}"#.to_owned()
        } else if *package == "pqvcs-server-qualification" {
            total += 1;
            r#""decoder_corpus::tests::at13_inventory_compiles_every_m4_decoder_target":{"ignored":false}"#.to_owned()
        } else {
            total += 1;
            format!(r#""mod_{idx}::tests::smoke":{{"ignored":false}}"#)
        };
        suites.push(format!(
            r#""{package}":{{"package-name":"{package}","testcases":{{{testcases}}}}}"#
        ));
    }
    format!(
        r#"{{"test-count":{},"rust-suites":{{{}}}}}"#,
        total + count_delta,
        suites.join(",")
    )
}

#[test]
fn test_list_parser_extracts_exact_server_core_testcase_names() {
    let input = synthetic_list_json(None, 0);
    let parsed = parse_test_list(&input).unwrap();
    assert!(parsed.contains(&"agentrun::tests::kinds_roundtrip".to_owned()));
    assert!(parsed
        .contains(&"agentrun_boundary::tests::order_preimage_keeps_execution_order".to_owned()));
    assert!(parsed.contains(
        &"decoder_corpus::tests::at13_inventory_compiles_every_m4_decoder_target".to_owned()
    ));
    assert_eq!(parsed.len(), PACKAGES.len() + 1);
}

#[test]
fn test_list_parser_extracts_server_core_from_multi_package_workspace_listing() {
    let extra = r#""pqvcs-kernel":{"package-name":"pqvcs-kernel","testcases":{"kernel::tests::alpha":{"ignored":false},"kernel::tests::beta":{"ignored":false}}}"#;
    let input = synthetic_list_json(Some(extra), 0);
    let parsed = parse_test_list(&input).unwrap();
    assert!(parsed.contains(&"agentrun::tests::kinds_roundtrip".to_owned()));
    assert!(!parsed.iter().any(|name| name.starts_with("kernel::")));
    assert_eq!(parsed.len(), PACKAGES.len() + 1);
}

#[test]
fn test_list_parser_rejects_missing_server_core_suite_and_count_mismatch() {
    let missing_package = r#"{"test-count":1,"rust-suites":{"x":{"package-name":"other","testcases":{"x::tests::y":{}}}}}"#;
    assert!(parse_test_list(missing_package).is_err());
    let missing_qualification = r#"{"test-count":1,"rust-suites":{"x":{"package-name":"pqvcs-server-identity","testcases":{"x::tests::y":{}}}}}"#;
    assert!(parse_test_list(missing_qualification).is_err());
    let missing_core = r#"{"test-count":1,"rust-suites":{"x":{"package-name":"pqvcs-server-qualification","testcases":{"x::tests::y":{}}}}}"#;
    assert!(parse_test_list(missing_core).is_err());
    let empty_suites = r#"{"test-count":0,"rust-suites":{}}"#;
    assert!(parse_test_list(empty_suites).is_err());
    let count_mismatch = synthetic_list_json(None, 1);
    assert!(parse_test_list(&count_mismatch).is_err());
    let extra =
        r#""other":{"package-name":"other","testcases":{"o::tests::a":{},"o::tests::b":{}}}"#;
    let workspace_count_mismatch = synthetic_list_json(Some(extra), 1);
    assert!(parse_test_list(&workspace_count_mismatch).is_err());
}

#[test]
fn execution_parser_maps_terminal_events_and_strips_binary_prefix() {
    let input = concat!(
        r#"{"type":"suite","event":"started","test_count":5}"#,
        "\n",
        r#"{"type":"test","event":"started","name":"pqvcs-server-identity::pqvcs_server_identity$agentrun::tests::a"}"#,
        "\n",
        r#"{"type":"test","event":"ok","name":"pqvcs-server-identity::pqvcs_server_identity$agentrun::tests::a"}"#,
        "\n",
        r#"{"type":"test","event":"failed","name":"pqvcs-server-identity::pqvcs_server_identity$agentrun::tests::b"}"#,
        "\n",
        r#"{"type":"test","event":"ignored","name":"pqvcs-server-identity::pqvcs_server_identity$agentrun::tests::c"}"#,
        "\n",
        r#"{"type":"test","event":"timeout","name":"pqvcs-server-identity::pqvcs_server_identity$agentrun::tests::d"}"#,
        "\n",
        r#"{"type":"test","event":"ok","name":"pqvcs-server-qualification::pqvcs_server_qualification$decoder_corpus::tests::e"}"#,
        "\n"
    );
    let parsed = parse_execution_results(input).unwrap();
    assert_eq!(
        parsed,
        vec![
            ParsedExecution {
                selector: "agentrun::tests::a".to_owned(),
                status: TestStatus::Passed
            },
            ParsedExecution {
                selector: "agentrun::tests::b".to_owned(),
                status: TestStatus::Failed
            },
            ParsedExecution {
                selector: "agentrun::tests::c".to_owned(),
                status: TestStatus::Skipped
            },
            ParsedExecution {
                selector: "agentrun::tests::d".to_owned(),
                status: TestStatus::Failed
            },
            ParsedExecution {
                selector: "decoder_corpus::tests::e".to_owned(),
                status: TestStatus::Passed
            },
        ]
    );
}

#[test]
fn execution_parser_rejects_unknown_terminal_events_and_foreign_binaries() {
    let unknown = r#"{"type":"test","event":"mystery","name":"pqvcs-server-identity::pqvcs_server_identity$agentrun::tests::a"}"#;
    assert!(parse_execution_results(unknown).is_err());
    let foreign = r#"{"type":"test","event":"ok","name":"other::bin$agentrun::tests::a"}"#;
    assert!(parse_execution_results(foreign).is_err());
}
