use std::ffi::OsString;

use clap::CommandFactory;

use pqvcs_cli::test_hooks::{scan_leading_for_alias, Cli};

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

#[test]
fn alias_prescanner_skips_every_clap_global_flag() {
    let mut cmd = Cli::command();
    cmd.build();

    let mut global_count = 0usize;
    for arg in cmd.get_arguments().filter(|a| a.is_global_set()) {
        global_count += 1;
        let takes_values = arg.get_action().takes_values();
        let sample_val = arg
            .get_possible_values()
            .into_iter()
            .next()
            .map(|v| v.get_name().to_owned())
            .unwrap_or_else(|| "sample".to_owned());

        if let Some(long) = arg.get_long() {
            let flag = format!("--{long}");
            if takes_values {
                let sep = os_args(&["ord", &flag, &sample_val, "my-alias"]);
                let scan = scan_leading_for_alias(&sep).unwrap_or_else(|| {
                    panic!("alias pre-scanner failed to skip global flag {flag} <val>")
                });
                assert_eq!(
                    scan.candidate_idx, 3,
                    "unexpected candidate index for {flag} <val>"
                );

                let attached = format!("{flag}={sample_val}");
                let eq = os_args(&["ord", &attached, "my-alias"]);
                let scan = scan_leading_for_alias(&eq).unwrap_or_else(|| {
                    panic!("alias pre-scanner failed to skip global flag {attached}")
                });
                assert_eq!(
                    scan.candidate_idx, 2,
                    "unexpected candidate index for {attached}"
                );

                let missing = os_args(&["ord", &flag]);
                assert_eq!(
                    scan_leading_for_alias(&missing),
                    None,
                    "missing value for {flag} must short-circuit so clap reports usage error"
                );
            } else {
                let args = os_args(&["ord", &flag, "my-alias"]);
                let scan = scan_leading_for_alias(&args).unwrap_or_else(|| {
                    panic!("alias pre-scanner failed to skip global flag {flag}")
                });
                assert_eq!(
                    scan.candidate_idx, 2,
                    "unexpected candidate index for {flag}"
                );
            }
        }

        if let Some(short) = arg.get_short() {
            let flag = format!("-{short}");
            if takes_values {
                let sep = os_args(&["ord", &flag, &sample_val, "my-alias"]);
                let scan = scan_leading_for_alias(&sep).unwrap_or_else(|| {
                    panic!("alias pre-scanner failed to skip global flag {flag} <val>")
                });
                assert_eq!(
                    scan.candidate_idx, 3,
                    "unexpected candidate index for {flag} <val>"
                );

                let attached = format!("-{short}{sample_val}");
                let att = os_args(&["ord", &attached, "my-alias"]);
                let scan = scan_leading_for_alias(&att).unwrap_or_else(|| {
                    panic!("alias pre-scanner failed to skip global flag {attached}")
                });
                assert_eq!(
                    scan.candidate_idx, 2,
                    "unexpected candidate index for {attached}"
                );

                let missing = os_args(&["ord", &flag]);
                assert_eq!(
                    scan_leading_for_alias(&missing),
                    None,
                    "missing value for {flag} must short-circuit so clap reports usage error"
                );
            } else {
                let args = os_args(&["ord", &flag, "my-alias"]);
                let scan = scan_leading_for_alias(&args).unwrap_or_else(|| {
                    panic!("alias pre-scanner failed to skip global flag {flag}")
                });
                assert_eq!(
                    scan.candidate_idx, 2,
                    "unexpected candidate index for {flag}"
                );
            }
        }
    }

    assert!(
        global_count >= 6,
        "expected at least 6 global flags on Cli, found {global_count}"
    );
}

#[test]
fn alias_prescanner_handles_mixed_globals_and_short_circuits() {
    let mixed = os_args(&[
        "ord",
        "--no-pager",
        "-q",
        "-C",
        "dir-a",
        "--color=never",
        "--time",
        "utc",
        "-Cdir-b",
        "st",
        "--json",
    ]);
    let scan = scan_leading_for_alias(&mixed).expect("mixed globals should reach candidate");
    assert_eq!(scan.candidate_idx, 9);
    assert_eq!(
        scan.change_dir,
        vec![
            std::path::PathBuf::from("dir-a"),
            std::path::PathBuf::from("dir-b")
        ]
    );
    assert_eq!(scan.repository, None);

    let with_repo = os_args(&[
        "ord",
        "--quiet",
        "--color",
        "never",
        "--repository=repo-path",
        "--time=utc",
        "--no-pager",
        "st",
    ]);
    let scan = scan_leading_for_alias(&with_repo).expect("repo + globals should reach candidate");
    assert_eq!(scan.candidate_idx, 7);
    assert!(scan.change_dir.is_empty());
    assert_eq!(scan.repository, Some(std::path::PathBuf::from("repo-path")));

    for short_circuit in [
        &["ord"][..],
        &["ord", "--", "st"],
        &["ord", "-h", "st"],
        &["ord", "--help", "st"],
        &["ord", "-V", "st"],
        &["ord", "--version", "st"],
        &["ord", "--unknown-flag", "st"],
        &["ord", "--no-pager", "--unknown-flag", "st"],
        &["ord", "--color"],
        &["ord", "--time"],
        &["ord", "-C"],
        &["ord", "-R"],
        &["ord", "--repository"],
    ] {
        assert_eq!(
            scan_leading_for_alias(&os_args(short_circuit)),
            None,
            "expected short-circuit for {short_circuit:?}"
        );
    }
}
