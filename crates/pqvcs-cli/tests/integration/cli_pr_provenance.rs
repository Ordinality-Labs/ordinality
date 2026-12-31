//! End-to-end integration tests for PR provenance injection (`ord pr create --attach-provenance`
//! and `ord pr sync` automatic/explicit provenance refresh).

use std::fs;
use std::path::Path;

#[test]
fn rehearse_cargo_toml_has_no_inspect_or_keystore_dependency() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let rehearse_toml = manifest_dir
        .parent()
        .unwrap()
        .join("pqvcs-cli-rehearse")
        .join("Cargo.toml");
    let contents = fs::read_to_string(&rehearse_toml).unwrap();
    assert!(
        !contents.contains("pqvcs-cli-inspect"),
        "pqvcs-cli-rehearse must not depend on pqvcs-cli-inspect:\n{contents}"
    );
    assert!(
        !contents.contains("pqvcs-keystore"),
        "pqvcs-cli-rehearse must not depend on pqvcs-keystore:\n{contents}"
    );
}

#[cfg(unix)]
mod unix_pr_provenance_tests {
    use std::collections::BTreeMap;
    use std::ffi::OsStr;
    use std::fs;
    use std::sync::{Arc, Mutex};

    use pqvcs_cli_inspect::commands::provenance::ADVISORY_NOTE;
    use pqvcs_cli_test_support::forge::{arg_value, mock_forge_commands, ForgeCommandOutput};
    use pqvcs_cli_test_support::git::{
        colocated_with_bare_origin, colocated_with_remote, git_ok, run_ord_in_process,
        run_ord_in_process_with_env,
    };
    use pqvcs_cli_test_support::{stdout, OrdHarness};

    fn run_ord(ord: &OrdHarness, args: &[&str]) -> std::process::Output {
        run_ord_in_process(ord, args)
    }

    fn run_ord_with_env(
        ord: &OrdHarness,
        args: &[&str],
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> std::process::Output {
        let mut env = vec![("NO_COLOR", None), ("CLICOLOR_FORCE", None)];
        env.extend_from_slice(extra_env);
        run_ord_in_process_with_env(ord, &ord.work(), args, &env)
    }

    #[test]
    fn cli_pr_create_attach_provenance_single_dry_run_and_check() {
        let ord = colocated_with_remote("pr-prov-single", "git@github.com:acme/widgets.git");
        assert!(run_ord(&ord, &["switch", "-c", "feat/prov"])
            .status
            .success());
        fs::write(ord.work().join("prov.txt"), "verified content\n").unwrap();
        assert!(run_ord(&ord, &["save", "-m", "Add provenance feature"])
            .status
            .success());

        // 1. --dry-run human and JSON output surface provenance attachment and embed markers.
        let dry_human = run_ord(&ord, &["pr", "create", "--attach-provenance", "--dry-run"]);
        assert!(dry_human.status.success(), "{dry_human:?}");
        let dry_text = stdout(&dry_human);
        assert!(
            dry_text.contains("provenance: verified offline (would attach)"),
            "{dry_text}"
        );
        assert!(
            dry_text.contains("<!-- ord-provenance:begin -->"),
            "{dry_text}"
        );
        assert!(
            dry_text.contains("<!-- ord-provenance:end -->"),
            "{dry_text}"
        );
        assert!(
            dry_text.contains("## Provenance Summary (main..feat/prov)"),
            "{dry_text}"
        );
        assert!(dry_text.contains(ADVISORY_NOTE), "{dry_text}");

        let dry_json = run_ord(
            &ord,
            &["pr", "create", "--attach-provenance", "--dry-run", "--json"],
        );
        assert!(dry_json.status.success(), "{dry_json:?}");
        let dry_json_text = stdout(&dry_json);
        assert!(
            dry_json_text.contains("\"provenance_attached\":true"),
            "{dry_json_text}"
        );

        // 2. Real create with `--check --attach-provenance` reuses preflight reports and embeds block.
        let created_body: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let created_body_inner = Arc::clone(&created_body);
        let _forge = mock_forge_commands(move |tool, args| {
            assert_eq!(tool, "gh");
            if args.first().map(String::as_str) == Some("pr")
                && args.get(1).map(String::as_str) == Some("create")
            {
                *created_body_inner.lock().unwrap() =
                    arg_value(args, "--body").unwrap_or("").to_owned();
                return ForgeCommandOutput::ok("https://github.com/acme/widgets/pull/77\n");
            }
            ForgeCommandOutput::err(1, format!("unexpected gh args: {}\n", args.join(" ")))
        });

        let create_out = run_ord_with_env(
            &ord,
            &[
                "pr",
                "create",
                "--check",
                "--attach-provenance",
                "--local-trust-only",
                "--body",
                "Author summary.",
            ],
            &[],
        );
        assert!(create_out.status.success(), "{create_out:?}");
        let create_text = stdout(&create_out);
        assert!(
            create_text.contains("provenance: verified offline (attached)"),
            "{create_text}"
        );

        let body = created_body.lock().unwrap().clone();
        assert!(body.starts_with("Author summary.\n\n"), "{body}");
        assert_eq!(body.matches("<!-- ord-provenance:begin -->").count(), 1);
        assert_eq!(body.matches("<!-- ord-provenance:end -->").count(), 1);
        assert!(
            body.contains("## Provenance Summary (main..feat/prov)"),
            "{body}"
        );
        assert!(body.contains("prov.txt"), "{body}");
        assert!(body.contains(ADVISORY_NOTE), "{body}");
    }

    #[test]
    fn cli_pr_create_stack_attach_provenance_embeds_per_branch_blocks() {
        let ord = colocated_with_remote("pr-prov-stack", "git@github.com:acme/widgets.git");
        assert!(run_ord(&ord, &["switch", "-c", "feat/one"])
            .status
            .success());
        fs::write(ord.work().join("one.txt"), "one\n").unwrap();
        assert!(run_ord(&ord, &["save", "-m", "Layer one"]).status.success());

        assert!(run_ord(&ord, &["switch", "-c", "feat/two"])
            .status
            .success());
        fs::write(ord.work().join("two.txt"), "two\n").unwrap();
        assert!(run_ord(&ord, &["save", "-m", "Layer two"]).status.success());

        let edits: Arc<Mutex<BTreeMap<String, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let edits_inner = Arc::clone(&edits);
        let _forge = mock_forge_commands(move |tool, args| {
            assert_eq!(tool, "gh");
            match (
                args.first().map(String::as_str),
                args.get(1).map(String::as_str),
            ) {
                (Some("pr"), Some("list")) => ForgeCommandOutput::ok(""),
                (Some("pr"), Some("create")) => {
                    if arg_value(args, "--head") == Some("feat/one") {
                        ForgeCommandOutput::ok("https://github.com/acme/widgets/pull/101\n")
                    } else {
                        ForgeCommandOutput::ok("https://github.com/acme/widgets/pull/102\n")
                    }
                }
                (Some("pr"), Some("edit")) => {
                    if let Some(pr_num) = args.get(2) {
                        edits_inner.lock().unwrap().insert(
                            pr_num.clone(),
                            arg_value(args, "--body").unwrap_or("").to_owned(),
                        );
                    }
                    ForgeCommandOutput::ok("")
                }
                _ => {
                    ForgeCommandOutput::err(1, format!("unexpected gh args: {}\n", args.join(" ")))
                }
            }
        });

        let res = run_ord_with_env(
            &ord,
            &["pr", "create", "--stack", "--attach-provenance", "--json"],
            &[],
        );
        assert!(res.status.success(), "{res:?}");
        let json_text = stdout(&res);
        assert_eq!(
            json_text.matches("\"provenance_attached\":true").count(),
            2,
            "{json_text}"
        );

        // Pass 2 edits include both the provenance block and the stack navigation table.
        let edit_map = edits.lock().unwrap();
        let pr101 = &edit_map["101"];
        assert!(
            pr101.contains("## Provenance Summary (main..feat/one)"),
            "{pr101}"
        );
        assert!(pr101.contains("<!-- ord-provenance:begin -->"), "{pr101}");
        assert!(pr101.contains("<!-- ord-stack:begin -->"), "{pr101}");
        assert!(pr101.contains(ADVISORY_NOTE), "{pr101}");

        let pr102 = &edit_map["102"];
        assert!(
            pr102.contains("## Provenance Summary (feat/one..feat/two)"),
            "{pr102}"
        );
        assert!(pr102.contains("<!-- ord-provenance:begin -->"), "{pr102}");
        assert!(pr102.contains("<!-- ord-stack:begin -->"), "{pr102}");
        assert!(pr102.contains(ADVISORY_NOTE), "{pr102}");
    }

    #[test]
    fn cli_pr_sync_refreshes_provenance_after_rebase_and_supports_dry_run() {
        let (ord, _bare) = colocated_with_bare_origin("pr-sync-prov");

        // 3-branch stack: feat/one -> feat/two -> feat/three.
        assert!(run_ord(&ord, &["switch", "-c", "feat/one"])
            .status
            .success());
        fs::write(ord.work().join("one.txt"), "one\n").unwrap();
        assert!(run_ord(&ord, &["save", "-m", "Layer one"]).status.success());

        assert!(run_ord(&ord, &["switch", "-c", "feat/two"])
            .status
            .success());
        fs::write(ord.work().join("two.txt"), "two\n").unwrap();
        let proof_out = run_ord(&ord, &["proof", "create"]);
        assert!(proof_out.status.success(), "{proof_out:?}");
        let _ = run_ord(&ord, &["save", "-m", "Layer two"]);

        assert!(run_ord(&ord, &["switch", "-c", "feat/three"])
            .status
            .success());
        fs::write(ord.work().join("three.txt"), "three\n").unwrap();
        assert!(run_ord(&ord, &["save", "-m", "Layer three"])
            .status
            .success());

        git_ok(
            &ord,
            &["push", "-u", "origin", "feat/one", "feat/two", "feat/three"],
        );
        // Simulate upstream merge of feat/one into origin/main.
        git_ok(&ord, &["push", "origin", "feat/one:main"]);

        // 1. `--dry-run --refresh-provenance` surfaces flag in human and JSON output.
        let dry_human = run_ord(
            &ord,
            &[
                "pr",
                "sync",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
                "--dry-run",
                "--refresh-provenance",
            ],
        );
        assert!(dry_human.status.success(), "{dry_human:?}");
        assert!(
            stdout(&dry_human).contains("Would refresh verified provenance summaries"),
            "{}",
            stdout(&dry_human)
        );
        let dry_json = run_ord(
            &ord,
            &[
                "pr",
                "sync",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
                "--dry-run",
                "--refresh-provenance",
                "--json",
            ],
        );
        assert!(dry_json.status.success(), "{dry_json:?}");
        assert!(
            stdout(&dry_json).contains("\"refresh_provenance\":true"),
            "{}",
            stdout(&dry_json)
        );

        let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let edits: Arc<Mutex<BTreeMap<String, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let log_inner = Arc::clone(&log);
        let edits_inner = Arc::clone(&edits);

        let _forge = mock_forge_commands(move |tool, args| {
            assert_eq!(tool, "gh");
            log_inner.lock().unwrap().push(args.join(" "));
            match (
                args.first().map(String::as_str),
                args.get(1).map(String::as_str),
            ) {
                (Some("pr"), Some("list")) => match arg_value(args, "--head") {
                    Some("feat/one") => ForgeCommandOutput::ok(
                        "10\tLayer one\tMERGED\talice\tmain\tfeat/one\taaaa\thttps://github.com/acme/widgets/pull/10\tOne\n",
                    ),
                    Some("feat/two") => ForgeCommandOutput::ok(
                        "11\tLayer two\tOPEN\talice\tfeat/one\tfeat/two\tbbbb\thttps://github.com/acme/widgets/pull/11\tUser text for two\\n\\n<!-- ord-stack:begin -->\\n### Stack\\n1. [#10](https://github.com/acme/widgets/pull/10) `feat/one` <- `main`\\n2. **[#11](https://github.com/acme/widgets/pull/11) `feat/two`** <- `feat/one` (this PR)\\n<!-- ord-stack:end -->\\n\\n<!-- ord-proof:begin -->\\n---\\nOrdinality Proof Receipt (.ocp)\\nProof Digest: sha384:stale\\n<!-- ord-proof:end -->\\n\\n<!-- ord-provenance:begin -->\\n## Provenance Summary (feat/one..feat/two)\\nstale provenance\\n<!-- ord-provenance:end -->\n",
                    ),
                    Some("feat/three") => ForgeCommandOutput::ok(
                        "12\tLayer three\tOPEN\talice\tfeat/two\tfeat/three\tcccc\thttps://github.com/acme/widgets/pull/12\tUser text for three\\n\\n<!-- ord-stack:begin -->\\n### Stack\\n1. [#10](https://github.com/acme/widgets/pull/10) `feat/one` <- `main`\\n2. [#11](https://github.com/acme/widgets/pull/11) `feat/two` <- `feat/one`\\n3. **[#12](https://github.com/acme/widgets/pull/12) `feat/three`** <- `feat/two` (this PR)\\n<!-- ord-stack:end -->\n",
                    ),
                    _ => ForgeCommandOutput::ok(""),
                },
                (Some("pr"), Some("edit")) => {
                    if let Some(pr_num) = args.get(2) {
                        let base_val = arg_value(args, "--base").unwrap_or("");
                        let body_val = arg_value(args, "--body").unwrap_or("");
                        edits_inner
                            .lock()
                            .unwrap()
                            .insert(pr_num.clone(), format!("BASE={base_val}\n{body_val}"));
                    }
                    ForgeCommandOutput::ok("")
                }
                _ => ForgeCommandOutput::err(
                    1,
                    format!("unexpected gh args: {}\n", args.join(" ")),
                ),
            }
        });

        // 2. Plain `ord pr sync --json` refreshes PR #11's existing provenance block automatically
        // in the same consolidated edit as retarget + stack + proof, while leaving PR #12 without one.
        let sync_json = run_ord_with_env(
            &ord,
            &[
                "pr",
                "sync",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
                "--json",
            ],
            &[],
        );
        assert!(sync_json.status.success(), "{sync_json:?}");
        let json_text = stdout(&sync_json);
        assert!(
            json_text.contains("\"provenance_updated\":true"),
            "{json_text}"
        );
        assert!(
            json_text.contains("\"provenance_updated\":false"),
            "{json_text}"
        );

        let log_text = log.lock().unwrap().join("\n");
        assert_eq!(
            log_text
                .lines()
                .filter(|l| l.starts_with("pr edit 11 "))
                .count(),
            1,
            "PR #11 should be updated in a single consolidated edit:\n{log_text}"
        );

        {
            let edit_map = edits.lock().unwrap();
            let pr11 = &edit_map["11"];
            assert!(pr11.starts_with("BASE=main\n"), "{pr11}");
            assert!(pr11.contains("User text for two"), "{pr11}");
            assert!(pr11.contains("<!-- ord-stack:begin -->"), "{pr11}");
            assert!(pr11.contains("<!-- ord-proof:begin -->"), "{pr11}");
            assert_eq!(pr11.matches("<!-- ord-provenance:begin -->").count(), 1);
            assert_eq!(pr11.matches("<!-- ord-provenance:end -->").count(), 1);
            assert!(
                pr11.contains("## Provenance Summary (main..feat/two)"),
                "{pr11}"
            );
            assert!(!pr11.contains("stale provenance"), "{pr11}");
            assert!(pr11.contains(ADVISORY_NOTE), "{pr11}");

            let pr12 = &edit_map["12"];
            assert!(pr12.contains("User text for three"), "{pr12}");
            assert!(!pr12.contains("<!-- ord-provenance:begin -->"), "{pr12}");
        }

        // 3. `ord pr sync --refresh-provenance` attaches provenance to PR #12 as well.
        let sync_explicit = run_ord_with_env(
            &ord,
            &[
                "pr",
                "sync",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
                "--refresh-provenance",
                "--no-push",
            ],
            &[],
        );
        assert!(sync_explicit.status.success(), "{sync_explicit:?}");
        let explicit_text = stdout(&sync_explicit);
        assert!(explicit_text.contains("[provenance]"), "{explicit_text}");

        let pr12_refreshed = edits.lock().unwrap()["12"].clone();
        assert!(
            pr12_refreshed.contains("User text for three"),
            "{pr12_refreshed}"
        );
        assert!(
            pr12_refreshed.contains("## Provenance Summary (feat/two..feat/three)"),
            "{pr12_refreshed}"
        );
        assert!(pr12_refreshed.contains(ADVISORY_NOTE), "{pr12_refreshed}");
    }
}
