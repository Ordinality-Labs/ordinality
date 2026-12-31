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
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use pqvcs_cli_inspect::commands::provenance::ADVISORY_NOTE;
    use pqvcs_cli_test_support::git::{
        colocated_with_bare_origin, colocated_with_remote, git_ok, run_ord_in_process,
        run_ord_in_process_with_env,
    };
    use pqvcs_cli_test_support::{stdout, OrdHarness, TestDir};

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

    fn write_executable(dir: &TestDir, name: &str, script: &str) -> PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn read_log(path: &Path) -> String {
        fs::read_to_string(path).unwrap_or_default()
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
        let tools = TestDir::new_executable("pr-prov-single-tools");
        let body_file = tools.path().join("created_body.txt");
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
  body_val=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--body" ]; then
      body_val="$2"
      shift 2
      continue
    fi
    shift
  done
  printf '%s' "$body_val" > "{body}"
  printf 'https://github.com/acme/widgets/pull/77\n'
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                body = body_file.display()
            ),
        );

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
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(create_out.status.success(), "{create_out:?}");
        let create_text = stdout(&create_out);
        assert!(
            create_text.contains("provenance: verified offline (attached)"),
            "{create_text}"
        );

        let body = fs::read_to_string(&body_file).unwrap();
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

        let tools = TestDir::new_executable("pr-prov-stack-tools");
        let out_dir = tools.path().join("bodies");
        fs::create_dir_all(&out_dir).unwrap();
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
  head_val=""
  body_val=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--head" ]; then
      head_val="$2"
      shift 2
      continue
    fi
    if [ "$1" = "--body" ]; then
      body_val="$2"
      shift 2
      continue
    fi
    shift
  done
  safe_head=$(printf '%s' "$head_val" | tr '/' '_')
  printf '%s' "$body_val" > "{out}/create_${{safe_head}}.txt"
  if [ "$head_val" = "feat/one" ]; then
    printf 'https://github.com/acme/widgets/pull/101\n'
  else
    printf 'https://github.com/acme/widgets/pull/102\n'
  fi
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "edit" ]; then
  pr_num="$3"
  shift 3
  body_val=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--body" ]; then
      body_val="$2"
      shift 2
      continue
    fi
    shift
  done
  printf '%s' "$body_val" > "{out}/edit_${{pr_num}}.txt"
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                out = out_dir.display()
            ),
        );

        let res = run_ord_with_env(
            &ord,
            &["pr", "create", "--stack", "--attach-provenance", "--json"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(res.status.success(), "{res:?}");
        let json_text = stdout(&res);
        assert_eq!(
            json_text.matches("\"provenance_attached\":true").count(),
            2,
            "{json_text}"
        );

        // Pass 2 edits include both the provenance block and the stack navigation table.
        let pr101 = fs::read_to_string(out_dir.join("edit_101.txt")).unwrap();
        assert!(
            pr101.contains("## Provenance Summary (main..feat/one)"),
            "{pr101}"
        );
        assert!(pr101.contains("<!-- ord-provenance:begin -->"), "{pr101}");
        assert!(pr101.contains("<!-- ord-stack:begin -->"), "{pr101}");
        assert!(pr101.contains(ADVISORY_NOTE), "{pr101}");

        let pr102 = fs::read_to_string(out_dir.join("edit_102.txt")).unwrap();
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

        let tools = TestDir::new_executable("pr-sync-prov-tools");
        let log_file = tools.path().join("gh.log");
        let edit_dir = tools.path().join("edits");
        fs::create_dir_all(&edit_dir).unwrap();
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  head_arg=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--head" ]; then
      head_arg="$2"
      shift 2
      continue
    fi
    shift
  done
  if [ "$head_arg" = "feat/one" ]; then
    printf '10\tLayer one\tMERGED\talice\tmain\tfeat/one\taaaa\thttps://github.com/acme/widgets/pull/10\tOne\n'
  elif [ "$head_arg" = "feat/two" ]; then
    printf '11\tLayer two\tOPEN\talice\tfeat/one\tfeat/two\tbbbb\thttps://github.com/acme/widgets/pull/11\tUser text for two\\n\\n<!-- ord-stack:begin -->\\n### Stack\\n1. [#10](https://github.com/acme/widgets/pull/10) `feat/one` <- `main`\\n2. **[#11](https://github.com/acme/widgets/pull/11) `feat/two`** <- `feat/one` (this PR)\\n<!-- ord-stack:end -->\\n\\n<!-- ord-proof:begin -->\\n---\\nOrdinality Proof Receipt (.ocp)\\nProof Digest: sha384:stale\\n<!-- ord-proof:end -->\\n\\n<!-- ord-provenance:begin -->\\n## Provenance Summary (feat/one..feat/two)\\nstale provenance\\n<!-- ord-provenance:end -->\n'
  elif [ "$head_arg" = "feat/three" ]; then
    printf '12\tLayer three\tOPEN\talice\tfeat/two\tfeat/three\tcccc\thttps://github.com/acme/widgets/pull/12\tUser text for three\\n\\n<!-- ord-stack:begin -->\\n### Stack\\n1. [#10](https://github.com/acme/widgets/pull/10) `feat/one` <- `main`\\n2. [#11](https://github.com/acme/widgets/pull/11) `feat/two` <- `feat/one`\\n3. **[#12](https://github.com/acme/widgets/pull/12) `feat/three`** <- `feat/two` (this PR)\\n<!-- ord-stack:end -->\n'
  fi
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "edit" ]; then
  pr_num="$3"
  shift 3
  base_val=""
  body_val=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--base" ]; then
      base_val="$2"
      shift 2
      continue
    fi
    if [ "$1" = "--body" ]; then
      body_val="$2"
      shift 2
      continue
    fi
    shift
  done
  printf 'BASE=%s\n%s' "$base_val" "$body_val" > "{edits}/pr_${{pr_num}}.txt"
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                log = log_file.display(),
                edits = edit_dir.display()
            ),
        );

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
            &[("ORD_GH", Some(gh.as_os_str()))],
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

        let log = read_log(&log_file);
        assert_eq!(
            log.lines().filter(|l| l.starts_with("pr edit 11 ")).count(),
            1,
            "PR #11 should be updated in a single consolidated edit:\n{log}"
        );

        let pr11 = fs::read_to_string(edit_dir.join("pr_11.txt")).unwrap();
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

        let pr12 = fs::read_to_string(edit_dir.join("pr_12.txt")).unwrap();
        assert!(pr12.contains("User text for three"), "{pr12}");
        assert!(!pr12.contains("<!-- ord-provenance:begin -->"), "{pr12}");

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
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(sync_explicit.status.success(), "{sync_explicit:?}");
        let explicit_text = stdout(&sync_explicit);
        assert!(explicit_text.contains("[provenance]"), "{explicit_text}");

        let pr12_refreshed = fs::read_to_string(edit_dir.join("pr_12.txt")).unwrap();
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
