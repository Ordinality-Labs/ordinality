//! End-to-end integration tests for unified stack navigation updates in
//! `ord pr sync` and preflight-checked bottom-to-top merges in `ord pr merge --stack`
//! across GitHub (`ORD_GH`) and GitLab (`ORD_GLAB`) stub adapters.

#[cfg(unix)]
mod unix_pr_stack_merge_tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use pqvcs_cli_test_support::git::{
        colocated_with_bare_origin, colocated_with_remote, git_ok, ok_ord_in_process,
        run_ord_in_process_with_env,
    };
    use pqvcs_cli_test_support::{stdout, OrdHarness, TestDir};

    fn run_ord_with_env(
        ord: &OrdHarness,
        args: &[&str],
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> std::process::Output {
        run_ord_in_process_with_env(ord, &ord.work(), args, extra_env)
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

    fn build_three_branch_stack(ord: &OrdHarness) {
        for (branch, file, msg) in [
            ("feat/s1", "s1.txt", "Layer 1\n\nBody 1"),
            ("feat/s2", "s2.txt", "Layer 2\n\nBody 2"),
            ("feat/s3", "s3.txt", "Layer 3\n\nBody 3"),
        ] {
            ok_ord_in_process(ord, &["switch", "-c", branch]);
            fs::write(ord.work().join(file), format!("{branch}\n")).unwrap();
            ok_ord_in_process(ord, &["save", "-m", msg]);
        }
    }

    #[test]
    fn cli_pr_sync_updates_and_removes_stack_nav_and_is_idempotent_github_and_gitlab() {
        for (forge, env_key, repo_spec) in [
            ("github", "ORD_GH", "acme/widgets"),
            ("gitlab", "ORD_GLAB", "org/widgets"),
        ] {
            let (ord, _bare) = colocated_with_bare_origin(&format!("pr-sync-nav-{forge}"));
            build_three_branch_stack(&ord);
            git_ok(&ord, &["push", "origin", "feat/s1", "feat/s2", "feat/s3"]);

            let tools = TestDir::new_executable(&format!("pr-sync-nav-{forge}-tools"));
            let log_file = tools.path().join("forge.log");
            let state_dir = tools.path().join("state");
            fs::create_dir_all(&state_dir).unwrap();

            let url_prefix = if forge == "github" {
                "https://github.com/acme/widgets/pull"
            } else {
                "https://gitlab.com/org/widgets/-/merge_requests"
            };
            let initial_nav_s2 = format!(
                "Body 2\n\n<!-- ord-stack:begin -->\n### Stack\n1. [#20]({url_prefix}/20) `feat/s1` <- `main`\n2. **[#21]({url_prefix}/21) `feat/s2`** <- `feat/s1` (this PR)\n3. [#22]({url_prefix}/22) `feat/s3` <- `feat/s2`\n<!-- ord-stack:end -->"
            );
            let initial_nav_s3 = format!(
                "Body 3\n\n<!-- ord-stack:begin -->\n### Stack\n1. [#20]({url_prefix}/20) `feat/s1` <- `main`\n2. [#21]({url_prefix}/21) `feat/s2` <- `feat/s1`\n3. **[#22]({url_prefix}/22) `feat/s3`** <- `feat/s2` (this PR)\n<!-- ord-stack:end -->"
            );
            fs::write(state_dir.join("20.state"), "MERGED").unwrap();
            fs::write(state_dir.join("21.state"), "OPEN").unwrap();
            fs::write(state_dir.join("21.base"), "feat/s1").unwrap();
            fs::write(state_dir.join("21.body"), &initial_nav_s2).unwrap();
            fs::write(state_dir.join("22.state"), "OPEN").unwrap();
            fs::write(state_dir.join("22.base"), "feat/s2").unwrap();
            fs::write(state_dir.join("22.body"), &initial_nav_s3).unwrap();

            // Stateful Python stub so we can verify exact edited bodies and zero edits on rerun.
            let script = format!(
                r#"#!/usr/bin/env python3
import json, pathlib, sys

forge = {forge:?}
log_file = pathlib.Path({log:?})
state_dir = pathlib.Path({state:?})
url_prefix = {url_prefix:?}
args = sys.argv[1:]

with log_file.open("a", encoding="utf-8") as f:
    f.write(" ".join(args) + "\n")

def read_f(name, default=""):
    p = state_dir / name
    return p.read_text(encoding="utf-8") if p.exists() else default

def write_f(name, val):
    (state_dir / name).write_text(val, encoding="utf-8")

if forge == "github":
    if args[:2] == ["pr", "list"]:
        head = args[args.index("--head") + 1] if "--head" in args else ""
        mapping = {{"feat/s1": "20", "feat/s2": "21", "feat/s3": "22"}}
        if head in mapping:
            num = mapping[head]
            st = read_f(f"{{num}}.state", "OPEN")
            base = read_f(f"{{num}}.base", "main")
            body = read_f(f"{{num}}.body", "")
            print(json.dumps([{{
                "number": int(num),
                "title": f"Layer {{num}}",
                "state": st,
                "author": {{"login": "alice"}},
                "baseRefName": base,
                "headRefName": head,
                "headRefOid": "aaaa",
                "url": f"{{url_prefix}}/{{num}}",
                "body": body,
            }}]))
        else:
            print("[]")
        sys.exit(0)
    if args[:2] == ["pr", "edit"]:
        num = args[2]
        if "--base" in args:
            write_f(f"{{num}}.base", args[args.index("--base") + 1])
        if "--body" in args:
            write_f(f"{{num}}.body", args[args.index("--body") + 1])
        print(f"{{url_prefix}}/{{num}}")
        sys.exit(0)
else:
    if args[:2] == ["mr", "list"]:
        src = args[args.index("--source-branch") + 1] if "--source-branch" in args else ""
        mapping = {{"feat/s1": "20", "feat/s2": "21", "feat/s3": "22"}}
        if src in mapping:
            num = mapping[src]
            st = read_f(f"{{num}}.state", "OPEN").lower()
            if st == "open":
                st = "opened"
            base = read_f(f"{{num}}.base", "main")
            body = read_f(f"{{num}}.body", "")
            print(json.dumps([{{
                "iid": int(num),
                "title": f"Layer {{num}}",
                "state": st,
                "author": {{"username": "alice"}},
                "target_branch": base,
                "source_branch": src,
                "sha": "aaaa",
                "web_url": f"{{url_prefix}}/{{num}}",
                "description": body,
            }}]))
        else:
            print("[]")
        sys.exit(0)
    if args[:2] == ["mr", "update"]:
        num = args[2]
        if "--target-branch" in args:
            write_f(f"{{num}}.base", args[args.index("--target-branch") + 1])
        if "--description" in args:
            write_f(f"{{num}}.body", args[args.index("--description") + 1])
        print(f"{{url_prefix}}/{{num}}")
        sys.exit(0)

sys.stderr.write(f"unexpected args: {{args}}\n")
sys.exit(1)
"#,
                forge = forge,
                log = log_file.to_string_lossy(),
                state = state_dir.to_string_lossy(),
                url_prefix = url_prefix,
            );
            let tool_bin = write_executable(&tools, "fake-forge.py", &script);

            // 1. First sync: prunes feat/s1, retargets #21 -> main + updates nav on #21 and #22.
            let sync1 = run_ord_with_env(
                &ord,
                &[
                    "pr",
                    "sync",
                    "--no-push",
                    "--forge",
                    forge,
                    "--repo",
                    repo_spec,
                    "--json",
                ],
                &[(env_key, Some(tool_bin.as_os_str()))],
            );
            assert!(
                sync1.status.success(),
                "forge={forge} stdout={} stderr={}",
                String::from_utf8_lossy(&sync1.stdout),
                String::from_utf8_lossy(&sync1.stderr)
            );
            let json1 = stdout(&sync1);
            assert!(
                json1.contains("\"pruned_branches\":[\"feat/s1\"]"),
                "{json1}"
            );
            assert!(json1.contains("\"refreshed_descriptions\":["), "{json1}");
            assert!(json1.contains("\"stack_updated\":true"), "{json1}");

            let body21 = fs::read_to_string(state_dir.join("21.body")).unwrap();
            let body22 = fs::read_to_string(state_dir.join("22.body")).unwrap();
            assert!(
                !body21.contains("#20"),
                "merged #20 must be removed: {body21}"
            );
            assert!(
                body21.contains("`feat/s2`** <- `main`"),
                "new base main must appear: {body21}"
            );
            assert!(
                !body22.contains("#20"),
                "merged #20 must be removed: {body22}"
            );
            assert!(
                body22.contains("`feat/s3`** <- `feat/s2`"),
                "feat/s3 base must stay feat/s2: {body22}"
            );

            let edit_prefix = if forge == "github" {
                "pr edit"
            } else {
                "mr update"
            };
            let log1 = read_log(&log_file);
            let edit_count_1 = log1
                .lines()
                .filter(|line| line.starts_with(edit_prefix))
                .count();
            assert_eq!(
                edit_count_1, 2,
                "expected exactly 1 combined edit per surviving PR: forge={forge} log={log1}"
            );

            // 2. Second sync with no stack changes: ZERO edit/update calls.
            fs::remove_file(&log_file).unwrap();
            let sync2 = run_ord_with_env(
                &ord,
                &[
                    "pr",
                    "sync",
                    "--no-push",
                    "--forge",
                    forge,
                    "--repo",
                    repo_spec,
                    "--json",
                ],
                &[(env_key, Some(tool_bin.as_os_str()))],
            );
            assert!(sync2.status.success(), "{sync2:?}");
            let log2 = read_log(&log_file);
            let edit_count_2 = log2
                .lines()
                .filter(|line| line.starts_with(edit_prefix))
                .count();
            assert_eq!(
                edit_count_2, 0,
                "idempotent second sync must perform zero edits: forge={forge} log={log2}"
            );

            // 3. Mark #21 MERGED -> only #22 survives: retarget to main and remove stack nav block.
            fs::write(state_dir.join("21.state"), "MERGED").unwrap();
            fs::remove_file(&log_file).unwrap();
            let sync3 = run_ord_with_env(
                &ord,
                &[
                    "pr",
                    "sync",
                    "--no-push",
                    "--forge",
                    forge,
                    "--repo",
                    repo_spec,
                    "--json",
                ],
                &[(env_key, Some(tool_bin.as_os_str()))],
            );
            assert!(sync3.status.success(), "{sync3:?}");
            let json3 = stdout(&sync3);
            assert!(json3.contains("\"refreshed_descriptions\":["), "{json3}");
            assert!(json3.contains("\"stack_updated\":true"), "{json3}");
            let final_body22 = fs::read_to_string(state_dir.join("22.body")).unwrap();
            assert_eq!(
                final_body22, "Body 3",
                "stack section must be removed when 1 PR remains: {final_body22}"
            );
            assert_eq!(
                fs::read_to_string(state_dir.join("22.base")).unwrap(),
                "main"
            );
        }
    }

    fn write_stack_merge_stub(
        tools: &TestDir,
        forge: &str,
        log_file: &Path,
        state_dir: &Path,
    ) -> PathBuf {
        let url_prefix = if forge == "github" {
            "https://github.com/acme/widgets/pull"
        } else {
            "https://gitlab.com/org/widgets/-/merge_requests"
        };
        let script = format!(
            r#"#!/usr/bin/env python3
import json, os, pathlib, sys

forge = {forge:?}
log_file = pathlib.Path({log:?})
state_dir = pathlib.Path({state:?})
url_prefix = {url_prefix:?}
args = sys.argv[1:]

with log_file.open("a", encoding="utf-8") as f:
    f.write(" ".join(args) + "\n")

def read_f(name, default=""):
    p = state_dir / name
    return p.read_text(encoding="utf-8") if p.exists() else default

def write_f(name, val):
    (state_dir / name).write_text(val, encoding="utf-8")

branch_to_num = {{"feat/s1": "30", "feat/s2": "31", "feat/s3": "32"}}
num_to_branch = {{v: k for k, v in branch_to_num.items()}}

def make_gh_obj(num):
    head = num_to_branch[num]
    return {{
        "number": int(num),
        "title": f"Layer {{num}}",
        "state": read_f(f"{{num}}.state", "OPEN"),
        "author": {{"login": "alice"}},
        "baseRefName": read_f(f"{{num}}.base", "main"),
        "headRefName": head,
        "headRefOid": "aaaa",
        "url": f"{{url_prefix}}/{{num}}",
        "body": read_f(f"{{num}}.body", ""),
        "isDraft": read_f(f"{{num}}.draft", "false") == "true",
    }}

def make_gl_obj(num):
    head = num_to_branch[num]
    st = read_f(f"{{num}}.state", "OPEN").lower()
    if st == "open":
        st = "opened"
    checks_status = read_f(f"{{num}}.check", "success")
    return {{
        "iid": int(num),
        "title": f"Layer {{num}}",
        "state": st,
        "author": {{"username": "alice"}},
        "target_branch": read_f(f"{{num}}.base", "main"),
        "source_branch": head,
        "sha": "aaaa",
        "web_url": f"{{url_prefix}}/{{num}}",
        "description": read_f(f"{{num}}.body", ""),
        "draft": read_f(f"{{num}}.draft", "false") == "true",
        "head_pipeline": {{
            "id": 900 + int(num),
            "status": checks_status,
            "web_url": f"https://gitlab.com/org/widgets/-/pipelines/{{900 + int(num)}}",
            "jobs": [
                {{"name": "ci/test", "status": checks_status, "web_url": ""}}
            ],
        }},
    }}

if forge == "github":
    if args[:2] == ["pr", "list"]:
        head = args[args.index("--head") + 1] if "--head" in args else ""
        num = branch_to_num.get(head)
        if num and read_f(f"{{num}}.missing", "false") != "true":
            print(json.dumps([make_gh_obj(num)]))
        else:
            print("[]")
        sys.exit(0)
    if args[:2] == ["pr", "view"]:
        num = args[2]
        if any("reviewDecision" in a for a in args):
            print(json.dumps({{"reviewDecision": "APPROVED", "reviews": [], "comments": []}}))
        else:
            print(json.dumps(make_gh_obj(num)))
        sys.exit(0)
    if args[:2] == ["api", "graphql"]:
        print(json.dumps({{"data": {{"repository": {{"pullRequest": {{"reviewThreads": {{"nodes": []}}}}}}}}}}))
        sys.exit(0)
    if args[:2] == ["pr", "checks"]:
        num = args[2]
        st = read_f(f"{{num}}.check", "pass")
        state = "SUCCESS" if st == "pass" else "FAILURE"
        print(json.dumps([{{"name": "ci/test", "state": state, "bucket": st, "link": ""}}]))
        sys.exit(0)
    if args[:2] == ["pr", "edit"]:
        num = args[2]
        if "--base" in args:
            write_f(f"{{num}}.base", args[args.index("--base") + 1])
        if "--body" in args:
            write_f(f"{{num}}.body", args[args.index("--body") + 1])
        print(f"{{url_prefix}}/{{num}}")
        sys.exit(0)
    if args[:2] == ["pr", "merge"]:
        num = args[2]
        if os.environ.get("FAIL_MERGE_NUM") == num:
            sys.stderr.write("branch is out of date and requires rebase\n")
            sys.exit(1)
        write_f(f"{{num}}.state", "MERGED")
        sys.exit(0)
else:
    if args[:2] == ["mr", "list"]:
        src = args[args.index("--source-branch") + 1] if "--source-branch" in args else ""
        num = branch_to_num.get(src)
        if num and read_f(f"{{num}}.missing", "false") != "true":
            print(json.dumps([make_gl_obj(num)]))
        else:
            print("[]")
        sys.exit(0)
    if args[:2] == ["mr", "view"]:
        num = args[2]
        print(json.dumps(make_gl_obj(num)))
        sys.exit(0)
    if args[:1] == ["api"]:
        endpoint = args[-1]
        if endpoint.endswith("/approvals"):
            print(json.dumps({{"approved": True, "approved_by": [{{"user": {{"username": "bob"}}}}]}}))
        elif endpoint.endswith("/discussions"):
            print("[]")
        else:
            print("{{}}")
        sys.exit(0)
    if args[:2] == ["mr", "update"]:
        num = args[2]
        if "--target-branch" in args:
            write_f(f"{{num}}.base", args[args.index("--target-branch") + 1])
        if "--description" in args:
            write_f(f"{{num}}.body", args[args.index("--description") + 1])
        print(f"{{url_prefix}}/{{num}}")
        sys.exit(0)
    if args[:2] == ["mr", "merge"]:
        num = args[2]
        if os.environ.get("FAIL_MERGE_NUM") == num:
            sys.stderr.write("merge request needs rebase before merge\n")
            sys.exit(1)
        write_f(f"{{num}}.state", "MERGED")
        sys.exit(0)

sys.stderr.write(f"unexpected args: {{args}}\n")
sys.exit(1)
"#,
            forge = forge,
            log = log_file.to_string_lossy(),
            state = state_dir.to_string_lossy(),
            url_prefix = url_prefix,
        );
        write_executable(tools, "fake-forge.py", &script)
    }

    fn seed_three_pr_state(state_dir: &Path, forge: &str) {
        let url_prefix = if forge == "github" {
            "https://github.com/acme/widgets/pull"
        } else {
            "https://gitlab.com/org/widgets/-/merge_requests"
        };
        let pass_check = if forge == "github" { "pass" } else { "success" };
        for (num, head, base, body_text) in [
            ("30", "feat/s1", "main", "Body 1"),
            ("31", "feat/s2", "feat/s1", "Body 2"),
            ("32", "feat/s3", "feat/s2", "Body 3"),
        ] {
            let nav = format!(
                "{body_text}\n\n<!-- ord-stack:begin -->\n### Stack\n1. [#30]({url_prefix}/30) `feat/s1` <- `main`\n2. [#31]({url_prefix}/31) `feat/s2` <- `feat/s1`\n3. [#32]({url_prefix}/32) `feat/s3` <- `feat/s2`\n<!-- ord-stack:end -->"
            );
            fs::write(state_dir.join(format!("{num}.state")), "OPEN").unwrap();
            fs::write(state_dir.join(format!("{num}.base")), base).unwrap();
            fs::write(state_dir.join(format!("{num}.body")), nav).unwrap();
            fs::write(state_dir.join(format!("{num}.draft")), "false").unwrap();
            fs::write(state_dir.join(format!("{num}.check")), pass_check).unwrap();
            fs::write(state_dir.join(format!("{num}.missing")), "false").unwrap();
            let _ = head;
        }
    }

    #[test]
    fn cli_pr_merge_stack_dry_run_preflight_up_to_and_skip_checks_github_and_gitlab() {
        for (forge, env_key, remote_url) in [
            ("github", "ORD_GH", "git@github.com:acme/widgets.git"),
            ("gitlab", "ORD_GLAB", "https://gitlab.com/org/widgets.git"),
        ] {
            let ord = colocated_with_remote(&format!("pr-merge-pre-{forge}"), remote_url);
            build_three_branch_stack(&ord);

            let tools = TestDir::new_executable(&format!("pr-merge-pre-{forge}-tools"));
            let log_file = tools.path().join("forge.log");
            let state_dir = tools.path().join("state");
            fs::create_dir_all(&state_dir).unwrap();
            seed_three_pr_state(&state_dir, forge);
            let tool_bin = write_stack_merge_stub(&tools, forge, &log_file, &state_dir);

            let merge_prefix = if forge == "github" {
                "pr merge"
            } else {
                "mr merge"
            };
            let edit_prefix = if forge == "github" {
                "pr edit"
            } else {
                "mr update"
            };

            // 1. `--stack --dry-run --json` prints bottom-to-top plan & commands without mutating.
            let dry = run_ord_with_env(
                &ord,
                &["pr", "merge", "--stack", "--squash", "--dry-run", "--json"],
                &[(env_key, Some(tool_bin.as_os_str()))],
            );
            assert!(
                dry.status.success(),
                "forge={forge} stdout={} stderr={}",
                String::from_utf8_lossy(&dry.stdout),
                String::from_utf8_lossy(&dry.stderr)
            );
            let dry_json = stdout(&dry);
            assert!(dry_json.contains("\"stack\":true"), "{dry_json}");
            assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");
            let p1 = dry_json.find("\"head_ref\":\"feat/s1\"").unwrap();
            let p2 = dry_json.find("\"head_ref\":\"feat/s2\"").unwrap();
            let p3 = dry_json.find("\"head_ref\":\"feat/s3\"").unwrap();
            assert!(
                p1 < p2 && p2 < p3,
                "expected bottom-to-top order: {dry_json}"
            );
            let dry_log = read_log(&log_file);
            assert!(
                !dry_log.contains(merge_prefix) && !dry_log.contains(edit_prefix),
                "dry-run must not mutate forge: {dry_log}"
            );

            // 2. Draft upper PR (#32) blocks entire stack merge before any mutation.
            fs::write(state_dir.join("32.draft"), "true").unwrap();
            fs::remove_file(&log_file).unwrap();
            let draft_blocked = run_ord_with_env(
                &ord,
                &["pr", "merge", "--stack"],
                &[(env_key, Some(tool_bin.as_os_str()))],
            );
            assert!(!draft_blocked.status.success());
            let draft_err = String::from_utf8_lossy(&draft_blocked.stderr);
            assert!(
                draft_err.contains("#32") && draft_err.contains("draft"),
                "{draft_err}"
            );
            assert!(!read_log(&log_file).contains(merge_prefix));

            // 3. Failing checks on #32 block unless `--skip-checks` or `--up-to` is used.
            fs::write(state_dir.join("32.draft"), "false").unwrap();
            let fail_check = if forge == "github" { "fail" } else { "failed" };
            fs::write(state_dir.join("32.check"), fail_check).unwrap();
            fs::remove_file(&log_file).unwrap();
            let check_blocked = run_ord_with_env(
                &ord,
                &["pr", "merge", "--stack"],
                &[(env_key, Some(tool_bin.as_os_str()))],
            );
            assert!(!check_blocked.status.success());
            let check_err = String::from_utf8_lossy(&check_blocked.stderr);
            assert!(
                check_err.contains("#32") && check_err.contains("ci/test"),
                "{check_err}"
            );
            assert!(!read_log(&log_file).contains(merge_prefix));

            // 4. `--skip-checks --dry-run` succeeds despite failing checks on #32.
            let skip_ok = run_ord_with_env(
                &ord,
                &["pr", "merge", "--stack", "--skip-checks", "--dry-run"],
                &[(env_key, Some(tool_bin.as_os_str()))],
            );
            assert!(skip_ok.status.success(), "{skip_ok:?}");

            // 5. `--up-to feat/s2` lands #30 and #31 despite #32 failing checks,
            //    retargets #32 -> main, and removes #32's stack nav section.
            fs::remove_file(&log_file).unwrap();
            let up_to_ok = run_ord_with_env(
                &ord,
                &["pr", "merge", "--stack", "--up-to", "feat/s2", "--json"],
                &[(env_key, Some(tool_bin.as_os_str()))],
            );
            assert!(
                up_to_ok.status.success(),
                "forge={forge} stdout={} stderr={}",
                String::from_utf8_lossy(&up_to_ok.stdout),
                String::from_utf8_lossy(&up_to_ok.stderr)
            );
            let up_to_json = stdout(&up_to_ok);
            assert!(up_to_json.contains("\"upto\":\"feat/s2\""), "{up_to_json}");
            assert!(
                up_to_json.contains("\"head_ref\":\"feat/s1\""),
                "{up_to_json}"
            );
            assert!(
                up_to_json.contains("\"head_ref\":\"feat/s2\""),
                "{up_to_json}"
            );
            assert_eq!(
                fs::read_to_string(state_dir.join("30.state")).unwrap(),
                "MERGED"
            );
            assert_eq!(
                fs::read_to_string(state_dir.join("31.state")).unwrap(),
                "MERGED"
            );
            assert_eq!(
                fs::read_to_string(state_dir.join("32.state")).unwrap(),
                "OPEN"
            );
            assert_eq!(
                fs::read_to_string(state_dir.join("32.base")).unwrap(),
                "main"
            );
            let body32 = fs::read_to_string(state_dir.join("32.body")).unwrap();
            assert!(!body32.contains("#30"), "{body32}");
            assert!(!body32.contains("#31"), "{body32}");
            assert!(body32.contains("`feat/s3`** <- `main`"), "{body32}");
        }
    }

    #[test]
    fn cli_pr_merge_stack_full_and_mid_stack_failure_github_and_gitlab() {
        for (forge, env_key, remote_url) in [
            ("github", "ORD_GH", "git@github.com:acme/widgets.git"),
            ("gitlab", "ORD_GLAB", "https://gitlab.com/org/widgets.git"),
        ] {
            let ord = colocated_with_remote(&format!("pr-merge-full-{forge}"), remote_url);
            build_three_branch_stack(&ord);

            let tools = TestDir::new_executable(&format!("pr-merge-full-{forge}-tools"));
            let log_file = tools.path().join("forge.log");
            let state_dir = tools.path().join("state");
            fs::create_dir_all(&state_dir).unwrap();
            seed_three_pr_state(&state_dir, forge);
            let tool_bin = write_stack_merge_stub(&tools, forge, &log_file, &state_dir);

            // 1. Mid-stack failure on #31 stops immediately, reports #30 merged and #31/#32 remaining,
            //    advises `ord pr sync`, and leaves #31/#32 descriptions consistent (without #30).
            let mid_fail = run_ord_with_env(
                &ord,
                &["pr", "merge", "--stack", "--squash"],
                &[
                    (env_key, Some(tool_bin.as_os_str())),
                    ("FAIL_MERGE_NUM", Some(OsStr::new("31"))),
                ],
            );
            assert!(!mid_fail.status.success());
            let fail_err = String::from_utf8_lossy(&mid_fail.stderr);
            assert!(fail_err.contains("#30 (feat/s1)"), "{fail_err}");
            assert!(fail_err.contains("#31 (feat/s2)"), "{fail_err}");
            assert!(fail_err.contains("#32 (feat/s3)"), "{fail_err}");
            assert!(fail_err.contains("ord pr sync"), "{fail_err}");
            assert_eq!(
                fs::read_to_string(state_dir.join("30.state")).unwrap(),
                "MERGED"
            );
            assert_eq!(
                fs::read_to_string(state_dir.join("31.state")).unwrap(),
                "OPEN"
            );
            assert_eq!(
                fs::read_to_string(state_dir.join("32.state")).unwrap(),
                "OPEN"
            );
            assert_eq!(
                fs::read_to_string(state_dir.join("31.base")).unwrap(),
                "main"
            );

            // 2. Full ready 3-PR stack merge lands #30 -> #31 -> #32 bottom to top.
            seed_three_pr_state(&state_dir, forge);
            fs::remove_file(&log_file).unwrap();
            let full_ok = run_ord_with_env(
                &ord,
                &[
                    "pr",
                    "merge",
                    "--stack",
                    "--squash",
                    "--delete-branch",
                    "--json",
                ],
                &[(env_key, Some(tool_bin.as_os_str()))],
            );
            assert!(
                full_ok.status.success(),
                "forge={forge} stdout={} stderr={}",
                String::from_utf8_lossy(&full_ok.stdout),
                String::from_utf8_lossy(&full_ok.stderr)
            );
            let full_log = read_log(&log_file);
            let m30 = full_log.find("merge 30").unwrap();
            let m31 = full_log.find("merge 31").unwrap();
            let m32 = full_log.find("merge 32").unwrap();
            assert!(
                m30 < m31 && m31 < m32,
                "expected strict bottom-to-top merge sequence: {full_log}"
            );
            assert_eq!(
                fs::read_to_string(state_dir.join("30.state")).unwrap(),
                "MERGED"
            );
            assert_eq!(
                fs::read_to_string(state_dir.join("31.state")).unwrap(),
                "MERGED"
            );
            assert_eq!(
                fs::read_to_string(state_dir.join("32.state")).unwrap(),
                "MERGED"
            );
        }
    }
}
