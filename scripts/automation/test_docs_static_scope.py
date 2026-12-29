import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

try:
    from scripts.automation import githooks_test_support
    from scripts.automation.ci_scope_test_support import _SHARED_FIXTURES
    from scripts.automation.harness_helpers import parse_kv
except ModuleNotFoundError:
    import githooks_test_support
    from ci_scope_test_support import _SHARED_FIXTURES
    from harness_helpers import parse_kv

ROOT = Path(__file__).resolve().parents[2]
BASH = shutil.which("bash") or "bash"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"


def extract_job_block(workflow_text: str, job_name: str) -> str:
    match = re.search(
        rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    if not match:
        raise AssertionError(f"missing job {job_name!r} in check.yml")
    return match.group(1)


@unittest.skipUnless(shutil.which("bash"), "ci-scope.sh tests require bash")
class DocsStaticScopeAndWorkflowTest(unittest.TestCase):
    def classify_stdin(self, paths: str, mode: str = "check") -> dict[str, str]:
        lines = paths.splitlines()
        worker = _SHARED_FIXTURES.get_classify_worker()
        assert worker.stdin is not None and worker.stdout is not None
        payload = f"{mode} {len(lines)}\n" + "".join(f"{line}\n" for line in lines)
        worker.stdin.write(payload.encode("utf-8"))
        worker.stdin.flush()
        out_lines: list[str] = []
        while (raw_line := worker.stdout.readline()) and raw_line.decode("utf-8", errors="replace").rstrip("\r\n") != "__END__":
            out_lines.append(raw_line.decode("utf-8", errors="replace"))
        if not raw_line:
            err_txt = worker.stderr.read().decode("utf-8", errors="replace") if worker.stderr else ""
            raise RuntimeError(f"classify worker exited unexpectedly: {err_txt}")
        return parse_kv("".join(out_lines))

    def test_docs_static_classification_and_fail_open(self) -> None:
        for mode in ("check", "codeql"):
            empty_out = self.classify_stdin("", mode=mode)
            self.assertEqual(empty_out["docs_static"], "true")
            self.assertEqual(empty_out["prototype_browser"], "true")
            self.assertEqual(empty_out["rust"], "true")

        for docs_path in (
            "README.md",
            "CONTRIBUTING.md",
            "SECURITY.md",
            "deploy/appliance/README.md",
            "deploy/appliance/Dockerfile",
            "docs/guides/integration-and-conflicts.md",
            "sidecars/sentry-telemetry/README.md",
            ".github/ISSUE_TEMPLATE/bug_report.yml",
        ):
            with self.subTest(docs_path=docs_path):
                out = self.classify_stdin(f"{docs_path}\n", mode="check")
                self.assertEqual(out["docs_static"], "true")
                self.assertEqual(out["prototype_browser"], "false")
                self.assertEqual(out["linux_rust"], "false")
                self.assertEqual(out["rust"], "false")
                self.assertEqual(out["static_scripts"], "false")
                if docs_path.startswith("deploy/appliance/"):
                    self.assertEqual(out["automation"], "true")
                    self.assertEqual(out["appliance_container"], "true")
                    self.assertEqual(out["tier"], "automation")
                elif docs_path == "CONTRIBUTING.md":
                    self.assertEqual(out["automation"], "true")
                    self.assertEqual(out["tier"], "automation")
                else:
                    self.assertEqual(out["automation"], "false")
                    self.assertEqual(out["tier"], "docs")

        for proto_path in (
            "docs/prototypes/index.html",
            "docs/prototypes/prototype_audit.py",
            "docs/prototypes/test_action_log_cli_drawer.py",
        ):
            with self.subTest(proto_path=proto_path):
                out = self.classify_stdin(f"{proto_path}\n", mode="check")
                self.assertEqual(out["docs_static"], "true")
                self.assertEqual(out["conformance_static"], "true")
                self.assertEqual(out["prototype_browser"], "true")
                self.assertEqual(out["linux_rust"], "false")
                self.assertEqual(out["rust"], "false")
                self.assertEqual(out["static_scripts"], "false")
                self.assertEqual(out["tier"], "milestone-python")

        for audit_script in (
            "scripts/test_doc_honesty.py",
            "scripts/doc_honesty_scanner.py",
            "scripts/doc_honesty_appliance.py",
            "scripts/check-cli-docs-coverage.py",
            "scripts/cli_docs_parity.py",
        ):
            with self.subTest(audit_script=audit_script):
                out = self.classify_stdin(f"{audit_script}\n", mode="check")
                self.assertEqual(out["docs_static"], "true")
                self.assertEqual(out["static_scripts"], "true")
                self.assertEqual(out["linux_rust"], "false")

        for expanded_non_rust_docs_path in (
            "AGENTS.md",
            "actions/sign/action.yml",
            "actions/verify-proof/action.yml",
            "deploy/appliance/README.md",
            "infra/pulumi/README.md",
            "site/status.html",
            "site/try.html",
            "site/README.md",
            ".github/workflows/release.yml",
            ".github/workflows/preview-release.yml",
            "packaging/homebrew/ordinality.rb.tmpl",
        ):
            with self.subTest(expanded_non_rust_docs_path=expanded_non_rust_docs_path):
                out = self.classify_stdin(f"{expanded_non_rust_docs_path}\n", mode="check")
                self.assertEqual(out["docs_static"], "true")
                self.assertEqual(out["prototype_browser"], "false")
                self.assertEqual(out["linux_rust"], "false")
                self.assertEqual(out["rust"], "false")
                if expanded_non_rust_docs_path.startswith("site/"):
                    self.assertEqual(out["tier"], "docs")
                    self.assertEqual(out["automation"], "false")
                elif expanded_non_rust_docs_path.startswith((".github/workflows/", "packaging/homebrew/")):
                    self.assertEqual(out["tier"], "automation")
                    self.assertEqual(out["automation"], "true")

        for cli_src_path in (
            "crates/pqvcs-cli/src/cli.rs",
            "crates/pqvcs-cli/src/cli/help.rs",
            "crates/pqvcs-cli/src/cli/dispatch.rs",
            "crates/pqvcs-cli/src/commands/status.rs",
            "crates/pqvcs-cli-hosted/src/hosted.rs",
            "crates/pqvcs-cli-mutate/src/commands/git/clone_pull.rs",
            "crates/pqvcs-cli-proof/src/commands/proof/mod.rs",
            "crates/pqvcs-sign/src/main.rs",
        ):
            with self.subTest(cli_src_path=cli_src_path):
                cli_out = self.classify_stdin(f"{cli_src_path}\n", mode="check")
                self.assertEqual(cli_out["docs_static"], "true")
                self.assertEqual(cli_out["linux_rust"], "true")

        non_docs_rust = self.classify_stdin("crates/pqvcs-kernel/src/lib.rs\n", mode="check")
        self.assertEqual(non_docs_rust["docs_static"], "false")
        self.assertEqual(non_docs_rust["automation"], "false")
        self.assertEqual(non_docs_rust["linux_rust"], "true")

    def test_cli_surface_and_docs_paths_trigger_automation_and_select_cli_docs_tests(self) -> None:
        try:
            from scripts.automation import run_tests
        except ModuleNotFoundError:
            import run_tests

        discovered = run_tests.discover_test_modules(ROOT / "scripts" / "automation")
        cli_docs_paths = (
            "README.md",
            "docs/README.md",
            "docs/reference/cli-commands.md",
        )
        for path in cli_docs_paths:
            with self.subTest(cli_doc_path=path):
                out = self.classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["docs_static"], "true")
                self.assertEqual(out["automation"], "false")
                self.assertEqual(out["linux_rust"], "false")
                self.assertEqual(out["tier"], "docs")
                self.assertNotIn(path, run_tests.EXACT_PATH_MODULES)

        for script_path in (
            "scripts/check-cli-docs-coverage.py",
            "scripts/cli_docs_drift.py",
        ):
            with self.subTest(cli_docs_script=script_path):
                out = self.classify_stdin(f"{script_path}\n", mode="check")
                self.assertEqual(out["docs_static"], "true")
                self.assertEqual(out["automation"], "true")
                self.assertEqual(out["linux_rust"], "false")
                selected = run_tests.select_modules_for_paths([script_path], discovered)
                self.assertIn("test_cli_docs_coverage", selected)
                if script_path == "scripts/cli_docs_drift.py":
                    self.assertIn("test_cli_docs_drift", selected)

        cli_src_paths = (
            "crates/pqvcs-cli/src/cli.rs",
            "crates/pqvcs-cli/src/cli/help.rs",
            "crates/pqvcs-cli/src/cli/dispatch.rs",
            "crates/pqvcs-cli/src/commands/status.rs",
            "crates/pqvcs-cli-inspect/src/commands/file.rs",
            "crates/pqvcs-cli-mutate/src/commands/clean.rs",
        )
        for path in cli_src_paths:
            with self.subTest(cli_src_path=path):
                out = self.classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["docs_static"], "true")
                self.assertEqual(out["automation"], "true")
                self.assertEqual(out["linux_rust"], "true")
                selected = run_tests.select_modules_for_paths([path], discovered)
                self.assertIn("test_cli_docs_coverage", selected)
                self.assertIn("test_cli_docs_drift", selected)

    def test_check_workflow_wires_lightweight_linux_docs_static_job(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        scope_block = extract_job_block(workflow_text, "scope")
        self.assertIn("docs_static: ${{ steps.scope.outputs.docs_static }}", scope_block)

        docs_static_block = extract_job_block(workflow_text, "linux_docs_static")
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.docs_static == 'true' && needs.scope.outputs.linux_rust != 'true'",
            docs_static_block,
        )
        self.assertIn("runs-on: ubuntu-latest", docs_static_block)
        self.assertNotIn("setup-rust-toolchain", docs_static_block)
        self.assertNotIn("mold", docs_static_block)
        self.assertNotIn("rust-target-", docs_static_block)
        self.assertIn(
            "python3 -m unittest discover -s scripts -p 'test_doc_honesty.py'",
            docs_static_block,
        )
        self.assertIn("python3 scripts/check-cli-docs-coverage.py", docs_static_block)
        self.assertIn("python3 docs/prototypes/prototype_audit.py", docs_static_block)

        linux_gate_block = extract_job_block(workflow_text, "linux")
        self.assertIn("linux_docs_static", linux_gate_block)
        self.assertIn("SCOPE_DOCS_STATIC: ${{ needs.scope.outputs.docs_static }}", linux_gate_block)
        self.assertIn(
            "LINUX_DOCS_STATIC_RESULT: ${{ needs.linux_docs_static.result }}",
            linux_gate_block,
        )

    def test_linux_aggregator_enforces_linux_docs_static_outcome(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        linux_gate_body = extract_job_block(workflow_text, "linux")
        gate_match = re.search(
            r"^      - name: Require Linux checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            linux_gate_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(gate_match)
        gate_script = textwrap.dedent(gate_match.group(1))

        base_env = {
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_LINUX_RUST": "false",
            "SCOPE_STATIC_SCRIPTS": "false",
            "SCOPE_CONFORMANCE_STATIC": "false",
            "SCOPE_DOCS_STATIC": "true",
            "SCOPE_PROTOTYPE_BROWSER": "false",
            "SCOPE_ACTIONS": "false",
            "SCOPE_SIGN_ACTION": "false",
            "SCOPE_SENTRY_SIDECAR": "false",
            "SCOPE_PULUMI": "false",
            "SCOPE_APPLIANCE_CONTAINER": "false",
            "SCOPE_FAULT": "false",
            "SCOPE_NO_DEFAULT": "false",
            "SCOPE_E5": "false",
            "SCOPE_DOCTEST": "false",
            "LINUX_SECONDARY_LANES": "[]",
            "LINUX_AUTOMATION_RESULT": "success",
            "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
            "LINUX_PROTOTYPE_BROWSER_RESULT": "skipped",
            "LINUX_PULUMI_RESULT": "skipped",
            "LINUX_APPLIANCE_CONTAINER_RESULT": "skipped",
            "LINUX_BUILD_RESULT": "skipped",
            "LINUX_STATIC_RESULT": "skipped",
            "LINUX_SECONDARY_RESULT": "skipped",
            "LINUX_SHARD_RESULT": "skipped",
            "LINUX_REFUSALS_RESULT": "skipped",
            "LINUX_E5_RESULT": "skipped",
            "LINUX_CLI_SMOKE_RESULT": "skipped",
            "LINUX_SIGN_ACTION_RESULT": "skipped",
            "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
            "LINUX_SENTRY_SIDECAR_RESULT": "skipped",
        }

        cases = (
            ("docs_static_success_passes", {"LINUX_DOCS_STATIC_RESULT": "success"}, 0, "verify=false"),
            ("docs_static_skipped_fails", {"LINUX_DOCS_STATIC_RESULT": "skipped"}, 1, None),
            ("docs_static_failure_fails", {"LINUX_DOCS_STATIC_RESULT": "failure"}, 1, None),
            (
                "rust_pr_with_docs_static_skipped_passes",
                {
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_DOCS_STATIC": "true",
                    "LINUX_DOCS_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_REFUSALS_RESULT": "success",
                    "LINUX_CLI_SMOKE_RESULT": "success",
                },
                0,
                "verify=false",
            ),
        )

        with tempfile.TemporaryDirectory() as tmp:
            for label, overrides, expected_rc, expected_output in cases:
                with self.subTest(case=label):
                    gh_output = Path(tmp) / f"{label}.out"
                    gh_output.write_text("", encoding="utf-8")
                    env = os.environ.copy()
                    env.update(base_env)
                    env.update(overrides)
                    env["GITHUB_OUTPUT"] = str(gh_output)
                    proc = subprocess.run(
                        [BASH, "-e", "-c", gate_script],
                        env=env,
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(
                        proc.returncode,
                        expected_rc,
                        f"{label}: stdout={proc.stdout!r} stderr={proc.stderr!r}",
                    )
                    output_text = gh_output.read_text(encoding="utf-8").strip()
                    if expected_output is None:
                        self.assertEqual(output_text, "")
                    else:
                        self.assertIn(expected_output, output_text)


def _docs_guard_python3_shim_script() -> str:
    """Return a POSIX sh python3 shim for no-op stubs and docs-guard hook invocations."""
    return (
        "#!/bin/sh\n"
        "_is_noop_stub_file() {\n"
        '  [ -f "$1" ] || return 1\n'
        '  _line=""\n'
        "  {\n"
        "    IFS= read -r _line || return 1\n"
        f'    [ "$_line" = "{githooks_test_support.NOOP_STUB_MARKER}" ] || return 1\n'
        '    while IFS= read -r _line || [ -n "$_line" ]; do\n'
        '      [ -z "$_line" ] || return 1\n'
        "    done\n"
        '  } < "$1" 2>/dev/null || return 1\n'
        "  return 0\n"
        "}\n"
        'if [ "$#" -eq 7 ] && [ "$1" = "-m" ] && [ "$2" = "unittest" ] && [ "$3" = "discover" ] '
        '&& [ "$4" = "-s" ] && [ "$5" = "scripts" ] && [ "$6" = "-p" ] && [ "$7" = "test_doc_honesty.py" ]; then\n'
        '  printf \'test_doc_honesty\\n\' >> "$HOOK_TEST_DOCS_LOG"\n'
        '  if [ "${HOOK_FAIL_STEP:-}" = "doc_honesty" ]; then\n'
        "    printf 'synthetic doc honesty violation\\n' >&2\n"
        "    exit 1\n"
        "  fi\n"
        "  exit 0\n"
        "fi\n"
        'case "${1:-}" in\n'
        "  scripts/doc_honesty_scanner.py)\n"
        '    _paths=""\n'
        '    while IFS= read -r _line || [ -n "$_line" ]; do\n'
        '      _line="${_line#"${_line%%[![:space:]]*}"}"\n'
        '      _line="${_line%"${_line##*[![:space:]]}"}"\n'
        '      [ -n "$_line" ] || continue\n'
        '      if [ -n "$_paths" ]; then\n'
        '        _paths="${_paths},${_line}"\n'
        "      else\n"
        '        _paths="$_line"\n'
        "      fi\n"
        "    done\n"
        '    printf \'doc_honesty_changed:%s\\n\' "$_paths" >> "$HOOK_TEST_DOCS_LOG"\n'
        '    if [ "${HOOK_FAIL_STEP:-}" = "doc_honesty" ]; then\n'
        "      printf 'synthetic changed doc honesty violation\\n' >&2\n"
        "      exit 1\n"
        "    fi\n"
        "    exit 0\n"
        "    ;;\n"
        "  scripts/check-cli-docs-coverage.py)\n"
        "    shift\n"
        '    if [ "$#" -gt 0 ]; then\n'
        "      IFS=' '\n"
        '      printf \'cli_docs:%s\\n\' "$*" >> "$HOOK_TEST_DOCS_LOG"\n'
        "    else\n"
        '      printf \'cli_docs\\n\' >> "$HOOK_TEST_DOCS_LOG"\n'
        "    fi\n"
        '    if [ "${HOOK_FAIL_STEP:-}" = "cli_docs" ]; then\n'
        "      printf 'synthetic cli_docs violation\\n' >&2\n"
        "      exit 1\n"
        "    fi\n"
        "    exit 0\n"
        "    ;;\n"
        "  docs/prototypes/prototype_audit.py)\n"
        "    shift\n"
        '    if [ "$#" -gt 0 ]; then\n'
        "      IFS=' '\n"
        '      printf \'prototype_audit:%s\\n\' "$*" >> "$HOOK_TEST_DOCS_LOG"\n'
        "    else\n"
        '      printf \'prototype_audit\\n\' >> "$HOOK_TEST_DOCS_LOG"\n'
        "    fi\n"
        '    if [ "${HOOK_FAIL_STEP:-}" = "prototype_audit" ]; then\n'
        "      printf 'synthetic prototype_audit violation\\n' >&2\n"
        "      exit 1\n"
        "    fi\n"
        "    exit 0\n"
        "    ;;\n"
        '  ""|-*)\n'
        "    ;;\n"
        "  *)\n"
        '    if _is_noop_stub_file "$1"; then\n'
        "      exit 0\n"
        "    fi\n"
        "    ;;\n"
        "esac\n"
        f'exec "{githooks_test_support.shell_path(sys.executable)}" "$@"\n'
    )


@unittest.skipUnless(
    shutil.which("git") and shutil.which("sh"),
    "pre-push hook tests require git and sh",
)
class DocsStaticPrePushHookTest(githooks_test_support.GitHooksTestBase):
    _docs_template_tmp: tempfile.TemporaryDirectory[str] | None = None
    _docs_template_repo: Path
    _docs_base_sha: str
    _docs_bin_dir: Path

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        template_tmp = tempfile.TemporaryDirectory(prefix="docs_static_hook_template_")
        try:
            template_root = Path(template_tmp.name)
            template_repo = template_root / "repo"
            shutil.copytree(cls._template_hook_repo, template_repo)

            githooks_test_support.write_text(
                template_repo / "scripts" / "test_doc_honesty.py",
                "import os, unittest\n\n\n"
                "class DocHonestyStub(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        with open(os.environ['HOOK_TEST_DOCS_LOG'], 'a', encoding='utf-8') as f:\n"
                "            f.write('test_doc_honesty\\n')\n"
                "        if os.environ.get('HOOK_FAIL_STEP') == 'doc_honesty':\n"
                "            self.fail('synthetic doc honesty violation')\n",
            )
            githooks_test_support.write_text(
                template_repo / "scripts" / "doc_honesty_scanner.py",
                "import os, sys\n"
                "paths = [line.strip() for line in sys.stdin.read().splitlines() if line.strip()]\n"
                "with open(os.environ['HOOK_TEST_DOCS_LOG'], 'a', encoding='utf-8') as f:\n"
                "    f.write('doc_honesty_changed:' + ','.join(paths) + '\\n')\n"
                "if os.environ.get('HOOK_FAIL_STEP') == 'doc_honesty':\n"
                "    sys.stderr.write('synthetic changed doc honesty violation\\n')\n"
                "    sys.exit(1)\n",
            )
            for rel, marker, fail_key in (
                ("scripts/check-cli-docs-coverage.py", "cli_docs", "cli_docs"),
                ("docs/prototypes/prototype_audit.py", "prototype_audit", "prototype_audit"),
            ):
                githooks_test_support.write_text(
                    template_repo / rel,
                    "import os, sys\n"
                    "args = ' '.join(sys.argv[1:])\n"
                    "with open(os.environ['HOOK_TEST_DOCS_LOG'], 'a', encoding='utf-8') as f:\n"
                    f"    f.write('{marker}' + (':' + args if args else '') + '\\n')\n"
                    f"if os.environ.get('HOOK_FAIL_STEP') == '{fail_key}':\n"
                    f"    sys.stderr.write('synthetic {marker} violation\\n')\n"
                    "    sys.exit(1)\n",
                )
            githooks_test_support.git(template_repo, "add", ".")
            githooks_test_support.git(template_repo, "commit", "-m", "instrument docs guards")
            base_sha = githooks_test_support.git(template_repo, "rev-parse", "HEAD")

            bin_dir = template_root / "docs_guard_bin"
            bin_dir.mkdir()
            githooks_test_support.write_executable(
                bin_dir / "pwsh",
                "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
            )
            if os.name != "nt":
                githooks_test_support.write_executable(
                    bin_dir / "python3",
                    _docs_guard_python3_shim_script(),
                )
        except Exception:
            template_tmp.cleanup()
            raise

        cls._docs_template_tmp = template_tmp
        cls._docs_template_repo = template_repo
        cls._docs_base_sha = base_sha
        cls._docs_bin_dir = bin_dir

    @classmethod
    def tearDownClass(cls) -> None:
        tmp = getattr(cls, "_docs_template_tmp", None)
        cls._docs_template_tmp = None
        if tmp is not None:
            tmp.cleanup()
        super().tearDownClass()

    def _setup_instrumented_hook_repo(self):
        shutil.copytree(self._docs_template_repo, self.repo, dirs_exist_ok=True)
        check_log = self.tmp_root / "check.log"
        docs_log = self.tmp_root / "docs_guard.log"
        env = self.hook_env(
            self._docs_bin_dir,
            HOOK_TEST_CHECK_LOG=check_log,
            HOOK_TEST_DOCS_LOG=docs_log,
        )
        return githooks_test_support, self, self._docs_base_sha, env, check_log, docs_log

    def test_pre_push_single_markdown_skips_unrelated_docs_checks(self) -> None:
        gts, harness, base_sha, env, check_log, docs_log = self._setup_instrumented_hook_repo()
        gts.git(harness.repo, "checkout", "-b", "contrib-only", base_sha)
        gts.write_text(harness.repo / "CONTRIBUTING.md", "# Contributing\n")
        gts.git(harness.repo, "add", "CONTRIBUTING.md")
        gts.git(harness.repo, "commit", "-m", "update contributing")
        docs_sha = gts.git(harness.repo, "rev-parse", "HEAD")

        ok_res = harness.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/contrib-only {docs_sha} refs/heads/contrib-only {base_sha}\n",
            "origin",
        )
        self.assertEqual(ok_res.returncode, 0, ok_res.stdout + ok_res.stderr)
        self.assertFalse(check_log.exists(), "docs-only push must not invoke Rust check script")
        self.assertEqual(
            docs_log.read_text(encoding="utf-8").splitlines(),
            ["doc_honesty_changed:CONTRIBUTING.md"],
        )

        fail_env = env.copy()
        fail_env["HOOK_FAIL_STEP"] = "doc_honesty"
        fail_res = harness.run_hook(
            ".githooks/pre-push",
            fail_env,
            f"refs/heads/contrib-only {docs_sha} refs/heads/contrib-only {base_sha}\n",
            "origin",
        )
        self.assertNotEqual(fail_res.returncode, 0)
        self.assertIn("FAILED [pre-push]: documentation honesty check", fail_res.stderr)
        self.assertFalse(check_log.exists())

    def test_pre_push_readme_runs_changed_honesty_cli_docs_and_readme_anchors_only(self) -> None:
        gts, harness, base_sha, env, check_log, docs_log = self._setup_instrumented_hook_repo()
        gts.git(harness.repo, "checkout", "-b", "readme-only", base_sha)
        gts.write_text(harness.repo / "README.md", "# Ordinality\n")
        gts.git(harness.repo, "add", "README.md")
        gts.git(harness.repo, "commit", "-m", "update readme")
        docs_sha = gts.git(harness.repo, "rev-parse", "HEAD")

        ok_res = harness.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/readme-only {docs_sha} refs/heads/readme-only {base_sha}\n",
            "origin",
        )
        self.assertEqual(ok_res.returncode, 0, ok_res.stdout + ok_res.stderr)
        self.assertFalse(check_log.exists(), "README-only push must not invoke Rust check script")
        self.assertEqual(
            set(docs_log.read_text(encoding="utf-8").splitlines()),
            {
                "doc_honesty_changed:README.md",
                "cli_docs",
                "prototype_audit:--readme-anchors-only",
            },
        )
        self.assertLess(
            ok_res.stdout.index("==> [pre-push] documentation honesty check"),
            ok_res.stdout.index("==> [pre-push] CLI user-guide documentation coverage"),
        )
        self.assertLess(
            ok_res.stdout.index("==> [pre-push] CLI user-guide documentation coverage"),
            ok_res.stdout.index("==> [pre-push] prototype suite audit"),
        )

        for fail_key, expected_step in (
            ("doc_honesty", "documentation honesty check"),
            ("cli_docs", "CLI user-guide documentation coverage"),
            ("prototype_audit", "prototype suite audit"),
        ):
            with self.subTest(fail_step=fail_key):
                fail_env = env.copy()
                fail_env["HOOK_FAIL_STEP"] = fail_key
                fail_res = harness.run_hook(
                    ".githooks/pre-push",
                    fail_env,
                    f"refs/heads/readme-only {docs_sha} refs/heads/readme-only {base_sha}\n",
                    "origin",
                )
                self.assertNotEqual(fail_res.returncode, 0)
                self.assertIn(f"FAILED [pre-push]: {expected_step}", fail_res.stderr)
                self.assertFalse(check_log.exists())

    def test_pre_push_docs_readme_runs_changed_honesty_and_cli_docs_without_automation(self) -> None:
        gts, harness, base_sha, env, check_log, docs_log = self._setup_instrumented_hook_repo()
        gts.git(harness.repo, "checkout", "-b", "docs-readme-only", base_sha)
        automation_log = harness.tmp_root / "automation.log"
        gts.write_text(
            harness.repo / "scripts" / "automation" / "run_tests.py",
            "import os\n"
            "with open(os.environ['HOOK_TEST_AUTOMATION_LOG'], 'a', encoding='utf-8') as f:\n"
            "    f.write('ran\\n')\n",
        )
        gts.git(harness.repo, "add", "scripts/automation/run_tests.py")
        gts.git(harness.repo, "commit", "-m", "stub automation runner")
        stub_base = gts.git(harness.repo, "rev-parse", "HEAD")

        gts.write_text(harness.repo / "docs" / "README.md", "# Ordinality Docs\n")
        gts.git(harness.repo, "add", "docs/README.md")
        gts.git(harness.repo, "commit", "-m", "update docs readme")
        docs_sha = gts.git(harness.repo, "rev-parse", "HEAD")

        run_env = env.copy()
        run_env["HOOK_TEST_AUTOMATION_LOG"] = str(automation_log)
        ok_res = harness.run_hook(
            ".githooks/pre-push",
            run_env,
            f"refs/heads/docs-readme-only {docs_sha} refs/heads/docs-readme-only {stub_base}\n",
            "origin",
        )
        self.assertEqual(ok_res.returncode, 0, ok_res.stdout + ok_res.stderr)
        self.assertFalse(check_log.exists(), "docs/README.md push must not invoke Rust check script")
        self.assertFalse(automation_log.exists(), "docs/README.md push must not invoke scripts/automation/run_tests.py")
        self.assertEqual(
            set(docs_log.read_text(encoding="utf-8").splitlines()),
            {"doc_honesty_changed:docs/README.md", "cli_docs"},
        )

        fail_env = run_env.copy()
        fail_env["HOOK_FAIL_STEP"] = "cli_docs"
        fail_res = harness.run_hook(
            ".githooks/pre-push",
            fail_env,
            f"refs/heads/docs-readme-only {docs_sha} refs/heads/docs-readme-only {stub_base}\n",
            "origin",
        )
        self.assertNotEqual(fail_res.returncode, 0)
        self.assertIn("FAILED [pre-push]: CLI user-guide documentation coverage", fail_res.stderr)
        self.assertFalse(check_log.exists())
        self.assertFalse(automation_log.exists())

    def test_pre_push_fail_open_on_full_env_and_scanner_edit(self) -> None:
        gts, harness, base_sha, env, check_log, docs_log = self._setup_instrumented_hook_repo()
        gts.git(harness.repo, "checkout", "-b", "contrib-full", base_sha)
        gts.write_text(harness.repo / "CONTRIBUTING.md", "# Contributing\n")
        gts.git(harness.repo, "add", "CONTRIBUTING.md")
        gts.git(harness.repo, "commit", "-m", "update contributing")
        docs_sha = gts.git(harness.repo, "rev-parse", "HEAD")

        full_env = env.copy()
        full_env["ORD_FULL_PREPUSH"] = "1"
        full_res = harness.run_hook(
            ".githooks/pre-push",
            full_env,
            f"refs/heads/contrib-full {docs_sha} refs/heads/contrib-full {base_sha}\n",
            "origin",
        )
        self.assertEqual(full_res.returncode, 0, full_res.stdout + full_res.stderr)
        self.assertEqual(
            set(docs_log.read_text(encoding="utf-8").splitlines()),
            {"test_doc_honesty", "cli_docs", "prototype_audit"},
        )

        docs_log.unlink()
        gts.git(harness.repo, "checkout", "-b", "scanner-edit", base_sha)
        scanner_path = harness.repo / "scripts" / "doc_honesty_scanner.py"
        gts.write_text(scanner_path, scanner_path.read_text(encoding="utf-8") + "# touched\n")
        gts.git(harness.repo, "add", "scripts/doc_honesty_scanner.py")
        gts.git(harness.repo, "commit", "-m", "touch doc honesty scanner")
        scanner_sha = gts.git(harness.repo, "rev-parse", "HEAD")

        scanner_res = harness.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/scanner-edit {scanner_sha} refs/heads/scanner-edit {base_sha}\n",
            "origin",
        )
        self.assertEqual(scanner_res.returncode, 0, scanner_res.stdout + scanner_res.stderr)
        self.assertEqual(
            set(docs_log.read_text(encoding="utf-8").splitlines()),
            {"test_doc_honesty", "cli_docs", "prototype_audit"},
        )

        docs_log.unlink()
        gts.git(harness.repo, "checkout", "-b", "drift-edit", base_sha)
        gts.write_text(harness.repo / "scripts" / "cli_docs_drift.py", "# drift checker\n")
        gts.git(harness.repo, "add", "scripts/cli_docs_drift.py")
        gts.git(harness.repo, "commit", "-m", "touch cli docs drift checker")
        drift_sha = gts.git(harness.repo, "rev-parse", "HEAD")

        drift_res = harness.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/drift-edit {drift_sha} refs/heads/drift-edit {base_sha}\n",
            "origin",
        )
        self.assertEqual(drift_res.returncode, 0, drift_res.stdout + drift_res.stderr)
        self.assertEqual(
            set(docs_log.read_text(encoding="utf-8").splitlines()),
            {"test_doc_honesty", "cli_docs", "prototype_audit"},
        )

    def test_pre_push_hygiene_failure_flushes_first_and_exits_before_docs_checks(self) -> None:
        gts, harness, base_sha, env, _check_log, _docs_log = self._setup_instrumented_hook_repo()
        gts.write_text(
            harness.repo / "scripts" / "privacy-guard.py",
            "import sys\nsys.stderr.write('synthetic privacy violation\\n')\nsys.exit(1)\n",
        )
        gts.git(harness.repo, "add", "scripts/privacy-guard.py")
        gts.git(harness.repo, "commit", "-m", "fail privacy guard")
        fail_base = gts.git(harness.repo, "rev-parse", "HEAD")

        gts.git(harness.repo, "checkout", "-b", "readme-hygiene-fail", fail_base)
        gts.write_text(harness.repo / "README.md", "# Ordinality\n")
        gts.git(harness.repo, "add", "README.md")
        gts.git(harness.repo, "commit", "-m", "update readme")
        head_sha = gts.git(harness.repo, "rev-parse", "HEAD")

        res = harness.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/readme-hygiene-fail {head_sha} refs/heads/readme-hygiene-fail {fail_base}\n",
            "origin",
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("FAILED [pre-push]: privacy and hygiene guard", res.stderr)
        self.assertNotIn("==> [pre-push] documentation honesty check", res.stdout)

    def test_pre_push_cli_edits_use_cli_only_and_upgrade_to_full_with_readme_or_prototypes(self) -> None:
        gts, harness, base_sha, env, _check_log, docs_log = self._setup_instrumented_hook_repo()
        gts.write_executable(
            harness.repo / "scripts" / "check.sh",
            "#!/usr/bin/env bash\nexit 0\n",
        )
        gts.git(harness.repo, "add", "scripts/check.sh")
        gts.git(harness.repo, "commit", "-m", "stub worker check.sh")
        stub_base = gts.git(harness.repo, "rev-parse", "HEAD")

        # 1. crates/pqvcs-cli/src/* -> prototype_audit --cli-only
        gts.git(harness.repo, "checkout", "-b", "cli-only-main", stub_base)
        gts.write_text(harness.repo / "crates" / "pqvcs-cli" / "src" / "cli.rs", "pub fn cli() {}\n")
        gts.git(harness.repo, "add", "crates/pqvcs-cli/src/cli.rs")
        gts.git(harness.repo, "commit", "-m", "edit pqvcs-cli")
        cli_sha = gts.git(harness.repo, "rev-parse", "HEAD")

        res_cli = harness.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/cli-only-main {cli_sha} refs/heads/cli-only-main {stub_base}\n",
            "origin",
        )
        self.assertEqual(res_cli.returncode, 0, res_cli.stdout + res_cli.stderr)
        self.assertIn("prototype_audit:--cli-only", docs_log.read_text(encoding="utf-8").splitlines())

        # 2. crates/pqvcs-cli-*/src/* -> prototype_audit --cli-only
        docs_log.unlink()
        gts.git(harness.repo, "checkout", "-b", "cli-only-subcrate", stub_base)
        gts.write_text(harness.repo / "crates" / "pqvcs-cli-inspect" / "src" / "lib.rs", "pub fn x() {}\n")
        gts.git(harness.repo, "add", "crates/pqvcs-cli-inspect/src/lib.rs")
        gts.git(harness.repo, "commit", "-m", "edit pqvcs-cli-inspect")
        sub_sha = gts.git(harness.repo, "rev-parse", "HEAD")

        res_sub = harness.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/cli-only-subcrate {sub_sha} refs/heads/cli-only-subcrate {stub_base}\n",
            "origin",
        )
        self.assertEqual(res_sub.returncode, 0, res_sub.stdout + res_sub.stderr)
        self.assertIn("prototype_audit:--cli-only", docs_log.read_text(encoding="utf-8").splitlines())

        # 3. README.md + crates/pqvcs-cli/src/* -> upgraded to full prototype_audit
        docs_log.unlink()
        gts.git(harness.repo, "checkout", "-b", "cli-and-readme", stub_base)
        gts.write_text(harness.repo / "README.md", "# Ordinality\n")
        gts.write_text(harness.repo / "crates" / "pqvcs-cli" / "src" / "cli.rs", "pub fn cli() {}\n")
        gts.git(harness.repo, "add", "README.md", "crates/pqvcs-cli/src/cli.rs")
        gts.git(harness.repo, "commit", "-m", "edit readme and pqvcs-cli")
        both_sha = gts.git(harness.repo, "rev-parse", "HEAD")

        res_both = harness.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/cli-and-readme {both_sha} refs/heads/cli-and-readme {stub_base}\n",
            "origin",
        )
        self.assertEqual(res_both.returncode, 0, res_both.stdout + res_both.stderr)
        logged = set(docs_log.read_text(encoding="utf-8").splitlines())
        self.assertIn("prototype_audit", logged)
        self.assertNotIn("prototype_audit:--cli-only", logged)
        self.assertNotIn("prototype_audit:--readme-anchors-only", logged)


if __name__ == "__main__":
    unittest.main()
