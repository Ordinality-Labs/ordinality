"""Unit tests for scripts/check-file-size-ratchet.py."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import check_file_size_ratchet as _check_file_size_ratchet
from scripts import rust_lexer as _rust_lexer

REPO_ROOT = Path(__file__).resolve().parents[2]


def load_ratchet_module():
    return _check_file_size_ratchet


class FileSizeRatchetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = load_ratchet_module()

    def _write_lines(self, path: Path, count: int) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(f"// line {i}\n" for i in range(count)), encoding="utf-8")

    def _write_baseline(
        self,
        root: Path,
        allowlist: dict[str, int],
        test_allowlist: dict[str, int] | None = None,
        max_lines: int = 800,
        inline_test_allowlist: dict[str, int] | None = None,
    ) -> Path:
        baseline = root / "scripts" / "file-size-ratchet-baseline.json"
        baseline.parent.mkdir(parents=True, exist_ok=True)
        payload: dict[str, object] = {
            "max_lines": max_lines,
            "allowlist": allowlist,
        }
        if test_allowlist is not None:
            payload["test_allowlist"] = test_allowlist
        if inline_test_allowlist is not None:
            payload["inline_test_allowlist"] = inline_test_allowlist
        baseline.write_text(
            json.dumps(payload, indent=2) + "\n",
            encoding="utf-8",
        )
        return baseline

    def _run_cli(
        self,
        argv: list[str],
        env_overrides: dict[str, str | None] | None = None,
    ) -> tuple[int, str, str]:
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with contextlib.ExitStack() as stack:
            if env_overrides is not None:
                updates = {k: v for k, v in env_overrides.items() if v is not None}
                removals = [k for k, v in env_overrides.items() if v is None]
                stack.enter_context(mock.patch.dict(os.environ, updates, clear=False))
                for key in removals:
                    os.environ.pop(key, None)
            stack.enter_context(contextlib.redirect_stdout(stdout_buf))
            stack.enter_context(contextlib.redirect_stderr(stderr_buf))
            try:
                returncode = self.mod.main(argv)
            except SystemExit as exc:
                returncode = exc.code if isinstance(exc.code, int) else 1
        return returncode, stdout_buf.getvalue(), stderr_buf.getvalue()

    def test_repo_tree_passes_ratchet_with_check_slack(self) -> None:
        self.assertEqual(self.mod.DEFAULT_MAX_LINES, 800)
        baseline_max, _, _, _ = self.mod.load_baseline(self.mod.DEFAULT_BASELINE)
        self.assertEqual(baseline_max, 800)
        rc, stdout, stderr = self._run_cli(["--check-slack"])
        self.assertEqual(
            rc,
            0,
            f"ratchet failed on repo tree:\nstdout={stdout}\nstderr={stderr}",
        )
        self.assertIn("File-size ratchet passed", stdout)
        self.assertIn("production files", stdout)
        self.assertIn("test files", stdout)

    def test_classify_source_categories(self) -> None:
        self.assertEqual(self.mod.classify_source("crates/demo/src/lib.rs"), "production")
        self.assertEqual(self.mod.classify_source("crates/demo/build.rs"), "production")
        self.assertEqual(self.mod.classify_source("crates/demo/examples/bench.rs"), "production")
        self.assertEqual(self.mod.classify_source("crates/demo/benches/perf.rs"), "production")
        self.assertEqual(self.mod.classify_source("scripts/tool.py"), "production")
        self.assertEqual(self.mod.classify_source("docs/m4/reader.py"), "production")

        self.assertEqual(self.mod.classify_source("crates/demo/src/foo/tests.rs"), "test")
        self.assertEqual(self.mod.classify_source("crates/demo/src/foo/git_tests.rs"), "test")
        self.assertEqual(self.mod.classify_source("crates/demo/src/foo/tests/helper.rs"), "test")
        self.assertEqual(self.mod.classify_source("crates/demo/tests/integration.rs"), "test")
        self.assertEqual(self.mod.classify_source("scripts/automation/test_big.py"), "test")
        self.assertEqual(self.mod.classify_source("docs/m5/contract_test.py"), "test")

        self.assertIsNone(self.mod.classify_source("crates/demo/other.rs"))
        self.assertIsNone(self.mod.classify_source("crates/demo/misc/helper.rs"))
        self.assertIsNone(self.mod.classify_source("README.md"))
        self.assertIsNone(self.mod.classify_source("docs/m2/README.md"))

    def test_classify_script_and_web_sources(self) -> None:
        self.assertEqual(self.mod.classify_source("scripts/check.sh"), "production")
        self.assertEqual(self.mod.classify_source("scripts/check.ps1"), "production")
        self.assertEqual(self.mod.classify_source("scripts/experiment-2/lib.sh"), "production")
        self.assertEqual(self.mod.classify_source("docs/prototypes/app.js"), "production")
        self.assertEqual(self.mod.classify_source("docs/prototypes/worker.mjs"), "production")
        self.assertEqual(self.mod.classify_source("docs/prototypes/config.cjs"), "production")
        self.assertEqual(self.mod.classify_source("docs/prototypes/view.jsx"), "production")
        self.assertEqual(self.mod.classify_source("docs/prototypes/view.tsx"), "production")
        self.assertEqual(self.mod.classify_source("docs/prototypes/styles.css"), "production")
        self.assertEqual(self.mod.classify_source("docs/prototypes/index.html"), "production")
        self.assertEqual(self.mod.classify_source(".opencode/plugin/entire.ts"), "production")

        self.assertEqual(self.mod.classify_source("scripts/experiment-2/selftest.sh"), "test")
        self.assertEqual(self.mod.classify_source("scripts/experiment-2/selftest-perf.sh"), "test")
        self.assertEqual(self.mod.classify_source("scripts/experiment-2/selftest_extra.sh"), "test")
        self.assertEqual(self.mod.classify_source("scripts/onramp-action-test.sh"), "test")
        self.assertEqual(self.mod.classify_source("scripts/test_helper.ps1"), "test")
        self.assertEqual(self.mod.classify_source("scripts/tests/fixture.sh"), "test")
        self.assertEqual(self.mod.classify_source("docs/prototypes/app.test.js"), "test")
        self.assertEqual(self.mod.classify_source("editors/vscode/test/extensionRuntime.test.mjs"), "test")
        self.assertEqual(self.mod.classify_source("editors/vscode/test/util.test.cjs"), "test")
        self.assertEqual(self.mod.classify_source("docs/prototypes/view.test.jsx"), "test")
        self.assertEqual(self.mod.classify_source("docs/prototypes/view.spec.tsx"), "test")
        self.assertEqual(self.mod.classify_source(".opencode/plugin/entire.spec.ts"), "test")

        self.assertIsNone(self.mod.classify_source("crates/demo/script.sh"))
        self.assertEqual(self.mod.classify_source("infra/pulumi/index.ts"), "production")
        self.assertEqual(self.mod.classify_source("site/site.css"), "production")
        self.assertEqual(self.mod.classify_source("site/build.mjs"), "production")
        self.assertEqual(self.mod.classify_source("site/site_audit.py"), "production")
        self.assertEqual(self.mod.classify_source("site/test_site_audit.py"), "test")
        self.assertIsNone(self.mod.classify_source("index.html"))

    def test_classify_newly_tracked_roots(self) -> None:
        self.assertEqual(self.mod.classify_source("sidecars/ord-tui/src/ui.rs"), "production")
        self.assertEqual(self.mod.classify_source("sidecars/sentry-telemetry/src/telemetry.rs"), "production")
        self.assertEqual(self.mod.classify_source("sidecars/ord-tui/build.rs"), "production")
        self.assertEqual(self.mod.classify_source("sidecars/ord-tui/examples/demo.rs"), "production")
        self.assertEqual(self.mod.classify_source("sidecars/ord-tui/benches/render.rs"), "production")
        self.assertEqual(self.mod.classify_source("sidecars/ord-tui/src/app/tests.rs"), "test")
        self.assertEqual(self.mod.classify_source("sidecars/ord-tui/src/ui_tests.rs"), "test")
        self.assertEqual(self.mod.classify_source("sidecars/ord-tui/src/ui/tests/helper.rs"), "test")
        self.assertEqual(self.mod.classify_source("sidecars/ord-tui/tests/integration.rs"), "test")
        self.assertIsNone(self.mod.classify_source("sidecars/ord-tui/other.rs"))
        self.assertEqual(self.mod.classify_source("editors/vscode/src/providers.ts"), "production")
        self.assertEqual(self.mod.classify_source("editors/vscode/src/providers.test.ts"), "test")
        self.assertEqual(self.mod.classify_source("editors/neovim/lua/ordinality/init.lua"), "production")
        self.assertEqual(self.mod.classify_source("editors/neovim/plugin/ordinality.lua"), "production")
        self.assertEqual(self.mod.classify_source("editors/neovim/tests/run_tests.lua"), "test")
        self.assertIsNone(self.mod.classify_source("crates/demo/script.lua"))
        self.assertEqual(self.mod.classify_source("infra/pulumi/index.ts"), "production")
        self.assertEqual(self.mod.classify_source("infra/pulumi/policy/index.ts"), "production")
        self.assertEqual(self.mod.classify_source("infra/pulumi/tests/stack.spec.ts"), "test")
        self.assertEqual(self.mod.classify_source("actions/sign/run.sh"), "production")
        self.assertEqual(self.mod.classify_source("actions/export-gha-cache-env/index.js"), "production")
        self.assertEqual(self.mod.classify_source("actions/sign/selftest.sh"), "test")
        self.assertEqual(self.mod.classify_source("actions/sign/selftest-smoke.sh"), "test")

    def test_enforces_ratchet_across_newly_tracked_roots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = self._write_baseline(root, {}, {})
            self._write_lines(root / "sidecars" / "ord-tui" / "src" / "ui.rs", 1001)
            self._write_lines(root / "sidecars" / "ord-tui" / "tests" / "integration.rs", 1002)
            self._write_lines(root / "editors" / "vscode" / "src" / "providers.ts", 1003)
            self._write_lines(root / "editors" / "neovim" / "lua" / "ordinality" / "new_mod.lua", 1008)
            self._write_lines(root / "editors" / "neovim" / "tests" / "new_tests.lua", 1009)
            self._write_lines(root / "infra" / "pulumi" / "index.ts", 1004)
            self._write_lines(root / "actions" / "sign" / "run.sh", 1005)
            self._write_lines(root / "site" / "site.css", 1006)
            self._write_lines(root / "site" / "test_site_audit.py", 1007)

            res = self.mod.check_ratchet(root, baseline)
            self.assertEqual((res.prod_checked, res.test_checked, len(res.violations)), (6, 3, 9))
            joined = "\n".join(res.violations)
            for rel in (
                "sidecars/ord-tui/src/ui.rs", "sidecars/ord-tui/tests/integration.rs", "editors/vscode/src/providers.ts",
                "editors/neovim/lua/ordinality/new_mod.lua", "editors/neovim/tests/new_tests.lua", "infra/pulumi/index.ts",
                "actions/sign/run.sh", "site/site.css", "site/test_site_audit.py",
            ):
                self.assertIn(rel, joined)

    def test_enforces_ratchet_on_script_and_web_files_across_roots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allow_prod = "docs/prototypes/app.js"
            allow_test = "scripts/experiment-2/selftest.sh"
            baseline = self._write_baseline(root, {allow_prod: 1100}, {allow_test: 1050})

            self._write_lines(root / allow_prod, 1100)
            self._write_lines(root / allow_test, 1050)
            self._write_lines(root / "scripts" / "big.sh", 1001)
            self._write_lines(root / "scripts" / "big.ps1", 1002)
            self._write_lines(root / "docs" / "prototypes" / "big.css", 1003)
            self._write_lines(root / "docs" / "prototypes" / "big.html", 1004)
            self._write_lines(root / ".opencode" / "plugin" / "big.ts", 1005)
            self._write_lines(root / "scripts" / "foo-test.sh", 1006)

            res = self.mod.check_ratchet(root, baseline)
            self.assertEqual(res.prod_checked, 6)
            self.assertEqual(res.test_checked, 2)
            self.assertEqual(res.prod_allowlisted, 1)
            self.assertEqual(res.test_allowlisted, 1)
            self.assertEqual(len(res.violations), 6)
            joined = "\n".join(res.violations)
            self.assertIn("scripts/big.sh", joined)
            self.assertIn("scripts/big.ps1", joined)
            self.assertIn("docs/prototypes/big.css", joined)
            self.assertIn("docs/prototypes/big.html", joined)
            self.assertIn(".opencode/plugin/big.ts", joined)
            self.assertIn("scripts/foo-test.sh", joined)
            self.assertNotIn(allow_prod, joined)
            self.assertNotIn(allow_test, joined)

    def test_ci_rejects_nonzero_slack_tolerance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_lines(root / "crates" / "demo" / "src" / "lib.rs", 10)
            self._write_baseline(root, {}, {})

            for ci_var in ("CI", "GITHUB_ACTIONS"):
                env_overrides: dict[str, str | None] = {
                    "CI": None,
                    "GITHUB_ACTIONS": None,
                    ci_var: "true",
                }
                rejected_rc, _, rejected_stderr = self._run_cli(
                    [
                        "--root",
                        str(root),
                        "--check-slack",
                        "--slack-tolerance",
                        "5",
                    ],
                    env_overrides=env_overrides,
                )
                self.assertEqual(rejected_rc, 2)
                self.assertIn("forbidden in CI", rejected_stderr)

                allowed_rc, _, allowed_stderr = self._run_cli(
                    [
                        "--root",
                        str(root),
                        "--check-slack",
                        "--slack-tolerance",
                        "0",
                    ],
                    env_overrides=env_overrides,
                )
                self.assertEqual(allowed_rc, 0, allowed_stderr)

    def test_rejects_new_synthetic_files_over_800_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = self._write_baseline(root, {}, {})
            self._write_lines(root / "crates" / "demo" / "src" / "within_limit.rs", 800)
            self._write_lines(root / "crates" / "demo" / "src" / "oversized.rs", 801)
            self._write_lines(root / "crates" / "demo" / "examples" / "bench.rs", 801)
            self._write_lines(root / "crates" / "demo" / "benches" / "perf.rs", 801)
            self._write_lines(root / "crates" / "demo" / "build.rs", 801)
            self._write_lines(root / "scripts" / "oversized.py", 801)
            self._write_lines(
                root / "editors" / "vscode" / "test" / "extensionRuntime.test.mjs", 801
            )

            res = self.mod.check_ratchet(root, baseline)
            self.assertEqual(res.prod_checked, 6)
            self.assertEqual(res.test_checked, 1)
            self.assertEqual(len(res.violations), 6)
            joined = "\n".join(res.violations)
            self.assertNotIn("within_limit.rs", joined)
            for rel in (
                "crates/demo/src/oversized.rs",
                "crates/demo/examples/bench.rs",
                "crates/demo/benches/perf.rs",
                "crates/demo/build.rs",
                "scripts/oversized.py",
                "editors/vscode/test/extensionRuntime.test.mjs",
            ):
                self.assertIn(f"{rel}: 801 lines exceeds the 800-line limit", joined)

    def test_rejects_allowlisted_file_growing_above_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel = "crates/demo/src/legacy.rs"
            baseline = self._write_baseline(root, {rel: 1200}, {})
            self._write_lines(root / rel, 1201)

            res = self.mod.check_ratchet(root, baseline)
            self.assertEqual(res.prod_checked, 1)
            self.assertEqual(res.prod_allowlisted, 1)
            self.assertEqual(len(res.violations), 1)
            self.assertIn("exceeds recorded production baseline of 1200 lines", res.violations[0])

    def test_allows_allowlisted_file_at_or_below_baseline_without_check_slack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel = "crates/demo/src/legacy.rs"
            baseline = self._write_baseline(root, {rel: 1200}, {})
            self._write_lines(root / rel, 1190)

            res = self.mod.check_ratchet(root, baseline)
            self.assertEqual(res.prod_checked, 1)
            self.assertEqual(res.prod_allowlisted, 1)
            self.assertEqual(res.all_violations, [])

    def test_enforces_ratchet_on_dedicated_test_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allow_test = "scripts/automation/test_existing.py"
            baseline = self._write_baseline(root, {}, {allow_test: 1500})
            self._write_lines(root / allow_test, 1500)
            self._write_lines(root / "crates" / "demo" / "src" / "foo" / "tests.rs", 1001)
            self._write_lines(root / "crates" / "demo" / "src" / "foo" / "git_tests.rs", 1002)
            self._write_lines(root / "crates" / "demo" / "src" / "foo" / "tests" / "mod.rs", 1003)
            self._write_lines(root / "crates" / "demo" / "tests" / "integration.rs", 1004)
            self._write_lines(root / "scripts" / "automation" / "test_big.py", 1005)
            self._write_lines(root / "docs" / "m4" / "reader_test.py", 1006)

            res = self.mod.check_ratchet(root, baseline)
            self.assertEqual(res.prod_checked, 0)
            self.assertEqual(res.test_checked, 7)
            self.assertEqual(res.test_allowlisted, 1)
            self.assertEqual(len(res.violations), 6)
            joined = "\n".join(res.violations)
            self.assertIn("crates/demo/src/foo/tests.rs", joined)
            self.assertIn("crates/demo/src/foo/git_tests.rs", joined)
            self.assertIn("crates/demo/src/foo/tests/mod.rs", joined)
            self.assertIn("crates/demo/tests/integration.rs", joined)
            self.assertIn("scripts/automation/test_big.py", joined)
            self.assertIn("docs/m4/reader_test.py", joined)
            self.assertNotIn(allow_test, joined)

    def test_rejects_allowlisted_test_file_growing_by_one_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel = "scripts/automation/test_ci_scope.py"
            baseline = self._write_baseline(root, {}, {rel: 1500})
            self._write_lines(root / rel, 1501)

            res = self.mod.check_ratchet(root, baseline)
            self.assertEqual(res.test_checked, 1)
            self.assertEqual(res.test_allowlisted, 1)
            self.assertEqual(len(res.violations), 1)
            self.assertIn("exceeds recorded test baseline of 1500 lines (+1 lines)", res.violations[0])

    def test_check_slack_fails_on_stale_missing_and_loose_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            loose_prod = "crates/demo/src/loose.rs"
            stale_prod = "crates/demo/src/stale.rs"
            missing_prod = "crates/demo/src/deleted.rs"
            loose_test = "crates/demo/tests/loose_test.rs"
            baseline = self._write_baseline(
                root,
                {loose_prod: 1200, stale_prod: 1100, missing_prod: 1300},
                {loose_test: 1400},
            )
            self._write_lines(root / loose_prod, 1190)
            self._write_lines(root / stale_prod, 750)
            self._write_lines(root / loose_test, 1390)

            res = self.mod.check_ratchet(root, baseline, check_slack=True)
            self.assertEqual(res.violations, [])
            self.assertEqual(len(res.slack_violations), 4)
            joined = "\n".join(res.slack_violations)
            self.assertIn(loose_prod, joined)
            self.assertIn(stale_prod, joined)
            self.assertIn(missing_prod, joined)
            self.assertIn(loose_test, joined)

            # Respects configurable slack tolerance for loose caps (still flags stale/missing).
            res_tol = self.mod.check_ratchet(root, baseline, check_slack=True, slack_tolerance=10)
            self.assertEqual(len(res_tol.slack_violations), 2)
            joined_tol = "\n".join(res_tol.slack_violations)
            self.assertNotIn(loose_prod, joined_tol)
            self.assertNotIn(loose_test, joined_tol)
            self.assertIn(stale_prod, joined_tol)
            self.assertIn(missing_prod, joined_tol)

            # CLI failure recommends --tighten-baseline, not --write-baseline.
            rc, _, stderr = self._run_cli(["--root", str(root), "--check-slack"])
            self.assertEqual(rc, 1)
            self.assertIn("--tighten-baseline", stderr)
            self.assertNotIn("--write-baseline", stderr)

    def test_tighten_baseline_only_lowers_caps_and_prunes_stale_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shrank_prod = "crates/demo/src/shrank.rs"
            stale_prod = "crates/demo/src/stale.rs"
            grew_prod = "crates/demo/src/grew.rs"
            missing_prod = "crates/demo/src/missing.rs"
            new_oversized_prod = "crates/demo/src/new_big.rs"
            shrank_test = "crates/demo/tests/shrank.rs"
            new_oversized_test = "crates/demo/tests/new_big.rs"

            baseline = self._write_baseline(
                root,
                {
                    shrank_prod: 1250,
                    stale_prod: 1100,
                    grew_prod: 1200,
                    missing_prod: 1300,
                },
                {shrank_test: 1400},
            )
            self._write_lines(root / shrank_prod, 1180)
            self._write_lines(root / stale_prod, 780)
            self._write_lines(root / grew_prod, 1225)
            self._write_lines(root / new_oversized_prod, 1050)
            self._write_lines(root / shrank_test, 1320)
            self._write_lines(root / new_oversized_test, 1050)

            rc, _, stderr = self._run_cli(["--root", str(root), "--tighten-baseline"])
            self.assertEqual(rc, 0, stderr)

            updated = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertEqual(updated["allowlist"], {shrank_prod: 1180, grew_prod: 1200})
            self.assertEqual(updated["test_allowlist"], {shrank_test: 1320})
            self.assertNotIn(stale_prod, updated["allowlist"])
            self.assertNotIn(missing_prod, updated["allowlist"])
            self.assertNotIn(new_oversized_prod, updated["allowlist"])
            self.assertNotIn(new_oversized_test, updated["test_allowlist"])

    def test_scoped_paths_check_only_selected_source_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = self._write_baseline(root, {}, {})
            self._write_lines(root / "crates" / "good" / "src" / "lib.rs", 50)
            self._write_lines(root / "crates" / "bad" / "src" / "lib.rs", 1005)
            self._write_lines(root / "crates" / "good" / "tests" / "ok_test.rs", 200)
            self._write_lines(root / "crates" / "good" / "tests" / "big_test.rs", 1500)
            (root / "README.md").write_text("# readme\n", encoding="utf-8")

            # Scoped to good/src/lib.rs + ok_test.rs + README passes even though bad/src/lib.rs and big_test.rs are oversized.
            res = self.mod.check_ratchet(
                root,
                baseline,
                paths=[
                    "crates/good/src/lib.rs",
                    "crates/good/tests/ok_test.rs",
                    "README.md",
                ],
            )
            self.assertEqual(res.prod_checked, 1)
            self.assertEqual(res.test_checked, 1)
            self.assertEqual(res.violations, [])

            # Scoped to bad directory catches the oversized production file.
            res_bad = self.mod.check_ratchet(root, baseline, paths=["crates/bad"])
            self.assertEqual(res_bad.prod_checked, 1)
            self.assertEqual(len(res_bad.violations), 1)
            self.assertIn("crates/bad/src/lib.rs", res_bad.violations[0])

            # Scoped to oversized test file catches it.
            res_test = self.mod.check_ratchet(
                root,
                baseline,
                paths=["crates/good/tests/big_test.rs"],
            )
            self.assertEqual(res_test.test_checked, 1)
            self.assertEqual(len(res_test.violations), 1)
            self.assertIn("crates/good/tests/big_test.rs", res_test.violations[0])

    def test_write_and_tighten_baseline_cli_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_lines(root / "crates" / "demo" / "src" / "lib.rs", 10)
            self._write_baseline(root, {}, {})

            for flag in ("--write-baseline", "--tighten-baseline"):
                rc, _, stderr = self._run_cli(
                    [
                        "--root",
                        str(root),
                        flag,
                        "crates/demo/src/lib.rs",
                    ]
                )
                self.assertEqual(rc, 2)
                self.assertIn(f"{flag} cannot be combined with explicit path arguments", stderr)

            both_rc, _, _ = self._run_cli(
                [
                    "--root",
                    str(root),
                    "--write-baseline",
                    "--tighten-baseline",
                ]
            )
            self.assertEqual(both_rc, 2)

            neg_rc, _, _ = self._run_cli(
                [
                    "--root",
                    str(root),
                    "--check-slack",
                    "--slack-tolerance",
                    "-1",
                ]
            )
            self.assertEqual(neg_rc, 2)

    def test_scoped_missing_path_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_baseline(root, {}, {})
            rc, _, stderr = self._run_cli(
                [
                    "--root",
                    str(root),
                    "crates/demo/src/missing.rs",
                ]
            )
            self.assertNotEqual(rc, 0)
            self.assertIn("path not found", stderr)

    def test_count_inline_test_lines_ignores_non_module_cfg_test_and_literals(self) -> None:
        src = (
            "// #[cfg(test)]\n"
            "// mod commented_out {\n"
            "//     fn a() {}\n"
            "// }\n"
            "/* /* nested comment\n"
            "#[cfg(test)]\n"
            "mod nested_comment_mod {\n"
            "    fn b() {}\n"
            "} */\n"
            "*/\n"
            'const S: &str = "#[cfg(test)] mod in_str { fn c() {} }";\n'
            'const R: &str = r#"#[cfg(test)]\nmod in_raw {\n    fn d() {}\n}"#;\n'
            "struct CheckoutCtx {\n"
            "    #[cfg(test)]\n"
            "    listing_reads: usize,\n"
            "    #[cfg(all(test, unix))]\n"
            "    other_alias_checks: usize,\n"
            "    #[cfg(test)]\n"
            "    force_link_fallback: bool,\n"
            "}\n"
            "#[cfg(test)]\n"
            "fn helper_only() -> usize { 1 }\n"
            "#[cfg(not(test))]\n"
            "mod prod_only {\n"
            "    pub fn run() {}\n"
            "}\n"
            "#[cfg(test)]\n"
            "mod tests;\n"
        )
        self.assertEqual(self.mod.count_inline_test_lines(src), 0)

    def test_count_inline_test_lines_counts_inline_test_modules(self) -> None:
        src = (
            "pub fn prod() -> i32 { 42 }\n"
            "\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n"
            "    #[test]\n"
            "    fn works() {\n"
            "        assert_eq!(prod(), 42);\n"
            "    }\n"
            "}\n"
            "\n"
            "#[allow(dead_code)]\n"
            "#[cfg(all(unix, test))]\n"
            "pub(crate) mod unix_tests {\n"
            "    #[test]\n"
            "    fn unix_only() {}\n"
            "}\n"
        )
        # First block: lines 3..10 = 8 lines; second block: lines 13..17 = 5 lines.
        self.assertEqual(self.mod.count_inline_test_lines(src), 13)

    def test_rejects_new_inline_cfg_test_module_and_enforces_baseline(self) -> None:
        inline_mod = (
            "pub fn prod() -> i32 { 1 }\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn ok() {}\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allow_rel = "crates/demo/src/legacy.rs"
            new_crate_rel = "crates/demo/src/fresh.rs"
            new_sidecar_rel = "sidecars/tui/src/panel.rs"
            ext_rel = "crates/demo/src/clean.rs"
            test_file_rel = "crates/demo/src/clean/tests.rs"

            baseline = self._write_baseline(
                root,
                {},
                {},
                inline_test_allowlist={allow_rel: 5},
            )
            (root / allow_rel).parent.mkdir(parents=True, exist_ok=True)
            (root / allow_rel).write_text(inline_mod, encoding="utf-8")
            (root / new_crate_rel).write_text(inline_mod, encoding="utf-8")
            (root / new_sidecar_rel).parent.mkdir(parents=True, exist_ok=True)
            (root / new_sidecar_rel).write_text(inline_mod, encoding="utf-8")
            (root / ext_rel).write_text("pub fn ok() {}\n#[cfg(test)]\nmod tests;\n", encoding="utf-8")
            (root / test_file_rel).parent.mkdir(parents=True, exist_ok=True)
            (root / test_file_rel).write_text(inline_mod, encoding="utf-8")

            res = self.mod.check_ratchet(root, baseline)
            self.assertEqual(res.inline_test_allowlisted, 1)
            self.assertEqual(len(res.violations), 2)
            joined = "\n".join(res.violations)
            self.assertIn(new_crate_rel, joined)
            self.assertIn(new_sidecar_rel, joined)
            self.assertIn("sibling tests.rs", joined)
            self.assertIn("#[cfg(test)] mod tests;", joined)
            self.assertNotIn(allow_rel, joined)
            self.assertNotIn(ext_rel, joined)
            self.assertNotIn(test_file_rel, joined)

            # Growing an allowlisted inline test module by 1 line fails.
            (root / allow_rel).write_text(inline_mod.replace("fn ok() {}", "fn ok() {\n    }"), encoding="utf-8")
            res_grew = self.mod.check_ratchet(root, baseline, paths=[allow_rel])
            self.assertEqual(len(res_grew.violations), 1)
            self.assertIn("exceeds recorded inline_test_allowlist baseline of 5 lines (+1 lines)", res_grew.violations[0])

    def test_inline_test_slack_and_tighten_and_write_baseline(self) -> None:
        mod_5 = "pub fn a() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() {}\n}\n"
        mod_7 = "pub fn a() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() {\n        let _ = 1;\n    }\n}\n"
        clean = "pub fn a() {}\n#[cfg(test)]\nmod tests;\n"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shrank = "crates/demo/src/shrank.rs"
            stale = "crates/demo/src/stale.rs"
            grew = "crates/demo/src/grew.rs"
            missing = "crates/demo/src/missing.rs"
            new_inline = "crates/demo/src/new_inline.rs"

            baseline = self._write_baseline(
                root,
                {},
                {},
                inline_test_allowlist={
                    shrank: 10,
                    stale: 8,
                    grew: 5,
                    missing: 12,
                },
            )
            (root / shrank).parent.mkdir(parents=True, exist_ok=True)
            (root / shrank).write_text(mod_5, encoding="utf-8")
            (root / stale).write_text(clean, encoding="utf-8")
            (root / grew).write_text(mod_7, encoding="utf-8")
            (root / new_inline).write_text(mod_5, encoding="utf-8")

            # Check slack catches loose, stale (0-line), and missing entries.
            res = self.mod.check_ratchet(root, baseline, check_slack=True)
            slack_joined = "\n".join(res.slack_violations)
            self.assertEqual(len(res.slack_violations), 3)
            self.assertIn(shrank, slack_joined)
            self.assertIn(stale, slack_joined)
            self.assertIn(missing, slack_joined)

            # Respects slack_tolerance for loose inline caps (still flags stale/missing).
            res_tol = self.mod.check_ratchet(root, baseline, check_slack=True, slack_tolerance=5)
            self.assertEqual(len(res_tol.slack_violations), 2)
            tol_joined = "\n".join(res_tol.slack_violations)
            self.assertNotIn(shrank, tol_joined)
            self.assertIn(stale, tol_joined)
            self.assertIn(missing, tol_joined)

            # Tighten lowers shrank, prunes stale/missing, keeps grew at 5, never adds new_inline.
            self.assertEqual(self.mod.tighten_baseline(root, baseline), 0)
            updated = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertEqual(updated["inline_test_allowlist"], {shrank: 5, grew: 5})
            self.assertNotIn(stale, updated["inline_test_allowlist"])
            self.assertNotIn(missing, updated["inline_test_allowlist"])
            self.assertNotIn(new_inline, updated["inline_test_allowlist"])

            # Write-baseline records current non-zero inline test modules cleanly.
            self.assertEqual(self.mod.write_baseline(root, baseline, 800), 0)
            rewritten = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertEqual(
                rewritten["inline_test_allowlist"],
                {grew: 7, new_inline: 5, shrank: 5},
            )
            res_after = self.mod.check_ratchet(root, baseline, check_slack=True)
            self.assertEqual(res_after.all_violations, [])

    def test_inline_test_prefilter_skips_lexer_for_non_inline_modules(self) -> None:
        fn_only = (
            "pub fn helper() -> usize { 1 }\n"
            "#[cfg(test)]\n"
            "pub fn test_only_helper() -> usize { 2 }\n"
            "const NOTE: &str = \"mod\";\n"
        )
        external_mod = (
            "pub fn prod() -> usize { 1 }\n"
            "#[cfg(test)]\n"
            "mod tests;\n"
        )
        inline_mod = (
            "pub fn prod() -> usize { 1 }\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn ok() {}\n"
            "}\n"
        )
        pub_crate_inline_mod = (
            "pub fn prod() -> usize { 1 }\n"
            "#[cfg(all(unix, test))]\n"
            "pub(crate) mod unix_tests {\n"
            "    #[test]\n"
            "    fn ok() {}\n"
            "}\n"
        )

        with mock.patch.object(
            self.mod,
            "_find_inline_test_module_spans",
            wraps=self.mod._find_inline_test_module_spans,
        ) as scanner_spy:
            self.assertEqual(self.mod.count_inline_test_lines(fn_only), 0)
            self.assertEqual(self.mod.count_inline_test_lines(external_mod), 0)
            self.assertEqual(scanner_spy.call_count, 0)

            self.assertEqual(self.mod.count_inline_test_lines(inline_mod), 5)
            self.assertEqual(self.mod.count_inline_test_lines(pub_crate_inline_mod), 5)
            self.assertEqual(scanner_spy.call_count, 2)

    def test_inline_test_scanner_matches_full_lexer_parity(self) -> None:
        def legacy_count(source: str) -> int:
            tokens = _rust_lexer.tokenize_rust(
                source,
                skip_inner_attrs=True,
                emit_attrs=True,
                emit_strings=False,
                coalesce_double_colon=True,
            )
            return sum(
                end - start + 1
                for start, end in _rust_lexer._find_inline_test_module_spans_from_tokens(
                    tokens, self.mod.TEST_CFG_RE
                )
            )

        samples = {
            "nested_block_comments": (
                "/* outer /* inner */ #[cfg(test)] mod fake { fn a() {} } */\n"
                "#[cfg(test)]\n"
                "mod real {\n"
                "    /* /* nested inside */ */\n"
                "    fn ok() {}\n"
                "}\n"
            ),
            "multiline_raw_strings": (
                'const FAKE: &str = r#"\n#[cfg(test)]\nmod fake {\n    fn a() {}\n}\n"#;\n'
                "#[cfg(test)]\n"
                "mod real {\n"
                '    const S: &str = r##"}"##;\n'
                "    const C: char = '}';\n"
                "}\n"
            ),
            "pub_crate_and_pub_in": (
                "#[cfg(all(unix, test))]\n"
                "pub(crate) mod unix_tests {\n"
                "    fn a() {}\n"
                "}\n"
                "#[cfg(test)]\n"
                "pub(in crate::foo) mod scoped_tests {\n"
                "    fn b() {}\n"
                "}\n"
            ),
            "stacked_and_bracketed_attrs": (
                "#[allow(dead_code)]\n"
                "#[cfg(test)]\n"
                '#[cfg_attr(all(), doc = "a[b]")]\n'
                "#[allow(clippy::all)]\n"
                "mod stacked {\n"
                "    fn a() {}\n"
                "}\n"
            ),
            "unclosed_brace_and_attr": (
                "#[cfg(test)]\n"
                "mod unclosed {\n"
                "    fn a() {\n"
            ),
            "unclosed_attr": (
                "#[cfg(test)\n"
                "mod not_closed {\n"
                "    fn a() {}\n"
                "}\n"
            ),
        }
        for name, src in samples.items():
            with self.subTest(sample=name):
                self.assertEqual(
                    self.mod.count_inline_test_lines(src),
                    legacy_count(src),
                )

        # Normal inline-test sources (including raw strings and pub(crate)) must not fall back.
        for fast_name in ("multiline_raw_strings", "pub_crate_and_pub_in"):
            with self.subTest(fast_path=fast_name):
                with mock.patch.object(
                    _rust_lexer,
                    "_tokenize_rust_fallback",
                    side_effect=AssertionError("lightweight scanner should not fall back"),
                ):
                    self.assertEqual(
                        self.mod.count_inline_test_lines(samples[fast_name]),
                        legacy_count(samples[fast_name]),
                    )

        # Verify parity on a sample of real repo .rs files (including allowlisted inline-test files).
        _, _, _, inline_allowlist = self.mod.load_baseline(self.mod.DEFAULT_BASELINE)
        real_paths = [
            REPO_ROOT / rel
            for rel in sorted(inline_allowlist)[:10]
            if (REPO_ROOT / rel).is_file()
        ]
        if len(real_paths) < 5:
            for rel, full, category in self.mod.iter_source_files(REPO_ROOT):
                if category == "production" and rel.endswith(".rs") and full not in real_paths:
                    real_paths.append(full)
                    if len(real_paths) >= 10:
                        break
        self.assertTrue(real_paths, "expected real repo .rs files for parity check")
        for full in real_paths:
            src = full.read_bytes().decode("utf-8", errors="surrogateescape")
            with self.subTest(path=full.relative_to(REPO_ROOT).as_posix()):
                self.assertEqual(
                    self.mod.count_inline_test_lines(src),
                    legacy_count(src),
                )

    def test_iter_source_files_matches_pathlib_relative_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tracked_files = [
                "crates/alpha/src/lib.rs",
                "crates/alpha/src/nested/mod.rs",
                "crates/alpha/src/nested/tests.rs",
                "crates/alpha/tests/integration.rs",
                "crates/alpha/build.rs",
                "crates/alpha/examples/demo.rs",
                "crates/alpha/benches/perf.rs",
                "sidecars/tui/src/ui.rs",
                "scripts/tool.py",
                "scripts/automation/test_tool.py",
                "docs/prototypes/app.js",
                "editors/vscode/test/extensionRuntime.test.mjs",
                ".opencode/plugin/entire.ts",
            ]
            ignored_files = [
                "crates/alpha/target/src/ignored.rs",
                "scripts/__pycache__/ignored.py",
                "editors/vscode/node_modules/pkg/index.js",
                "crates/alpha/.git/src/ignored.rs",
                "crates/alpha/other.rs",
                "README.md",
            ]
            for rel in (*tracked_files, *ignored_files):
                self._write_lines(root / rel, 3)

            actual = self.mod.iter_source_files(root)
            resolved_root = root.resolve()
            expected: list[tuple[str, Path, str]] = []
            for rel in sorted(tracked_files):
                full = resolved_root / rel
                category = self.mod.classify_source(rel)
                assert category is not None
                expected.append((rel, full, category))

            self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
