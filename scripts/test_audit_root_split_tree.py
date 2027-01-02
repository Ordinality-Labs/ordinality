#!/usr/bin/env python3
"""Split-tree (`{tool}` vs `{tree}`) regression tests for fast Ordinality audits."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL_ROOT = Path(__file__).resolve().parent.parent

AUDIT_SCRIPTS: tuple[tuple[str, str], ...] = (
    ("check_action_pins", "scripts/check-action-pins.py"),
    ("check_no_path_attrs", "scripts/check-no-path-attrs.py"),
    ("check_python_imports", "scripts/check-python-imports.py"),
    ("check_cli_docs_coverage", "scripts/check-cli-docs-coverage.py"),
    ("prototype_audit", "docs/prototypes/prototype_audit.py"),
    ("site_audit", "site/site_audit.py"),
)


class AuditRootSplitTreeTests(unittest.TestCase):
    _tmpdir: tempfile.TemporaryDirectory[str]
    candidate: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="ord-split-tree-")
        cls.candidate = Path(cls._tmpdir.name) / "tree"
        proc = subprocess.run(
            ["git", "clone", "--local", "--quiet", str(TOOL_ROOT), str(cls.candidate)],
            cwd=TOOL_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            cls._tmpdir.cleanup()
            raise RuntimeError(
                f"git clone --local failed (exit {proc.returncode}): {proc.stdout}\n{proc.stderr}"
            )
        cls._normalize_shallow_documented_action_pins()

    @classmethod
    def _normalize_shallow_documented_action_pins(cls) -> None:
        """Rewrite missing historical action-pin SHAs to HEAD when cloned from a shallow checkout.

        CI jobs such as `check (linux static)` check out with `fetch-depth: 1` or `2`, so
        the cloned candidate fixture lacks historical commits referenced by documented action
        pins (`examples/ci/*.yml`, `actions/*/README.md`, `docs/onramp/README.md`). Rewriting
        only missing historical SHAs in the temporary fixture to `HEAD` keeps
        `check_action_pins.py` validating real action manifests and inputs in git without
        weakening the production guardrail.
        """
        head_proc = subprocess.run(
            ["git", "-C", str(cls.candidate), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        if head_proc.returncode != 0:
            return
        head_sha = head_proc.stdout.strip()
        if not head_sha:
            return

        doc_files: list[Path] = []
        examples_ci = cls.candidate / "examples" / "ci"
        if examples_ci.is_dir():
            doc_files.extend(
                p for p in sorted(examples_ci.iterdir()) if p.is_file() and p.suffix in (".yml", ".yaml")
            )
        actions_dir = cls.candidate / "actions"
        if actions_dir.is_dir():
            for child in sorted(actions_dir.iterdir()):
                readme = child / "README.md"
                if child.is_dir() and readme.is_file():
                    doc_files.append(readme)
        onramp_readme = cls.candidate / "docs" / "onramp" / "README.md"
        if onramp_readme.is_file():
            doc_files.append(onramp_readme)

        pin_re = re.compile(
            r"(Ordinality-Labs/ordinality/actions/[A-Za-z0-9_.-]+@)([0-9a-f]{40})"
        )
        missing_cache: dict[str, bool] = {}

        def _is_missing_commit(sha: str) -> bool:
            if sha not in missing_cache:
                cat = subprocess.run(
                    ["git", "-C", str(cls.candidate), "cat-file", "-t", sha],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                missing_cache[sha] = cat.returncode != 0 or cat.stdout.strip() != "commit"
            return missing_cache[sha]

        for path in doc_files:
            text = path.read_text(encoding="utf-8")
            updated = pin_re.sub(
                lambda m: f"{m.group(1)}{head_sha}" if _is_missing_commit(m.group(2)) else m.group(0),
                text,
            )
            if updated != text:
                path.write_text(updated, encoding="utf-8")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

    def _run_tool_audit(
        self,
        rel_script: str,
        *extra_args: str,
        with_pythonpath: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["SOURCE_DATE_EPOCH"] = "1700000000"
        env["ORD_ALLOW_SHALLOW_LASTMOD"] = "1"
        if with_pythonpath:
            env["PYTHONPATH"] = str(TOOL_ROOT)
        else:
            env.pop("PYTHONPATH", None)
        return subprocess.run(
            [sys.executable, str(TOOL_ROOT / rel_script), *extra_args],
            cwd=TOOL_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def _with_temp_edit(self, rel_path: str, mutator):
        target = self.candidate / rel_path
        original = target.read_bytes()
        try:
            mutator(target, original.decode("utf-8"))
        except Exception:
            target.write_bytes(original)
            raise
        return target, original

    def test_clean_candidate_tree_passes_all_six_audits_with_root_and_repo_root(self) -> None:
        for name, rel_script in AUDIT_SCRIPTS:
            for flag in ("--root", "--repo-root"):
                with self.subTest(audit=name, flag=flag):
                    extra = [flag, str(self.candidate)]
                    if name == "site_audit" and flag == "--repo-root":
                        extra.append("--skip-build")
                    proc = self._run_tool_audit(
                        rel_script,
                        *extra,
                        with_pythonpath=(name == "site_audit"),
                    )
                    self.assertEqual(
                        proc.returncode,
                        0,
                        f"{rel_script} {flag} failed on clean tree:\nstdout={proc.stdout}\nstderr={proc.stderr}",
                    )

    def test_python_imports_receipt_records_candidate_repo_root(self) -> None:
        with tempfile.TemporaryDirectory() as receipt_dir:
            receipt_path = Path(receipt_dir) / "imports.json"
            proc = self._run_tool_audit(
                "scripts/check-python-imports.py",
                "--root",
                str(self.candidate),
                "--receipt-path",
                str(receipt_path),
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertEqual(Path(payload["workspace_root"]).resolve(), self.candidate.resolve())

    def test_check_action_pins_detects_violation_in_candidate_tree(self) -> None:
        target, original = self._with_temp_edit(
            ".github/workflows/privacy-guard.yml",
            lambda p, text: p.write_text(text + "\n      - uses: actions/checkout@v4\n", encoding="utf-8"),
        )
        try:
            for flag in ("--root", "--repo-root"):
                proc = self._run_tool_audit("scripts/check-action-pins.py", flag, str(self.candidate))
                self.assertEqual(proc.returncode, 1, f"{flag}: {proc.stdout}\n{proc.stderr}")
                self.assertIn("actions/checkout@v4", proc.stderr)
        finally:
            target.write_bytes(original)

    def test_check_no_path_attrs_detects_violation_in_candidate_tree(self) -> None:
        tracked = subprocess.run(
            ["git", "ls-files", "--", "crates"],
            cwd=self.candidate,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        rs_rel = next(p for p in tracked if p.endswith(".rs"))
        target, original = self._with_temp_edit(
            rs_rel,
            lambda p, text: p.write_text(text + '\n#[path = "evil.rs"]\nmod evil;\n', encoding="utf-8"),
        )
        try:
            for flag in ("--root", "--repo-root"):
                proc = self._run_tool_audit("scripts/check-no-path-attrs.py", flag, str(self.candidate))
                self.assertEqual(proc.returncode, 1, f"{flag}: {proc.stdout}\n{proc.stderr}")
                self.assertIn(rs_rel, proc.stderr)
        finally:
            target.write_bytes(original)

    def test_check_python_imports_detects_violation_in_candidate_tree(self) -> None:
        target, original = self._with_temp_edit(
            "scripts/check-python-imports.py",
            lambda p, text: p.write_text(text + '\nimport sys\nsys.path.insert(0, "/tmp")\n', encoding="utf-8"),
        )
        try:
            for flag in ("--root", "--repo-root"):
                proc = self._run_tool_audit("scripts/check-python-imports.py", flag, str(self.candidate))
                self.assertEqual(proc.returncode, 1, f"{flag}: {proc.stdout}\n{proc.stderr}")
                self.assertIn("scripts/check-python-imports.py", proc.stderr)
        finally:
            target.write_bytes(original)

    def test_check_cli_docs_coverage_detects_violation_in_candidate_tree(self) -> None:
        target, original = self._with_temp_edit(
            "docs/reference/cli-commands.md",
            lambda p, text: p.write_text(
                text + "\n| `ord definitely-fake-command` | Bogus command |\n",
                encoding="utf-8",
            ),
        )
        try:
            for flag in ("--root", "--repo-root"):
                proc = self._run_tool_audit("scripts/check-cli-docs-coverage.py", flag, str(self.candidate))
                self.assertEqual(proc.returncode, 1, f"{flag}: {proc.stdout}\n{proc.stderr}")
                self.assertIn("definitely-fake-command", proc.stderr)
        finally:
            target.write_bytes(original)

    def test_prototype_audit_detects_violation_in_candidate_tree_and_fast_paths(self) -> None:
        target, original = self._with_temp_edit(
            "docs/prototypes/index.html",
            lambda p, text: p.write_text(text + '\n<div class="backdrop-blur-md"></div>\n', encoding="utf-8"),
        )
        try:
            for flag in ("--root", "--repo-root"):
                proc = self._run_tool_audit("docs/prototypes/prototype_audit.py", flag, str(self.candidate))
                self.assertEqual(proc.returncode, 1, f"{flag}: {proc.stdout}\n{proc.stderr}")
                self.assertIn("backdrop-blur", proc.stdout + proc.stderr)
        finally:
            target.write_bytes(original)

        # Fast path: --readme-anchors-only
        target, original = self._with_temp_edit(
            "docs/prototypes/index.html",
            lambda p, text: p.write_text(
                text + '\n<a href="https://github.com/Ordinality-Labs/ordinality/blob/main/README.md#missing-anchor-split-tree">x</a>\n',
                encoding="utf-8",
            ),
        )
        try:
            proc = self._run_tool_audit(
                "docs/prototypes/prototype_audit.py",
                "--readme-anchors-only",
                "--root",
                str(self.candidate),
            )
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("missing-anchor-split-tree", proc.stdout + proc.stderr)
        finally:
            target.write_bytes(original)

        # Fast path: --site-only
        target, original = self._with_temp_edit(
            "site/site.css",
            lambda p, text: p.write_text(text + "\n.bad { background: linear-gradient(red, blue); }\n", encoding="utf-8"),
        )
        try:
            proc = self._run_tool_audit(
                "docs/prototypes/prototype_audit.py",
                "--site-only",
                "--root",
                str(self.candidate),
            )
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("site_css_gradient", proc.stdout + proc.stderr)
        finally:
            target.write_bytes(original)

        # Fast path: --cli-only
        target, original = self._with_temp_edit(
            "docs/prototypes/README.md",
            lambda p, text: p.write_text(text + "\n`ord definitely-not-a-real-cmd`\n", encoding="utf-8"),
        )
        try:
            proc = self._run_tool_audit(
                "docs/prototypes/prototype_audit.py",
                "--cli-only",
                "--root",
                str(self.candidate),
            )
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("definitely-not-a-real-cmd", proc.stdout + proc.stderr)
        finally:
            target.write_bytes(original)

    def test_site_audit_detects_violation_in_candidate_tree(self) -> None:
        target, original = self._with_temp_edit(
            "site/status.html",
            lambda p, text: p.write_text(text + "\n<p>1.0 format approved</p>\n", encoding="utf-8"),
        )
        try:
            for flag in ("--root", "--repo-root"):
                proc = self._run_tool_audit(
                    "site/site_audit.py",
                    "--skip-build",
                    flag,
                    str(self.candidate),
                    with_pythonpath=True,
                )
                self.assertEqual(proc.returncode, 1, f"{flag}: {proc.stdout}\n{proc.stderr}")
                self.assertIn("false 1.0 format approval claim", proc.stdout + proc.stderr)
        finally:
            target.write_bytes(original)

    def test_nonexistent_root_rejected_by_all_six_audits(self) -> None:
        missing = self.candidate / "does-not-exist-split-tree"
        for name, rel_script in AUDIT_SCRIPTS:
            for flag in ("--root", "--repo-root"):
                with self.subTest(audit=name, flag=flag):
                    proc = self._run_tool_audit(rel_script, flag, str(missing))
                    self.assertNotEqual(proc.returncode, 0, f"{rel_script} {flag} unexpectedly exited 0")
                    self.assertTrue(proc.stderr.strip(), f"{rel_script} {flag} printed no error to stderr")

    def test_untrusted_candidate_python_helpers_are_never_executed(self) -> None:
        poison = 'raise RuntimeError("UNTRUSTED TREE CODE EXECUTED")\n'
        contract_path = self.candidate / "scripts" / "cli_contract_audit.py"
        original_contract = contract_path.read_bytes()
        audit_root_path = self.candidate / "scripts" / "audit_root.py"
        had_audit_root = audit_root_path.exists()
        original_audit_root = audit_root_path.read_bytes() if had_audit_root else None
        try:
            contract_path.write_text(poison, encoding="utf-8")
            audit_root_path.write_text(poison, encoding="utf-8")
            for rel_script, extra in (
                ("scripts/check-action-pins.py", ("--root", str(self.candidate))),
                ("docs/prototypes/prototype_audit.py", ("--site-only", "--root", str(self.candidate))),
                ("site/site_audit.py", ("--root", str(self.candidate))),
            ):
                proc = self._run_tool_audit(rel_script, *extra)
                self.assertNotIn("UNTRUSTED TREE CODE EXECUTED", proc.stdout + proc.stderr)
                self.assertEqual(proc.returncode, 0, f"{rel_script} failed:\n{proc.stdout}\n{proc.stderr}")
        finally:
            contract_path.write_bytes(original_contract)
            if had_audit_root and original_audit_root is not None:
                audit_root_path.write_bytes(original_audit_root)
            elif audit_root_path.exists():
                audit_root_path.unlink()


if __name__ == "__main__":
    unittest.main()
