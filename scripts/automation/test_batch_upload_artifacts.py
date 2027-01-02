"""Contract and unit tests for actions/batch-upload-artifacts and check.yml wiring."""

from __future__ import annotations

import json
import re
import subprocess
import textwrap
import unittest

from ci_scope_test_support import CHECK_WORKFLOW, ROOT

ACTION_DIR = ROOT / "actions" / "batch-upload-artifacts"


def _extract_job_body(workflow_text: str, job_name: str) -> str:
    suite_texts = [workflow_text]
    for name in ("windows-checks.yml", "macos-checks.yml", "linux-action-tests.yml", "linux-satellites.yml"):
        p = CHECK_WORKFLOW.parent / name
        if p.is_file():
            suite_texts.append(p.read_text(encoding="utf-8"))
    for text in suite_texts:
        match = re.search(
            rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            text,
            flags=re.MULTILINE | re.DOTALL,
        )
        if match is not None:
            return match.group(1)
    raise AssertionError(f"missing job '{job_name}' in check workflow suite")


def _extract_batch_manifest(job_body: str) -> str:
    match = re.search(
        r"^          manifest: \|\n((?:            [^\n]*\n)+)",
        job_body,
        flags=re.MULTILINE,
    )
    if match is None:
        raise AssertionError("missing 'manifest: |' block in batch-upload-artifacts step")
    return textwrap.dedent(match.group(1))


def _substitute_manifest_expressions(raw_manifest: str, runner_temp: str) -> list[dict]:
    def _replace(match: re.Match[str]) -> str:
        expr = match.group(1).strip()
        fmt_match = re.fullmatch(
            r"toJSON\(format\('\{0\}([^']+)',\s*runner\.temp\)\)",
            expr,
        )
        if fmt_match:
            return json.dumps(f"{runner_temp}{fmt_match.group(1)}")
        return "true"

    rendered = re.sub(r"\$\{\{\s*(.*?)\s*\}\}", _replace, raw_manifest)
    parsed = json.loads(rendered)
    assert isinstance(parsed, list)
    return parsed


class BatchUploadArtifactsTests(unittest.TestCase):
    def test_node_unit_tests_pass(self) -> None:
        proc = subprocess.run(
            ["node", "--test", str(ACTION_DIR / "test" / "uploader.test.mjs")],
            cwd=str(ACTION_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"node unit tests failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )

    def test_action_lockfile_pins_artifact_sdk_and_bundle_exists(self) -> None:
        pkg = json.loads((ACTION_DIR / "package.json").read_text(encoding="utf-8"))
        lock = json.loads((ACTION_DIR / "package-lock.json").read_text(encoding="utf-8"))
        expected_version = pkg["dependencies"]["@actions/artifact"]
        self.assertRegex(expected_version, r"^\d+\.\d+\.\d+$")
        lock_entry = (lock.get("packages") or {}).get("node_modules/@actions/artifact")
        self.assertIsInstance(lock_entry, dict)
        assert isinstance(lock_entry, dict)
        self.assertEqual(lock_entry.get("version"), expected_version)
        self.assertTrue(str(lock_entry.get("integrity", "")).startswith("sha512-"))
        bundle_path = ACTION_DIR / "dist" / "index.cjs"
        self.assertTrue(bundle_path.is_file())
        bundle_text = bundle_path.read_text(encoding="utf-8")
        self.assertNotIn("gmail.com", bundle_text)
        self.assertNotIn("devstoreaccount1", bundle_text)
        self.assertIsNone(re.search(r"AccountKey=[A-Za-z0-9+/=]{16,}", bundle_text))

        action_yml = (ACTION_DIR / "action.yml").read_text(encoding="utf-8")
        self.assertIn("using: node24", action_yml)
        self.assertIn("main: dist/index.cjs", action_yml)

    def test_check_yml_uses_single_batch_upload_per_build_job_and_valid_manifests(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        expected_jobs = {
            "linux_build": (
                "/tmp/runner-temp",
                [
                    "linux-nextest-helpers",
                    "linux-nextest-archive-shard-1",
                    "linux-nextest-archive-shard-2",
                    "linux-nextest-archive-shard-3",
                    "linux-nextest-archive-shard-4",
                    "linux-e5-nextest-archive",
                    "linux-e5-test-adapter",
                    "linux-ord-binary",
                ],
            ),
            "windows_build": (
                r"D:\a\_temp",
                [
                    "windows-nextest-helpers",
                    "windows-nextest-archive-shard-1",
                    "windows-nextest-archive-shard-2",
                    "windows-nextest-archive-shard-3",
                    "windows-nextest-archive-shard-4",
                    "windows-nextest-archive-shard-5",
                    "windows-nextest-archive-shard-6",
                    "windows-nextest-archive-shard-7",
                    "windows-nextest-archive-shard-8",
                    "windows-e5-nextest-archive",
                    "windows-e5-test-adapter",
                    "windows-ord-binary",
                ],
            ),
            "macos_build": (
                "/Users/runner/work/_temp",
                [
                    "macos-nextest-helpers",
                    "macos-nextest-archive-shard-1",
                    "macos-nextest-archive-shard-2",
                    "macos-nextest-archive-shard-3",
                    "macos-nextest-archive-shard-4",
                    "macos-ord-binary",
                ],
            ),
        }

        for job_name, (sample_temp, expected_names) in expected_jobs.items():
            with self.subTest(job=job_name):
                body = _extract_job_body(workflow_text, job_name)
                self.assertEqual(body.count("uses: ./actions/batch-upload-artifacts"), 1)
                self.assertEqual(body.count("actions/upload-artifact@"), 0)

                raw_manifest = _extract_batch_manifest(body)
                manifest_entries = _substitute_manifest_expressions(raw_manifest, sample_temp)
                self.assertEqual([entry["name"] for entry in manifest_entries], expected_names)
                for entry in manifest_entries:
                    self.assertEqual(entry.get("retentionDays"), 1, entry["name"])
                    if any(p.endswith(".tar.zst") for p in entry["paths"]):
                        self.assertEqual(entry.get("compressionLevel"), 0, entry["name"])

    def test_macos_build_uploads_ord_and_saves_ord_cache_before_target_cache_prune_and_save(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        macos_build = _extract_job_body(workflow_text, "macos_build")

        batch_idx = macos_build.index("- name: Upload macOS build artifacts")
        ord_key_idx = macos_build.index("- name: Compute ord binary cache key")
        ord_save_idx = macos_build.index("- name: Save ord binary cache")
        prune_idx = macos_build.index("- name: Prune stale target artifacts")
        target_save_idx = macos_build.index("- name: Save target cache")

        self.assertLess(batch_idx, ord_key_idx)
        self.assertLess(ord_key_idx, ord_save_idx)
        self.assertLess(ord_save_idx, prune_idx)
        self.assertLess(prune_idx, target_save_idx)


if __name__ == "__main__":
    unittest.main()
