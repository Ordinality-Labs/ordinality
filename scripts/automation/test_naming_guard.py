import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from scripts.automation.githooks_test_support import GitHooksTestBase
    from scripts.automation.harness_helpers import git, write_text
    from scripts.automation.naming_guard_pre_push_test import PrePushNamingGuardHookMixin
    from scripts.automation.naming_guard_regex_test import (
        LEGACY_CAMEL_CHANGE,
        LEGACY_PASCAL_CHANGE,
        NamingGuardRegexMixin,
    )
except ModuleNotFoundError:
    from githooks_test_support import GitHooksTestBase
    from harness_helpers import git, write_text
    from naming_guard_pre_push_test import PrePushNamingGuardHookMixin
    from naming_guard_regex_test import (
        LEGACY_CAMEL_CHANGE,
        LEGACY_PASCAL_CHANGE,
        NamingGuardRegexMixin,
    )

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "naming-guard.py"
BASELINE = ROOT / "scripts" / "naming-guard-baseline.json"
NOREPLY_EMAIL = "12345+naming-guard-test@users.noreply.github.com"

# Construct synthetic legacy tokens via concatenation so this test file itself
# never contains literal forbidden naming tokens.
LEGACY_WORD = "s" + "or"
LEGACY_UPPER = "S" + "OR"
LEGACY_CAMEL = "S" + "or"
LEGACY_DOT = "." + LEGACY_WORD
LEGACY_DOT_INIT = LEGACY_DOT + "-init-1234"
LEGACY_DOT_TMP = LEGACY_DOT + "-tmp-abcd"
LEGACY_REFS = "refs/" + LEGACY_WORD + "/"
LEGACY_CHANGE = LEGACY_WORD + "-change"
LEGACY_UNDERSCORE_CHANGE = LEGACY_WORD + "_change"
LEGACY_ALIAS = LEGACY_UPPER + "~"
LEGACY_BRAND_A = "successor-" + "ordinal"
LEGACY_BRAND_SPACED = "Successor " + "Ordinal"
LEGACY_BRAND_B = "ordinality" + "labs"


from scripts import naming_guard as NG


def load_module():
    return NG


class NamingGuardUnitTest(NamingGuardRegexMixin, unittest.TestCase):
    def test_path_checks_detect_brand_wire_and_legacy_segments(self) -> None:
        bad_cases = (
            (f"docs/{LEGACY_BRAND_A}-spec.md", "ordinality / Ordinality"),
            (f"docs/{LEGACY_BRAND_SPACED}.md", "ordinality / Ordinality"),
            (f"docs/{LEGACY_BRAND_B}/readme.md", "Ordinality-Labs/ordinality"),
            (f"{LEGACY_REFS}heads/main", "refs/ord/"),
            (f"fixtures/{LEGACY_DOT}/config.toml", ".ord"),
            (f"fixtures/{LEGACY_DOT_INIT}/config.toml", ".ord"),
            (f"docs/{LEGACY_CHANGE}.md", "ord-change"),
            (f"docs/foo_{LEGACY_UNDERSCORE_CHANGE}.md", "ord-change"),
            (f"docs/foo-{LEGACY_ALIAS}1.md", "ORD~"),
            (f"crates/pqvcs-cli/src/{LEGACY_WORD}_helper.rs", "ord"),
            (f"crates/pqvcs-cli/src/Root{LEGACY_CAMEL}.rs", "Ord"),
        )
        for bad_path, expected_hint in bad_cases:
            with self.subTest(bad_path=bad_path):
                errors = NG.check_path(bad_path)
                self.assertTrue(errors, f"expected path error for {bad_path}")
                self.assertIn(expected_hint, "\n".join(errors))

        good_paths = (
            "crates/pqvcs-kernel/src/lib.rs",
            "crates/pqvcs-cli/src/commands/status.rs",
            "crates/pqvcs-build-firewall/src/main.rs",
            "docs/advisory/cursor-sort.md",
            "scripts/naming-guard.py",
        )
        for good_path in good_paths:
            with self.subTest(good_path=good_path):
                self.assertEqual(NG.check_path(good_path), [])

    def test_content_checks_detect_all_forbidden_tokens_with_line_numbers(self) -> None:
        text = "\n".join(
            [
                "clean line with ord and Ordinality",
                f"brand one: {LEGACY_BRAND_A}",
                f"brand two: {LEGACY_BRAND_B.upper()}",
                f"brand three: {LEGACY_BRAND_SPACED}",
                f"wire ref: {LEGACY_REFS}heads/main",
                f"wire dir: {LEGACY_DOT}/objects",
                f"wire init: {LEGACY_DOT_INIT} and {LEGACY_DOT_TMP}",
                f"wire trailer: {LEGACY_CHANGE} and foo_{LEGACY_UNDERSCORE_CHANGE}",
                f"wire alias: foo-{LEGACY_ALIAS}1",
                f"identifier: run_{LEGACY_WORD}_cmd()",
                f"standalone camel: {LEGACY_CAMEL}::run()",
                f"compound camel: Root{LEGACY_CAMEL}, {LEGACY_CAMEL}Status, {LEGACY_CAMEL}Dir",
            ]
        )
        scan = NG.scan_content("docs/new.md", text.encode("utf-8"))
        self.assertEqual(len(scan.brand_hits), 3)
        self.assertEqual([hit.line for hit in scan.brand_hits], [2, 3, 4])
        self.assertEqual(len(scan.wire_hits), 7)
        self.assertEqual([hit.line for hit in scan.wire_hits], [5, 6, 7, 7, 8, 8, 9])
        self.assertEqual(
            [hit.replacement for hit in scan.wire_hits],
            ["refs/ord/", ".ord", ".ord", ".ord", "ord-change", "ord-change", "ORD~"],
        )
        # Standalone mixed-case token on line 11 must be counted once (no duplicate CamelCase hit),
        # while compound CamelCase symbols on line 12 each produce one hit.
        self.assertEqual(len(scan.legacy_hits), 5)
        self.assertEqual([hit.line for hit in scan.legacy_hits], [10, 11, 12, 12, 12])
        self.assertEqual(
            [hit.replacement for hit in scan.legacy_hits],
            ["ord", "ord", "Ord", "Ord", "Ord"],
        )

    def test_safe_identifiers_pqvcs_crates_and_english_words_pass(self) -> None:
        safe_text = "\n".join(
            [
                "crates: pqvcs-kernel pqvcs-cli pqvcs-sign pqvcs-keystore pqvcs-build-firewall",
                "post-migration: ord Ordinality .ord refs/ord/ ord-change ORD~1",
                "english words: sort SortOrder SortKey Source cursor Cursor advisory processor sponsor sensor",
                "camel english: cursorChange sensorChange cursorDir sensorConfig processorRepo sponsorLink sortOrder",
                "legal notice: Copyright 2026 Ordinality Labs",
            ]
        )
        scan = NG.scan_content("docs/safe.md", safe_text.encode("utf-8"))
        self.assertEqual(scan.brand_hits, ())
        self.assertEqual(scan.wire_hits, ())
        self.assertEqual(scan.legacy_hits, ())

    def test_binary_files_and_self_paths_are_exempt(self) -> None:
        binary_payload = (
            b"\x89PNG\r\n\x1a\n\x00"
            + f"{LEGACY_BRAND_A} {LEGACY_BRAND_SPACED} {LEGACY_REFS} {LEGACY_DOT} {LEGACY_WORD}".encode("utf-8")
        )
        bin_scan = NG.scan_content("assets/sample.bin", binary_payload)
        self.assertEqual(bin_scan.brand_hits, ())
        self.assertEqual(bin_scan.wire_hits, ())
        self.assertEqual(bin_scan.legacy_hits, ())

        text_payload = (
            f"{LEGACY_BRAND_A} {LEGACY_BRAND_B} {LEGACY_REFS} {LEGACY_WORD} foo-{LEGACY_ALIAS}1\n"
        ).encode("utf-8")
        for self_path in sorted(NG.SELF_PATHS):
            with self.subTest(self_path=self_path):
                self_scan = NG.scan_content(self_path, text_payload)
                self.assertEqual(self_scan.brand_hits, ())
                self.assertEqual(self_scan.wire_hits, ())
                self.assertEqual(self_scan.legacy_hits, ())

    def test_signed_cross_platform_fixture_is_exempted_in_committed_baseline(self) -> None:
        fixture_rel = "crates/pqvcs-sign/tests/fixtures/cross-platform.txt"
        fixture_path = ROOT / fixture_rel
        manifest = NG.parse_baseline_json(BASELINE.read_bytes(), str(BASELINE))
        self.assertIn(fixture_rel, manifest.brand_exemptions)

        scan = NG.scan_content(fixture_rel, fixture_path.read_bytes())
        self.assertEqual(len(scan.brand_hits), 1)
        self.assertEqual(scan.wire_hits, ())
        self.assertEqual(scan.legacy_hits, ())

        errors, stale = NG.evaluate_file_scan(fixture_rel, scan, manifest)
        self.assertEqual(errors, [])
        self.assertEqual(stale, [])

        empty_manifest = NG.BaselineManifest(exists=True, files={}, brand_exemptions={})
        unexempt_errors, _ = NG.evaluate_file_scan(fixture_rel, scan, empty_manifest)
        self.assertTrue(unexempt_errors)
        self.assertIn("forbidden legacy brand token", unexempt_errors[0])

    def test_committed_baseline_manifest_is_valid_json(self) -> None:
        manifest = NG.parse_baseline_json(BASELINE.read_bytes(), str(BASELINE))
        self.assertTrue(manifest.exists)
        self.assertEqual(manifest.files, {})
        self.assertGreater(len(manifest.legacy_exemptions), 0)

    def test_legacy_exemptions_parsing_and_validation(self) -> None:
        valid_payload = json.dumps({
            "schema_version": 1,
            "brand_exemptions": {},
            "legacy_exemptions": {
                "crates/example/src/compat.rs": {"count": 3, "reason": "Legacy compatibility shim."},
            },
            "files": {"crates/example/src/other.rs": 1},
        }).encode("utf-8")
        manifest = NG.parse_baseline_json(valid_payload, "test-valid.json")
        self.assertEqual(
            manifest.legacy_exemptions,
            {"crates/example/src/compat.rs": NG.LegacyExemption(count=3, reason="Legacy compatibility shim.")},
        )
        self.assertEqual(manifest.files, {"crates/example/src/other.rs": 1})

        invalid_cases = (
            {"legacy_exemptions": []},
            {"legacy_exemptions": {"a.rs": "bad"}},
            {"legacy_exemptions": {"a.rs": {"count": 0, "reason": "zero"}}},
            {"legacy_exemptions": {"a.rs": {"count": True, "reason": "bool"}}},
            {"legacy_exemptions": {"a.rs": {"count": 1, "reason": "   "}}},
            {"legacy_exemptions": {"a.rs": {"count": 1, "reason": "overlap"}}, "files": {"a.rs": 1}},
        )
        for bad_payload in invalid_cases:
            with self.subTest(bad_payload=bad_payload):
                with self.assertRaises(ValueError):
                    NG.parse_baseline_json(json.dumps(bad_payload).encode("utf-8"), "test-invalid.json")


@unittest.skipUnless(shutil.which("git"), "naming-guard CLI tests require git")
class NamingGuardRepoIntegrationTest(unittest.TestCase):
    _tpl_cache: tuple[int, tempfile.TemporaryDirectory[str], Path] | None = None

    @classmethod
    def setUpClass(cls) -> None:
        pid = os.getpid()
        if cls._tpl_cache is None or cls._tpl_cache[0] != pid or not cls._tpl_cache[2].is_dir():
            tmp = tempfile.TemporaryDirectory(prefix="naming_guard_tpl_"); repo = Path(tmp.name) / "repo"; repo.mkdir()
            git(repo, "init"); (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            cfg = repo / ".git" / "config"; cfg.write_text(cfg.read_text(encoding="utf-8") + f"\n[user]\n\tname = Naming Guard Test\n\temail = {NOREPLY_EMAIL}\n[commit]\n\tgpgsign = false\n", encoding="utf-8")
            cls._tpl_cache = (pid, tmp, repo)
        cls._template_tmp, cls._template_repo = cls._tpl_cache[1], cls._tpl_cache[2]

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)
        self.repo = self.tmp_root / "repo"
        shutil.copytree(self._template_repo, self.repo)

    def run_guard(
        self,
        *args: str,
        env_overrides: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        old_cwd = os.getcwd()
        old_env = os.environ.copy()
        try:
            os.chdir(self.repo)
            os.environ.pop("GIT_INDEX_FILE", None)
            if env_overrides:
                os.environ.update(env_overrides)
            with (
                contextlib.redirect_stdout(stdout_buf),
                contextlib.redirect_stderr(stderr_buf),
            ):
                try:
                    returncode = NG.main(list(args))
                except SystemExit as exc:
                    if isinstance(exc.code, int):
                        returncode = exc.code
                    elif exc.code is None:
                        returncode = 0
                    else:
                        stderr_buf.write(f"{exc.code}\n")
                        returncode = 1
        finally:
            os.chdir(old_cwd)
            os.environ.clear()
            os.environ.update(old_env)
        return subprocess.CompletedProcess(
            args=[sys.executable, str(SCRIPT), *args],
            returncode=returncode,
            stdout=stdout_buf.getvalue(),
            stderr=stderr_buf.getvalue(),
        )

    def commit_file(self, rel_path: str, content: str, message: str) -> None:
        write_text(self.repo / rel_path, content)
        git(self.repo, "add", rel_path)
        git(self.repo, "commit", "-m", message)

    def test_brand_zero_tolerance_and_pqvcs_allowed(self) -> None:
        self.commit_file(
            "README.md",
            "Ordinality uses pqvcs-kernel, pqvcs-cli, and .ord storage.\n",
            "initial clean",
        )
        clean = self.run_guard()
        self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)
        self.assertIn("Naming guard passed (1 tracked files checked).", clean.stdout)

        for brand in (LEGACY_BRAND_A, LEGACY_BRAND_SPACED, LEGACY_BRAND_B):
            with self.subTest(brand=brand):
                write_text(self.repo / "docs/brand.md", f"legacy ref: {brand}\n")
                git(self.repo, "add", "docs/brand.md")
                staged = self.run_guard("--staged")
                self.assertNotEqual(staged.returncode, 0)
                self.assertIn("docs/brand.md:1:", staged.stderr)
                self.assertIn("forbidden legacy brand token", staged.stderr)
                git(self.repo, "reset", "--", "docs/brand.md")

    def test_staged_mode_scans_index_and_preserves_git_index_file(self) -> None:
        self.commit_file("README.md", "clean repo\n", "initial")

        # Staged legacy violation fails even if working tree is cleaned afterward.
        write_text(self.repo / "docs/note.md", f"use {LEGACY_DOT} and {LEGACY_REFS}main\n")
        git(self.repo, "add", "docs/note.md")
        write_text(self.repo / "docs/note.md", "use .ord and refs/ord/main\n")

        staged_fail = self.run_guard("--staged")
        self.assertNotEqual(staged_fail.returncode, 0)
        self.assertIn("docs/note.md:1:", staged_fail.stderr)
        self.assertIn("use '.ord' instead", staged_fail.stderr)
        self.assertIn("use 'refs/ord/' instead", staged_fail.stderr)

        # Clean staged blob passes even when working tree has an unstaged legacy token.
        git(self.repo, "add", "docs/note.md")
        write_text(self.repo / "docs/note.md", f"unstaged {LEGACY_CHANGE}\n")
        staged_pass = self.run_guard("--staged")
        self.assertEqual(staged_pass.returncode, 0, staged_pass.stdout + staged_pass.stderr)
        self.assertIn("Naming guard passed (1 staged files checked).", staged_pass.stdout)

        # Alternate GIT_INDEX_FILE (as used by `git commit <path>`) is honored.
        alt_index = self.tmp_root / "alt.index"
        shutil.copy2(self.repo / ".git" / "index", alt_index)
        alt_env = os.environ.copy()
        alt_env["GIT_INDEX_FILE"] = str(alt_index)
        git(self.repo, "add", "docs/note.md", env=alt_env)

        alt_fail = self.run_guard("--staged", env_overrides={"GIT_INDEX_FILE": str(alt_index)})
        self.assertNotEqual(alt_fail.returncode, 0)
        self.assertIn("use 'ord-change' instead", alt_fail.stderr)

    def test_wire_tokens_are_zero_tolerance_and_cannot_be_baselined(self) -> None:
        self.commit_file("README.md", "clean repo\n", "initial")
        wire_cases = (
            (LEGACY_DOT, ".ord"),
            (LEGACY_DOT_INIT, ".ord"),
            (LEGACY_DOT_TMP, ".ord"),
            (f"{LEGACY_REFS}main", "refs/ord/"),
            (f"foo_{LEGACY_UNDERSCORE_CHANGE}", "ord-change"),
            (LEGACY_CAMEL_CHANGE, "ord-change"),
            (LEGACY_PASCAL_CHANGE, "ord-change"),
            (f"foo-{LEGACY_ALIAS}1", "ORD~"),
        )
        for token, expected_hint in wire_cases:
            with self.subTest(token=token):
                self.commit_file("docs/wire.md", f"bad: {token}\n", f"wire {token}")
                res = self.run_guard()
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("forbidden legacy wire token", res.stderr)
                self.assertIn(f"use '{expected_hint}' instead", res.stderr)

                # Zero-tolerance wire tokens cannot be added to the baseline.
                upd = self.run_guard("--update-baseline")
                self.assertNotEqual(upd.returncode, 0)
                self.assertIn("forbidden legacy wire token", upd.stderr)

    def test_baseline_ratchet_strict_mode_and_update_baseline(self) -> None:
        self.commit_file(
            "docs/legacy.md",
            f"line 1: Root{LEGACY_CAMEL}\nline 2: {LEGACY_WORD}\n",
            "initial legacy",
        )
        # Generate initial baseline manifest.
        init_res = self.run_guard("--update-baseline")
        self.assertEqual(init_res.returncode, 0, init_res.stdout + init_res.stderr)
        baseline_file = self.repo / "scripts" / "naming-guard-baseline.json"
        self.assertTrue(baseline_file.is_file())
        data = json.loads(baseline_file.read_text(encoding="utf-8"))
        self.assertEqual(data["files"], {"docs/legacy.md": 2})

        git(self.repo, "add", "scripts/naming-guard-baseline.json")
        git(self.repo, "commit", "-m", "commit baseline")

        # Exact match passes both default and --strict-baseline.
        self.assertEqual(self.run_guard().returncode, 0)
        self.assertEqual(self.run_guard("--strict-baseline").returncode, 0)

        # Increasing legacy count in an existing file fails both default check and --update-baseline.
        write_text(
            self.repo / "docs/legacy.md",
            f"line 1: Root{LEGACY_CAMEL}\nline 2: {LEGACY_WORD}\nline 3: {LEGACY_CAMEL}Status\n",
        )
        increased = self.run_guard()
        self.assertNotEqual(increased.returncode, 0)
        self.assertIn("increased from baseline 2 to 3", increased.stderr)

        refuse_up = self.run_guard("--update-baseline")
        self.assertNotEqual(refuse_up.returncode, 0)
        self.assertIn("cannot ratchet baseline upward", refuse_up.stderr)

        # Cleaning up one reference passes default mode with a stale notice, fails --strict-baseline,
        # and --update-baseline lowers the ceiling to 1.
        write_text(
            self.repo / "docs/legacy.md",
            f"line 1: RootOrd\nline 2: {LEGACY_WORD}\n",
        )
        dropped = self.run_guard()
        self.assertEqual(dropped.returncode, 0, dropped.stdout + dropped.stderr)
        self.assertIn("stale baseline entry: docs/legacy.md: baseline allows 2, found 1", dropped.stdout)
        self.assertIn("--update-baseline", dropped.stdout)

        strict_fail = self.run_guard("--strict-baseline")
        self.assertNotEqual(strict_fail.returncode, 0)
        self.assertIn("stale baseline entry: docs/legacy.md: baseline allows 2, found 1", strict_fail.stderr)

        ratchet = self.run_guard("--update-baseline")
        self.assertEqual(ratchet.returncode, 0, ratchet.stdout + ratchet.stderr)
        updated_data = json.loads(baseline_file.read_text(encoding="utf-8"))
        self.assertEqual(updated_data["files"], {"docs/legacy.md": 1})
        self.assertEqual(self.run_guard("--strict-baseline").returncode, 0)

        # Cleaning up the last reference removes the entry completely on --update-baseline.
        write_text(self.repo / "docs/legacy.md", "line 1: RootOrd\nline 2: ord\n")
        ratchet_zero = self.run_guard("--update-baseline")
        self.assertEqual(ratchet_zero.returncode, 0, ratchet_zero.stdout + ratchet_zero.stderr)
        final_data = json.loads(baseline_file.read_text(encoding="utf-8"))
        self.assertEqual(final_data["files"], {})
        self.assertEqual(self.run_guard("--strict-baseline").returncode, 0)

    def test_legacy_exemptions_strict_staleness_and_update_baseline(self) -> None:
        self.commit_file("docs/compat.md", f"line 1: Root{LEGACY_CAMEL}\nline 2: {LEGACY_WORD}\n", "initial compat")
        self.commit_file("docs/orphan.md", f"orphan: {LEGACY_WORD}\n", "initial orphan")
        baseline_file = self.repo / "scripts" / "naming-guard-baseline.json"
        write_text(
            baseline_file,
            json.dumps({
                "schema_version": 1,
                "brand_exemptions": {},
                "legacy_exemptions": {
                    "docs/compat.md": {"count": 2, "reason": "Intentional compatibility fixture."},
                    "docs/orphan.md": {"count": 1, "reason": "Temporary orphan test."},
                },
                "files": {},
            }, indent=2) + "\n",
        )
        git(self.repo, "add", "scripts/naming-guard-baseline.json")
        git(self.repo, "commit", "-m", "commit legacy exemptions")

        # Exact match passes both default and --strict-baseline.
        self.assertEqual(self.run_guard().returncode, 0)
        self.assertEqual(self.run_guard("--strict-baseline").returncode, 0)

        # Increasing legacy count above legacy exemption fails default and --update-baseline.
        write_text(
            self.repo / "docs/compat.md",
            f"line 1: Root{LEGACY_CAMEL}\nline 2: {LEGACY_WORD}\nline 3: {LEGACY_CAMEL}Dir\n",
        )
        increased = self.run_guard()
        self.assertNotEqual(increased.returncode, 0)
        self.assertIn("increased from legacy exemption 2 to 3", increased.stderr)

        refuse_up = self.run_guard("--update-baseline")
        self.assertNotEqual(refuse_up.returncode, 0)
        self.assertIn("cannot ratchet legacy exemption upward", refuse_up.stderr)

        # Reducing count triggers stale notice, fails --strict-baseline, and --update-baseline
        # ratchets the legacy exemption down while preserving reason and keeping files empty.
        write_text(self.repo / "docs/compat.md", f"line 1: RootOrd\nline 2: {LEGACY_WORD}\n")
        dropped = self.run_guard()
        self.assertEqual(dropped.returncode, 0, dropped.stdout + dropped.stderr)
        self.assertIn("stale baseline entry: docs/compat.md: legacy exemption allows 2, found 1", dropped.stdout)

        strict_fail = self.run_guard("--strict-baseline")
        self.assertNotEqual(strict_fail.returncode, 0)
        self.assertIn("stale baseline entry: docs/compat.md: legacy exemption allows 2, found 1", strict_fail.stderr)

        ratchet = self.run_guard("--update-baseline")
        self.assertEqual(ratchet.returncode, 0, ratchet.stdout + ratchet.stderr)
        updated_data = json.loads(baseline_file.read_text(encoding="utf-8"))
        self.assertEqual(updated_data["files"], {})
        self.assertEqual(
            updated_data["legacy_exemptions"]["docs/compat.md"],
            {"count": 1, "reason": "Intentional compatibility fixture."},
        )
        self.assertEqual(self.run_guard("--strict-baseline").returncode, 0)

        # Deleting a legacy-exempted file fails --strict-baseline as orphaned, and
        # --update-baseline removes the orphaned entry.
        git(self.repo, "rm", "docs/orphan.md")
        git(self.repo, "commit", "-m", "remove orphan")
        orphan_strict = self.run_guard("--strict-baseline")
        self.assertNotEqual(orphan_strict.returncode, 0)
        self.assertIn("docs/orphan.md: legacy exemption allows 1, but file is no longer tracked", orphan_strict.stderr)

        ratchet_orphan = self.run_guard("--update-baseline")
        self.assertEqual(ratchet_orphan.returncode, 0, ratchet_orphan.stdout + ratchet_orphan.stderr)
        after_orphan = json.loads(baseline_file.read_text(encoding="utf-8"))
        self.assertNotIn("docs/orphan.md", after_orphan["legacy_exemptions"])
        self.assertEqual(self.run_guard("--strict-baseline").returncode, 0)

        # Cleaning up the last hit removes the legacy exemption entry on --update-baseline.
        write_text(self.repo / "docs/compat.md", "line 1: RootOrd\nline 2: ord\n")
        ratchet_zero = self.run_guard("--update-baseline")
        self.assertEqual(ratchet_zero.returncode, 0, ratchet_zero.stdout + ratchet_zero.stderr)
        final_data = json.loads(baseline_file.read_text(encoding="utf-8"))
        self.assertEqual(final_data["legacy_exemptions"], {})
        self.assertEqual(final_data["files"], {})
        self.assertEqual(self.run_guard("--strict-baseline").returncode, 0)

    def test_rev_range_scans_changed_blobs_from_range_tips_and_respects_baseline(self) -> None:
        # Base commit contains an untouched legacy violation (not in baseline),
        # a baselined legacy file, a clean file to delete later, and a baseline
        # manifest with an orphaned entry so we can verify --rev-range scopes
        # to changed files and skips the full-tree stale-baseline walk.
        write_text(self.repo / "docs/untouched.md", f"untouched: {LEGACY_WORD}\n")
        write_text(
            self.repo / "docs/baselined.md",
            f"line 1: Root{LEGACY_CAMEL}\nline 2: {LEGACY_WORD}\n",
        )
        write_text(self.repo / "docs/to-delete.md", "will be removed\n")
        write_text(
            self.repo / "scripts/naming-guard-baseline.json",
            json.dumps(
                {
                    "schema_version": 1,
                    "brand_exemptions": {},
                    "files": {
                        "docs/baselined.md": 2,
                        "docs/orphaned.md": 1,
                    },
                },
                indent=2,
            )
            + "\n",
        )
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "base with untouched legacy and baseline")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        # Clean doc commit (including spaces in filename) passes under --rev-range
        # without flagging untouched legacy files or orphaned baseline entries.
        self.commit_file("docs/clean note.md", "clean .ord documentation\n", "clean doc")
        clean_sha = git(self.repo, "rev-parse", "HEAD")

        clean_res = self.run_guard("--rev-range", f"{base_sha}..{clean_sha}")
        self.assertEqual(clean_res.returncode, 0, clean_res.stdout + clean_res.stderr)
        self.assertIn("Naming guard passed (1 changed files checked).", clean_res.stdout)
        self.assertNotIn("docs/orphaned.md", clean_res.stdout)

        # Unstaged working-tree legacy token does not fail a clean committed blob.
        write_text(self.repo / "docs/clean note.md", f"unstaged {LEGACY_WORD}\n")
        dirty_wt_res = self.run_guard("--rev-range", f"{base_sha}..{clean_sha}")
        self.assertEqual(dirty_wt_res.returncode, 0, dirty_wt_res.stdout + dirty_wt_res.stderr)
        git(self.repo, "checkout", "--", "docs/clean note.md")

        # Newly introduced legacy token in pushed commit is caught even if working tree is cleaned.
        self.commit_file("docs/pushed.md", f"bad token: {LEGACY_REFS}heads/main\n", "bad push")
        pushed_sha = git(self.repo, "rev-parse", "HEAD")
        write_text(self.repo / "docs/pushed.md", "cleaned in working tree\n")
        pushed_res = self.run_guard("--rev-range", f"{clean_sha}..{pushed_sha}")
        self.assertNotEqual(pushed_res.returncode, 0)
        self.assertIn("docs/pushed.md:1:", pushed_res.stderr)
        self.assertIn("use 'refs/ord/' instead", pushed_res.stderr)
        git(self.repo, "checkout", "--", "docs/pushed.md")

        # Increasing a baselined file's legacy match count is caught under --rev-range.
        self.commit_file(
            "docs/baselined.md",
            f"line 1: Root{LEGACY_CAMEL}\nline 2: {LEGACY_WORD}\nline 3: {LEGACY_CAMEL}Dir\n",
            "increase baselined",
        )
        inc_sha = git(self.repo, "rev-parse", "HEAD")
        inc_res = self.run_guard("--rev-range", f"{pushed_sha}..{inc_sha}")
        self.assertNotEqual(inc_res.returncode, 0)
        self.assertIn("increased from baseline 2 to 3", inc_res.stderr)

        # Pure deletion commit passes cleanly without blob-read errors.
        git(self.repo, "rm", "docs/to-delete.md")
        git(self.repo, "commit", "-m", "delete file")
        del_sha = git(self.repo, "rev-parse", "HEAD")
        del_res = self.run_guard("--rev-range", f"{inc_sha}..{del_sha}")
        self.assertEqual(del_res.returncode, 0, del_res.stdout + del_res.stderr)
        self.assertIn("Naming guard passed (0 changed files checked).", del_res.stdout)

        # Reducing a baselined file's legacy count below baseline fails under --rev-range
        # so pre-push catches newly stale entries without a full-tree scan.
        self.commit_file(
            "docs/baselined.md",
            f"line 1: {LEGACY_WORD}\nline 2: clean ord\n",
            "reduce baselined",
        )
        reduced_sha = git(self.repo, "rev-parse", "HEAD")
        reduced_res = self.run_guard("--rev-range", f"{del_sha}..{reduced_sha}")
        self.assertNotEqual(reduced_res.returncode, 0)
        self.assertIn("stale baseline entry: docs/baselined.md: baseline allows 2, found 1", reduced_res.stderr)
        self.assertIn("--update-baseline", reduced_res.stderr)

        # Deleting a baselined file without updating the baseline also fails under --rev-range.
        git(self.repo, "rm", "docs/baselined.md")
        git(self.repo, "commit", "-m", "delete baselined")
        del_baselined_sha = git(self.repo, "rev-parse", "HEAD")
        del_baselined_res = self.run_guard("--rev-range", f"{reduced_sha}..{del_baselined_sha}")
        self.assertNotEqual(del_baselined_res.returncode, 0)
        self.assertIn("stale baseline entry: docs/baselined.md: baseline allows 2, but file is no longer tracked", del_baselined_res.stderr)
        self.assertIn("--update-baseline", del_baselined_res.stderr)

        # Multi-range push scans blobs from non-HEAD branch tips as well.
        git(self.repo, "checkout", "-b", "side-branch", clean_sha)
        self.commit_file("docs/side.md", f"side brand: {LEGACY_BRAND_A}\n", "side brand")
        side_sha = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "checkout", "main")
        multi_res = self.run_guard(
            "--rev-range",
            f"{base_sha}..{clean_sha}",
            "--rev-range",
            f"{clean_sha}..{side_sha}",
        )
        self.assertNotEqual(multi_res.returncode, 0)
        self.assertIn("docs/side.md:1:", multi_res.stderr)
        self.assertIn("forbidden legacy brand token", multi_res.stderr)

    def test_rev_range_falls_back_to_full_tree_on_unresolvable_range_or_strict_baseline(self) -> None:
        self.commit_file("docs/untouched.md", f"legacy: {LEGACY_WORD}\n", "base")
        base_sha = git(self.repo, "rev-parse", "HEAD")
        self.commit_file("docs/clean.md", "clean update\n", "clean doc")
        clean_sha = git(self.repo, "rev-parse", "HEAD")

        # Valid --rev-range skips untouched legacy file.
        scoped = self.run_guard("--rev-range", f"{base_sha}..{clean_sha}")
        self.assertEqual(scoped.returncode, 0, scoped.stdout + scoped.stderr)

        # --strict-baseline with --rev-range runs full tracked-tree validation.
        strict = self.run_guard("--strict-baseline", "--rev-range", f"{base_sha}..{clean_sha}")
        self.assertNotEqual(strict.returncode, 0)
        self.assertIn("docs/untouched.md", strict.stderr)

        # Any unresolvable range falls back to full tracked-tree scan.
        for bad_range in ("deadbeef" * 5 + "..HEAD", "HEAD", f"{base_sha}..deadbeef"):
            with self.subTest(bad_range=bad_range):
                fallback = self.run_guard(
                    "--rev-range",
                    f"{base_sha}..{clean_sha}",
                    "--rev-range",
                    bad_range,
                )
                self.assertNotEqual(fallback.returncode, 0)
                self.assertIn("docs/untouched.md", fallback.stderr)

    def test_rev_range_uses_committed_tip_baselines_and_honors_explicit_baseline(self) -> None:
        self.commit_file("docs/base.md", "clean base\n", "base")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        # Commit predating scripts/naming-guard-baseline.json must treat baseline as empty
        # even when the working tree has an uncommitted baseline allowing the token.
        self.commit_file("docs/legacy.md", f"first: {LEGACY_WORD}\n", "pre-baseline legacy")
        pre_bl_sha = git(self.repo, "rev-parse", "HEAD")
        write_text(
            self.repo / "scripts/naming-guard-baseline.json",
            json.dumps({"schema_version": 1, "brand_exemptions": {}, "files": {"docs/legacy.md": 1}}) + "\n",
        )
        pre_bl_res = self.run_guard("--rev-range", f"{base_sha}..{pre_bl_sha}")
        self.assertNotEqual(pre_bl_res.returncode, 0)
        self.assertIn("docs/legacy.md:1:", pre_bl_res.stderr)

        # Commit the baseline allowing 1 match, then push a commit raising it to 2.
        # Uncommitted working-tree baseline edits must not mask the pushed regression.
        git(self.repo, "add", "scripts/naming-guard-baseline.json")
        git(self.repo, "commit", "-m", "commit baseline")
        bl_sha = git(self.repo, "rev-parse", "HEAD")
        self.commit_file(
            "docs/legacy.md",
            f"first: {LEGACY_WORD}\nsecond: Root{LEGACY_CAMEL}\n",
            "increase legacy",
        )
        inc_sha = git(self.repo, "rev-parse", "HEAD")
        write_text(
            self.repo / "scripts/naming-guard-baseline.json",
            json.dumps({"schema_version": 1, "brand_exemptions": {}, "files": {"docs/legacy.md": 2}}) + "\n",
        )
        masked_res = self.run_guard("--rev-range", f"{bl_sha}..{inc_sha}")
        self.assertNotEqual(masked_res.returncode, 0)
        self.assertIn("increased from baseline 1 to 2", masked_res.stderr)

        # Explicit --baseline override is honored in --rev-range mode.
        custom_bl = self.tmp_root / "custom-baseline.json"
        write_text(
            custom_bl,
            json.dumps({"schema_version": 1, "brand_exemptions": {}, "files": {"docs/legacy.md": 2}}) + "\n",
        )
        override_res = self.run_guard(
            "--baseline", str(custom_bl), "--rev-range", f"{bl_sha}..{inc_sha}"
        )
        self.assertEqual(override_res.returncode, 0, override_res.stdout + override_res.stderr)

        # Deleted-path stale checks use each range tip's own committed baseline.
        git(self.repo, "checkout", "--", "scripts/naming-guard-baseline.json")
        git(self.repo, "checkout", "-b", "del-stale", bl_sha)
        git(self.repo, "rm", "docs/legacy.md")
        git(self.repo, "commit", "-m", "delete without updating baseline")
        del_stale_sha = git(self.repo, "rev-parse", "HEAD")

        git(self.repo, "checkout", "-b", "del-clean", bl_sha)
        git(self.repo, "rm", "docs/legacy.md")
        write_text(
            self.repo / "scripts/naming-guard-baseline.json",
            json.dumps({"schema_version": 1, "brand_exemptions": {}, "files": {}}) + "\n",
        )
        git(self.repo, "add", "scripts/naming-guard-baseline.json")
        git(self.repo, "commit", "-m", "delete and update baseline")
        del_clean_sha = git(self.repo, "rev-parse", "HEAD")

        git(self.repo, "checkout", "main")
        clean_del_res = self.run_guard("--rev-range", f"{bl_sha}..{del_clean_sha}")
        self.assertEqual(clean_del_res.returncode, 0, clean_del_res.stdout + clean_del_res.stderr)
        stale_del_res = self.run_guard(
            "--rev-range", f"{bl_sha}..{del_clean_sha}",
            "--rev-range", f"{bl_sha}..{del_stale_sha}",
        )
        self.assertNotEqual(stale_del_res.returncode, 0)
        self.assertIn("docs/legacy.md: baseline allows 1, but file is no longer tracked", stale_del_res.stderr)

    def test_strict_baseline_rev_range_scans_commit_trees_and_falls_back(self) -> None:
        write_text(self.repo / "docs/base.md", "clean base\n")
        write_text(
            self.repo / "scripts/naming-guard-baseline.json",
            json.dumps({"schema_version": 1, "brand_exemptions": {}, "files": {}}) + "\n",
        )
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "clean base")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        # Non-HEAD branch with an unbaselined legacy file.
        git(self.repo, "checkout", "-b", "side-bad", base_sha)
        self.commit_file("docs/side.md", f"side: {LEGACY_WORD}\n", "side legacy")
        side_bad_sha = git(self.repo, "rev-parse", "HEAD")

        # Non-HEAD branch with a stale baseline entry.
        git(self.repo, "checkout", "-b", "side-stale", base_sha)
        self.commit_file(
            "scripts/naming-guard-baseline.json",
            json.dumps({"schema_version": 1, "brand_exemptions": {}, "files": {"docs/base.md": 1}}) + "\n",
            "stale baseline",
        )
        side_stale_sha = git(self.repo, "rev-parse", "HEAD")

        # Switch back to clean main and verify non-HEAD --strict-baseline --rev-range scans.
        git(self.repo, "checkout", "main")
        self.commit_file("docs/main-clean.md", "clean main\n", "main clean")
        main_clean_sha = git(self.repo, "rev-parse", "HEAD")

        bad_res = self.run_guard("--strict-baseline", "--rev-range", f"{base_sha}..{side_bad_sha}")
        self.assertNotEqual(bad_res.returncode, 0)
        self.assertIn("docs/side.md:1:", bad_res.stderr)

        stale_res = self.run_guard("--strict-baseline", "--rev-range", f"{base_sha}..{side_stale_sha}")
        self.assertNotEqual(stale_res.returncode, 0)
        self.assertIn("stale baseline entry: docs/base.md: baseline allows 1, found 0", stale_res.stderr)

        # Explicit --baseline override applies to --strict-baseline --rev-range as well.
        custom_bl = self.tmp_root / "strict-override.json"
        write_text(
            custom_bl,
            json.dumps({"schema_version": 1, "brand_exemptions": {}, "files": {"docs/side.md": 1}}) + "\n",
        )
        override_res = self.run_guard(
            "--strict-baseline", "--baseline", str(custom_bl), "--rev-range", f"{base_sha}..{side_bad_sha}"
        )
        self.assertEqual(override_res.returncode, 0, override_res.stdout + override_res.stderr)

        # Dirty working tree on main does not break clean commit-tree scan,
        # but an unresolvable range fails open to run_tracked() and catches it.
        write_text(self.repo / "docs/base.md", f"dirty: {LEGACY_WORD}\n")
        clean_tree_res = self.run_guard(
            "--strict-baseline", "--rev-range", f"{base_sha}..{main_clean_sha}"
        )
        self.assertEqual(clean_tree_res.returncode, 0, clean_tree_res.stdout + clean_tree_res.stderr)

        fallback_res = self.run_guard(
            "--strict-baseline", "--rev-range", f"{base_sha}..deadbeef"
        )
        self.assertNotEqual(fallback_res.returncode, 0)
        self.assertIn("docs/base.md:1:", fallback_res.stderr)

    def test_positional_paths_mode_scans_only_requested_files(self) -> None:
        self.commit_file("docs/untouched.md", f"untouched: {LEGACY_WORD}\n", "untouched legacy")
        self.commit_file("docs/clean.md", "clean .ord doc\n", "clean doc")
        self.commit_file("docs/bad_wire.md", f"bad: {LEGACY_DOT_INIT}\n", "bad wire")
        self.commit_file("docs/bad_camel.md", f"enum X {{ Root{LEGACY_CAMEL} }}\n", "bad camel")

        clean_res = self.run_guard("docs/clean.md")
        self.assertEqual(clean_res.returncode, 0, clean_res.stdout + clean_res.stderr)
        self.assertIn("Naming guard passed (1 specified files checked).", clean_res.stdout)

        wire_res = self.run_guard("docs/clean.md", "docs/bad_wire.md")
        self.assertNotEqual(wire_res.returncode, 0)
        self.assertIn("docs/bad_wire.md:1:", wire_res.stderr)
        self.assertIn("forbidden legacy wire token", wire_res.stderr)

        camel_res = self.run_guard("docs/bad_camel.md")
        self.assertNotEqual(camel_res.returncode, 0)
        self.assertIn("docs/bad_camel.md:1:", camel_res.stderr)
        self.assertIn("use 'Ord' instead", camel_res.stderr)

        missing_res = self.run_guard("docs/does-not-exist.md")
        self.assertNotEqual(missing_res.returncode, 0)
        self.assertIn("unable to read file", missing_res.stderr)

    def test_cli_rejects_conflicting_flags(self) -> None:
        self.commit_file("README.md", "clean\n", "initial")
        self.assertNotEqual(self.run_guard("--staged", "--update-baseline").returncode, 0)
        self.assertNotEqual(self.run_guard("--staged", "--rev-range", "HEAD~1..HEAD").returncode, 0)
        self.assertNotEqual(
            self.run_guard("--rev-range", "HEAD~1..HEAD", "--update-baseline").returncode, 0
        )
        self.assertNotEqual(self.run_guard("--strict-baseline", "--update-baseline").returncode, 0)
        self.assertNotEqual(self.run_guard("--staged", "README.md").returncode, 0)
        self.assertNotEqual(self.run_guard("--rev-range", "HEAD~1..HEAD", "README.md").returncode, 0)
        self.assertNotEqual(self.run_guard("--update-baseline", "README.md").returncode, 0)

    def test_cli_subprocess_smoke(self) -> None:
        self.commit_file("README.md", "clean .ord repo\n", "initial")
        env = os.environ.copy()
        env.pop("GIT_INDEX_FILE", None)
        res = subprocess.run(
            [sys.executable, str(SCRIPT)],
            cwd=self.repo,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("Naming guard passed (1 tracked files checked).", res.stdout)


class PrePushNamingGuardHookTest(PrePushNamingGuardHookMixin, GitHooksTestBase):
    pass


if __name__ == "__main__":
    unittest.main()
