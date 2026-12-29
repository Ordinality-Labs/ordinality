"""Archive, media, baseline, and aggregate docs-cap hygiene tests.

Split out of ``test_agent_navigation_hygiene.py`` to stay below the 1000-line
test-file size ratchet while keeping all ignore and scanner checks in one
unittest suite.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

try:
    from scripts.automation.agent_navigation_hygiene_support import (
        BINARY_MEDIA_EXTENSIONS,
        DATA_PAYLOAD_EXTENSIONS,
        HYGIENE_SCAN_DIRS,
        MAX_UNIGNORED_DATA_PAYLOAD_BYTES,
        MAX_UNIGNORED_DOCS_BYTES,
        MAX_UNIGNORED_DOCS_DIR_BYTES,
        MAX_UNIGNORED_DOCS_TOTAL_BYTES,
        find_large_unignored_data_files,
        find_large_unignored_docs,
        find_large_unignored_docs_dirs,
        is_ignored_by_patterns,
        parse_ignore_patterns,
        total_unignored_docs_bytes,
    )
except ModuleNotFoundError:
    from agent_navigation_hygiene_support import (
        BINARY_MEDIA_EXTENSIONS,
        DATA_PAYLOAD_EXTENSIONS,
        HYGIENE_SCAN_DIRS,
        MAX_UNIGNORED_DATA_PAYLOAD_BYTES,
        MAX_UNIGNORED_DOCS_BYTES,
        MAX_UNIGNORED_DOCS_DIR_BYTES,
        MAX_UNIGNORED_DOCS_TOTAL_BYTES,
        find_large_unignored_data_files,
        find_large_unignored_docs,
        find_large_unignored_docs_dirs,
        is_ignored_by_patterns,
        parse_ignore_patterns,
        total_unignored_docs_bytes,
    )

ROOT = Path(__file__).resolve().parents[2]
IGNORE_PATH = ROOT / ".ignore"
SPANNERCG_IGNORE_PATH = ROOT / ".spannercgignore"
DOCS_DIR = ROOT / "docs"

REQUIRED_ARCHIVE_MEDIA_BASELINE_IGNORE_ENTRIES: tuple[str, ...] = (
    "scripts/*-baseline.json",
    "docs/m2/**",
    "docs/m3/**",
    "docs/m4/**",
    "!docs/m4/wire_table_data.py",
    "!docs/m4/gen_wire_table.py",
    "docs/m5/**",
    "docs/m6/**",
    "docs/m7/**",
    "docs/m8/**",
    "!docs/m8/independent_reader.py",
    "docs/m9/**",
    "!docs/m9/corpus_tool.py",
    "site/**/*.jpg",
    "site/**/*.jpeg",
    "site/**/*.png",
    "site/**/*.gif",
    "site/**/*.webp",
    "site/**/*.ico",
    "site/**/*.pdf",
    "site/**/*.woff",
    "site/**/*.woff2",
    "site/ordinality-icon.svg",
)

ACTIVE_MILESTONE_SEARCHABLE_PATHS: tuple[str, ...] = (
    "docs/m4/wire_table_data.py",
    "docs/m4/gen_wire_table.py",
    "docs/m8/independent_reader.py",
    "docs/m9/corpus_tool.py",
)

SITE_SEARCHABLE_SOURCE_PATHS: tuple[str, ...] = (
    "site/build.mjs",
    "site/handler.mjs",
    "site/site.js",
    "site/site.css",
    "site/home.html",
    "site/docs.html",
    "site/workflow.html",
    "site/try.html",
    "site/status.html",
    "site/layout.html",
    "site/README.md",
)


class AgentIgnoreHygieneMixin:
    """Mixin with archive, media, baseline, and aggregate docs-cap checks."""

    def test_ignore_and_spannercgignore_exclude_archives_media_and_baselines(self) -> None:
        expected_ignored = (
            "docs/m2/README.md",
            "docs/m3/README.md",
            "docs/m4/approved-wire-table.md",
            "docs/m4/standalone-format/spec.md",
            "docs/m5/README.md",
            "docs/m6/README.md",
            "docs/m7/candidate-wire-table.md",
            "docs/m8/historical/notes.md",
            "docs/m9/evidence/report.md",
            "site/social.jpg",
            "site/ordinality-icon.svg",
            "scripts/file-size-ratchet-baseline.json",
            "scripts/naming-guard-baseline.json",
            "scripts/visibility-ratchet-baseline.json",
            "scripts/wildcard-ratchet-baseline.json",
        )
        expected_searchable = ACTIVE_MILESTONE_SEARCHABLE_PATHS + SITE_SEARCHABLE_SOURCE_PATHS

        for label, ignore_file in (
            (".ignore", IGNORE_PATH),
            (".spannercgignore", SPANNERCG_IGNORE_PATH),
        ):
            patterns = parse_ignore_patterns(ignore_file.read_text(encoding="utf-8"))
            for entry in REQUIRED_ARCHIVE_MEDIA_BASELINE_IGNORE_ENTRIES:
                with self.subTest(ignore_file=label, required_pattern=entry):
                    self.assertIn(
                        entry,
                        patterns,
                        f"{label} must include {entry!r}",
                    )
            for rel_path in expected_ignored:
                with self.subTest(ignore_file=label, ignored_path=rel_path):
                    self.assertTrue(
                        is_ignored_by_patterns(rel_path, patterns),
                        f"expected {rel_path!r} to be excluded by {label}",
                    )
            for rel_path in expected_searchable:
                with self.subTest(ignore_file=label, searchable_path=rel_path):
                    self.assertFalse(
                        is_ignored_by_patterns(rel_path, patterns),
                        f"expected {rel_path!r} to remain searchable/indexed by {label}",
                    )

    def test_ripgrep_root_excludes_archives_media_and_baselines_while_keeping_active_sources(
        self,
    ) -> None:
        rg_bin = shutil.which("rg")
        if rg_bin is None:
            self.skipTest("ripgrep (rg) is not installed on PATH")

        proc = subprocess.run(
            [rg_bin, "--files"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        )
        root_files = {
            line.replace("\\", "/")
            for line in proc.stdout.splitlines()
            if line.strip()
        }

        for excluded in (
            "site/social.jpg",
            "site/ordinality-icon.svg",
            "scripts/file-size-ratchet-baseline.json",
            "scripts/naming-guard-baseline.json",
            "scripts/visibility-ratchet-baseline.json",
            "scripts/wildcard-ratchet-baseline.json",
        ):
            with self.subTest(excluded=excluded):
                self.assertNotIn(excluded, root_files)

        milestone_prefixes = tuple(f"docs/m{idx}/" for idx in range(2, 10))
        unignored_milestone_files = sorted(
            path for path in root_files if path.startswith(milestone_prefixes)
        )
        self.assertEqual(
            unignored_milestone_files,
            sorted(ACTIVE_MILESTONE_SEARCHABLE_PATHS),
            "only explicitly negated active milestone scripts may remain searchable under docs/m2..m9",
        )

        for searchable in SITE_SEARCHABLE_SOURCE_PATHS:
            with self.subTest(searchable=searchable):
                self.assertIn(searchable, root_files)

    def test_total_unignored_docs_bytes_within_cap(self) -> None:
        self.assertTrue(DOCS_DIR.is_dir(), "expected docs/ directory to exist")
        patterns = parse_ignore_patterns(IGNORE_PATH.read_text(encoding="utf-8"))
        total_bytes = total_unignored_docs_bytes(ROOT, patterns)
        self.assertLessEqual(
            total_bytes,
            MAX_UNIGNORED_DOCS_TOTAL_BYTES,
            f"total unignored docs/ size ({total_bytes} bytes) exceeds "
            f"{MAX_UNIGNORED_DOCS_TOTAL_BYTES} bytes ({MAX_UNIGNORED_DOCS_TOTAL_BYTES // 1024} KiB); "
            "exclude historical archives in both .ignore and .spannercgignore",
        )

    def test_hygiene_scanner_catches_unignored_baselines_and_binary_media(self) -> None:
        self.assertIn("scripts", HYGIENE_SCAN_DIRS)
        self.assertIn("site", HYGIENE_SCAN_DIRS)
        expected_media_exts = {
            ".jpg",
            ".jpeg",
            ".png",
            ".gif",
            ".webp",
            ".ico",
            ".pdf",
            ".woff",
            ".woff2",
        }
        self.assertTrue(expected_media_exts <= BINARY_MEDIA_EXTENSIONS)
        self.assertTrue(expected_media_exts <= DATA_PAYLOAD_EXTENSIONS)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            oversized = b"x" * (MAX_UNIGNORED_DATA_PAYLOAD_BYTES + 1)
            flagged_rel_paths = (
                "docs/guides/manual.pdf",
                "scripts/new-ratchet-baseline.json",
                "site/banner.jpg",
                "site/diagram.png",
                "site/fonts/body.woff2",
            )
            for rel in flagged_rel_paths:
                target = tmp_root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(oversized)

            # Non-media site source under 200 KiB, small media under 16 KiB, and
            # untracked Worker build outputs under site/dist/ stay allowed.
            css_file = tmp_root / "site" / "site.css"
            css_file.write_bytes(b"a" * (MAX_UNIGNORED_DATA_PAYLOAD_BYTES + 4096))
            small_img = tmp_root / "site" / "thumb.jpg"
            small_img.write_bytes(b"b" * 1024)
            built_worker = tmp_root / "site" / "dist" / "worker.mjs"
            built_worker.parent.mkdir(parents=True, exist_ok=True)
            built_worker.write_bytes(b"c" * (MAX_UNIGNORED_DOCS_BYTES + 1024))

            # Searchable package manifests (e.g. editors/vscode/package.json) use the 200 KiB
            # source cap, whereas non-manifest JSON payloads under editors/ still hit 16 KiB.
            manifest = tmp_root / "editors" / "vscode" / "package.json"
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_bytes(b"{}" + b" " * (MAX_UNIGNORED_DATA_PAYLOAD_BYTES + 1024))
            editor_dump = tmp_root / "editors" / "vscode" / "schema-dump.json"
            editor_dump.write_bytes(oversized)
            huge_manifest = tmp_root / "editors" / "other" / "package.json"
            huge_manifest.parent.mkdir(parents=True, exist_ok=True)
            huge_manifest.write_bytes(b"x" * (MAX_UNIGNORED_DOCS_BYTES + 1))

            expected_offenders = sorted(
                [(rel, len(oversized)) for rel in flagged_rel_paths]
                + [
                    ("editors/vscode/schema-dump.json", len(oversized)),
                    ("editors/other/package.json", MAX_UNIGNORED_DOCS_BYTES + 1),
                ]
            )
            self.assertEqual(
                find_large_unignored_data_files(tmp_root, []),
                expected_offenders,
            )
            self.assertEqual(
                find_large_unignored_data_files(
                    tmp_root,
                    [
                        "docs/**/*.pdf",
                        "editors/other/package.json",
                        "editors/vscode/schema-dump.json",
                        "scripts/*-baseline.json",
                        "site/**/*.jpg",
                        "site/**/*.png",
                        "site/**/*.woff2",
                    ],
                ),
                [],
            )

    def test_large_unignored_docs_dirs_flags_aggregate_subtree_bloat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            chunk_size = 150 * 1024
            self.assertLess(chunk_size, MAX_UNIGNORED_DOCS_BYTES)
            file_paths = (
                "docs/static-site/part-1.js",
                "docs/static-site/part-2.js",
                "docs/static-site/part-3.html",
                "docs/static-site/part-4.css",
                "docs/static-site/nested/part-5.js",
            )
            for rel in file_paths:
                target = tmp_root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"x" * chunk_size)

            small_doc = tmp_root / "docs" / "guides" / "intro.md"
            small_doc.parent.mkdir(parents=True, exist_ok=True)
            small_doc.write_bytes(b"a" * (10 * 1024))

            # Per-file check alone allows every file under 200 KiB.
            self.assertEqual(find_large_unignored_docs(tmp_root, []), [])

            # Directory-level aggregate cap catches the 750 KiB subtree.
            self.assertEqual(
                find_large_unignored_docs_dirs(tmp_root, []),
                [("docs/static-site", len(file_paths) * chunk_size)],
            )

            # Ignoring the subtree clears the violation.
            self.assertEqual(
                find_large_unignored_docs_dirs(tmp_root, ["docs/static-site/**"]),
                [],
            )

    def test_total_unignored_docs_bytes_catches_cross_directory_bloat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            chunk_size = 150 * 1024
            self.assertLess(chunk_size, MAX_UNIGNORED_DOCS_BYTES)
            self.assertLess(3 * chunk_size, MAX_UNIGNORED_DOCS_DIR_BYTES)
            self.assertGreater(9 * chunk_size, MAX_UNIGNORED_DOCS_TOTAL_BYTES)

            for subdir in ("m10", "m11", "m12"):
                for idx in range(3):
                    target = tmp_root / "docs" / subdir / f"part-{idx}.md"
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(b"x" * chunk_size)

            # Individual files (<200 KiB) and individual subdirs (450 KiB < 640 KiB) pass.
            self.assertEqual(find_large_unignored_docs(tmp_root, []), [])
            self.assertEqual(find_large_unignored_docs_dirs(tmp_root, []), [])

            # Aggregate docs/ cap catches the 1,350 KiB total.
            self.assertEqual(total_unignored_docs_bytes(tmp_root, []), 9 * chunk_size)
            self.assertGreater(
                total_unignored_docs_bytes(tmp_root, []),
                MAX_UNIGNORED_DOCS_TOTAL_BYTES,
            )

            # Ignoring one archive directory brings total back under the 1 MiB cap.
            reduced_total = total_unignored_docs_bytes(tmp_root, ["docs/m10/**"])
            self.assertEqual(reduced_total, 6 * chunk_size)
            self.assertLessEqual(reduced_total, MAX_UNIGNORED_DOCS_TOTAL_BYTES)

    def test_negation_parity_between_ripgrep_and_python_matcher(self) -> None:
        rg_bin = shutil.which("rg")
        if rg_bin is None:
            self.skipTest("ripgrep (rg) is not installed on PATH")

        sample_files = (
            "docs/m2/report.md",
            "docs/m4/approved-wire-table.md",
            "docs/m4/wire_table_data.py",
            "docs/m4/gen_wire_table.py",
            "docs/m8/historical/old.md",
            "docs/m8/independent_reader.py",
            "docs/m9/evidence/log.md",
            "docs/m9/corpus_tool.py",
        )
        ignore_text = "\n".join(
            (
                "docs/m2/**",
                "docs/m4/**",
                "!docs/m4/wire_table_data.py",
                "!docs/m4/gen_wire_table.py",
                "docs/m8/**",
                "!docs/m8/independent_reader.py",
                "docs/m9/**",
                "!docs/m9/corpus_tool.py",
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            for rel in sample_files:
                target = tmp_root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("sample\n", encoding="utf-8")
            (tmp_root / ".ignore").write_text(ignore_text + "\n", encoding="utf-8")

            proc = subprocess.run(
                [rg_bin, "--files"],
                cwd=tmp_root,
                check=True,
                capture_output=True,
                text=True,
            )
            rg_kept = sorted(
                line.replace("\\", "/")
                for line in proc.stdout.splitlines()
                if line.strip()
            )
            patterns = parse_ignore_patterns(ignore_text)
            py_kept = sorted(
                rel for rel in sample_files if not is_ignored_by_patterns(rel, patterns)
            )
            self.assertEqual(rg_kept, sorted(ACTIVE_MILESTONE_SEARCHABLE_PATHS))
            self.assertEqual(py_kept, rg_kept)

    def test_package_manifests_use_source_cap_not_data_payload_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            manifest_size = MAX_UNIGNORED_DATA_PAYLOAD_BYTES + 1024
            pkg_json = tmp_root / "editors" / "vscode" / "package.json"
            pkg_json.parent.mkdir(parents=True, exist_ok=True)
            pkg_json.write_bytes(b" " * manifest_size)

            cargo_toml = tmp_root / "sidecars" / "ord-tui" / "Cargo.toml"
            cargo_toml.parent.mkdir(parents=True, exist_ok=True)
            cargo_toml.write_bytes(b" " * manifest_size)

            # Non-manifest JSON above 16 KiB must still be flagged.
            data_json = tmp_root / "editors" / "vscode" / "generated-data.json"
            data_json.write_bytes(b"x" * manifest_size)

            self.assertEqual(
                find_large_unignored_data_files(tmp_root, []),
                [("editors/vscode/generated-data.json", manifest_size)],
            )

            # Package manifests exceeding the 200 KiB cap must still be flagged.
            oversized_manifest = MAX_UNIGNORED_DOCS_BYTES + 1
            pkg_json.write_bytes(b" " * oversized_manifest)
            self.assertEqual(
                find_large_unignored_data_files(tmp_root, []),
                [
                    ("editors/vscode/generated-data.json", manifest_size),
                    ("editors/vscode/package.json", oversized_manifest),
                ],
            )
