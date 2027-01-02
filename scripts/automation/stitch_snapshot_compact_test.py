"""Offline unit tests for compact crate digest and field pruning in stitch_snapshot."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    from scripts.automation import stitch_snapshot
except ModuleNotFoundError:
    import stitch_snapshot


def _sample_spannercg() -> dict[str, object]:
    return {
        "repo": "Ordinality-Labs/ordinality",
        "project": "ordinality-spannercg",
        "instance": "spannercg-free",
        "status": "ready",
        "files": 741,
        "nodes": 39700,
        "edges": 195000,
        "references_resolved_pct": 99.2,
    }


def _sample_ord_cli(*, status_ok: bool = True) -> dict[str, object]:
    if status_ok:
        status_envelope: dict[str, object] = {
            "schema": "ordinality.cli.v1",
            "command": "status",
            "ok": True,
            "data": {
                "working_copy": "ord-change:abcd1234",
                "working_copy_prefix": "ord-chan",
                "parent": None,
                "parent_prefix": None,
                "changes": [],
                "conflicts": [],
                "unmaterialized_paths": [],
                "pending_paths": [],
                "too_large": [],
                "rescues": [],
                "portability_warnings": [],
                "git": None,
                "warnings": [],
            },
        }
    else:
        status_envelope = {
            "schema": "ordinality.cli.v1",
            "command": "status",
            "ok": False,
            "error": {
                "kind": "no_repository",
                "message": "not in an ord repository",
            },
        }
    return {
        "available": True,
        "binary": "target/debug/ord",
        "version": {
            "schema": "ordinality.cli.v1",
            "command": "version",
            "ok": True,
            "data": {
                "product": "Ordinality",
                "binary": "ord",
                "version": "0.1.0",
                "package": "pqvcs-cli",
            },
        },
        "status": status_envelope,
    }


def _create_mini_repo(base: Path, crates: list[str]) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    members = ", ".join(f'"crates/{name}"' for name in crates)
    (base / "Cargo.toml").write_text(
        f'[workspace]\nresolver = "2"\nmembers = [{members}]\n',
        encoding="utf-8",
    )
    for name in crates:
        (base / "crates" / name).mkdir(parents=True, exist_ok=True)
    (base / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    ctx_dir = base / "docs" / "agent-context"
    ctx_dir.mkdir(parents=True, exist_ok=True)
    crate_lines = "\n".join(f"- `crates/{name}/` - {name}." for name in crates)
    (ctx_dir / "architecture.md").write_text(
        f"# Workspace architecture\n\n## Crates\n\n{crate_lines}\n\n## Entry points\n",
        encoding="utf-8",
    )
    return base


class StitchSnapshotCompactTest(unittest.TestCase):
    def test_validate_snapshot_accepts_full_and_compact_crates_and_rejects_mismatches(self) -> None:
        crates = ["pqvcs-kernel", "pqvcs-wire"]
        expected_sha = hashlib.sha256("\n".join(sorted(crates)).encode("utf-8")).hexdigest()

        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), crates)
            base_payload = {
                "schema": stitch_snapshot.SNAPSHOT_SCHEMA,
                "collectedAt": "2026-12-21T16:55:16+00:00",
                "repo": "ordinality",
                "git": {"branch": "main", "head": "2290fcf0", "head_full": "2" * 40, "dirty_count": 0},
                "crates": crates,
                "docHashes": stitch_snapshot.collect_doc_hashes(repo),
                "ordCli": {"available": False, "binary": None, "version": None, "status": None},
                "spannercg": _sample_spannercg(),
            }
            self.assertEqual(stitch_snapshot.validate_snapshot(base_payload, repo_root=repo), [])
            self.assertEqual(stitch_snapshot.validate_snapshot(base_payload), [])

            compact_payload = {**base_payload, "crates": {"count": 2, "sha256": expected_sha}}
            self.assertEqual(stitch_snapshot.validate_snapshot(compact_payload, repo_root=repo), [])
            self.assertEqual(stitch_snapshot.validate_snapshot(compact_payload), [])

            wrong_count = {**base_payload, "crates": {"count": 3, "sha256": expected_sha}}
            count_errors = stitch_snapshot.validate_snapshot(wrong_count, repo_root=repo)
            self.assertTrue(any("crates summary does not match" in err for err in count_errors), count_errors)

            wrong_sha = {**base_payload, "crates": {"count": 2, "sha256": "0" * 64}}
            sha_errors = stitch_snapshot.validate_snapshot(wrong_sha, repo_root=repo)
            self.assertTrue(any("crates summary does not match" in err for err in sha_errors), sha_errors)

            for bad_crates in (
                [],
                "pqvcs-kernel",
                {"count": 0, "sha256": expected_sha},
                {"count": True, "sha256": expected_sha},
                {"count": 2, "sha256": "not-a-hex-digest"},
                {"count": 2, "sha256": expected_sha.upper()},
            ):
                bad_errors = stitch_snapshot.validate_snapshot({**base_payload, "crates": bad_crates})
                self.assertTrue(
                    any("snapshot.crates" in err for err in bad_errors),
                    f"expected crates error for {bad_crates!r}, got {bad_errors}",
                )

    def test_compact_mode_prunes_empty_fields_and_preserves_dirty_and_non_empty_values(self) -> None:
        crates = ["pqvcs-kernel", "pqvcs-wire"]
        expected_sha = hashlib.sha256("\n".join(sorted(crates)).encode("utf-8")).hexdigest()
        clean_git = {
            "branch": "main",
            "head": "2290fcf0",
            "head_full": "2" * 40,
            "dirty_count": 0,
            "dirty_sample": [],
            "recent_commits": ["2290fcf0 test commit"],
        }
        ord_cli = _sample_ord_cli(status_ok=True)
        ord_cli["status"]["data"]["warnings"] = ["keep-me"]  # type: ignore[index]

        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), crates)
            with (
                mock.patch.object(stitch_snapshot, "collect_git_state", return_value=clean_git),
                mock.patch.object(stitch_snapshot, "collect_ord_cli", return_value=ord_cli),
            ):
                compact_payload = stitch_snapshot.build_snapshot(
                    repo, spannercg=_sample_spannercg(), compact=True
                )
                full_payload = stitch_snapshot.build_snapshot(
                    repo, spannercg=_sample_spannercg(), compact=False
                )

            self.assertEqual(compact_payload["crates"], {"count": 2, "sha256": expected_sha})
            self.assertNotIn("dirty_sample", compact_payload["git"])
            self.assertEqual(compact_payload["git"]["head_full"], "2" * 40)

            compact_status_data = compact_payload["ordCli"]["status"]["data"]
            for key in stitch_snapshot.REQUIRED_STATUS_DATA_KEYS:
                self.assertIn(key, compact_status_data)
            self.assertEqual(compact_status_data["working_copy_prefix"], "ord-chan")
            self.assertEqual(compact_status_data["warnings"], ["keep-me"])
            for pruned_key in ("parent", "parent_prefix", "unmaterialized_paths", "pending_paths", "too_large", "git"):
                self.assertNotIn(pruned_key, compact_status_data)

            # Full payload and original mocked inputs remain untouched.
            self.assertEqual(full_payload["crates"], crates)
            self.assertEqual(full_payload["git"]["dirty_sample"], [])
            self.assertIn("parent", full_payload["ordCli"]["status"]["data"])
            self.assertIn("too_large", full_payload["ordCli"]["status"]["data"])

            # Dirty worktree retains dirty_sample for --allow-dirty and error previews.
            dirty_git = {**clean_git, "dirty_count": 2, "dirty_sample": ["M  Cargo.toml", "?? tmp.txt"]}
            with (
                mock.patch.object(stitch_snapshot, "collect_git_state", return_value=dirty_git),
                mock.patch.object(
                    stitch_snapshot, "collect_ord_cli", return_value=_sample_ord_cli(status_ok=False)
                ),
            ):
                dirty_compact = stitch_snapshot.build_snapshot(
                    repo, spannercg=_sample_spannercg(), require_clean=False, compact=True
                )
                self.assertEqual(dirty_compact["git"]["dirty_sample"], ["M  Cargo.toml", "?? tmp.txt"])
                self.assertFalse(dirty_compact["ordCli"]["status"]["ok"])
                self.assertEqual(dirty_compact["ordCli"]["status"]["error"]["kind"], "no_repository")

                with self.assertRaisesRegex(ValueError, "Cargo.toml"):
                    stitch_snapshot.build_snapshot(
                        repo, spannercg=_sample_spannercg(), require_clean=True, compact=True
                    )

    def test_build_snapshot_reads_each_context_doc_once_and_handles_non_utf8_fallback(self) -> None:
        import builtins
        import os

        crates = ["pqvcs-kernel", "pqvcs-wire"]
        clean_git = {
            "branch": "main",
            "head": "2290fcf0",
            "head_full": "2" * 40,
            "dirty_count": 0,
            "dirty_sample": [],
            "recent_commits": ["2290fcf0 test commit"],
        }
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), crates)
            (repo / "CLAUDE.md").write_text("Follow [AGENTS.md](AGENTS.md).\n", encoding="utf-8")
            (repo / "docs" / "agent-context" / "conventions.md").write_text(
                "# Conventions\n\nSee `crates/pqvcs-kernel/`.\n", encoding="utf-8"
            )
            tracked_paths = {
                os.path.realpath(repo / "AGENTS.md"): "AGENTS.md",
                os.path.realpath(repo / "docs" / "agent-context" / "architecture.md"): "architecture.md",
                os.path.realpath(repo / "docs" / "agent-context" / "conventions.md"): "conventions.md",
            }
            open_counts: dict[str, int] = {name: 0 for name in tracked_paths.values()}
            real_open = builtins.open

            def counting_open(file: object, *args: object, **kwargs: object) -> object:
                if isinstance(file, (str, os.PathLike)):
                    resolved = os.path.realpath(os.fspath(file))
                    if resolved in tracked_paths:
                        open_counts[tracked_paths[resolved]] += 1
                return real_open(file, *args, **kwargs)  # type: ignore[arg-type]

            with (
                mock.patch.object(stitch_snapshot, "collect_git_state", return_value=clean_git),
                mock.patch.object(stitch_snapshot, "collect_ord_cli", return_value=_sample_ord_cli()),
                mock.patch("builtins.open", side_effect=counting_open),
            ):
                stitch_snapshot.build_snapshot(repo, spannercg=_sample_spannercg(), compact=True)

            self.assertEqual(open_counts, {"AGENTS.md": 1, "architecture.md": 1, "conventions.md": 1})

            # Non-UTF-8 markdown file is hashed safely and omitted from doc_texts_out.
            (repo / "docs" / "agent-context" / "bad.md").write_bytes(b"\xff\xfeinvalid")
            texts: dict[str, str] = {}
            hashes = stitch_snapshot.collect_doc_hashes(repo, doc_texts_out=texts)
            self.assertIn("docs/agent-context/bad.md", hashes)
            self.assertNotIn("docs/agent-context/bad.md", texts)
            self.assertIn("docs/agent-context/architecture.md", texts)

            # Preloaded text skips disk reads in parse_architecture_doc_{crates,sidecars}.
            missing_path = repo / "does-not-exist.md"
            sample_arch = "## Crates\n- `crates/pqvcs-kernel/`\n\n## Sidecars\n- `sidecars/ord-tui/`\n"
            self.assertEqual(
                stitch_snapshot.parse_architecture_doc_crates(missing_path, text=sample_arch),
                ["pqvcs-kernel"],
            )
            self.assertEqual(
                stitch_snapshot.parse_architecture_doc_sidecars(missing_path, text=sample_arch),
                ["ord-tui"],
            )

    def test_wildcard_path_and_crate_matching_parity_and_lazy_imports(self) -> None:
        import subprocess
        import sys

        crates = ["pqvcs-kernel", "pqvcs-server-ops", "pqvcs-server-proofs", "pqvcs-cli-core"]
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), crates)
            (repo / "crates" / "pqvcs-server-ops" / "src").mkdir(parents=True, exist_ok=True)
            (repo / "crates" / "pqvcs-server-ops" / "src" / "lib.rs").write_text("// lib\n", encoding="utf-8")
            (repo / "crates" / "pqvcs-cli-core" / "README.md").write_text("# cli\n", encoding="utf-8")
            (repo / "actions" / "sign").mkdir(parents=True, exist_ok=True)
            (repo / "actions" / "sign" / "guide.md").write_text("# sign\n", encoding="utf-8")
            (repo / "actions" / "sign" / ".hidden.md").write_text("# hidden\n", encoding="utf-8")
            (repo / "docs" / "nested" / "deep").mkdir(parents=True, exist_ok=True)
            (repo / "docs" / "nested" / "deep" / "note.md").write_text("# note\n", encoding="utf-8")
            (repo / "scripts" / "only-hidden").mkdir(parents=True, exist_ok=True)
            (repo / "scripts" / "only-hidden" / ".secret.txt").write_text("hidden\n", encoding="utf-8")

            conventions = repo / "docs" / "agent-context" / "conventions.md"
            conventions.write_text(
                "# Conventions\n\n"
                "Paths: `crates/pqvcs-server-*/src/lib.rs`, `actions/sign/*.md`, "
                "`crates/pqvcs-cli-*/*`, `crates/pqvcs-server-*/`, `actions/sign/.hid*`.\n"
                "Crates: `pqvcs-server-*`, `pqvcs-*-core`.\n",
                encoding="utf-8",
            )
            self.assertEqual(stitch_snapshot.check_context_doc_drift(repo), [])

            # Fresh process: *-only patterns must not import glob or fnmatch.
            probe = (
                "import sys, scripts.automation.stitch_snapshot as s; "
                f"errs = s.check_context_doc_drift({str(repo)!r}); "
                "assert errs == [], errs; "
                "print(','.join(m for m in ('glob', 'fnmatch') if m in sys.modules))"
            )
            proc = subprocess.run(
                [sys.executable, "-B", "-c", probe],
                cwd=str(Path(__file__).resolve().parents[2]),
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(proc.stdout.strip(), "")

            # Dotfile skipping and trailing-slash dir-only parity with glob.iglob.
            conventions.write_text(
                "# Conventions\n\n"
                "Broken: `scripts/only-hidden/*`, `crates/pqvcs-server-*/src/lib.rs/`, `pqvcs-missing-*`.\n",
                encoding="utf-8",
            )
            broken = stitch_snapshot.check_context_doc_drift(repo)
            self.assertEqual(len(broken), 3, broken)
            self.assertTrue(any("scripts/only-hidden/*" in err for err in broken), broken)
            self.assertTrue(any("crates/pqvcs-server-*/src/lib.rs/" in err for err in broken), broken)
            self.assertTrue(any("pqvcs-missing-*" in err for err in broken), broken)

            # Fallback patterns (**, ?, [) match via glob/fnmatch.
            conventions.write_text(
                "# Conventions\n\n"
                "Valid fallbacks: `docs/**/note.md`, `crates/pqvcs-server-op?/src/lib.rs`, "
                "`crates/pqvcs-server-[op]*/src/lib.rs`, `pqvcs-server-op?`.\n",
                encoding="utf-8",
            )
            self.assertEqual(stitch_snapshot.check_context_doc_drift(repo), [])

            conventions.write_text(
                "# Conventions\n\n"
                "Broken fallbacks: `docs/**/missing.md`, `pqvcs-server-zz?`.\n",
                encoding="utf-8",
            )
            fallback_errs = stitch_snapshot.check_context_doc_drift(repo)
            self.assertEqual(len(fallback_errs), 2, fallback_errs)
            self.assertTrue(any("docs/**/missing.md" in err for err in fallback_errs), fallback_errs)
            self.assertTrue(any("pqvcs-server-zz?" in err for err in fallback_errs), fallback_errs)

    def test_cli_build_skip_doc_drift_check_parsing_and_forwarding(self) -> None:
        import io
        import json
        from contextlib import redirect_stderr, redirect_stdout

        fast_default = stitch_snapshot._fast_parse_args(["build"])
        self.assertIsNotNone(fast_default)
        assert fast_default is not None
        self.assertFalse(fast_default.skip_doc_drift_check)

        fast_skip = stitch_snapshot._fast_parse_args(["build", "--skip-doc-drift-check"])
        self.assertIsNotNone(fast_skip)
        assert fast_skip is not None
        self.assertTrue(fast_skip.skip_doc_drift_check)

        ap_default = stitch_snapshot._parse_args_argparse(["build"])
        self.assertFalse(ap_default.skip_doc_drift_check)
        ap_skip = stitch_snapshot._parse_args_argparse(["build", "--skip-doc-drift-check"])
        self.assertTrue(ap_skip.skip_doc_drift_check)

        clean_git = {
            "branch": "main",
            "head": "2290fcf0",
            "head_full": "2" * 40,
            "dirty_count": 0,
            "dirty_sample": [],
            "recent_commits": ["2290fcf0 test commit"],
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _create_mini_repo(tmp_path / "repo", ["pqvcs-kernel"])
            # Introduce doc drift to verify default fails while --skip-doc-drift-check skips it.
            (repo / "docs" / "agent-context" / "architecture.md").write_text(
                "# Workspace architecture\n\n## Crates\n\n## Entry points\n",
                encoding="utf-8",
            )
            cg_file = tmp_path / "cg.json"
            cg_file.write_text(json.dumps(_sample_spannercg()), encoding="utf-8")

            with (
                mock.patch.object(stitch_snapshot, "collect_git_state", return_value=clean_git),
                mock.patch.object(stitch_snapshot, "collect_ord_cli", return_value=_sample_ord_cli()),
            ):
                err_buf = io.StringIO()
                with redirect_stderr(err_buf):
                    rc_default = stitch_snapshot.main(
                        ["build", "--repo-root", str(repo), "--spannercg-json", str(cg_file), "--compact"]
                    )
                self.assertEqual(rc_default, 1)
                self.assertIn("missing workspace crates", err_buf.getvalue())

                out_buf = io.StringIO()
                with (
                    mock.patch.object(
                        stitch_snapshot,
                        "check_context_doc_drift",
                        side_effect=AssertionError("check_context_doc_drift should be skipped"),
                    ),
                    redirect_stdout(out_buf),
                ):
                    rc_skip = stitch_snapshot.main(
                        [
                            "build",
                            "--repo-root",
                            str(repo),
                            "--spannercg-json",
                            str(cg_file),
                            "--compact",
                            "--skip-doc-drift-check",
                        ]
                    )
                self.assertEqual(rc_skip, 0)
                self.assertEqual(json.loads(out_buf.getvalue())["schema"], stitch_snapshot.SNAPSHOT_SCHEMA)

    def test_context_doc_drift_detects_stale_conventions_counts_and_unindexed_format_specs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), ["pqvcs-kernel", "pqvcs-wire"])
            (repo / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\n'
                'members = ["crates/pqvcs-kernel", "crates/pqvcs-wire"]\n'
                'default-members = [\n    "crates/pqvcs-kernel",\n    "crates/pqvcs-wire",\n]\n',
                encoding="utf-8",
            )
            (repo / "site").mkdir(parents=True, exist_ok=True)
            (repo / "site" / "smoke.mjs").write_text(
                "assert.equal(Object.keys(routes).length, 45, "
                "'Worker routes manifest must contain 45 routes (13 non-static + 32 fingerprinted static).');\n",
                encoding="utf-8",
            )
            spec_dir = repo / "docs" / "format-spec"
            spec_dir.mkdir(parents=True, exist_ok=True)
            (spec_dir / "01-encoding.md").write_text("# Encoding\n", encoding="utf-8")
            (spec_dir / "bundle.md").write_text("# Bundle\n", encoding="utf-8")
            (spec_dir / "README.md").write_text(
                "# Spec\n\n## Contents\n\n| File | Covers |\n| --- | --- |\n"
                "| [01-encoding.md](01-encoding.md) | Encoding |\n"
                "| [bundle.md](bundle.md) | Bundle |\n",
                encoding="utf-8",
            )
            conventions = repo / "docs" / "agent-context" / "conventions.md"
            conventions.write_text(
                "# Conventions\n\n"
                "- across all 2 `default-members`.\n"
                "- verify all 45 routes (13 non-static plus 32 static assets).\n",
                encoding="utf-8",
            )
            self.assertEqual(stitch_snapshot.check_context_doc_drift(repo), [])

            # Introduce stale default-members count, stale route count, and an unindexed format spec.
            conventions.write_text(
                "# Conventions\n\n"
                "- across all 1 `default-members`.\n"
                "- verify all 12 routes.\n",
                encoding="utf-8",
            )
            (spec_dir / "02-objects.md").write_text("# Objects\n", encoding="utf-8")
            drift = stitch_snapshot.check_context_doc_drift(repo)
            self.assertEqual(len(drift), 3, drift)
            self.assertTrue(any("default-members" in e and "defines 2" in e for e in drift), drift)
            self.assertTrue(any("site/smoke.mjs" in e and "45 routes" in e for e in drift), drift)
            self.assertTrue(any("02-objects.md" in e for e in drift), drift)

    def test_doc_drift_and_hashing_skip_re_and_hashlib_and_share_cargo_toml_read(self) -> None:
        import builtins
        import os
        import subprocess
        import sys

        repo_root = Path(__file__).resolve().parents[2]
        probe = (
            "import sys, scripts.automation.stitch_snapshot as s; "
            f"h = s.collect_doc_hashes({str(repo_root)!r}); "
            f"errs = s.check_context_doc_drift({str(repo_root)!r}, expected_hashes=h, actual_hashes=h); "
            "assert errs == [], errs; "
            "print(','.join(m for m in ('re', 'hashlib') if m in sys.modules))"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-c", probe],
            cwd=str(repo_root),
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(proc.stdout.strip(), "")

        # build_snapshot reads Cargo.toml once even when default-members is checked.
        crates = ["pqvcs-kernel", "pqvcs-wire"]
        clean_git = {
            "branch": "main",
            "head": "2290fcf0",
            "head_full": "2" * 40,
            "dirty_count": 0,
            "dirty_sample": [],
            "recent_commits": ["2290fcf0 test commit"],
        }
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), crates)
            (repo / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\n'
                'members = ["crates/pqvcs-kernel", "crates/pqvcs-wire"]\n'
                'default-members = ["crates/pqvcs-kernel"]\n',
                encoding="utf-8",
            )
            (repo / "docs" / "agent-context" / "conventions.md").write_text(
                "# Conventions\n\n- across all 1 `default-members`.\n", encoding="utf-8"
            )
            cargo_real = os.path.realpath(repo / "Cargo.toml")
            cargo_opens = 0
            real_open = builtins.open

            def counting_open(file: object, *args: object, **kwargs: object) -> object:
                nonlocal cargo_opens
                if isinstance(file, (str, os.PathLike)) and os.path.realpath(os.fspath(file)) == cargo_real:
                    cargo_opens += 1
                return real_open(file, *args, **kwargs)  # type: ignore[arg-type]

            with (
                mock.patch.object(stitch_snapshot, "collect_git_state", return_value=clean_git),
                mock.patch.object(stitch_snapshot, "collect_ord_cli", return_value=_sample_ord_cli()),
                mock.patch("builtins.open", side_effect=counting_open),
            ):
                stitch_snapshot.build_snapshot(repo, spannercg=_sample_spannercg(), compact=True)
            self.assertEqual(cargo_opens, 1)

        # _sha256 falls back cleanly to hashlib.sha256 when _sha2 is unavailable.
        sample = b"ordinality-sha2-fallback"
        expected = hashlib.sha256(sample).hexdigest()
        for mod in (stitch_snapshot._import_doc_drift(), stitch_snapshot._import_support()):
            with (
                mock.patch.dict(sys.modules, {"_sha2": None}),
                mock.patch.object(mod, "_SHA256_FN", None),
            ):
                self.assertEqual(mod._sha256(sample), expected)

    def test_string_scanners_preserve_edge_cases_and_tomllib_fallback(self) -> None:
        crates = ["pqvcs-kernel", "pqvcs-wire"]
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), crates)
            # Single-quoted default-members exercises tomllib fallback with preloaded raw text.
            (repo / "Cargo.toml").write_text(
                "[workspace]\n"
                "members = ['crates/pqvcs-kernel', 'crates/pqvcs-wire']\n"
                "default-members = ['crates/pqvcs-kernel']\n",
                encoding="utf-8",
            )
            (repo / "site").mkdir(parents=True, exist_ok=True)
            (repo / "site" / "smoke.mjs").write_text(
                "assert.equal(Object.keys(routes).length, 45, "
                "'Worker routes manifest must contain 45 routes (13 non-static + 32 fingerprinted static).');\n",
                encoding="utf-8",
            )
            (repo / "AGENTS.md").write_text(
                "# Agents\n"
                "Contact user@example.com or `@AGENTS.md`.\n"
                "```sh\n@AGENTS.md\n```\n"
                "See @.entire/guide.md.\n",
                encoding="utf-8",
            )
            (repo / "CLAUDE.md").write_text("Follow (@AGENTS.md).\n", encoding="utf-8")
            conventions = repo / "docs" / "agent-context" / "conventions.md"
            conventions.write_text(
                "# Conventions\n\n"
                "- Double backticks ignored: ``crates/does-not-exist/``, ``a`b``, `a``b`.\n"
                "- Fenced code ignored:\n```sh\n`crates/does-not-exist/` [bad](../missing.md)\n```\n"
                "- Non-boundary ignored: install 99 routes, x9 `default-members`.\n"
                "- Matching counts: 1 `default-members`, "
                "all 45 routes (13 non-static + 32 fingerprinted static), "
                "all 45 routes (13 non-static plus 32 static asset).\n",
                encoding="utf-8",
            )
            raw_cargo = (repo / "Cargo.toml").read_text(encoding="utf-8")
            self.assertEqual(
                stitch_snapshot.check_context_doc_drift(repo, cargo_toml_text=raw_cargo), []
            )
