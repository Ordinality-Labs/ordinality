#!/usr/bin/env python3
"""Unit tests for scripts/update_third_party_notice.py."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts import update_third_party_notice as NOTICE_GEN


def _write_fixture_workspace(tmp_dir: Path) -> tuple[Path, Path, Path]:
    """Create a minimal Cargo.lock, aws-lc-sys LICENSE, and cargo metadata JSON fixture."""
    aws_dir = tmp_dir / "vendor" / "aws-lc-sys-0.47.0"
    aws_dir.mkdir(parents=True)
    (aws_dir / "LICENSE").write_text("AWS-LC Fixture License Text\n", encoding="utf-8")

    (tmp_dir / "Cargo.lock").write_text(
        "\n".join(
            [
                "version = 4",
                "",
                "[[package]]",
                'name = "demo-bin"',
                'version = "0.1.0"',
                "",
                "[[package]]",
                'name = "aws-lc-sys"',
                'version = "0.47.0"',
                "",
                "[[package]]",
                'name = "zstd"',
                'version = "0.14.6"',
                "",
            ]
        ),
        encoding="utf-8",
    )

    ws_id = "path+file:///repo/crates/demo-bin#0.1.0"
    aws_id = "registry+https://crates.io#aws-lc-sys@0.47.0"
    zstd_id = "registry+https://crates.io#zstd@0.14.6"
    dev_id = "registry+https://crates.io#dev-only@1.0.0"

    metadata = {
        "workspace_members": [ws_id],
        "packages": [
            {
                "id": ws_id,
                "name": "demo-bin",
                "version": "0.1.0",
                "manifest_path": str(tmp_dir / "crates" / "demo-bin" / "Cargo.toml"),
                "targets": [{"name": "demo-bin", "kind": ["bin"]}],
            },
            {
                "id": aws_id,
                "name": "aws-lc-sys",
                "version": "0.47.0",
                "license": "ISC AND (Apache-2.0 OR ISC) AND OpenSSL",
                "repository": "https://github.com/aws/aws-lc-rs",
                "manifest_path": str(aws_dir / "Cargo.toml"),
                "targets": [{"name": "aws_lc_sys", "kind": ["lib"]}],
            },
            {
                "id": zstd_id,
                "name": "zstd",
                "version": "0.14.6",
                "license": "MIT",
                "repository": "https://github.com/gyscos/zstd-rs",
                "manifest_path": str(tmp_dir / "vendor" / "zstd-0.14.6" / "Cargo.toml"),
                "targets": [{"name": "zstd", "kind": ["lib"]}],
            },
            {
                "id": dev_id,
                "name": "dev-only",
                "version": "1.0.0",
                "license": "MIT",
                "manifest_path": str(tmp_dir / "vendor" / "dev-only-1.0.0" / "Cargo.toml"),
                "targets": [{"name": "dev_only", "kind": ["lib"]}],
            },
        ],
        "resolve": {
            "nodes": [
                {
                    "id": ws_id,
                    "deps": [
                        {"pkg": aws_id, "dep_kinds": [{"kind": None}]},
                        {"pkg": zstd_id, "dep_kinds": [{"kind": None}]},
                        {"pkg": dev_id, "dep_kinds": [{"kind": "dev"}]},
                    ],
                },
                {"id": aws_id, "deps": []},
                {"id": zstd_id, "deps": []},
                {"id": dev_id, "deps": []},
            ]
        },
    }
    metadata_path = tmp_dir / "metadata.json"
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
    notice_path = tmp_dir / "NOTICE"
    return tmp_dir, metadata_path, notice_path


class UpdateThirdPartyNoticeTests(unittest.TestCase):
    def test_check_passes_on_fresh_notice_and_fails_on_stale_content_with_metadata_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, metadata_path, notice_path = _write_fixture_workspace(Path(tmp))
            with (
                mock.patch.object(NOTICE_GEN, "ROOT", root),
                mock.patch.object(NOTICE_GEN, "NOTICE", notice_path),
                mock.patch.object(NOTICE_GEN.subprocess, "run", side_effect=AssertionError("cargo must not be invoked")),
            ):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc_write = NOTICE_GEN.main(["--metadata-path", str(metadata_path)])
                self.assertEqual(rc_write, 0, stderr.getvalue())
                self.assertTrue(notice_path.is_file())
                written = notice_path.read_text(encoding="utf-8")
                self.assertIn("demo-bin::demo-bin", written)
                self.assertIn("The resulting list has 2 packages.", written)
                self.assertIn("zstd 0.14.6", written)
                self.assertIn("AWS-LC Fixture License Text", written)
                self.assertNotIn("dev-only", written)

                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc_fresh = NOTICE_GEN.main(["--check", "--metadata-path", str(metadata_path)])
                self.assertEqual(rc_fresh, 0, stderr.getvalue())
                self.assertIn("NOTICE is up to date", stdout.getvalue())

                notice_path.write_text(written + "\nstale line\n", encoding="utf-8")
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc_stale = NOTICE_GEN.main(["--check", "--metadata-path", str(metadata_path)])
                self.assertEqual(rc_stale, 1)
                self.assertIn("NOTICE is stale; run scripts/update-third-party-notice.py", stderr.getvalue())

    def test_default_load_ignores_ord_cargo_metadata_path_and_prefers_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, metadata_path, notice_path = _write_fixture_workspace(Path(tmp))
            fixture_json = metadata_path.read_text(encoding="utf-8")
            bogus_all_features = root / "all-features-metadata.json"
            bogus_all_features.write_text('{"workspace_members": [], "packages": [], "resolve": {"nodes": []}}', encoding="utf-8")

            calls: list[list[str]] = []

            def fake_run(cmd: list[str], **_kwargs: object) -> mock.Mock:
                calls.append(cmd)
                return mock.Mock(returncode=0, stdout=fixture_json, stderr="")

            with (
                mock.patch.object(NOTICE_GEN, "ROOT", root),
                mock.patch.object(NOTICE_GEN, "NOTICE", notice_path),
                mock.patch.dict(os.environ, {"ORD_CARGO_METADATA_PATH": str(bogus_all_features)}),
                mock.patch.object(NOTICE_GEN.subprocess, "run", side_effect=fake_run),
            ):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(NOTICE_GEN.main([]), 0)
                    self.assertEqual(NOTICE_GEN.main(["--check"]), 0)
            self.assertEqual(
                calls,
                [
                    ["cargo", "metadata", "--locked", "--format-version", "1", "--offline"],
                    ["cargo", "metadata", "--locked", "--format-version", "1", "--offline"],
                ],
            )

    def test_default_load_falls_back_to_fetch_when_offline_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, metadata_path, notice_path = _write_fixture_workspace(Path(tmp))
            fixture_json = metadata_path.read_text(encoding="utf-8")
            calls: list[list[str]] = []

            def fake_run(cmd: list[str], **_kwargs: object) -> mock.Mock:
                calls.append(cmd)
                if "--offline" in cmd:
                    return mock.Mock(returncode=101, stdout="", stderr="offline cache miss")
                if cmd[:2] == ["cargo", "fetch"]:
                    return mock.Mock(returncode=0, stdout="", stderr="")
                return mock.Mock(returncode=0, stdout=fixture_json, stderr="")

            with (
                mock.patch.object(NOTICE_GEN, "ROOT", root),
                mock.patch.object(NOTICE_GEN, "NOTICE", notice_path),
                mock.patch.object(NOTICE_GEN.subprocess, "run", side_effect=fake_run),
            ):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(NOTICE_GEN.main([]), 0)
            self.assertEqual(
                calls,
                [
                    ["cargo", "metadata", "--locked", "--format-version", "1", "--offline"],
                    ["cargo", "fetch", "--locked"],
                    ["cargo", "metadata", "--locked", "--format-version", "1"],
                ],
            )


if __name__ == "__main__":
    unittest.main()
