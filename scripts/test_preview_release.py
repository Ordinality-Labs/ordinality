#!/usr/bin/env python3
"""Unit tests for preview prerelease publishing, binary fetching, and cold-runner CI."""

from __future__ import annotations

import functools
import hashlib
import http.server
import os
import re
import socketserver
import stat
import subprocess
import tarfile
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FETCH_SCRIPT = ROOT / "actions" / "fetch-preview-binary.sh"
RELEASE_WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
LEGACY_PREVIEW_WORKFLOW = ROOT / ".github" / "workflows" / "preview-release.yml"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
SIGN_ACTION = ROOT / "actions" / "sign" / "action.yml"
VERIFY_ACTION = ROOT / "actions" / "verify-proof" / "action.yml"


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def start_file_server(directory: Path) -> tuple[socketserver.TCPServer, str]:
    handler = functools.partial(QuietHandler, directory=str(directory))
    server = socketserver.TCPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


def build_mock_preview_archive(
    server_dir: Path,
    tag: str,
    binary_name: str,
    payload: bytes = b"#!/bin/sh\necho mock-preview-binary\n",
) -> tuple[str, str]:
    archive_name = f"{binary_name}-{tag}-x86_64-unknown-linux-gnu.tar.gz"
    archive_path = server_dir / archive_name

    with tempfile.TemporaryDirectory() as stage_tmp:
        bin_path = Path(stage_tmp) / binary_name
        bin_path.write_bytes(payload)
        bin_path.chmod(0o755)
        with tarfile.open(archive_path, "w:gz") as tf:
            tf.add(bin_path, arcname=binary_name)

    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    (server_dir / "SHA256SUMS").write_text(
        f"{digest}  {archive_name}\n", encoding="utf-8"
    )
    return archive_name, digest


def build_mock_unified_preview_archive(
    server_dir: Path,
    tag: str,
    binary_name: str,
    target: str = "x86_64-unknown-linux-gnu",
    ext: str = "tar.gz",
    exe_ext: str = "",
    payload: bytes = b"#!/bin/sh\necho mock-unified-preview-binary\n",
) -> tuple[str, str]:
    archive_name = f"{binary_name}-{tag}-{target}.{ext}"
    archive_path = server_dir / archive_name

    with tempfile.TemporaryDirectory() as stage_tmp:
        bin_path = Path(stage_tmp) / f"{binary_name}{exe_ext}"
        bin_path.write_bytes(payload)
        bin_path.chmod(0o755)
        if ext == "tar.gz":
            with tarfile.open(archive_path, "w:gz") as tf:
                tf.add(bin_path, arcname=f"{binary_name}{exe_ext}")
        else:
            with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.write(bin_path, arcname=f"{binary_name}{exe_ext}")

    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    (server_dir / "SHA256SUMS").write_text(
        f"{digest}  {archive_name}\n", encoding="utf-8"
    )
    return archive_name, digest


def parse_github_output(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


class FetchPreviewBinaryTests(unittest.TestCase):
    def run_fetch(
        self,
        binary: str,
        dest: Path,
        gh_output: Path,
        extra_env: dict[str, str],
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.pop("ORDINALITY_RELEASE_BASE_URL", None)
        env.pop("ORDINALITY_RELEASE_TAG", None)
        env.pop("GITHUB_ACTION_REF", None)
        env.pop("INPUT_BUILD_FROM_SOURCE", None)
        env["RUNNER_OS"] = "Linux"
        env["RUNNER_ARCH"] = "X64"
        env["GITHUB_OUTPUT"] = str(gh_output)
        env.update(extra_env)
        return subprocess.run(
            ["bash", str(FETCH_SCRIPT), "--binary", binary, "--dest", str(dest)],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_downloads_verifies_and_installs_matching_preview_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            server_dir = tmp_path / "server"
            server_dir.mkdir()
            build_mock_preview_archive(server_dir, "v0.1.0-preview.1", "pqvcs-sign")

            server, base_url = start_file_server(server_dir)
            try:
                dest = tmp_path / "dest"
                gh_output = tmp_path / "gh.out"
                gh_output.write_text("", encoding="utf-8")
                proc = self.run_fetch(
                    "pqvcs-sign",
                    dest,
                    gh_output,
                    {
                        "ORDINALITY_RELEASE_BASE_URL": base_url,
                        "ORDINALITY_RELEASE_TAG": "v0.1.0-preview.1",
                        "RUNNER_TEMP": str(tmp_path),
                    },
                )
            finally:
                server.shutdown()
                server.server_close()

            self.assertEqual(proc.returncode, 0, proc.stderr)
            outputs = parse_github_output(gh_output)
            self.assertEqual(outputs["used-binary"], "true")
            self.assertEqual(outputs["release-tag"], "v0.1.0-preview.1")
            installed = Path(outputs["bin"])
            self.assertTrue(installed.is_file())
            self.assertTrue(bool(installed.stat().st_mode & stat.S_IXUSR))

    def test_fails_closed_on_checksum_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            server_dir = tmp_path / "server"
            server_dir.mkdir()
            archive_name, _ = build_mock_preview_archive(
                server_dir, "v0.1.0-preview.1", "ord"
            )
            (server_dir / "SHA256SUMS").write_text(
                f"{'0' * 64}  {archive_name}\n", encoding="utf-8"
            )

            server, base_url = start_file_server(server_dir)
            try:
                dest = tmp_path / "dest"
                gh_output = tmp_path / "gh.out"
                gh_output.write_text("", encoding="utf-8")
                proc = self.run_fetch(
                    "ord",
                    dest,
                    gh_output,
                    {
                        "ORDINALITY_RELEASE_BASE_URL": base_url,
                        "ORDINALITY_RELEASE_TAG": "v0.1.0-preview.1",
                        "RUNNER_TEMP": str(tmp_path),
                    },
                )
            finally:
                server.shutdown()
                server.server_close()

            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("SHA-256 checksum mismatch", proc.stderr)
            self.assertFalse((dest / "ord").exists())

    def test_fails_closed_when_archive_missing_from_sha256sums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            server_dir = tmp_path / "server"
            server_dir.mkdir()
            build_mock_preview_archive(server_dir, "v0.1.0-preview.1", "ord")
            (server_dir / "SHA256SUMS").write_text(
                f"{'a' * 64}  unrelated-file.tar.gz\n", encoding="utf-8"
            )

            server, base_url = start_file_server(server_dir)
            try:
                dest = tmp_path / "dest"
                gh_output = tmp_path / "gh.out"
                gh_output.write_text("", encoding="utf-8")
                proc = self.run_fetch(
                    "ord",
                    dest,
                    gh_output,
                    {
                        "ORDINALITY_RELEASE_BASE_URL": base_url,
                        "ORDINALITY_RELEASE_TAG": "v0.1.0-preview.1",
                        "RUNNER_TEMP": str(tmp_path),
                    },
                )
            finally:
                server.shutdown()
                server.server_close()

            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("does not contain a valid SHA-256 entry", proc.stderr)
            self.assertFalse((dest / "ord").exists())

    def test_downloads_verifies_and_installs_unified_preview_binary_across_targets(self) -> None:
        cases = (
            ("Linux", "X64", "x86_64-unknown-linux-gnu", "tar.gz", ""),
            ("Linux", "ARM64", "aarch64-unknown-linux-gnu", "tar.gz", ""),
            ("macOS", "ARM64", "aarch64-apple-darwin", "tar.gz", ""),
            ("Windows", "X64", "x86_64-pc-windows-msvc", "zip", ".exe"),
            ("Windows", "ARM64", "aarch64-pc-windows-msvc", "zip", ".exe"),
        )
        for runner_os, runner_arch, target, ext, exe_ext in cases:
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                server_dir = tmp_path / "server"
                server_dir.mkdir()
                build_mock_unified_preview_archive(
                    server_dir,
                    "v0.1.0-preview.2",
                    "ord",
                    target=target,
                    ext=ext,
                    exe_ext=exe_ext,
                )

                server, base_url = start_file_server(server_dir)
                try:
                    dest = tmp_path / "dest"
                    gh_output = tmp_path / "gh.out"
                    gh_output.write_text("", encoding="utf-8")
                    proc = self.run_fetch(
                        "ord",
                        dest,
                        gh_output,
                        {
                            "RUNNER_OS": runner_os,
                            "RUNNER_ARCH": runner_arch,
                            "ORDINALITY_RELEASE_BASE_URL": base_url,
                            "INPUT_VERSION": "v0.1.0-preview.2",
                            "RUNNER_TEMP": str(tmp_path),
                        },
                    )
                finally:
                    server.shutdown()
                    server.server_close()

                self.assertEqual(proc.returncode, 0, proc.stderr)
                outputs = parse_github_output(gh_output)
                self.assertEqual(outputs["used-binary"], "true")
                self.assertEqual(outputs["release-tag"], "v0.1.0-preview.2")
                installed = Path(outputs["bin"])
                self.assertTrue(installed.is_file())
                self.assertEqual(installed.name, f"ord{exe_ext}")
                self.assertTrue(bool(installed.stat().st_mode & stat.S_IXUSR))

    def test_falls_back_cleanly_on_404_build_from_source_and_unsupported_os(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            empty_dir = tmp_path / "empty"
            empty_dir.mkdir()
            server, base_url = start_file_server(empty_dir)
            try:
                # 1. HTTP 404 fallback
                gh_404 = tmp_path / "gh_404.out"
                gh_404.write_text("", encoding="utf-8")
                proc_404 = self.run_fetch(
                    "ord",
                    tmp_path / "dest404",
                    gh_404,
                    {
                        "ORDINALITY_RELEASE_BASE_URL": base_url,
                        "ORDINALITY_RELEASE_TAG": "v0.1.0-preview.1",
                        "RUNNER_TEMP": str(tmp_path),
                    },
                )
                self.assertEqual(proc_404.returncode, 0, proc_404.stderr)
                self.assertEqual(parse_github_output(gh_404)["used-binary"], "false")

                # 2. Explicit build-from-source=true fallback
                gh_src = tmp_path / "gh_src.out"
                gh_src.write_text("", encoding="utf-8")
                proc_src = self.run_fetch(
                    "pqvcs-sign",
                    tmp_path / "destsrc",
                    gh_src,
                    {
                        "INPUT_BUILD_FROM_SOURCE": "true",
                        "ORDINALITY_RELEASE_TAG": "v0.1.0-preview.1",
                        "RUNNER_TEMP": str(tmp_path),
                    },
                )
                self.assertEqual(proc_src.returncode, 0, proc_src.stderr)
                self.assertEqual(parse_github_output(gh_src)["used-binary"], "false")

                # 3. Unsupported OS fallback
                gh_bsd = tmp_path / "gh_bsd.out"
                gh_bsd.write_text("", encoding="utf-8")
                proc_bsd = self.run_fetch(
                    "ord",
                    tmp_path / "destbsd",
                    gh_bsd,
                    {
                        "RUNNER_OS": "FreeBSD",
                        "ORDINALITY_RELEASE_TAG": "v0.1.0-preview.1",
                        "RUNNER_TEMP": str(tmp_path),
                    },
                )
                self.assertEqual(proc_bsd.returncode, 0, proc_bsd.stderr)
                self.assertEqual(parse_github_output(gh_bsd)["used-binary"], "false")
            finally:
                server.shutdown()
                server.server_close()


class PreviewReleaseContractTests(unittest.TestCase):
    def test_preview_release_workflow_contracts(self) -> None:
        self.assertFalse(
            LEGACY_PREVIEW_WORKFLOW.exists(),
            "preview-release.yml must be consolidated into release.yml",
        )
        text = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("v*.*.*", text)
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("--profile release-dist", text)
        self.assertIn("-Profile release-dist", text)
        self.assertIn("scripts/repro-record.ps1", text)
        self.assertIn("uses: ./actions/compare-repro-records", text)
        self.assertIn("actions/attest-build-provenance@", text)
        self.assertIn("SHA256SUMS", text)
        self.assertNotIn("SHA256SUMS.txt", text)
        self.assertIn("subject-checksums: dist/SHA256SUMS", text)
        self.assertIn("--prerelease", text)
        self.assertIn("ghcr.io/ordinality-labs/ordinality", text)
        self.assertIn(":preview", text)
        self.assertIn("os: macos-15", text)
        for target in (
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ):
            self.assertIn(target, text)
        self.assertNotIn("x86_64-apple-darwin", text)
        self.assertNotIn("macos-15-intel", text)
        self.assertIn("ord-${TAG}-${TARGET}.tar.gz", text)
        self.assertIn("pqvcs-sign-${TAG}-${TARGET}.tar.gz", text)
        self.assertIn("needs: [resolve, build, verify_windows_repro]", text)
        self.assertIn("ad-hoc signed / unsigned", text)
        self.assertNotIn("Prebuilt macOS binaries are not published", text)
        self.assertIn("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", text)
        self.assertIn("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS", text)
        self.assertIn("-C link-arg=-Wl,-z,pack-relative-relocs", text)
        self.assertIn("readelf -d", text)
        self.assertIn("(RELR)", text)
        self.assertIn("(RELRSZ)", text)

        dockerfile_text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", dockerfile_text)
        self.assertIn("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS", dockerfile_text)
        self.assertIn("-C link-arg=-Wl,-z,pack-relative-relocs", dockerfile_text)
        self.assertIn("readelf -d", dockerfile_text)
        self.assertIn("(RELR)", dockerfile_text)
        self.assertIn("(RELRSZ)", dockerfile_text)

    def test_cold_runner_jobs_omit_setup_rust_toolchain(self) -> None:
        text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        def job_body(job_name: str) -> str:
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            return match.group(1)

        sign_cold_body = job_body("linux_sign_action_cold")
        self.assertNotIn("./actions/setup-rust-toolchain", sign_cold_body)
        self.assertIn('build-from-source: "true"', sign_cold_body)
        self.assertIn("fetch-preview-binary.sh", sign_cold_body)

        verify_cold_body = job_body("linux_verify_proof_action_cold")
        self.assertIn("needs: [scope]", verify_cold_body)
        self.assertNotIn("./actions/setup-rust-toolchain", verify_cold_body)
        self.assertNotIn("sccache", verify_cold_body)
        self.assertNotIn("aws-lc-prefix", verify_cold_body)
        self.assertNotIn("./actions/cargo-registry-cache", verify_cold_body)
        self.assertIn('cache: "false"', verify_cold_body)
        self.assertIn('build-from-source: "true"', verify_cold_body)
        self.assertIn("fetch-preview-binary.sh", verify_cold_body)

        sign_cold_body = job_body("linux_sign_action_cold")
        self.assertIn("needs: [scope]", sign_cold_body)
        self.assertNotIn("sign-action-cold-fixtures", sign_cold_body)
        self.assertIn("crates/pqvcs-kernel/vectors/onramp/secret-key-rfc-composite.txt", sign_cold_body)
        self.assertIn('rm -rf "$stage" "$RUNNER_TEMP/pqvcs-sign-target"', sign_cold_body)
        self.assertLess(
            sign_cold_body.index("id: sign_source"),
            sign_cold_body.index("id: sign_binary"),
        )

        linux_body = job_body("linux")
        self.assertIn("linux_sign_action_cold", linux_body)
        self.assertIn("linux_verify_proof_action_cold", linux_body)

    def test_starter_workflows_and_docs_have_no_placeholder_shas(self) -> None:
        targets = (
            ROOT / "examples" / "ci" / "sign-release.yml",
            ROOT / "examples" / "ci" / "verify-proofs.yml",
            ROOT / "actions" / "sign" / "README.md",
            ROOT / "actions" / "verify-proof" / "README.md",
            ROOT / "docs" / "onramp" / "README.md",
        )
        for path in targets:
            content = path.read_text(encoding="utf-8")
            self.assertNotIn("<full commit SHA>", content, str(path))
            self.assertIn("# v0.1.0-preview.1", content, str(path))

    def test_cargo_toml_preserves_publish_false(self) -> None:
        cargo_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn("publish = false", cargo_toml)

    def test_sign_action_isolates_signing_key_from_prebuilt_download(self) -> None:
        text = SIGN_ACTION.read_text(encoding="utf-8")
        match = re.search(
            r"- name: Download and verify preview pqvcs-sign binary\n(.*?)(?=\n    - name: )",
            text,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(match)
        assert match is not None
        step_body = match.group(1)
        self.assertNotIn("INPUT_KEY:", step_body)
        self.assertNotIn("PQVCS_SIGNING_KEY:", step_body)
        self.assertIn("env -u PQVCS_SIGNING_KEY -u INPUT_KEY", step_body)

    def test_latest_resolution_falls_back_to_published_prerelease(self) -> None:
        install_sh = ROOT / "scripts" / "install-ord.sh"
        fetch_sh = ROOT / "scripts" / "fetch-release-binary.sh"
        fake_ord_payload = (
            b'#!/bin/sh\n'
            b'if [ "$1" = "version" ] && [ "$2" = "--json" ]; then\n'
            b'    printf \'{"schema":"ordinality.cli.v1","command":"version","ok":true,"data":{"product":"Ordinality","binary":"ord","version":"0.1.0"}}\\n\'\n'
            b'    exit 0\n'
            b'fi\n'
            b'exit 0\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_root = tmp_path / "mock-gh"
            dl_dir = mock_root / "Ordinality-Labs" / "ordinality" / "releases" / "download" / "v0.1.0-preview.1"
            api_dir = mock_root / "repos" / "Ordinality-Labs" / "ordinality"
            dl_dir.mkdir(parents=True)
            api_dir.mkdir(parents=True)
            build_mock_preview_archive(dl_dir, "v0.1.0-preview.1", "ord", payload=fake_ord_payload)
            (api_dir / "releases").write_text(
                '[{"tag_name":"v0.1.0-draft","draft":true,"prerelease":true},'
                '{"tag_name":"v0.1.0-preview.1","draft":false,"prerelease":true}]\n',
                encoding="utf-8",
            )
            server, base_url = start_file_server(mock_root)
            try:
                prefix = tmp_path / "prefix"
                proc = subprocess.run(
                    ["bash", str(install_sh), "--alias-only", "--skip-attestation", "--prefix", str(prefix)],
                    env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "ORD_GITHUB_WEB_URL": base_url, "ORD_GITHUB_API_URL": base_url},
                    capture_output=True, text=True,
                )
                self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
                self.assertTrue((prefix / "ordinality").is_file())

                gh_out = tmp_path / "gh-pre.out"
                gh_out.write_text("", encoding="utf-8")
                proc_fetch = subprocess.run(
                    ["bash", str(fetch_sh), "--tool", "ord", "--dest", str(tmp_path / "dest"), "--version", "latest", "--verify-attestation", "false"],
                    env={"PATH": "/usr/bin:/bin", "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64", "GITHUB_OUTPUT": str(gh_out), "ORD_GITHUB_WEB_URL": base_url, "ORD_GITHUB_API_URL": base_url},
                    capture_output=True, text=True,
                )
                self.assertEqual(proc_fetch.returncode, 0, proc_fetch.stderr)
                outputs = dict(
                    line.split("=", 1)
                    for line in gh_out.read_text(encoding="utf-8").splitlines()
                    if "=" in line
                )
                self.assertEqual(outputs["release-tag"], "v0.1.0-preview.1")
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
