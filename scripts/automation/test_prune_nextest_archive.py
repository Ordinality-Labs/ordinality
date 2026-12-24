#!/usr/bin/env python3
"""Unit tests for scripts/prune_nextest_archive.py."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "prune_nextest_archive.py"

SPEC = importlib.util.spec_from_file_location("prune_nextest_archive", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)

# All 13 workspace binaries referenced via CARGO_BIN_EXE_* in crates/.
REFERENCED_BINARIES = (
    "backup_custody",
    "fake_git",
    "filter_process",
    "ord",
    "pqvcs-bench",
    "pqvcs-build-firewall",
    "pqvcs-evidence-gate-adapter",
    "pqvcs-hosted-service",
    "pqvcs-sign",
    "probe_git",
    "race_git",
    "real_os_fault_helper",
    "real_process_matrix_helper",
    "telemetry_server",
    "witness_operator",
)

UNREFERENCED_BINARIES = (
    "pqvcs-bench-compare",
    "pqvcs-m8-production-adapter",
    "pqvcs-m8-production-service",
)


def _add_bytes(tar: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mode = 0o755 if "/debug/" in name else 0o644
    tar.addfile(info, io.BytesIO(data))


def _build_synthetic_archive_tar(tar_path: Path) -> None:
    non_test_by_pkg: dict[str, list[dict[str, str]]] = {
        "pqvcs-bench 0.1.0": [
            {
                "name": "pqvcs-bench",
                "binary-platform": "target",
                "path": "debug/pqvcs-bench",
            },
            {
                "name": "pqvcs-bench-compare",
                "binary-platform": "target",
                "path": "debug/pqvcs-bench-compare",
            },
        ],
        "pqvcs-hosted-service 0.1.0": [
            {
                "name": "pqvcs-hosted-service",
                "binary-platform": "target",
                "path": "debug/pqvcs-hosted-service",
            },
            {
                "name": "backup_custody",
                "binary-platform": "target",
                "path": "debug/backup_custody",
            },
            {
                "name": "telemetry_server",
                "binary-platform": "target",
                "path": "debug/telemetry_server",
            },
            {
                "name": "witness_operator",
                "binary-platform": "target",
                "path": "debug/witness_operator",
            },
            {
                "name": "pqvcs-m8-production-adapter",
                "binary-platform": "target",
                "path": "debug/pqvcs-m8-production-adapter",
            },
            {
                "name": "pqvcs-m8-production-service",
                "binary-platform": "target",
                "path": "debug/pqvcs-m8-production-service",
            },
        ],
        "pqvcs-cli 0.1.0": [
            {"name": "ord", "binary-platform": "target", "path": "debug/ord"},
        ],
        "pqvcs-build-firewall 0.1.0": [
            {
                "name": "pqvcs-build-firewall",
                "binary-platform": "target",
                "path": "debug/pqvcs-build-firewall",
            },
        ],
        "pqvcs-evidence-gate-adapter 0.1.0": [
            {
                "name": "pqvcs-evidence-gate-adapter",
                "binary-platform": "target",
                "path": "debug/pqvcs-evidence-gate-adapter",
            },
        ],
        "pqvcs-sign 0.1.0": [
            {
                "name": "pqvcs-sign",
                "binary-platform": "target",
                "path": "debug/pqvcs-sign",
            },
        ],
        "pqvcs-test-git-shim 0.1.0": [
            {
                "name": "fake_git",
                "binary-platform": "target",
                "path": "debug/fake_git",
            },
            {
                "name": "filter_process",
                "binary-platform": "target",
                "path": "debug/filter_process",
            },
            {
                "name": "probe_git",
                "binary-platform": "target",
                "path": "debug/probe_git",
            },
            {
                "name": "race_git",
                "binary-platform": "target",
                "path": "debug/race_git",
            },
        ],
        "pqvcs-server-sim 0.1.0": [
            {
                "name": "real_os_fault_helper",
                "binary-platform": "target",
                "path": "debug/real_os_fault_helper",
            },
            {
                "name": "real_process_matrix_helper",
                "binary-platform": "target",
                "path": "debug/real_process_matrix_helper",
            },
        ],
    }

    # Include binary-target #[cfg(test)] harnesses to ensure they are preserved.
    rust_binaries = {
        "pqvcs-hosted-service::bin/pqvcs-hosted-service": {
            "binary-id": "pqvcs-hosted-service::bin/pqvcs-hosted-service",
            "binary-name": "pqvcs-hosted-service",
            "package-id": "pqvcs-hosted-service 0.1.0",
            "kind": "bin",
            "binary-path": "target/debug/deps/pqvcs_hosted_service-deadbeef",
        },
        "pqvcs-sign::bin/pqvcs-sign": {
            "binary-id": "pqvcs-sign::bin/pqvcs-sign",
            "binary-name": "pqvcs-sign",
            "package-id": "pqvcs-sign 0.1.0",
            "kind": "bin",
            "binary-path": "target/debug/deps/pqvcs_sign-cafebabe",
        },
        "pqvcs-bench::bin/pqvcs-bench-compare": {
            "binary-id": "pqvcs-bench::bin/pqvcs-bench-compare",
            "binary-name": "pqvcs-bench-compare",
            "package-id": "pqvcs-bench 0.1.0",
            "kind": "bin",
            "binary-path": "target/debug/deps/pqvcs_bench_compare-12345678",
        },
    }

    metadata = {
        "rust-build-meta": {
            "target-directory": "/workspace/target",
            "non-test-binaries": non_test_by_pkg,
        },
        "rust-binaries": rust_binaries,
    }

    with tarfile.open(tar_path, "w") as tar:
        _add_bytes(
            tar,
            "target/nextest/cargo-metadata.json",
            b'{"packages": []}\n',
        )
        _add_bytes(
            tar,
            "target/nextest/binaries-metadata.json",
            (json.dumps(metadata, indent=2) + "\n").encode("utf-8"),
        )
        for name in REFERENCED_BINARIES + UNREFERENCED_BINARIES:
            _add_bytes(tar, f"target/debug/{name}", f"elf:{name}".encode("utf-8"))
        for entry in rust_binaries.values():
            _add_bytes(
                tar,
                entry["binary-path"],
                f"test-harness:{entry['binary-name']}".encode("utf-8"),
            )


class PruneNextestArchiveTests(unittest.TestCase):
    def test_repo_scan_keeps_all_referenced_binaries_and_allows_three_unreferenced(
        self,
    ) -> None:
        referenced = MOD.find_referenced_binaries(REPO_ROOT)
        for expected in (
            "ord",
            "pqvcs-sign",
            "pqvcs-bench",
            "pqvcs-build-firewall",
            "pqvcs-evidence-gate-adapter",
            "pqvcs-hosted-service",
            "backup_custody",
            "telemetry_server",
            "witness_operator",
            "fake_git",
            "filter_process",
            "probe_git",
            "race_git",
            "real_os_fault_helper",
            "real_process_matrix_helper",
        ):
            self.assertIn(expected, referenced)

        to_prune, kept = MOD.select_prune_targets(
            MOD.DEFAULT_PRUNE_BINARIES, REPO_ROOT, referenced=referenced
        )
        self.assertEqual(to_prune, set(UNREFERENCED_BINARIES))
        self.assertEqual(kept, set())

    def test_select_prune_targets_drops_binary_if_test_adds_cargo_bin_exe_ref(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_repo = Path(tmp)
            test_rs = fake_repo / "crates" / "pqvcs-bench" / "tests" / "new_test.rs"
            test_rs.parent.mkdir(parents=True)
            test_rs.write_text(
                'let bin = env!("CARGO_BIN_EXE_pqvcs-bench-compare");\n'
                'let svc = std::env::var_os("NEXTEST_BIN_EXE_pqvcs-m8-production-service");\n',
                encoding="utf-8",
            )
            to_prune, kept = MOD.select_prune_targets(
                MOD.DEFAULT_PRUNE_BINARIES, fake_repo
            )
            self.assertEqual(to_prune, {"pqvcs-m8-production-adapter"})
            self.assertEqual(
                kept, {"pqvcs-bench-compare", "pqvcs-m8-production-service"}
            )

    def test_prune_tar_removes_only_three_unreferenced_non_test_binaries(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_tar = Path(tmp) / "in.tar"
            dst_tar = Path(tmp) / "out.tar"
            _build_synthetic_archive_tar(src_tar)

            removed_names, removed_members = MOD.prune_tar_file(
                src_tar, dst_tar, set(MOD.DEFAULT_PRUNE_BINARIES)
            )
            self.assertEqual(removed_names, sorted(UNREFERENCED_BINARIES))
            self.assertEqual(
                removed_members,
                sorted(f"target/debug/{name}" for name in UNREFERENCED_BINARIES),
            )

            with tarfile.open(dst_tar, "r") as tar:
                member_names = set(tar.getnames())
                meta_file = tar.extractfile("target/nextest/binaries-metadata.json")
                assert meta_file is not None
                updated_meta = json.loads(meta_file.read().decode("utf-8"))

            # The three unreferenced non-test binaries are removed.
            for name in UNREFERENCED_BINARIES:
                self.assertNotIn(f"target/debug/{name}", member_names)

            # All referenced non-test binaries remain intact.
            for name in REFERENCED_BINARIES:
                self.assertIn(f"target/debug/{name}", member_names)

            # All test binaries (including binary-target #[cfg(test)] harnesses) remain intact.
            self.assertIn(
                "target/debug/deps/pqvcs_hosted_service-deadbeef", member_names
            )
            self.assertIn("target/debug/deps/pqvcs_sign-cafebabe", member_names)
            self.assertIn(
                "target/debug/deps/pqvcs_bench_compare-12345678", member_names
            )
            self.assertIn(
                "pqvcs-hosted-service::bin/pqvcs-hosted-service",
                updated_meta["rust-binaries"],
            )
            self.assertIn(
                "pqvcs-sign::bin/pqvcs-sign", updated_meta["rust-binaries"]
            )
            self.assertIn(
                "pqvcs-bench::bin/pqvcs-bench-compare",
                updated_meta["rust-binaries"],
            )

            remaining_non_test_names = {
                entry["name"]
                for entries in updated_meta["rust-build-meta"][
                    "non-test-binaries"
                ].values()
                for entry in entries
            }
            self.assertEqual(remaining_non_test_names, set(REFERENCED_BINARIES))

    def test_prune_zstd_archive_invokes_multithreaded_level_6_and_replaces_atomically(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            args_log = tmp_path / "zstd_args.log"
            # Windows cannot run an extensionless script: use a .cmd shim around a .py stub.
            fake_zstd = bin_dir / ("zstd_stub.py" if os.name == "nt" else "zstd")
            if os.name == "nt":
                (bin_dir / "zstd.cmd").write_text(
                    f'@echo off\r\n"{sys.executable}" "%~dp0zstd_stub.py" %*\r\n',
                    encoding="utf-8",
                )
            fake_zstd.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                f"with open({str(args_log)!r}, 'a', encoding='utf-8') as log:\n"
                "    log.write(' '.join(sys.argv[1:]) + '\\n')\n"
                "if '-d' in sys.argv:\n"
                "    src = sys.argv[-1]\n"
                "    with open(src, 'rb') as f:\n"
                "        sys.stdout.buffer.write(f.read())\n"
                "else:\n"
                "    out_idx = sys.argv.index('-o') + 1\n"
                "    dst = sys.argv[out_idx]\n"
                "    with open(dst, 'wb') as f:\n"
                "        f.write(sys.stdin.buffer.read())\n",
                encoding="utf-8",
            )
            fake_zstd.chmod(fake_zstd.stat().st_mode | stat.S_IXUSR)

            archive_path = tmp_path / "linux-nextest-archive.tar.zst"
            _build_synthetic_archive_tar(archive_path)

            old_path = os.environ.get("PATH", "")
            os.environ["PATH"] = f"{bin_dir}{os.pathsep}{old_path}"
            real_popen = subprocess.Popen

            def popen_resolving_zstd(cmd, *args, **kwargs):
                # CreateProcess does not apply PATHEXT, so a bare "zstd" never finds zstd.cmd.
                if os.name == "nt" and cmd[0] == "zstd":
                    cmd = [shutil.which("zstd"), *cmd[1:]]
                return real_popen(cmd, *args, **kwargs)

            fake_repo = tmp_path / "repo"
            fake_repo.mkdir()
            try:
                with mock.patch.object(subprocess, "Popen", popen_resolving_zstd):
                    rc = MOD.main(
                        ["--archive", str(archive_path), "--repo-root", str(fake_repo)]
                    )
            finally:
                os.environ["PATH"] = old_path

            self.assertEqual(rc, 0)
            invocations = args_log.read_text(encoding="utf-8").splitlines()
            compress_calls = [line for line in invocations if "-o" in line]
            self.assertEqual(len(compress_calls), 1)
            self.assertIn("-T0", compress_calls[0])
            self.assertIn("-6", compress_calls[0])

            # Verify rewritten archive has the three binaries pruned and no leftover .tmp files.
            leftovers = list(tmp_path.glob("*.tmp"))
            self.assertEqual(leftovers, [])
            with tarfile.open(archive_path, "r") as tar:
                member_names = set(tar.getnames())
            for name in UNREFERENCED_BINARIES:
                self.assertNotIn(f"target/debug/{name}", member_names)
            for name in REFERENCED_BINARIES:
                self.assertIn(f"target/debug/{name}", member_names)


if __name__ == "__main__":
    unittest.main()
