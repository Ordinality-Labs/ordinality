"""Unit and workflow contract tests for scripts/check-pe-imports.py."""

from __future__ import annotations

import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts import check_pe_imports as CHECK_PE

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "scripts" / "check-pe-imports.py"


def build_synthetic_pe(
    *,
    eager_dlls: list[str],
    delay_dlls: list[str],
    pe32_plus: bool = True,
    delay_rva_based: bool = True,
) -> bytes:
    """Construct a minimal valid PE32 or PE32+ image with import tables."""
    image_base = 0x140000000 if pe32_plus else 0x00400000
    rdata_rva = 0x2000
    rdata_raw_ptr = 0x400

    # Build .rdata payload: eager import descriptors, delay descriptors, then DLL strings.
    payload = bytearray()

    eager_dir_rva = 0
    eager_dir_size = 0
    delay_dir_rva = 0
    delay_dir_size = 0

    eager_desc_offset = 0
    if eager_dlls:
        eager_dir_rva = rdata_rva + len(payload)
        eager_desc_offset = len(payload)
        eager_dir_size = (len(eager_dlls) + 1) * 20
        payload.extend(b"\x00" * eager_dir_size)

    delay_desc_offset = 0
    if delay_dlls:
        delay_dir_rva = rdata_rva + len(payload)
        delay_desc_offset = len(payload)
        delay_dir_size = (len(delay_dlls) + 1) * 32
        payload.extend(b"\x00" * delay_dir_size)

    for idx, dll in enumerate(eager_dlls):
        name_rva = rdata_rva + len(payload)
        payload.extend(dll.encode("ascii") + b"\x00")
        struct.pack_into("<5I", payload, eager_desc_offset + idx * 20, 0, 0, 0, name_rva, 0)

    for idx, dll in enumerate(delay_dlls):
        name_rva = rdata_rva + len(payload)
        payload.extend(dll.encode("ascii") + b"\x00")
        attrs = 1 if delay_rva_based else 0
        name_field = name_rva if delay_rva_based else (image_base + name_rva)
        struct.pack_into(
            "<8I",
            payload,
            delay_desc_offset + idx * 32,
            attrs,
            name_field,
            0,
            0,
            0,
            0,
            0,
            0,
        )

    # Headers
    dos_header = bytearray(0x80)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x80)

    num_data_dirs = 16
    if pe32_plus:
        opt_header = bytearray(112 + num_data_dirs * 8)
        struct.pack_into("<H", opt_header, 0, CHECK_PE.PE32_PLUS_MAGIC)
        struct.pack_into("<Q", opt_header, 24, image_base)
        struct.pack_into("<I", opt_header, 108, num_data_dirs)
        data_dir_off = 112
    else:
        opt_header = bytearray(96 + num_data_dirs * 8)
        struct.pack_into("<H", opt_header, 0, CHECK_PE.PE32_MAGIC)
        struct.pack_into("<I", opt_header, 28, image_base)
        struct.pack_into("<I", opt_header, 92, num_data_dirs)
        data_dir_off = 96

    struct.pack_into("<II", opt_header, data_dir_off + 1 * 8, eager_dir_rva, eager_dir_size)
    struct.pack_into("<II", opt_header, data_dir_off + 13 * 8, delay_dir_rva, delay_dir_size)

    pe_sig = b"PE\x00\x00"
    coff_header = struct.pack(
        "<HHIIIHH",
        0x8664 if pe32_plus else 0x014C,
        1,  # NumberOfSections
        0,
        0,
        0,
        len(opt_header),
        0x0022,
    )

    sec_header = bytearray(40)
    sec_header[0:6] = b".rdata"
    struct.pack_into(
        "<IIII",
        sec_header,
        8,
        len(payload),
        rdata_rva,
        len(payload),
        rdata_raw_ptr,
    )

    headers = bytes(dos_header) + pe_sig + coff_header + bytes(opt_header) + bytes(sec_header)
    assert len(headers) <= rdata_raw_ptr
    padding = b"\x00" * (rdata_raw_ptr - len(headers))
    return headers + padding + bytes(payload)


class CheckPeImportsTests(unittest.TestCase):
    def test_clean_pe32_plus_binary_passes(self) -> None:
        raw = build_synthetic_pe(
            eager_dlls=["KERNEL32.dll", "bcryptprimitives.dll", "ntdll.dll"],
            delay_dlls=["ADVAPI32.dll", "WS2_32.dll"],
        )
        imports = CHECK_PE.parse_pe_imports(raw)
        self.assertEqual(imports.eager, ("KERNEL32.dll", "bcryptprimitives.dll", "ntdll.dll"))
        self.assertEqual(imports.delay_load, ("ADVAPI32.dll", "WS2_32.dll"))

        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "ord.exe"
            exe.write_bytes(raw)
            res = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--forbid-eager",
                    "shell32.dll",
                    "--forbid-eager",
                    "userenv.dll",
                    "--forbid-eager",
                    "ws2_32.dll",
                    "--require-delayload",
                    "ws2_32.dll",
                    str(exe),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertIn("KERNEL32.dll", res.stdout)
            self.assertIn("WS2_32.dll", res.stdout)

    def test_eager_shell32_fails_case_insensitively(self) -> None:
        raw = build_synthetic_pe(
            eager_dlls=["KERNEL32.dll", "SHELL32.dll"],
            delay_dlls=["ws2_32.dll"],
        )
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "pqvcs-sign.exe"
            exe.write_bytes(raw)
            res = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--forbid-eager",
                    "shell32.dll",
                    "--forbid-eager",
                    "ws2_32.dll",
                    "--require-delayload",
                    "ws2_32.dll",
                    str(exe),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 1)
            self.assertIn("forbidden eager PE import found: shell32.dll", res.stderr)

    def test_eager_ws2_32_fails_case_insensitively(self) -> None:
        raw = build_synthetic_pe(
            eager_dlls=["KERNEL32.dll", "WS2_32.dll"],
            delay_dlls=[],
        )
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "ord.exe"
            exe.write_bytes(raw)
            res = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--forbid-eager",
                    "shell32.dll",
                    "--forbid-eager",
                    "ws2_32.dll",
                    "--require-delayload",
                    "ws2_32.dll",
                    str(exe),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 1)
            self.assertIn("forbidden eager PE import found: ws2_32.dll", res.stderr)
            self.assertIn("required delay-load PE import missing: ws2_32.dll", res.stderr)

    def test_eager_userenv_fails_case_insensitively(self) -> None:
        raw = build_synthetic_pe(
            eager_dlls=["KERNEL32.dll", "USERENV.dll"],
            delay_dlls=["WS2_32.dll"],
        )
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "ord.exe"
            exe.write_bytes(raw)
            res = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--forbid-eager",
                    "shell32.dll",
                    "--forbid-eager",
                    "userenv.dll",
                    "--forbid-eager",
                    "ws2_32.dll",
                    "--require-delayload",
                    "ws2_32.dll",
                    str(exe),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 1)
            self.assertIn("forbidden eager PE import found: userenv.dll", res.stderr)

    def test_pe32_va_based_delay_load_parses(self) -> None:
        raw = build_synthetic_pe(
            eager_dlls=["KERNEL32.dll"],
            delay_dlls=["ws2_32.dll"],
            pe32_plus=False,
            delay_rva_based=False,
        )
        imports = CHECK_PE.parse_pe_imports(raw)
        self.assertEqual(imports.eager, ("KERNEL32.dll",))
        self.assertEqual(imports.delay_load, ("ws2_32.dll",))

    def test_invalid_or_missing_binary_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "not-a-pe.exe"
            bad.write_bytes(b"not a PE binary")
            _, errors = CHECK_PE.check_binary(bad, ["shell32.dll"], ["ws2_32.dll"])
            self.assertTrue(any("not a valid PE file" in e for e in errors))

            missing = Path(tmp) / "missing.exe"
            _, missing_errors = CHECK_PE.check_binary(missing, ["shell32.dll"], [])
            self.assertTrue(any("file not found" in e for e in missing_errors))

    def test_release_workflows_enforce_windows_pe_import_checks(self) -> None:
        for rel, expected_invocations in (
            (".github/workflows/release.yml", 1),
            (".github/workflows/preview-release.yml", 2),
        ):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertEqual(
                text.count("scripts/check-pe-imports.py"),
                expected_invocations,
                f"{rel} must invoke check-pe-imports.py {expected_invocations} time(s)",
            )
            self.assertEqual(
                text.count("--forbid-eager shell32.dll"),
                expected_invocations,
                f"{rel} must forbid eager shell32.dll in every Windows PE check",
            )
            self.assertEqual(
                text.count("--forbid-eager userenv.dll"),
                expected_invocations,
                f"{rel} must forbid eager userenv.dll in every Windows PE check",
            )
            self.assertEqual(
                text.count("--forbid-eager ws2_32.dll"),
                expected_invocations,
                f"{rel} must forbid eager ws2_32.dll in every Windows PE check",
            )
            self.assertEqual(
                text.count("--require-delayload ws2_32.dll"),
                expected_invocations,
                f"{rel} must require delay-loaded ws2_32.dll in every Windows PE check",
            )


if __name__ == "__main__":
    unittest.main()
