#!/usr/bin/env python3
"""Verify Windows PE eager and delay-load DLL import directories.

Parses PE32 and PE32+ binaries using only the Python standard library so CI
release workflows on both x86_64 and ARM64 Windows runners can fail closed if
forbidden DLLs (such as `shell32.dll`, `userenv.dll`, or `ws2_32.dll`) appear in
the eager Import Directory or if required delay-loaded DLLs are missing from the
Delay-Load Import Directory.

Usage:
    python3 scripts/check-pe-imports.py \\
        --forbid-eager shell32.dll \\
        --forbid-eager userenv.dll \\
        --forbid-eager ws2_32.dll \\
        --require-delayload ws2_32.dll \\
        path/to/ord.exe path/to/pqvcs-sign.exe
"""

from __future__ import annotations

import argparse
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

PE32_MAGIC = 0x10B
PE32_PLUS_MAGIC = 0x20B
IMPORT_DIRECTORY_INDEX = 1
DELAY_IMPORT_DIRECTORY_INDEX = 13


@dataclass(frozen=True)
class PeSection:
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_ptr: int


@dataclass(frozen=True)
class PeImports:
    eager: tuple[str, ...]
    delay_load: tuple[str, ...]


def _rva_to_offset(rva: int, sections: list[PeSection], file_len: int) -> int | None:
    if rva < 0:
        return None
    for sec in sections:
        span = max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= rva < sec.virtual_address + span:
            delta = rva - sec.virtual_address
            if delta >= sec.raw_size:
                return None
            offset = sec.raw_ptr + delta
            if 0 <= offset < file_len:
                return offset
            return None
    return None


def _read_c_string(data: bytes, offset: int) -> str:
    end = data.find(b"\x00", offset)
    if end < 0:
        raise ValueError(f"unterminated DLL name string at file offset 0x{offset:x}")
    return data[offset:end].decode("ascii", errors="replace")


def parse_pe_imports(data: bytes) -> PeImports:
    """Extract eager and delay-load imported DLL names from raw PE bytes."""
    file_len = len(data)
    if file_len < 64 or data[:2] != b"MZ":
        raise ValueError("not a valid PE file (missing MZ header)")

    (pe_offset,) = struct.unpack_from("<I", data, 0x3C)
    if pe_offset + 24 > file_len or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise ValueError("not a valid PE file (missing PE signature)")

    coff_offset = pe_offset + 4
    _, num_sections, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, coff_offset)

    opt_offset = coff_offset + 20
    if opt_size < 24 or opt_offset + opt_size > file_len:
        raise ValueError("truncated PE optional header")

    (magic,) = struct.unpack_from("<H", data, opt_offset)
    if magic == PE32_PLUS_MAGIC:
        if opt_size < 112:
            raise ValueError("truncated PE32+ optional header")
        (image_base,) = struct.unpack_from("<Q", data, opt_offset + 24)
        (num_data_dirs,) = struct.unpack_from("<I", data, opt_offset + 108)
        data_dir_offset = opt_offset + 112
    elif magic == PE32_MAGIC:
        if opt_size < 96:
            raise ValueError("truncated PE32 optional header")
        (image_base,) = struct.unpack_from("<I", data, opt_offset + 28)
        (num_data_dirs,) = struct.unpack_from("<I", data, opt_offset + 92)
        data_dir_offset = opt_offset + 96
    else:
        raise ValueError(f"unsupported PE optional header magic: 0x{magic:04x}")

    sec_table_offset = opt_offset + opt_size
    sections: list[PeSection] = []
    for i in range(num_sections):
        s_off = sec_table_offset + i * 40
        if s_off + 40 > file_len:
            raise ValueError("truncated PE section table")
        v_size, v_addr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, s_off + 8)
        sections.append(
            PeSection(
                virtual_size=v_size,
                virtual_address=v_addr,
                raw_size=raw_size,
                raw_ptr=raw_ptr,
            )
        )

    def read_data_dir(index: int) -> tuple[int, int]:
        if index >= num_data_dirs:
            return (0, 0)
        entry_off = data_dir_offset + index * 8
        if entry_off + 8 > opt_offset + opt_size:
            return (0, 0)
        return struct.unpack_from("<II", data, entry_off)

    eager: list[str] = []
    imp_rva, imp_size = read_data_dir(IMPORT_DIRECTORY_INDEX)
    if imp_rva != 0 and imp_size != 0:
        off = _rva_to_offset(imp_rva, sections, file_len)
        if off is None:
            raise ValueError(f"eager import directory RVA 0x{imp_rva:x} is out of section bounds")
        while off + 20 <= file_len:
            fields = struct.unpack_from("<5I", data, off)
            if all(v == 0 for v in fields):
                break
            name_rva = fields[3]
            if name_rva != 0:
                name_off = _rva_to_offset(name_rva, sections, file_len)
                if name_off is None:
                    raise ValueError(
                        f"eager import DLL name RVA 0x{name_rva:x} is out of section bounds"
                    )
                eager.append(_read_c_string(data, name_off))
            off += 20

    delay_load: list[str] = []
    delay_rva, delay_size = read_data_dir(DELAY_IMPORT_DIRECTORY_INDEX)
    if delay_rva != 0 and delay_size != 0:
        off = _rva_to_offset(delay_rva, sections, file_len)
        if off is None:
            raise ValueError(
                f"delay-load import directory RVA 0x{delay_rva:x} is out of section bounds"
            )
        while off + 32 <= file_len:
            fields = struct.unpack_from("<8I", data, off)
            if all(v == 0 for v in fields):
                break
            attrs = fields[0]
            name_field = fields[1]
            if name_field != 0:
                name_rva = name_field if (attrs & 1) else (name_field - image_base)
                name_off = _rva_to_offset(name_rva, sections, file_len)
                if name_off is None:
                    raise ValueError(
                        f"delay-load DLL name RVA 0x{name_rva:x} is out of section bounds"
                    )
                delay_load.append(_read_c_string(data, name_off))
            off += 32

    return PeImports(eager=tuple(eager), delay_load=tuple(delay_load))


def check_binary(
    path: Path,
    forbid_eager: list[str],
    require_delayload: list[str],
) -> tuple[PeImports, list[str]]:
    """Inspect a PE binary and return `(imports, errors)`."""
    if not path.is_file():
        return PeImports((), ()), [f"{path}: file not found"]
    try:
        imports = parse_pe_imports(path.read_bytes())
    except ValueError as exc:
        return PeImports((), ()), [f"{path}: {exc}"]

    eager_lower = {dll.lower() for dll in imports.eager}
    delay_lower = {dll.lower() for dll in imports.delay_load}
    errors: list[str] = []

    for dll in forbid_eager:
        if dll.lower() in eager_lower:
            errors.append(f"{path}: forbidden eager PE import found: {dll}")

    for dll in require_delayload:
        if dll.lower() not in delay_lower:
            errors.append(f"{path}: required delay-load PE import missing: {dll}")

    return imports, errors


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="check-pe-imports.py",
        description="Verify Windows PE eager and delay-load DLL import directories.",
    )
    parser.add_argument(
        "--forbid-eager",
        action="append",
        default=[],
        metavar="DLL",
        help="Fail if DLL appears in the eager PE Import Directory (case-insensitive).",
    )
    parser.add_argument(
        "--require-delayload",
        action="append",
        default=[],
        metavar="DLL",
        help="Fail if DLL is absent from the PE Delay-Load Import Directory (case-insensitive).",
    )
    parser.add_argument(
        "binaries",
        nargs="+",
        type=Path,
        help="Windows PE binary path(s) to inspect.",
    )
    return parser


def main(argv: list[str]) -> int:
    args = build_parser().parse_args(argv)
    all_errors: list[str] = []

    for binary in args.binaries:
        imports, errors = check_binary(binary, args.forbid_eager, args.require_delayload)
        eager_summary = ", ".join(imports.eager) if imports.eager else "(none)"
        delay_summary = ", ".join(imports.delay_load) if imports.delay_load else "(none)"
        print(f"{binary}: eager=[{eager_summary}] delay_load=[{delay_summary}]")
        all_errors.extend(errors)

    if all_errors:
        for err in all_errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
