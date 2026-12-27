#!/usr/bin/env python3
"""Pack a cargo-nextest archive with tuned multi-threaded zstd compression and telemetry.

When `zstd` is available, stages via `cargo nextest archive --zstd-level=-5`,
decompresses the staging archive to a temporary tar file, and recompresses with
`zstd -<level> --long=<window_log> -T0` (with `window_log <= 27`, i.e. 128 MiB,
so the output stays 100% compatible with `cargo-nextest 0.9.152` extraction).
When `zstd` is unavailable, falls back to `cargo nextest archive --zstd-level <level>`.

Emits a compact telemetry line reporting binary count, uncompressed size,
compressed size, compression ratio, parameters, and pack duration.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
BINARY_COUNT_RE = re.compile(r"(?:Archiving|Archived)\s+(\d+)\s+binar(?:y|ies)")


def _parse_int_env(name: str, default: int, min_val: int, max_val: int, hint: str = "") -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        suffix = f" ({hint})" if hint else ""
        raise ValueError(f"Invalid {name}='{raw}' (expected integer {min_val}..{max_val}{suffix}).") from exc
    if value < min_val or value > max_val:
        suffix = f" ({hint})" if hint else ""
        raise ValueError(f"Invalid {name}='{raw}' (expected integer {min_val}..{max_val}{suffix}).")
    return value


def resolve_zstd_bin() -> str | None:
    found = shutil.which("zstd")
    if found:
        return found
    if os.name == "nt":
        for candidate in (
            Path(r"C:\Program Files\Git\usr\bin\zstd.exe"),
            Path(r"C:\msys64\usr\bin\zstd.exe"),
            Path(r"C:\ProgramData\chocolatey\bin\zstd.exe"),
        ):
            if candidate.is_file():
                return str(candidate)
    return None


def _run_cargo_archive(cmd: list[str]) -> tuple[int, str]:
    binary_count = "unknown"
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.stdout is not None
    for line in proc.stdout:
        sys.stdout.write(line)
        sys.stdout.flush()
        clean = ANSI_RE.sub("", line)
        match = BINARY_COUNT_RE.search(clean)
        if match:
            binary_count = match.group(1)
    return proc.wait(), binary_count


def _has_zstd_magic(path: Path) -> bool:
    if not path.is_file():
        return False
    with path.open("rb") as handle:
        return handle.read(4) == ZSTD_MAGIC


def pack_archive(label: str, archive_file: Path, nextest_args: list[str]) -> int:
    zstd_level = _parse_int_env("ORD_NEXTEST_ZSTD_LEVEL", 6, 1, 22)
    zstd_window_log = _parse_int_env(
        "ORD_NEXTEST_ZSTD_WINDOW_LOG",
        27,
        10,
        27,
        hint="for cargo-nextest compatibility",
    )
    stage_zstd_level = _parse_int_env("ORD_NEXTEST_STAGE_ZSTD_LEVEL", -5, -7, 22)

    archive_file.parent.mkdir(parents=True, exist_ok=True)
    start = time.monotonic()
    zstd_bin = resolve_zstd_bin()
    stage_archive = Path(f"{archive_file}.stage.{os.getpid()}.tar.zst")
    stage_tar = Path(f"{archive_file}.stage.{os.getpid()}.tar")
    mode = "nextest-direct"
    reported_window = "default"
    uncompressed_bytes: int | None = None

    try:
        for tmp_path in (stage_archive, stage_tar):
            tmp_path.unlink(missing_ok=True)

        if zstd_bin is not None:
            cmd = [
                "cargo",
                "nextest",
                "archive",
                "--archive-file",
                str(stage_archive),
                f"--zstd-level={stage_zstd_level}",
                *nextest_args,
            ]
            rc, binary_count = _run_cargo_archive(cmd)
            if rc != 0:
                return rc

            if _has_zstd_magic(stage_archive):
                decomp = subprocess.run(
                    [zstd_bin, "-d", "-q", "-f", str(stage_archive), "-o", str(stage_tar)],
                    check=False,
                )
                if decomp.returncode != 0:
                    return decomp.returncode
                stage_archive.unlink(missing_ok=True)
                uncompressed_bytes = stage_tar.stat().st_size

                recomp = subprocess.run(
                    [
                        zstd_bin,
                        f"-{zstd_level}",
                        f"--long={zstd_window_log}",
                        "-T0",
                        "-q",
                        "-f",
                        str(stage_tar),
                        "-o",
                        str(archive_file),
                    ],
                    check=False,
                )
                if recomp.returncode != 0:
                    return recomp.returncode
                stage_tar.unlink(missing_ok=True)
                mode = "zstd-mt"
                reported_window = str(zstd_window_log)
            else:
                shutil.move(str(stage_archive), str(archive_file))
        else:
            cmd = [
                "cargo",
                "nextest",
                "archive",
                "--archive-file",
                str(archive_file),
                "--zstd-level",
                str(zstd_level),
                *nextest_args,
            ]
            rc, binary_count = _run_cargo_archive(cmd)
            if rc != 0:
                return rc

        compressed_bytes = archive_file.stat().st_size
        compressed_mib = compressed_bytes / 1048576.0
        if uncompressed_bytes is not None:
            uncompressed_mib = uncompressed_bytes / 1048576.0
            uncompressed_desc = f"{uncompressed_bytes} ({uncompressed_mib:.2f} MiB)"
            ratio_desc = (
                f"{(compressed_bytes * 100.0) / uncompressed_bytes:.1f}%"
                if uncompressed_bytes > 0
                else "n/a"
            )
        else:
            uncompressed_desc = "n/a"
            ratio_desc = "n/a"

        elapsed = max(0.0, time.monotonic() - start)
        print(
            f"==> nextest archive telemetry: label={label} binaries={binary_count} "
            f"uncompressed={uncompressed_desc} compressed={compressed_bytes} ({compressed_mib:.2f} MiB) "
            f"ratio={ratio_desc} level={zstd_level} window_log={reported_window} "
            f"mode={mode} pack_s={elapsed:.2f}"
        )
        return 0
    finally:
        for tmp_path in (stage_archive, stage_tar):
            tmp_path.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pack a cargo-nextest archive with tuned zstd compression and telemetry."
    )
    parser.add_argument("--label", required=True, help="Telemetry label for this archive.")
    parser.add_argument("--archive-file", required=True, help="Destination .tar.zst archive path.")
    parser.add_argument(
        "nextest_args",
        nargs=argparse.REMAINDER,
        help="Arguments forwarded to `cargo nextest archive` (prefix with `--`).",
    )
    args = parser.parse_args(argv)
    forwarded = list(args.nextest_args)
    if forwarded and forwarded[0] == "--":
        forwarded = forwarded[1:]
    try:
        return pack_archive(args.label, Path(args.archive_file), forwarded)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
