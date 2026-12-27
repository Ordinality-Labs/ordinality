"""Shared filesystem, git, stub-binary, and YAML helpers for automation tests."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

POSIX_SH_JSON_ESCAPE = textwrap.dedent(
    """\
    json_escape() {
      _s="$1"
      _out=""
      while :; do
        case "$_s" in
          *\\\\*)
            _out="${_out}${_s%%\\\\*}\\\\\\\\"
            _s="${_s#*\\\\}"
            ;;
          *)
            _out="${_out}${_s}"
            break
            ;;
        esac
      done
      _s="$_out"
      _out=""
      while :; do
        case "$_s" in
          *\\"*)
            _out="${_out}${_s%%\\"*}\\\\\\""
            _s="${_s#*\\"}"
            ;;
          *)
            _out="${_out}${_s}"
            break
            ;;
        esac
      done
      _escaped="$_out"
    }

    has_arg() {
      _needle="$1"
      shift
      for _a in "$@"; do
        [ "$_a" = "$_needle" ] && return 0
      done
      return 1
    }

    args_json=""
    sep=""
    for arg in "$@"; do
      json_escape "$arg"
      args_json="${args_json}${sep}\\"${_escaped}\\""
      sep=", "
    done
    """
)


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)


def write_executable(
    path: Path,
    content: str,
    *,
    win_cmd_shim: bool = False,
    msys_noglob: bool = False,
) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    path.chmod(0o755)
    if win_cmd_shim and os.name == "nt" and content.startswith("#!") and path.suffix == "":
        sh_exe = shutil.which("sh")
        if sh_exe:
            cmd_path = path.with_suffix(".cmd")
            with open(cmd_path, "w", encoding="utf-8", newline="\r\n") as handle:
                if msys_noglob:
                    # MSYS sh crashes (0xC0000005) expanding glob-like args such as ".a[]"; disable globbing.
                    handle.write(
                        f'@echo off\nset MSYS=noglob\n"{sh_exe}" "%~dp0{path.name}" %*\n'
                    )
                else:
                    handle.write(f'@echo off\n"{sh_exe}" "%~dp0{path.name}" %*\n')


def git(repo: Path, *args: str, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "maintenance.auto=false",
            "-c",
            "gc.auto=0",
            *args,
        ],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    return result.stdout.strip()


def write_stub_binary(
    bin_dir: Path,
    name: str,
    python_body: str,
    posix_sh_body: str | None = None,
) -> None:
    if os.name != "nt" and posix_sh_body is not None:
        wrapper = bin_dir / name
        wrapper.write_text(f"#!/bin/sh\n{posix_sh_body}", encoding="utf-8")
        wrapper.chmod(0o755)
        return
    impl_path = bin_dir / f"{name}_stub.py"
    impl_path.write_text(python_body, encoding="utf-8")
    if os.name == "nt":
        wrapper = bin_dir / f"{name}.cmd"
        wrapper.write_text(
            f'@echo off\r\n"{sys.executable}" "{impl_path}" %*\r\n',
            encoding="utf-8",
        )
    else:
        wrapper = bin_dir / name
        wrapper.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{impl_path}" "$@"\n',
            encoding="utf-8",
        )
        wrapper.chmod(0o755)


def strip_yaml_scalar(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    if " #" in value:
        value = value.split(" #", 1)[0].rstrip()
    return value


def extract_indented_block(
    lines: list[str],
    header_index: int,
    header_indent: int,
) -> list[str]:
    block: list[str] = []
    for line in lines[header_index + 1 :]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            block.append(line)
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= header_indent:
            break
        block.append(line)
    return block
