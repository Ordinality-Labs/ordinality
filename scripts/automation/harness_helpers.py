"""Shared filesystem, git, stub-binary, HTTP, and YAML helpers for automation tests."""

from __future__ import annotations

import contextlib
import functools
import http.server
import os
import re
import shutil
import socketserver
import subprocess
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import TypeVar

_ServerT = TypeVar("_ServerT", bound=socketserver.BaseServer)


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


def write_stub_binary(bin_dir: Path, name: str, python_body: str) -> None:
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


def nextest_archive_stub_scripts(
    *,
    message_format: str = "json-render-diagnostics",
    expected_stdout_token: str = "compiler-artifact",
) -> tuple[str, str]:
    py_body = (
        "import os, subprocess, sys\nfrom pathlib import Path\nargs = sys.argv[1:]\n"
        'if args[:2] == ["nextest", "archive"]:\n'
        '    cargo_bin = os.environ.get("CARGO", "cargo")\n'
        '    meta = subprocess.run([cargo_bin, "metadata", "--format-version", "1"], capture_output=True, text=True)\n'
        "    if meta.returncode != 0: raise SystemExit(meta.returncode)\n"
        f'    res = subprocess.run([cargo_bin, "test", "--no-run", "--message-format={message_format}", *args[2:]], stdout=subprocess.PIPE, text=True)\n'
        "    if res.returncode != 0: raise SystemExit(res.returncode)\n"
        f'    if {expected_stdout_token!r} not in res.stdout: raise SystemExit(3)\n'
        '    if "--archive-file" in args:\n'
        '        p = Path(args[args.index("--archive-file") + 1]); p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(b"stub-nextest-archive")\n'
        "raise SystemExit(0)\n"
    )
    sh_body = (
        'if [ "${1:-}" = "nextest" ] && [ "${2:-}" = "archive" ]; then\n'
        '  _cargo="${CARGO:-cargo}"\n'
        '  "$_cargo" metadata --format-version 1 >/dev/null || exit $?\n'
        "  shift 2\n"
        f'  _out="$("$_cargo" test --no-run --message-format={message_format} "$@")" || exit $?\n'
        f'  case "$_out" in *{expected_stdout_token}*) ;; *) exit 3 ;; esac\n'
        '  _prev=""\n'
        '  for _a in "$@"; do\n'
        '    if [ "$_prev" = "--archive-file" ]; then mkdir -p "$(dirname "$_a")"; printf \'archive\' > "$_a"; break; fi\n'
        '    _prev="$_a"\n'
        "  done\n"
        "fi\nexit 0\n"
    )
    return py_body, sh_body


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


def parse_kv(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if "=" in line:
            key, value = line.split("=", 1)
            parsed[key] = value
    return parsed


def extract_workflow_job_body(
    workflow_text: str,
    job_name: str,
    *,
    workflow_label: str = "check.yml",
) -> str:
    match = re.search(
        rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    if match is None:
        raise AssertionError(f"missing job {job_name} in {workflow_label}")
    return match.group(1)


class _QuietHTTPRequestHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


@contextlib.contextmanager
def serve_http_server(
    server: _ServerT,
    *,
    poll_interval: float = 0.01,
) -> Iterator[_ServerT]:
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": poll_interval},
        daemon=True,
    )
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@contextlib.contextmanager
def serve_directory(
    directory: Path,
    *,
    poll_interval: float = 0.01,
) -> Iterator[str]:
    handler = functools.partial(_QuietHTTPRequestHandler, directory=str(directory))
    server = socketserver.TCPServer(("127.0.0.1", 0), handler)
    with serve_http_server(server, poll_interval=poll_interval) as running_server:
        port = running_server.server_address[1]
        yield f"http://127.0.0.1:{port}"
