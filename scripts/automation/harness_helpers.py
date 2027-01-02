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


CHECK_REUSABLE_WORKFLOW_NAMES: tuple[str, ...] = (
    "linux-action-tests.yml",
    "linux-satellites.yml",
    "windows-checks.yml",
    "macos-checks.yml",
)


def check_workflow_suite_paths(repo_root: Path) -> tuple[Path, ...]:
    wf_dir = repo_root / ".github" / "workflows"
    return (wf_dir / "check.yml", *(wf_dir / name for name in CHECK_REUSABLE_WORKFLOW_NAMES))


def read_check_workflow_suite_text(repo_root: Path) -> str:
    return "\n".join(
        path.read_text(encoding="utf-8")
        for path in check_workflow_suite_paths(repo_root)
        if path.is_file()
    )


def find_check_suite_job(repo_root: Path, job_name: str) -> tuple[Path, str]:
    pattern = re.compile(
        rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        flags=re.MULTILINE | re.DOTALL,
    )
    for path in check_workflow_suite_paths(repo_root):
        if not path.is_file():
            continue
        match = pattern.search(path.read_text(encoding="utf-8"))
        if match is not None:
            return path, match.group(1)
    raise AssertionError(f"missing job {job_name} in check workflow suite")


def extract_check_suite_job_body(repo_root: Path, job_name: str) -> str:
    return find_check_suite_job(repo_root, job_name)[1]


def read_gate_script_text(repo_root: Path, platform: str) -> str:
    return (repo_root / "scripts" / f"ci-gate-{platform}.sh").read_text(encoding="utf-8")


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


def _expand_sourced_script(script_path: Path, pattern: re.Pattern[str], subdir: str) -> str:
    """Return script_path text with dot-sourced helper files expanded inline."""
    base_dir = script_path.parent / subdir
    out: list[str] = []
    for line in script_path.read_text(encoding="utf-8").splitlines(keepends=True):
        m = pattern.match(line)
        if m:
            helper = base_dir / m.group(1)
            if helper.is_file():
                indent = line[: len(line) - len(line.lstrip(" \t"))]
                helper_text = helper.read_text(encoding="utf-8")
                if indent:
                    out.extend(
                        f"{indent}{hline}" if hline.strip() else hline
                        for hline in helper_text.splitlines(keepends=True)
                    )
                else:
                    out.append(helper_text)
                continue
        out.append(line)
    return "".join(out)


def read_check_sh_text(check_sh: Path) -> str:
    return _expand_sourced_script(
        check_sh,
        re.compile(r'^\s*\.\s+"\$check_sh_dir/([^"]+)"\s*$'),
        "check_sh",
    )


def read_check_ps1_text(check_ps1: Path) -> str:
    return _expand_sourced_script(
        check_ps1,
        re.compile(r'^\s*\.\s+\(Join-Path\s+\$checkPs1Dir\s+"([^"]+)"\)\s*$'),
        "check_ps1",
    )


def copy_check_sh(src_check_sh: Path, dst_check_sh: Path) -> None:
    dst_check_sh.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_check_sh, dst_check_sh)
    src_dir = src_check_sh.parent / "check_sh"
    if src_dir.is_dir():
        shutil.copytree(src_dir, dst_check_sh.parent / "check_sh", dirs_exist_ok=True)


def copy_check_ps1(src_check_ps1: Path, dst_check_ps1: Path) -> None:
    dst_check_ps1.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_check_ps1, dst_check_ps1)
    src_dir = src_check_ps1.parent / "check_ps1"
    if src_dir.is_dir():
        shutil.copytree(src_dir, dst_check_ps1.parent / "check_ps1", dirs_exist_ok=True)


def with_hook_git_env(env: dict[str, str], repo: Path) -> dict[str, str]:
    env["GIT_DIR"] = str(repo / ".git")
    env["GIT_WORK_TREE"] = str(repo)
    env["GIT_INDEX_FILE"] = str(repo / ".git" / "index")
    return env


def read_ref_sha(repo: Path, ref: str = "HEAD") -> str:
    git_dir, target = repo / ".git", ref
    if target == "HEAD":
        head = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
        if head.startswith("ref: "):
            target = head[5:].strip()
        elif len(head) in (40, 64):
            return head
    if not target.startswith("refs/"):
        target = f"refs/heads/{target}"
    ref_path = git_dir / target
    if ref_path.is_file():
        return ref_path.read_text(encoding="utf-8").strip()
    packed = git_dir / "packed-refs"
    if packed.is_file():
        for line in packed.read_text(encoding="utf-8").splitlines():
            if line and not line.startswith(("#", "^")):
                sha, _, name = line.partition(" ")
                if name == target:
                    return sha
    return git(repo, "rev-parse", ref)


def commit_files(repo: Path, files: dict[str, str], message: str, *, all_tracked: bool = False) -> str:
    paths = list(files.keys())
    for rel, content in files.items():
        write_text(repo / rel, content)
    if all_tracked and paths:
        git(repo, "commit", "-m", message, "--", *paths)
    else:
        if paths:
            git(repo, "add", *paths)
        git(repo, "commit", "-m", message)
    return read_ref_sha(repo)


def fast_import_branches(
    repo: Path,
    specs: list[
        tuple[str, str, dict[str, str | tuple[str, str] | None], str]
        | tuple[str, str, dict[str, str | tuple[str, str] | None], str, str | None]
    ],
    *,
    author_email: str = "12345+hook-test@users.noreply.github.com",
) -> dict[str, str]:
    chunks: list[bytes] = []
    branch_marks: dict[str, str] = {}
    for idx, spec in enumerate(specs, start=1):
        branch, parent_sha, files, message = spec[:4]
        commit_email = spec[4] if len(spec) > 4 and spec[4] is not None else author_email
        ref = branch if branch.startswith("refs/") else f"refs/heads/{branch}"
        resolved_parent = branch_marks.get(parent_sha, parent_sha) if parent_sha else ""
        msg = message.encode("utf-8")
        ts = 1700000000 + idx
        chunks.append(
            f"reset {ref}\ncommit {ref}\nmark :{idx}\n"
            f"author Hook Test <{commit_email}> {ts} +0000\n"
            f"committer Hook Test <{commit_email}> {ts} +0000\n"
            f"data {len(msg)}\n".encode("utf-8")
            + msg
            + b"\n"
        )
        if resolved_parent:
            chunks.append(f"from {resolved_parent}\n".encode("utf-8"))
        for rel, entry in files.items():
            if entry is None:
                chunks.append(f"D {rel}\n".encode("utf-8"))
            else:
                mode, content = entry if isinstance(entry, tuple) else ("100644", entry)
                raw = content.encode("utf-8")
                chunks.append(f"M {mode} inline {rel}\ndata {len(raw)}\n".encode("utf-8") + raw + b"\n")
        branch_marks[branch] = f":{idx}"
        branch_marks[ref] = f":{idx}"
    chunks.append(b"done\n")
    proc = subprocess.run(["git", "fast-import", "--quiet", "--done"], cwd=repo, input=b"".join(chunks), capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(f"git fast-import failed: {proc.stderr.decode('utf-8', 'replace')}")
    return {spec[0]: read_ref_sha(repo, spec[0]) for spec in specs}


def fast_import_head(
    repo: Path,
    files: dict[str, str | tuple[str, str] | None],
    message: str,
    *,
    sync_index: bool = False,
) -> str:
    """Write files to worktree, fast-import a commit on main, and optionally sync the index."""
    for rel, entry in files.items():
        target = repo / rel
        if entry is None:
            target.unlink(missing_ok=True)
        elif isinstance(entry, tuple):
            mode, content = entry
            if mode == "100755":
                write_executable(target, content)
            else:
                write_text(target, content)
        else:
            write_text(target, entry)
    sha = fast_import_branches(repo, [("main", read_ref_sha(repo), files, message)])["main"]
    if sync_index:
        git(repo, "read-tree", "HEAD")
    return sha
