#!/usr/bin/env python3
"""Process-scoped, single-threaded POSIX prefork warm Python dispatcher for githooks tests.

Pre-imports canonical repository script entrypoints once, verifies SHA-256 digests of the
target script and its companion modules on each request, and forks an isolated child process
per request via ``os.fork()`` so each invocation runs with exact cwd, environment, stdin,
separated stdout/stderr, and exit code.
"""

from __future__ import annotations

import atexit
import dataclasses
import hashlib
import hmac
import os
import py_compile
import secrets
import selectors
import shutil
import signal
import site
import socket
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
_MAX_REQUEST_BYTES = 1024 * 1024

_WARM_DISPATCHER_PROC: subprocess.Popen[bytes] | None = None
_WARM_DISPATCHER_INFO: tuple[str, str, str] | None = None
_WARM_DISPATCHER_PID: int | None = None
_WARM_CLEANUP_REGISTERED_PID: int | None = None


@dataclasses.dataclass(frozen=True)
class _ScriptSpec:
    canonical_rel: str
    impl_rel: str
    companions: tuple[str, ...]
    module_key: str
    requires_no_args: bool = False


_SCRIPT_SPECS: dict[str, _ScriptSpec] = {
    "naming-guard.py": _ScriptSpec(
        canonical_rel="scripts/naming-guard.py",
        impl_rel="scripts/naming_guard.py",
        companions=("naming_guard.py", "guard_git.py"),
        module_key="naming_guard",
    ),
    "naming_guard.py": _ScriptSpec(
        canonical_rel="scripts/naming_guard.py",
        impl_rel="scripts/naming_guard.py",
        companions=("guard_git.py",),
        module_key="naming_guard",
    ),
    "privacy-guard.py": _ScriptSpec(
        canonical_rel="scripts/privacy-guard.py",
        impl_rel="scripts/privacy_guard.py",
        companions=("privacy_guard.py", "guard_git.py"),
        module_key="privacy_guard",
    ),
    "privacy_guard.py": _ScriptSpec(
        canonical_rel="scripts/privacy_guard.py",
        impl_rel="scripts/privacy_guard.py",
        companions=("guard_git.py",),
        module_key="privacy_guard",
    ),
    "run_tests.py": _ScriptSpec(
        canonical_rel="scripts/automation/run_tests.py",
        impl_rel="scripts/automation/run_tests.py",
        companions=("path_maps.py", "run_tests_batching.py"),
        module_key="run_tests",
    ),
    "staged_rustfmt.py": _ScriptSpec(
        canonical_rel="scripts/staged_rustfmt.py",
        impl_rel="scripts/staged_rustfmt.py",
        companions=(),
        module_key="staged_rustfmt",
        requires_no_args=True,
    ),
    "check-python-imports.py": _ScriptSpec(
        canonical_rel="scripts/check-python-imports.py",
        impl_rel="scripts/check_python_imports.py",
        companions=("check_python_imports.py",),
        module_key="check_python_imports",
    ),
    "check_python_imports.py": _ScriptSpec(
        canonical_rel="scripts/check_python_imports.py",
        impl_rel="scripts/check_python_imports.py",
        companions=(),
        module_key="check_python_imports",
    ),
    "check-action-pins.py": _ScriptSpec(
        canonical_rel="scripts/check-action-pins.py",
        impl_rel="scripts/check_action_pins.py",
        companions=("check_action_pins.py",),
        module_key="check_action_pins",
    ),
    "check_action_pins.py": _ScriptSpec(
        canonical_rel="scripts/check_action_pins.py",
        impl_rel="scripts/check_action_pins.py",
        companions=(),
        module_key="check_action_pins",
    ),
    "check_fmt.py": _ScriptSpec(
        canonical_rel="scripts/check_fmt.py",
        impl_rel="scripts/check_fmt.py",
        companions=(),
        module_key="check_fmt",
    ),
    "check-no-path-attrs.py": _ScriptSpec(
        canonical_rel="scripts/check-no-path-attrs.py",
        impl_rel="scripts/check_no_path_attrs.py",
        companions=("check_no_path_attrs.py",),
        module_key="check_no_path_attrs",
    ),
    "check_no_path_attrs.py": _ScriptSpec(
        canonical_rel="scripts/check_no_path_attrs.py",
        impl_rel="scripts/check_no_path_attrs.py",
        companions=(),
        module_key="check_no_path_attrs",
    ),
    "check-file-size-ratchet.py": _ScriptSpec(
        canonical_rel="scripts/check-file-size-ratchet.py",
        impl_rel="scripts/check_file_size_ratchet.py",
        companions=("check_file_size_ratchet.py",),
        module_key="check_file_size_ratchet",
    ),
    "check_file_size_ratchet.py": _ScriptSpec(
        canonical_rel="scripts/check_file_size_ratchet.py",
        impl_rel="scripts/check_file_size_ratchet.py",
        companions=(),
        module_key="check_file_size_ratchet",
    ),
    "check-wildcard-reexports.py": _ScriptSpec(
        canonical_rel="scripts/check-wildcard-reexports.py",
        impl_rel="scripts/check_wildcard_reexports.py",
        companions=("check_wildcard_reexports.py",),
        module_key="check_wildcard_reexports",
    ),
    "check_wildcard_reexports.py": _ScriptSpec(
        canonical_rel="scripts/check_wildcard_reexports.py",
        impl_rel="scripts/check_wildcard_reexports.py",
        companions=(),
        module_key="check_wildcard_reexports",
    ),
    "check-cli-mldsa-cfg.py": _ScriptSpec(
        canonical_rel="scripts/check-cli-mldsa-cfg.py",
        impl_rel="scripts/check_cli_mldsa_cfg.py",
        companions=("check_cli_mldsa_cfg.py",),
        module_key="check_cli_mldsa_cfg",
    ),
    "check_cli_mldsa_cfg.py": _ScriptSpec(
        canonical_rel="scripts/check_cli_mldsa_cfg.py",
        impl_rel="scripts/check_cli_mldsa_cfg.py",
        companions=(),
        module_key="check_cli_mldsa_cfg",
    ),
}

CANONICAL_SCRIPT_BASENAMES: tuple[str, ...] = tuple(sorted(_SCRIPT_SPECS))


def _sha256_file(path: Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    return hashlib.sha256(data).hexdigest()


def _preimport_canonical_modules() -> dict[str, Any]:
    try:
        from scripts import (
            check_action_pins,
            check_cli_mldsa_cfg,
            check_file_size_ratchet,
            check_fmt,
            check_no_path_attrs,
            check_python_imports,
            check_wildcard_reexports,
            naming_guard,
            privacy_guard,
            staged_rustfmt,
        )
        from scripts.automation import run_tests
    except ModuleNotFoundError:
        site.addsitedir(str(_REPO_ROOT))
        from scripts import (
            check_action_pins,
            check_cli_mldsa_cfg,
            check_file_size_ratchet,
            check_fmt,
            check_no_path_attrs,
            check_python_imports,
            check_wildcard_reexports,
            naming_guard,
            privacy_guard,
            staged_rustfmt,
        )
        from scripts.automation import run_tests
    return {
        "naming_guard": naming_guard,
        "privacy_guard": privacy_guard,
        "run_tests": run_tests,
        "staged_rustfmt": staged_rustfmt,
        "check_python_imports": check_python_imports,
        "check_action_pins": check_action_pins,
        "check_fmt": check_fmt,
        "check_no_path_attrs": check_no_path_attrs,
        "check_file_size_ratchet": check_file_size_ratchet,
        "check_wildcard_reexports": check_wildcard_reexports,
        "check_cli_mldsa_cfg": check_cli_mldsa_cfg,
        "py_compile": py_compile,
        "zipfile": zipfile,
    }


def _compute_canonical_digests() -> dict[str, str]:
    digests: dict[str, str] = {}
    for spec in _SCRIPT_SPECS.values():
        canonical_path = _REPO_ROOT / spec.canonical_rel
        digest = _sha256_file(canonical_path)
        if digest is not None:
            digests[spec.canonical_rel] = digest
        parent_rel = Path(spec.canonical_rel).parent
        for companion in spec.companions:
            comp_rel = (parent_rel / companion).as_posix()
            if comp_rel not in digests:
                comp_digest = _sha256_file(_REPO_ROOT / comp_rel)
                if comp_digest is not None:
                    digests[comp_rel] = comp_digest
    return digests


def _is_safe_io_path(path_str: str, io_dir: Path, *, allow_empty: bool = False) -> bool:
    if not path_str:
        return allow_empty
    candidate = Path(path_str)
    if not candidate.is_absolute():
        return False
    try:
        return candidate.parent.resolve() == io_dir and candidate.name not in ("", ".", "..")
    except OSError:
        return False


def _resolve_dispatch_target(
    cwd: str,
    argv: list[str],
    digests: dict[str, str],
) -> tuple[str, Path | None, list[str]] | None:
    if not argv:
        return None
    if argv[0] == "-m":
        if len(argv) >= 2 and argv[1] in ("py_compile", "zipfile"):
            return (argv[1], None, argv[2:])
        return None
    if argv[0].startswith("-"):
        return None
    base = Path(argv[0]).name
    spec = _SCRIPT_SPECS.get(base)
    if spec is None:
        return None
    if spec.requires_no_args and len(argv) != 1:
        return None
    raw_target = Path(argv[0])
    target_path = raw_target if raw_target.is_absolute() else Path(cwd) / raw_target
    expected_main = digests.get(spec.canonical_rel)
    if expected_main is None or _sha256_file(target_path) != expected_main:
        return None
    parent_rel = Path(spec.canonical_rel).parent
    for companion in spec.companions:
        comp_rel = (parent_rel / companion).as_posix()
        expected_comp = digests.get(comp_rel)
        if expected_comp is None or _sha256_file(target_path.parent / companion) != expected_comp:
            return None
    return (spec.module_key, target_path.resolve(), argv[1:])


def _patch_module_paths(module_key: str, mod: Any, target_path: Path) -> None:
    if module_key == "run_tests":
        mod.AUTOMATION_DIR = target_path.parent
        return
    repo_root = target_path.parents[1]
    if module_key == "check_python_imports":
        mod.ROOT = repo_root
        mod.DEFAULT_SCAN_ROOTS = (repo_root / "scripts", repo_root / "docs")
    elif module_key == "check_action_pins":
        mod.ROOT = repo_root
        mod.DEFAULT_DIRS = (
            repo_root / ".github" / "workflows",
            repo_root / ".github" / "actions",
            repo_root / "actions",
        )
    elif module_key == "check_no_path_attrs":
        mod.ROOT = repo_root
    elif module_key == "check_file_size_ratchet":
        mod.ROOT = repo_root
        mod.DEFAULT_BASELINE = repo_root / "scripts" / "file-size-ratchet-baseline.json"
    elif module_key == "check_wildcard_reexports":
        mod.ROOT = repo_root
        mod.DEFAULT_BASELINE = repo_root / "scripts" / "wildcard-ratchet-baseline.json"
    elif module_key == "check_cli_mldsa_cfg":
        mod.ROOT = repo_root


def _run_in_child(
    modules: dict[str, Any],
    module_key: str,
    target_path: Path | None,
    call_args: list[str],
    raw_argv: list[str],
    cwd: str,
    out_path: str,
    err_path: str,
    in_path: str,
    env_path: str,
) -> int:
    in_fd = os.open(in_path, os.O_RDONLY) if in_path else os.open(os.devnull, os.O_RDONLY)
    out_fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    err_fd = os.open(err_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.dup2(in_fd, 0)
        os.dup2(out_fd, 1)
        os.dup2(err_fd, 2)
    finally:
        for fd in (in_fd, out_fd, err_fd):
            if fd > 2:
                os.close(fd)

    sys.stdin = open(0, "r", encoding="utf-8", errors="surrogateescape", closefd=False)
    sys.stdout = open(1, "w", encoding="utf-8", errors="surrogateescape", closefd=False)
    sys.stderr = open(2, "w", encoding="utf-8", errors="surrogateescape", closefd=False)

    try:
        raw_env = Path(env_path).read_bytes()
        new_env: dict[str, str] = {}
        for entry in raw_env.split(b"\0"):
            if not entry:
                continue
            key_b, sep, val_b = entry.partition(b"=")
            if sep:
                new_env[os.fsdecode(key_b)] = os.fsdecode(val_b)
        os.environ.clear()
        os.environ.update(new_env)
        sys.dont_write_bytecode = bool(os.environ.get("PYTHONDONTWRITEBYTECODE"))

        os.chdir(cwd)
        if target_path is not None:
            sys.argv = list(raw_argv)
            if sys.path:
                sys.path[0] = str(target_path.parent)
            _patch_module_paths(module_key, modules[module_key], target_path)
        else:
            sys.argv = [f"{module_key}.py", *call_args]
            if sys.path:
                sys.path[0] = str(Path(cwd).resolve())

        mod = modules[module_key]
        if module_key == "py_compile":
            result = mod.main()
        elif module_key == "zipfile":
            result = mod.main(call_args)
        elif module_key == "staged_rustfmt":
            result = mod.main()
        else:
            result = mod.main(call_args)
        return 0 if result is None else int(result)
    except SystemExit as exc:
        if exc.code is None:
            return 0
        if isinstance(exc.code, int):
            return exc.code
        print(exc.code, file=sys.stderr)
        return 1
    except BaseException:  # noqa: BLE001
        import traceback

        traceback.print_exc(file=sys.stderr)
        return 1
    finally:
        try:
            sys.stdout.flush()
        except OSError:
            pass
        try:
            sys.stderr.flush()
        except OSError:
            pass


@dataclasses.dataclass
class _PendingClient:
    sock: socket.socket
    buf: bytearray = dataclasses.field(default_factory=bytearray)


@dataclasses.dataclass
class _ActiveChild:
    pid: int
    client_sock: socket.socket
    done_r: int


def _parse_nul_request(buf: bytearray) -> tuple[str, str, str, str, str, str, list[str]] | None:
    if len(buf) > _MAX_REQUEST_BYTES:
        raise ValueError("request too large")
    parts = buf.split(b"\0")
    # Every field is NUL-terminated, so parts[-1] is the trailing incomplete fragment.
    if len(parts) < 8:
        return None
    try:
        argc = int(parts[6].decode("ascii"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("invalid argc") from exc
    if argc < 0 or argc > 4096:
        raise ValueError("argc out of range")
    needed = 7 + argc + 1
    if len(parts) < needed:
        return None
    decoded = [os.fsdecode(bytes(part)) for part in parts[: 7 + argc]]
    return (
        decoded[0],
        decoded[1],
        decoded[2],
        decoded[3],
        decoded[4],
        decoded[5],
        decoded[7 : 7 + argc],
    )


def _send_and_close(sock: socket.socket, payload: bytes) -> None:
    try:
        sock.sendall(payload)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def _serve_prefork(auth_token: str) -> int:
    if os.name == "nt" or not hasattr(os, "fork"):
        return 2

    modules = _preimport_canonical_modules()
    digests = _compute_canonical_digests()

    io_tmp = tempfile.TemporaryDirectory(prefix="ord_warm_py_")
    io_dir = Path(io_tmp.name).resolve()
    os.chmod(io_dir, 0o700)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(128)
    server.setblocking(False)
    host, port = server.getsockname()

    sel = selectors.DefaultSelector()
    sel.register(server, selectors.EVENT_READ, ("accept", None))
    stdin_fd = sys.stdin.fileno()
    sel.register(stdin_fd, selectors.EVENT_READ, ("stdin", None))

    pending_clients: dict[int, _PendingClient] = {}
    active_by_pipe: dict[int, _ActiveChild] = {}
    active_by_client: dict[int, _ActiveChild] = {}

    def close_pending(sock: socket.socket) -> None:
        fd = sock.fileno()
        pending_clients.pop(fd, None)
        try:
            sel.unregister(sock)
        except (KeyError, ValueError):
            pass
        try:
            sock.close()
        except OSError:
            pass

    def close_all_fds_for_child(keep_done_w: int) -> None:
        try:
            server.close()
        except OSError:
            pass
        for client in list(pending_clients.values()):
            try:
                client.sock.close()
            except OSError:
                pass
        for active in list(active_by_pipe.values()):
            try:
                active.client_sock.close()
            except OSError:
                pass
            try:
                os.close(active.done_r)
            except OSError:
                pass
        try:
            sel.close()
        except OSError:
            pass
        _ = keep_done_w

    sys.stdout.write(f"READY {host}:{port} {io_dir}\n")
    sys.stdout.flush()

    running = True
    try:
        while running:
            for key, _mask in sel.select(timeout=1.0):
                kind, data = key.data
                if kind == "stdin":
                    chunk = os.read(stdin_fd, 4096)
                    if not chunk:
                        running = False
                        break
                elif kind == "accept":
                    while True:
                        try:
                            conn, _addr = server.accept()
                        except BlockingIOError:
                            break
                        conn.setblocking(False)
                        pending = _PendingClient(sock=conn)
                        pending_clients[conn.fileno()] = pending
                        sel.register(conn, selectors.EVENT_READ, ("client", pending))
                elif kind == "client":
                    pending = data
                    conn = pending.sock
                    try:
                        chunk = conn.recv(65536)
                    except BlockingIOError:
                        continue
                    except OSError:
                        close_pending(conn)
                        continue
                    if not chunk:
                        close_pending(conn)
                        continue
                    pending.buf.extend(chunk)
                    try:
                        parsed = _parse_nul_request(pending.buf)
                    except ValueError:
                        pending_clients.pop(conn.fileno(), None)
                        sel.unregister(conn)
                        _send_and_close(conn, b"FALLBACK\n")
                        continue
                    if parsed is None:
                        continue

                    pending_clients.pop(conn.fileno(), None)
                    sel.unregister(conn)
                    token, cwd, out_path, err_path, in_path, env_path, argv = parsed
                    if (
                        not hmac.compare_digest(token, auth_token)
                        or not _is_safe_io_path(out_path, io_dir)
                        or not _is_safe_io_path(err_path, io_dir)
                        or not _is_safe_io_path(in_path, io_dir, allow_empty=True)
                        or not _is_safe_io_path(env_path, io_dir)
                    ):
                        _send_and_close(conn, b"FALLBACK\n")
                        continue

                    target = _resolve_dispatch_target(cwd, argv, digests)
                    if target is None:
                        _send_and_close(conn, b"FALLBACK\n")
                        continue

                    module_key, target_path, call_args = target
                    sys.stdout.flush()
                    sys.stderr.flush()
                    done_r, done_w = os.pipe()
                    pid = os.fork()
                    if pid == 0:
                        os.close(done_r)
                        try:
                            conn.close()
                        except OSError:
                            pass
                        close_all_fds_for_child(done_w)
                        rc = _run_in_child(
                            modules,
                            module_key,
                            target_path,
                            call_args,
                            argv,
                            cwd,
                            out_path,
                            err_path,
                            in_path,
                            env_path,
                        )
                        os._exit(rc & 0xFF)

                    os.close(done_w)
                    active = _ActiveChild(pid=pid, client_sock=conn, done_r=done_r)
                    active_by_pipe[done_r] = active
                    active_by_client[conn.fileno()] = active
                    sel.register(done_r, selectors.EVENT_READ, ("child_done", active))
                    sel.register(conn, selectors.EVENT_READ, ("child_client", active))
                elif kind == "child_client":
                    active = data
                    try:
                        probe = active.client_sock.recv(1024)
                    except BlockingIOError:
                        continue
                    except OSError:
                        probe = b""
                    if not probe:
                        try:
                            os.kill(active.pid, signal.SIGTERM)
                        except OSError:
                            pass
                        try:
                            sel.unregister(active.client_sock)
                        except (KeyError, ValueError):
                            pass
                elif kind == "child_done":
                    active = data
                    active_by_pipe.pop(active.done_r, None)
                    active_by_client.pop(active.client_sock.fileno(), None)
                    for obj in (active.done_r, active.client_sock):
                        try:
                            sel.unregister(obj)
                        except (KeyError, ValueError):
                            pass
                    try:
                        os.close(active.done_r)
                    except OSError:
                        pass
                    _, status = os.waitpid(active.pid, 0)
                    if os.WIFEXITED(status):
                        rc = os.WEXITSTATUS(status)
                    elif os.WIFSIGNALED(status):
                        rc = 128 + os.WTERMSIG(status)
                    else:
                        rc = 1
                    _send_and_close(active.client_sock, f"OK {rc}\n".encode("ascii"))
    finally:
        for active in list(active_by_pipe.values()):
            try:
                os.kill(active.pid, signal.SIGTERM)
            except OSError:
                pass
            try:
                os.waitpid(active.pid, 0)
            except OSError:
                pass
            try:
                os.close(active.done_r)
            except OSError:
                pass
            try:
                active.client_sock.close()
            except OSError:
                pass
        for pending in list(pending_clients.values()):
            try:
                pending.sock.close()
            except OSError:
                pass
        try:
            sel.close()
        except OSError:
            pass
        try:
            server.close()
        except OSError:
            pass
        try:
            io_tmp.cleanup()
        except OSError:
            shutil.rmtree(io_tmp.name, ignore_errors=True)
    return 0


def cleanup_warm_python_dispatcher() -> None:
    global _WARM_DISPATCHER_PROC, _WARM_DISPATCHER_INFO, _WARM_DISPATCHER_PID
    proc = _WARM_DISPATCHER_PROC
    if proc is None or _WARM_DISPATCHER_PID != os.getpid():
        return
    _WARM_DISPATCHER_PROC = None
    _WARM_DISPATCHER_INFO = None
    _WARM_DISPATCHER_PID = None
    try:
        if proc.stdin is not None:
            proc.stdin.close()
    except OSError:
        pass
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def get_warm_python_dispatcher() -> tuple[str, str, str] | None:
    """Return process-scoped ``(addr, token, tmpdir)`` for the POSIX warm dispatcher, or None on Windows."""
    global _WARM_DISPATCHER_PROC, _WARM_DISPATCHER_INFO, _WARM_DISPATCHER_PID, _WARM_CLEANUP_REGISTERED_PID
    if os.name == "nt" or not hasattr(os, "fork"):
        return None
    pid = os.getpid()
    if (
        _WARM_DISPATCHER_PROC is not None
        and _WARM_DISPATCHER_PID == pid
        and _WARM_DISPATCHER_PROC.poll() is None
        and _WARM_DISPATCHER_INFO is not None
    ):
        return _WARM_DISPATCHER_INFO

    token = secrets.token_hex(16)
    env = os.environ.copy()
    for key in (
        "ORD_WARM_PYTHON_ADDR",
        "ORD_WARM_PYTHON_TOKEN",
        "ORD_WARM_PYTHON_TMPDIR",
        "CI_SCOPE_HELPER_ADDR",
        "CI_SCOPE_HELPER_TOKEN",
    ):
        env.pop(key, None)
    proc = subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "--serve", "--auth-token", token],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert proc.stdout is not None
    ready_line = proc.stdout.readline().decode("utf-8", errors="replace").strip()
    parts = ready_line.split(" ", 2)
    if len(parts) != 3 or parts[0] != "READY":
        err_txt = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        proc.kill()
        proc.wait()
        raise RuntimeError(f"warm python dispatcher failed to start: {ready_line!r} {err_txt}")

    _WARM_DISPATCHER_PROC = proc
    _WARM_DISPATCHER_INFO = (parts[1].strip(), token, parts[2].strip())
    _WARM_DISPATCHER_PID = pid
    if _WARM_CLEANUP_REGISTERED_PID != pid:
        atexit.register(cleanup_warm_python_dispatcher)
        _WARM_CLEANUP_REGISTERED_PID = pid
    return _WARM_DISPATCHER_INFO


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) == 3 and args[0] == "--serve" and args[1] == "--auth-token" and args[2]:
        return _serve_prefork(args[2])
    sys.stderr.write("usage: githooks_warm_python.py --serve --auth-token TOKEN\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
