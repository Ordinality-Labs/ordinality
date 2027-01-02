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


def _wrapper_spec_pair(module_key: str, extra_companions: tuple[str, ...] = ()) -> dict[str, _ScriptSpec]:
    cli_name = f"{module_key.replace('_', '-')}.py"
    impl_name = f"{module_key}.py"
    impl_rel = f"scripts/{impl_name}"
    return {
        cli_name: _ScriptSpec(f"scripts/{cli_name}", impl_rel, (impl_name, *extra_companions), module_key),
        impl_name: _ScriptSpec(impl_rel, impl_rel, extra_companions, module_key),
    }


_SCRIPT_SPECS: dict[str, _ScriptSpec] = {
    **_wrapper_spec_pair("naming_guard", ("guard_git.py",)),
    **_wrapper_spec_pair("privacy_guard", ("guard_git.py",)),
    "run_tests.py": _ScriptSpec(
        canonical_rel="scripts/automation/run_tests.py",
        impl_rel="scripts/automation/run_tests.py",
        companions=("path_maps.py", "run_tests_batching.py"),
        module_key="run_tests",
    ),
    "review_check.py": _ScriptSpec(
        canonical_rel="scripts/automation/review_check.py",
        impl_rel="scripts/automation/review_check.py",
        companions=("installed_tool.py",),
        module_key="review_check",
    ),
    "staged_rustfmt.py": _ScriptSpec(
        canonical_rel="scripts/staged_rustfmt.py",
        impl_rel="scripts/staged_rustfmt.py",
        companions=(),
        module_key="staged_rustfmt",
        requires_no_args=True,
    ),
    **_wrapper_spec_pair("check_python_imports"),
    **_wrapper_spec_pair("check_action_pins"),
    "check_fmt.py": _ScriptSpec(
        canonical_rel="scripts/check_fmt.py",
        impl_rel="scripts/check_fmt.py",
        companions=(),
        module_key="check_fmt",
    ),
    **_wrapper_spec_pair("check_no_path_attrs"),
    **_wrapper_spec_pair("check_file_size_ratchet"),
    **_wrapper_spec_pair("check_wildcard_reexports"),
    **_wrapper_spec_pair("check_cli_mldsa_cfg"),
    **_wrapper_spec_pair("check_archive_bin_allowlist"),
    **_wrapper_spec_pair("check_test_target_hygiene"),
    "doc_honesty_scanner.py": _ScriptSpec(
        canonical_rel="scripts/doc_honesty_scanner.py",
        impl_rel="scripts/doc_honesty_scanner.py",
        companions=(
            "doc_honesty_appliance.py",
            "doc_honesty_appliance_cli.py",
            "doc_honesty_appliance_flags.py",
            "doc_honesty_billing.py",
            "doc_honesty_homebrew.py",
            "doc_honesty_onboarding.py",
            "doc_honesty_spec_paths.py",
        ),
        module_key="doc_honesty_scanner",
    ),
    **_wrapper_spec_pair(
        "check_cli_docs_coverage",
        (
            "cli_docs_drift.py",
            "cli_docs_guide_checks.py",
            "cli_docs_hosted_checks.py",
            "cli_docs_parity.py",
            "clap_manual_parser.py",
        ),
    ),
    **_wrapper_spec_pair("check_feature_parity"),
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
            check_action_pins, check_archive_bin_allowlist, check_cli_docs_coverage, check_cli_mldsa_cfg,
            check_feature_parity, check_file_size_ratchet, check_fmt, check_no_path_attrs,
            check_python_imports, check_test_target_hygiene, check_wildcard_reexports,
            doc_honesty_scanner, naming_guard, privacy_guard, staged_rustfmt,
        )
        from scripts.automation import review_check, run_tests
    except ModuleNotFoundError:
        site.addsitedir(str(_REPO_ROOT))
        from scripts import (
            check_action_pins, check_archive_bin_allowlist, check_cli_docs_coverage, check_cli_mldsa_cfg,
            check_feature_parity, check_file_size_ratchet, check_fmt, check_no_path_attrs,
            check_python_imports, check_test_target_hygiene, check_wildcard_reexports,
            doc_honesty_scanner, naming_guard, privacy_guard, staged_rustfmt,
        )
        from scripts.automation import review_check, run_tests
    return {
        "naming_guard": naming_guard, "privacy_guard": privacy_guard, "run_tests": run_tests,
        "review_check": review_check, "staged_rustfmt": staged_rustfmt,
        "check_python_imports": check_python_imports, "check_action_pins": check_action_pins,
        "check_fmt": check_fmt, "check_no_path_attrs": check_no_path_attrs,
        "check_file_size_ratchet": check_file_size_ratchet,
        "check_wildcard_reexports": check_wildcard_reexports, "check_cli_mldsa_cfg": check_cli_mldsa_cfg,
        "check_archive_bin_allowlist": check_archive_bin_allowlist,
        "check_test_target_hygiene": check_test_target_hygiene,
        "doc_honesty_scanner": doc_honesty_scanner, "check_cli_docs_coverage": check_cli_docs_coverage,
        "check_feature_parity": check_feature_parity, "py_compile": py_compile, "zipfile": zipfile,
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
    if module_key == "review_check":
        return
    repo_root = target_path.parents[1]
    if module_key == "check_python_imports":
        mod.ROOT = repo_root
        mod.DEFAULT_SCAN_ROOTS = (repo_root / "scripts", repo_root / "docs", repo_root / "site")
    elif module_key == "check_action_pins":
        mod.ROOT = repo_root
        mod.DEFAULT_DIRS = (
            repo_root / ".github" / "workflows",
            repo_root / ".github" / "actions",
            repo_root / "actions",
        )
    elif module_key in (
        "check_no_path_attrs",
        "check_cli_mldsa_cfg",
        "check_test_target_hygiene",
        "check_archive_bin_allowlist",
        "check_feature_parity",
    ):
        mod.ROOT = repo_root
    elif module_key == "check_file_size_ratchet":
        mod.ROOT = repo_root
        mod.DEFAULT_BASELINE = repo_root / "scripts" / "file-size-ratchet-baseline.json"
    elif module_key == "check_wildcard_reexports":
        mod.ROOT = repo_root
        mod.DEFAULT_BASELINE = repo_root / "scripts" / "wildcard-ratchet-baseline.json"
    elif module_key == "doc_honesty_scanner":
        mod.REPO = repo_root
        mod.PUBLIC_HTML_FILES = (
            *mod.PROTOTYPE_HTML_FILES,
            *sorted(p.relative_to(repo_root) for p in (repo_root / mod.SITE_HTML_DIR).glob("*.html") if p.is_file()),
        )
        mod.RUST_CLI_DOC_DIRS = (
            Path("crates/pqvcs-sign/src"), Path("crates/pqvcs-sign-cli-schema/src"),
            Path("crates/pqvcs-cli/src"),
            *sorted(p.relative_to(repo_root) for p in (repo_root / "crates").glob("pqvcs-cli-*/src") if p.is_dir()),
            Path("crates/pqvcs-hosted-service/src"),
            Path("sidecars/ord-tui/src"), Path("sidecars/ord-mcp/src"), Path("sidecars/sentry-telemetry/src"),
        )
        for submod in (mod._appliance, mod._appliance._appliance_cli, mod._appliance._appliance_flags, mod._onboarding):
            submod.REPO_ROOT = repo_root
    elif module_key == "check_cli_docs_coverage":
        mod.ROOT = repo_root
        mod.CLI_MAIN = repo_root / "crates" / "pqvcs-cli" / "src" / "cli.rs"
        mod.CLI_COMMANDS_DIR = repo_root / "crates" / "pqvcs-cli" / "src" / "commands"
        mod.PQVCS_SIGN_SRC_DIR = repo_root / "crates" / "pqvcs-sign-cli-schema" / "src"
        mod.ONRAMP_README = repo_root / "docs" / "onramp" / "README.md"
        mod.EXTRA_CLI_DOCS = tuple(
            repo_root / p for p in (
                "AGENTS.md", "deploy/appliance/README.md", "deploy/helm/ordinality-appliance/README.md",
                "editors/vscode/README.md", "editors/neovim/README.md",
            )
        )
        mod.README = repo_root / "README.md"
        mod.CLI_COMMANDS_REF = repo_root / "docs" / "reference" / "cli-commands.md"
        mod.USER_GUIDES = tuple(
            repo_root / p for p in (
                "docs/m2/README.md", "docs/m3/README.md", "docs/guides/agent-workflows.md",
                "docs/guides/integration-and-conflicts.md", "docs/guides/proofs-and-hosted.md",
            )
        )
        for fn in (
            mod.discover_cli_command_dirs,
            mod.extract_documented_commands,
            mod.discover_action_readmes,
            mod.check_onramp_and_actions_parity,
        ):
            fn.__defaults__ = (repo_root,)
        for fn in (mod.check_coverage_details, mod.check_coverage):
            fn.__defaults__ = (mod.CLI_MAIN, mod.USER_GUIDES, mod.README, repo_root, *fn.__defaults__[4:])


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
        if module_key in ("py_compile", "staged_rustfmt", "review_check"):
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
    out_path: str
    err_path: str
    in_path: str
    env_path: str
    client_disconnected: bool = False


def _close_quiet(obj: Any) -> None:
    try:
        if isinstance(obj, int):
            os.close(obj)
        else:
            obj.close()
    except OSError:
        pass


def _unlink_quiet(*paths: str) -> None:
    for path_str in paths:
        if path_str:
            try:
                os.unlink(path_str)
            except OSError:
                pass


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
    cleanup_waits: dict[int, tuple[socket.socket, tuple[str, ...]]] = {}

    def close_pending(sock: socket.socket) -> None:
        pending_clients.pop(sock.fileno(), None)
        try:
            sel.unregister(sock)
        except (KeyError, ValueError):
            pass
        _close_quiet(sock)

    def close_all_fds_for_child(keep_done_w: int) -> None:
        _close_quiet(server)
        for client in list(pending_clients.values()):
            _close_quiet(client.sock)
        for active in list(active_by_pipe.values()):
            _close_quiet(active.client_sock)
            _close_quiet(active.done_r)
        for wait_sock, _paths in list(cleanup_waits.values()):
            _close_quiet(wait_sock)
        _close_quiet(sel)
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
                        _unlink_quiet(env_path)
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
                    active = _ActiveChild(
                        pid=pid,
                        client_sock=conn,
                        done_r=done_r,
                        out_path=out_path,
                        err_path=err_path,
                        in_path=in_path,
                        env_path=env_path,
                    )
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
                        active.client_disconnected = True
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
                    _unlink_quiet(active.env_path, active.in_path)
                    if active.client_disconnected:
                        _close_quiet(active.client_sock)
                        _unlink_quiet(active.out_path, active.err_path)
                    else:
                        try:
                            active.client_sock.sendall(f"OK {rc}\n".encode("ascii"))
                        except OSError:
                            _close_quiet(active.client_sock)
                            _unlink_quiet(active.out_path, active.err_path)
                        else:
                            wait_fd = active.client_sock.fileno()
                            cleanup_waits[wait_fd] = (active.client_sock, (active.out_path, active.err_path))
                            sel.register(active.client_sock, selectors.EVENT_READ, ("cleanup_wait", wait_fd))
                elif kind == "cleanup_wait":
                    entry = cleanup_waits.get(data)
                    if entry is None:
                        continue
                    wait_sock, paths = entry
                    try:
                        probe = wait_sock.recv(1024)
                    except BlockingIOError:
                        continue
                    except OSError:
                        probe = b""
                    if not probe:
                        cleanup_waits.pop(data, None)
                        try:
                            sel.unregister(wait_sock)
                        except (KeyError, ValueError):
                            pass
                        _close_quiet(wait_sock)
                        _unlink_quiet(*paths)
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
            _close_quiet(active.done_r)
            _close_quiet(active.client_sock)
            _unlink_quiet(active.out_path, active.err_path, active.in_path, active.env_path)
        for wait_sock, paths in list(cleanup_waits.values()):
            _close_quiet(wait_sock)
            _unlink_quiet(*paths)
        for pending in list(pending_clients.values()):
            _close_quiet(pending.sock)
        _close_quiet(sel)
        _close_quiet(server)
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
