#!/usr/bin/env python3
"""Unified JSON-line helper dispatcher for scripts/ci-scope.sh.

Handles `workflow_diff`, `lock_diff`, `automation_modules`, and `graph_scope` requests in a
single live Python process over stdio (`--serve-json`) or a localhost TCP
socket (`--serve-tcp HOST:PORT`), avoiding repeated cold Python startups.
"""

from __future__ import annotations

import json
import os
import secrets
import site
import socket
import sys
import threading
from collections import OrderedDict
from collections.abc import Iterator, MutableMapping
from pathlib import Path
from typing import Any, TextIO

_REPO_ROOT = Path(__file__).resolve().parents[1]

try:
    from scripts import ci_scope_graph as _graph_mod
    from scripts import ci_scope_graph_cache as _graph_cache_mod
    from scripts import ci_scope_lock_diff as _lock_diff_mod
    from scripts import ci_scope_workflow_diff as _wf_diff_mod
    from scripts.automation import run_tests as _run_tests_mod
except ModuleNotFoundError:
    site.addsitedir(str(_REPO_ROOT))
    from scripts import ci_scope_graph as _graph_mod
    from scripts import ci_scope_graph_cache as _graph_cache_mod
    from scripts import ci_scope_lock_diff as _lock_diff_mod
    from scripts import ci_scope_workflow_diff as _wf_diff_mod
    from scripts.automation import run_tests as _run_tests_mod

_WorkspaceGraph = _graph_mod.WorkspaceGraph


class WorkflowSpanCache(MutableMapping[str, tuple[_wf_diff_mod.JobSpan, ...]]):
    """Bounded LRU cache mapping workflow blob OIDs or digests to parsed JobSpan tuples."""

    def __init__(self, max_entries: int = 64) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self._max_entries = max_entries
        self._data: OrderedDict[str, tuple[_wf_diff_mod.JobSpan, ...]] = OrderedDict()

    @property
    def max_entries(self) -> int:
        return self._max_entries

    def __getitem__(self, key: str) -> tuple[_wf_diff_mod.JobSpan, ...]:
        value = self._data[key]
        self._data.move_to_end(key)
        return value

    def __setitem__(self, key: str, value: tuple[_wf_diff_mod.JobSpan, ...]) -> None:
        self._data[key] = value
        self._data.move_to_end(key)
        while len(self._data) > self._max_entries:
            self._data.popitem(last=False)

    def __delitem__(self, key: str) -> None:
        del self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)


class HelperDispatcher:
    """Stateful, cache-safe dispatcher for ci-scope.sh helper requests."""

    def __init__(self) -> None:
        self._discovered_automation_modules: list[str] | None = None
        # Keyed strictly on (resolved_repo_root, manifest_fingerprint).
        self._graph_cache: dict[tuple[str, str], _WorkspaceGraph] = {}
        # Maps resolved_repo_root -> (member_dirs, last_fingerprint) for fast re-validation.
        self._root_manifest_index: dict[str, tuple[tuple[str, ...], str]] = {}
        # Bounded LRU cache mapping git blob OIDs / content digests to parsed JobSpan tuples.
        self._workflow_span_cache = WorkflowSpanCache(max_entries=64)

    def _get_discovered_modules(self) -> list[str]:
        if self._discovered_automation_modules is None:
            self._discovered_automation_modules = _run_tests_mod.discover_test_modules()
        return self._discovered_automation_modules

    def _load_graph_cached(
        self,
        repo_root: Path,
        graph_cache_file: str = "",
    ) -> _WorkspaceGraph:
        resolved = repo_root.resolve()
        root_key = str(resolved)
        if not (resolved / "Cargo.toml").is_file():
            raise FileNotFoundError(f"Missing Cargo.toml under {resolved}")

        indexed = self._root_manifest_index.get(root_key)
        if indexed is not None:
            member_dirs, expected_fp = indexed
            try:
                actual_fp = _graph_mod.compute_workspace_manifest_fingerprint(
                    resolved, member_dirs
                )
            except OSError:
                actual_fp = ""
            if actual_fp and actual_fp == expected_fp:
                cached_graph = self._graph_cache.get((root_key, actual_fp))
                if cached_graph is not None:
                    return cached_graph

        graph: _WorkspaceGraph | None = None
        fp: str | None = None
        cache_path_str = graph_cache_file.strip() or os.environ.get(
            _graph_mod.CI_SCOPE_GRAPH_CACHE_ENV, ""
        ).strip()
        if cache_path_str:
            loaded = _graph_cache_mod.load_workspace_graph_from_cache_with_fingerprint(
                resolved, Path(cache_path_str)
            )
            if loaded is not None:
                graph, fp = loaded
        if graph is None:
            member_dir_to_pkg, closures, reverse_deps_with_dev = (
                _graph_mod._load_workspace_graph_data(resolved)
            )
            graph = _WorkspaceGraph(
                member_dir_to_pkg=member_dir_to_pkg,
                closures=closures,
                reverse_deps_with_dev=reverse_deps_with_dev,
            )

        member_dirs = tuple(sorted(graph.member_dir_to_pkg))
        if fp is None:
            fp = _graph_mod.compute_workspace_manifest_fingerprint(resolved, member_dirs)
        self._graph_cache[(root_key, fp)] = graph
        self._root_manifest_index[root_key] = (member_dirs, fp)
        return graph

    def handle_request(self, req: Any) -> dict[str, Any]:
        if not isinstance(req, dict):
            return {"ok": False, "error": "request must be a JSON object"}
        op = req.get("op")
        if op == "workflow_diff":
            return self._handle_workflow_diff(req)
        if op == "lock_diff":
            return self._handle_lock_diff(req)
        if op == "automation_modules":
            return self._handle_automation_modules(req)
        if op == "graph_scope":
            return self._handle_graph_scope(req)
        return {"ok": False, "error": f"unknown op: {op!r}"}

    def _handle_workflow_diff(self, req: dict[str, Any]) -> dict[str, Any]:
        repo_root = req.get("repo_root")
        workflow_path = req.get("workflow_path", _wf_diff_mod.DEFAULT_WORKFLOW_PATH)
        if not isinstance(repo_root, str) or not isinstance(workflow_path, str):
            return {"ok": False, "error": "invalid workflow_diff arguments"}
        if req.get("staged") is True:
            git_index_file = req.get("git_index_file", "")
            if not isinstance(git_index_file, str):
                return {"ok": False, "error": "invalid git_index_file"}
            result = _wf_diff_mod.classify_staged_workflow_diff(
                Path(repo_root),
                workflow_path=workflow_path,
                git_index_file=git_index_file,
                span_cache=self._workflow_span_cache,
            )
        else:
            base_sha = req.get("base_sha")
            head_sha = req.get("head_sha")
            event_name = req.get("event_name")
            diff_mode = req.get("diff_mode")
            if not isinstance(base_sha, str) or not isinstance(head_sha, str):
                return {"ok": False, "error": "invalid workflow_diff arguments"}
            if diff_mode is not None:
                if not isinstance(diff_mode, str):
                    return {"ok": False, "error": "invalid diff_mode"}
                result = _wf_diff_mod.classify_git_workflow_diff(
                    Path(repo_root),
                    base_sha,
                    head_sha,
                    None,
                    diff_mode=diff_mode,
                    workflow_path=workflow_path,
                    span_cache=self._workflow_span_cache,
                )
            elif isinstance(event_name, str):
                result = _wf_diff_mod.classify_git_workflow_diff(
                    Path(repo_root),
                    base_sha,
                    head_sha,
                    event_name,
                    workflow_path=workflow_path,
                    span_cache=self._workflow_span_cache,
                )
            else:
                return {"ok": False, "error": "invalid workflow_diff arguments"}
        if result.fail_closed:
            return {"ok": True, "fail_closed": True}
        resp: dict[str, Any] = {"ok": True, "fail_closed": False}
        for flag in sorted(result.flags):
            resp[flag] = True
        return resp

    def _handle_lock_diff(self, req: dict[str, Any]) -> dict[str, Any]:
        repo_root = req.get("repo_root")
        lock_path = req.get("lock_path", _lock_diff_mod.DEFAULT_LOCK_PATH)
        if not isinstance(repo_root, str) or not isinstance(lock_path, str):
            return {"ok": False, "error": "invalid lock_diff arguments"}
        cache_file = req.get("graph_cache_file", "")
        if not isinstance(cache_file, str):
            cache_file = ""
        workspace_members: frozenset[str] | None = None
        try:
            graph = self._load_graph_cached(Path(repo_root), graph_cache_file=cache_file)
            workspace_members = frozenset(graph.member_dir_to_pkg.values())
        except Exception:  # noqa: BLE001
            workspace_members = None
        if req.get("staged") is True:
            git_index_file = req.get("git_index_file", "")
            if not isinstance(git_index_file, str):
                return {"ok": False, "error": "invalid git_index_file"}
            result = _lock_diff_mod.classify_staged_lock_diff(
                Path(repo_root),
                lock_path=lock_path,
                git_index_file=git_index_file,
                workspace_members=workspace_members,
            )
        else:
            base_sha = req.get("base_sha")
            head_sha = req.get("head_sha")
            event_name = req.get("event_name")
            diff_mode = req.get("diff_mode")
            if not isinstance(base_sha, str) or not isinstance(head_sha, str):
                return {"ok": False, "error": "invalid lock_diff arguments"}
            if diff_mode is not None:
                if not isinstance(diff_mode, str):
                    return {"ok": False, "error": "invalid diff_mode"}
                result = _lock_diff_mod.classify_git_lock_diff(
                    Path(repo_root),
                    base_sha,
                    head_sha,
                    None,
                    diff_mode=diff_mode,
                    lock_path=lock_path,
                    workspace_members=workspace_members,
                )
            elif isinstance(event_name, str):
                result = _lock_diff_mod.classify_git_lock_diff(
                    Path(repo_root),
                    base_sha,
                    head_sha,
                    event_name,
                    lock_path=lock_path,
                    workspace_members=workspace_members,
                )
            else:
                return {"ok": False, "error": "invalid lock_diff arguments"}
        if result.fail_closed:
            return {"ok": True, "fail_closed": True}
        return {
            "ok": True,
            "fail_closed": False,
            "touched_crates": ",".join(result.touched_crates),
        }

    def _handle_automation_modules(self, req: dict[str, Any]) -> dict[str, Any]:
        paths = self._extract_paths(req)
        if paths is None:
            return {"ok": False, "error": "invalid automation_modules paths"}
        discovered = self._get_discovered_modules()
        selected = _run_tests_mod.select_modules_for_paths(paths, discovered)
        formatted = _run_tests_mod.format_selected_modules(selected, discovered)
        return {"ok": True, "automation_modules": formatted}

    def _handle_graph_scope(self, req: dict[str, Any]) -> dict[str, Any]:
        repo_root = req.get("repo_root")
        if not isinstance(repo_root, str) or not repo_root:
            return {"ok": False, "error": "invalid repo_root"}
        paths = self._extract_paths(req)
        if paths is None:
            return {"ok": False, "error": "invalid graph_scope paths"}
        scoped = bool(req.get("check_workflow_scoped", False))
        lock_internal_only = bool(req.get("cargo_lock_internal_only", False))
        raw_lock_crates = req.get("cargo_lock_crates", ())
        if isinstance(raw_lock_crates, str):
            lock_crates = tuple(c.strip() for c in raw_lock_crates.split(",") if c.strip())
        elif isinstance(raw_lock_crates, list) and all(isinstance(c, str) for c in raw_lock_crates):
            lock_crates = tuple(c.strip() for c in raw_lock_crates if c.strip())
        else:
            return {"ok": False, "error": "invalid cargo_lock_crates"}
        cache_file = req.get("graph_cache_file", "")
        if not isinstance(cache_file, str):
            cache_file = ""
        graph = self._load_graph_cached(Path(repo_root), graph_cache_file=cache_file)
        lanes = _graph_mod.classify_secondary_lanes_for_graph(
            graph,
            paths,
            check_workflow_scoped=scoped,
            cargo_lock_internal_only=lock_internal_only,
            cargo_lock_crates=lock_crates,
        )
        action_lanes = _graph_mod.classify_action_lanes_for_graph(
            graph,
            paths,
            check_workflow_scoped=scoped,
            cargo_lock_internal_only=lock_internal_only,
            cargo_lock_crates=lock_crates,
        )
        visual_tool_lanes = _graph_mod.classify_visual_tool_lanes_for_graph(
            graph,
            paths,
            check_workflow_scoped=scoped,
            cargo_lock_internal_only=lock_internal_only,
            cargo_lock_crates=lock_crates,
        )
        appliance_container = _graph_mod.classify_appliance_container_for_graph(
            graph,
            paths,
            check_workflow_scoped=scoped,
            cargo_lock_internal_only=lock_internal_only,
            cargo_lock_crates=lock_crates,
        )
        cross_os_pr_lanes = _graph_mod.classify_cross_os_pr_lanes_for_graph(
            graph,
            paths,
            check_workflow_scoped=scoped,
            cargo_lock_internal_only=lock_internal_only,
            cargo_lock_crates=lock_crates,
        )
        static_clippy = _graph_mod.compute_static_clippy_plan_for_graph(
            graph,
            paths,
            check_workflow_scoped=scoped,
            cargo_lock_internal_only=lock_internal_only,
            cargo_lock_crates=lock_crates,
        )
        static_pkgs = (
            "workspace"
            if (static_clippy.fail_closed or not static_clippy.packages)
            else ",".join(static_clippy.packages)
        )
        linux_test = _graph_mod.compute_linux_test_plan_for_graph(
            graph,
            paths,
            check_workflow_scoped=scoped,
            cargo_lock_internal_only=lock_internal_only,
            cargo_lock_crates=lock_crates,
            weights_path=Path(repo_root) / ".config" / "linux-shard-weights.json",
        )
        linux_pkgs = (
            "workspace"
            if (linux_test.fail_closed or not linux_test.packages)
            else ",".join(linux_test.packages)
        )
        include_cli = bool(
            req.get("include_cli", False)
            or visual_tool_lanes["ord_tui"]
            or visual_tool_lanes["vscode_extension"]
        )
        win_pr_core = _graph_mod.compute_windows_pr_core_plan_for_graph(
            graph,
            paths,
            check_workflow_scoped=scoped,
            cargo_lock_internal_only=lock_internal_only,
            cargo_lock_crates=lock_crates,
            ensure_cli=include_cli,
            weights_path=Path(repo_root) / ".config" / "windows-shard-weights.json",
        )
        win_pr_core_pkgs = (
            "all"
            if (win_pr_core.fail_closed or not win_pr_core.packages)
            else ",".join(win_pr_core.packages)
        )
        mac_pr_core = _graph_mod.compute_macos_pr_core_plan_for_graph(
            graph,
            paths,
            check_workflow_scoped=scoped,
            cargo_lock_internal_only=lock_internal_only,
            cargo_lock_crates=lock_crates,
            ensure_cli=include_cli,
            weights_path=Path(repo_root) / ".config" / "macos-shard-weights.json",
        )
        mac_pr_core_pkgs = (
            "all"
            if (mac_pr_core.fail_closed or not mac_pr_core.packages)
            else ",".join(mac_pr_core.packages)
        )
        return {
            "ok": True,
            "fault": bool(lanes["fault"]),
            "no_default": bool(lanes["no_default"]),
            "e5": bool(lanes["e5"]),
            "doctest": bool(lanes["doctest"]),
            "sign_action": bool(action_lanes["sign_action"]),
            "verify_proof_action": bool(action_lanes["verify_proof_action"]),
            "verify_provenance_action": bool(action_lanes["verify_provenance_action"]),
            "ord_tui": bool(visual_tool_lanes["ord_tui"]),
            "ord_mcp": bool(visual_tool_lanes["ord_mcp"]),
            "vscode_extension": bool(visual_tool_lanes["vscode_extension"]),
            "neovim_plugin": bool(visual_tool_lanes["neovim_plugin"]),
            "appliance_container": bool(appliance_container),
            "windows_pr_core": bool(cross_os_pr_lanes["windows_pr_core"]),
            "macos_pr_core": bool(cross_os_pr_lanes["macos_pr_core"]),
            "macos_clippy": bool(cross_os_pr_lanes["macos_clippy"]),
            "cli_smoke": bool(cross_os_pr_lanes["cli_smoke"]),
            "static_clippy_packages": static_pkgs,
            "no_default_clippy": bool(static_clippy.no_default_clippy),
            "sign_https_clippy": bool(static_clippy.sign_https_clippy),
            "firewall_provenance_clippy": bool(
                static_clippy.firewall_provenance_clippy
            ),
            "linux_test_packages": linux_pkgs,
            "linux_shard_matrix": linux_test.shard_matrix,
            "linux_shard_count": str(linux_test.shard_count),
            "windows_pr_core_packages": win_pr_core_pkgs,
            "windows_pr_core_shard_matrix": win_pr_core.shard_matrix,
            "windows_pr_core_shard_count": str(win_pr_core.shard_count),
            "macos_pr_core_packages": mac_pr_core_pkgs,
            "macos_pr_core_shard_matrix": mac_pr_core.shard_matrix,
            "macos_pr_core_shard_count": str(mac_pr_core.shard_count),
        }

    @staticmethod
    def _extract_paths(req: dict[str, Any]) -> list[str] | None:
        if "paths" in req:
            raw = req["paths"]
            if isinstance(raw, list) and all(isinstance(p, str) for p in raw):
                return raw
            return None
        if "paths_text" in req:
            raw_text = req["paths_text"]
            if isinstance(raw_text, str):
                return raw_text.splitlines()
            return None
        return []


def _process_line(
    dispatcher: HelperDispatcher,
    raw_line: str,
    auth_token: str = "",
) -> str:
    try:
        req = json.loads(raw_line)
    except ValueError:
        return json.dumps({"ok": False, "error": "malformed json"}, separators=(",", ":"))
    if auth_token:
        if not isinstance(req, dict) or req.get("token") != auth_token:
            return json.dumps({"ok": False, "error": "unauthorized"}, separators=(",", ":"))
    try:
        resp = dispatcher.handle_request(req)
    except Exception as exc:  # noqa: BLE001
        resp = {"ok": False, "error": str(exc)}
    return json.dumps(resp, separators=(",", ":"))


def serve_stdio(
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    *,
    auth_token: str = "",
) -> int:
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    dispatcher = HelperDispatcher()
    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        out_stream.write(_process_line(dispatcher, line, auth_token=auth_token) + "\n")
        out_stream.flush()
    return 0


def serve_tcp(bind_addr: str, *, auth_token: str = "") -> int:
    host, sep, port_str = bind_addr.rpartition(":")
    if not sep or not host:
        host, port_str = "127.0.0.1", bind_addr
    port = int(port_str)
    dispatcher = HelperDispatcher()
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    bound_host, bound_port = server.getsockname()
    server.listen(16)
    server.settimeout(0.2)
    stop_event = threading.Event()

    def _watch_stdin() -> None:
        try:
            sys.stdin.read()
        except OSError:
            pass
        stop_event.set()
        try:
            server.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            server.close()
        except OSError:
            pass

    watcher = threading.Thread(target=_watch_stdin, daemon=True)
    watcher.start()
    sys.stdout.write(f"READY {bound_host}:{bound_port}\n")
    sys.stdout.flush()

    try:
        while not stop_event.is_set():
            try:
                conn, _addr = server.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                conn.settimeout(None)
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            with conn:
                rfile = conn.makefile("r", encoding="utf-8", errors="replace")
                wfile = conn.makefile("w", encoding="utf-8")
                try:
                    for raw_line in rfile:
                        line = raw_line.strip()
                        if not line:
                            continue
                        wfile.write(
                            _process_line(dispatcher, line, auth_token=auth_token) + "\n"
                        )
                        wfile.flush()
                except OSError:
                    pass
                finally:
                    rfile.close()
                    wfile.close()
    finally:
        try:
            server.close()
        except OSError:
            pass
    return 0


def format_worker_plan_stdout(
    repo_root: Path,
    graph: _WorkspaceGraph,
    raw_paths: list[str],
    *,
    check_workflow_scoped: bool = False,
    cargo_lock_internal_only: bool = False,
    cargo_lock_crates: tuple[str, ...] = (),
) -> str:
    """Format the exact stdout emitted by `scripts/ci-scope-graph.py --worker-plan`."""
    kw = {
        "check_workflow_scoped": check_workflow_scoped,
        "cargo_lock_internal_only": cargo_lock_internal_only,
        "cargo_lock_crates": cargo_lock_crates,
    }
    lanes = _graph_mod.classify_secondary_lanes_for_graph(graph, raw_paths, **kw)
    action_lanes = _graph_mod.classify_action_lanes_for_graph(graph, raw_paths, **kw)
    visual_tool_lanes = _graph_mod.classify_visual_tool_lanes_for_graph(graph, raw_paths, **kw)
    appliance_container = _graph_mod.classify_appliance_container_for_graph(graph, raw_paths, **kw)
    cross_os_pr_lanes = _graph_mod.classify_cross_os_pr_lanes_for_graph(graph, raw_paths, **kw)
    lines: list[str] = []
    for mapping, keys in (
        (lanes, ("fault", "no_default", "e5", "doctest")),
        (action_lanes, ("sign_action", "verify_proof_action", "verify_provenance_action")),
        (visual_tool_lanes, ("ord_tui", "ord_mcp", "vscode_extension", "neovim_plugin")),
        (cross_os_pr_lanes, ("windows_pr_core", "macos_pr_core", "macos_clippy", "cli_smoke")),
    ):
        for key in keys:
            lines.append(f"{key}={'true' if mapping[key] else 'false'}")
    lines.append(f"appliance_container={'true' if appliance_container else 'false'}")
    static_clippy = _graph_mod.compute_static_clippy_plan_for_graph(graph, raw_paths, **kw)
    static_pkgs = (
        "workspace"
        if (static_clippy.fail_closed or not static_clippy.packages)
        else ",".join(static_clippy.packages)
    )
    lines.append(f"static_clippy_packages={static_pkgs}")
    lines.append(f"no_default_clippy={'true' if static_clippy.no_default_clippy else 'false'}")
    lines.append(f"sign_https_clippy={'true' if static_clippy.sign_https_clippy else 'false'}")
    lines.append(
        f"firewall_provenance_clippy={'true' if static_clippy.firewall_provenance_clippy else 'false'}"
    )
    linux_test = _graph_mod.compute_linux_test_plan_for_graph(
        graph,
        raw_paths,
        **kw,
        weights_path=repo_root / ".config" / "linux-shard-weights.json",
    )
    linux_pkgs = (
        "workspace"
        if (linux_test.fail_closed or not linux_test.packages)
        else ",".join(linux_test.packages)
    )
    lines.append(f"linux_test_packages={linux_pkgs}")
    lines.append(f"linux_shard_matrix={linux_test.shard_matrix}")
    lines.append(f"linux_shard_count={linux_test.shard_count}")
    win_pr_core = _graph_mod.compute_windows_pr_core_plan_for_graph(
        graph,
        raw_paths,
        **kw,
        weights_path=repo_root / ".config" / "windows-shard-weights.json",
    )
    win_pr_pkgs = (
        "all"
        if (win_pr_core.fail_closed or not win_pr_core.packages)
        else ",".join(win_pr_core.packages)
    )
    lines.append(f"windows_pr_core_packages={win_pr_pkgs}")
    lines.append(f"windows_pr_core_shard_matrix={win_pr_core.shard_matrix}")
    lines.append(f"windows_pr_core_shard_count={win_pr_core.shard_count}")
    mac_pr_core = _graph_mod.compute_macos_pr_core_plan_for_graph(
        graph,
        raw_paths,
        **kw,
        weights_path=repo_root / ".config" / "macos-shard-weights.json",
    )
    mac_pr_pkgs = (
        "all"
        if (mac_pr_core.fail_closed or not mac_pr_core.packages)
        else ",".join(mac_pr_core.packages)
    )
    lines.append(f"macos_pr_core_packages={mac_pr_pkgs}")
    lines.append(f"macos_pr_core_shard_matrix={mac_pr_core.shard_matrix}")
    lines.append(f"macos_pr_core_shard_count={mac_pr_core.shard_count}")
    plan = _graph_mod.compute_worker_plan(repo_root, raw_paths, **kw)
    lines.append(f"FAIL_CLOSED={int(plan.fail_closed)}")
    if not plan.fail_closed:
        clippy_lanes = (
            _graph_mod._classify_lanes_for_graph(
                graph,
                list(plan.compile_paths),
                ("fault", "no_default_clippy"),
                **kw,
            )
            if plan.run_clippy and plan.compile_paths
            else {"fault": False, "no_default_clippy": False}
        )
        lines.append(f"RUN_CLIPPY={int(plan.run_clippy)}")
        lines.append(f"CLIPPY_FAULT={int(clippy_lanes['fault'])}")
        lines.append(f"CLIPPY_NO_DEFAULT={int(clippy_lanes['no_default_clippy'])}")
        for prefix, items in (
            ("CLIPPY_CRATE", plan.clippy_crates),
            ("CRATE", plan.crates),
            ("EXISTING", plan.existing_files),
            ("WILDCARD", plan.wildcard_files),
        ):
            for item in items:
                lines.append(f"{prefix}={item}")
    return "\n".join(lines) + "\n"


def _parse_worker_plan_cli_args(
    args: list[str],
    default_root: Path,
) -> tuple[Path, bool, bool, tuple[str, ...]] | None:
    """Parse `scripts/ci-scope-graph.py --repo-root <p> --worker-plan [...]`."""
    repo_root = default_root
    worker_plan = False
    check_workflow_scoped = False
    cargo_lock_internal_only = False
    cargo_lock_crates: tuple[str, ...] = ()
    idx = 0
    while idx < len(args):
        arg = args[idx]
        if arg == "--repo-root":
            if idx + 1 >= len(args):
                return None
            raw_root = args[idx + 1]
            repo_root = default_root if raw_root == "." else Path(raw_root)
            idx += 2
        elif arg == "--worker-plan":
            worker_plan = True
            idx += 1
        elif arg == "--check-workflow-scoped":
            check_workflow_scoped = True
            idx += 1
        elif arg == "--cargo-lock-internal-only":
            cargo_lock_internal_only = True
            idx += 1
        elif arg == "--cargo-lock-crates":
            if idx + 1 >= len(args):
                return None
            cargo_lock_crates = tuple(c.strip() for c in args[idx + 1].split(",") if c.strip())
            idx += 2
        elif arg.startswith("--cargo-lock-crates="):
            raw_crates = arg.split("=", 1)[1]
            cargo_lock_crates = tuple(c.strip() for c in raw_crates.split(",") if c.strip())
            idx += 1
        else:
            return None
    if not worker_plan:
        return None
    return repo_root, check_workflow_scoped, cargo_lock_internal_only, cargo_lock_crates


class WorkerPlanTcpHelper:
    """In-process localhost TCP server for `ci-scope-graph.py --worker-plan` requests."""

    def __init__(self, graph: _WorkspaceGraph, *, repo_root: Path = _REPO_ROOT) -> None:
        self._graph = graph
        self._default_root = repo_root
        self._resolved_root = repo_root.resolve()
        self.token = secrets.token_hex(16)
        self._sentinel = f"__ORD_END_{self.token}__"
        self._stop = threading.Event()
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(("127.0.0.1", 0))
        self._host, self._port = self._server.getsockname()
        self.addr = f"{self._host}:{self._port}"
        self._server.listen(16)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._server.accept()
            except OSError:
                break
            if self._stop.is_set():
                conn.close()
                break
            try:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            with conn:
                self._handle_conn(conn)

    def _handle_conn(self, conn: socket.socket) -> None:
        rfile = conn.makefile("r", encoding="utf-8", errors="replace")
        wfile = conn.makefile("w", encoding="utf-8")
        try:
            token = rfile.readline().rstrip("\r\n")
            if token != self.token:
                return
            argc_raw = rfile.readline().strip()
            if not argc_raw.isdigit():
                return
            argc = int(argc_raw)
            argv = [rfile.readline().rstrip("\r\n") for _ in range(argc)]
            raw_paths: list[str] = []
            for line in rfile:
                stripped = line.rstrip("\r\n")
                if stripped == self._sentinel:
                    break
                raw_paths.append(stripped)
            parsed = _parse_worker_plan_cli_args(argv[1:], self._default_root) if argv else None
            if parsed is None:
                wfile.write("FALLBACK\n")
                wfile.flush()
                return
            repo_root, scoped, lock_internal_only, lock_crates = parsed
            graph = (
                self._graph
                if repo_root.resolve() == self._resolved_root
                else _graph_mod.load_workspace_graph(repo_root)
            )
            out = format_worker_plan_stdout(
                repo_root,
                graph,
                raw_paths,
                check_workflow_scoped=scoped,
                cargo_lock_internal_only=lock_internal_only,
                cargo_lock_crates=lock_crates,
            )
            wfile.write("0\n")
            wfile.write(out)
            wfile.flush()
        except Exception:  # noqa: BLE001
            try:
                wfile.write("FALLBACK\n")
                wfile.flush()
            except OSError:
                pass
        finally:
            rfile.close()
            wfile.close()

    def close(self) -> None:
        self._stop.set()
        try:
            with socket.create_connection((self._host, self._port), timeout=0.5):
                pass
        except OSError:
            pass
        try:
            self._server.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)
