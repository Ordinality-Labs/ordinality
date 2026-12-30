"""Unit tests for stepped polling backoff, keep-alive pooling, and packed-refs HEAD resolution."""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from scripts import stitch_loop_sync as SYNC
from scripts.automation.harness_helpers import serve_http_server
from scripts.automation.test_stitch_loop_sync import (
    _FakeHttpResponse,
    _init_mini_git_repo,
    _sample_spannercg,
)


class StitchLoopSyncPerfTest(unittest.TestCase):
    def test_stepped_polling_backoff_ramps_to_ceiling_and_clamps_final_sleep(self) -> None:
        now = [100.0]
        slept: list[float] = []

        def fake_monotonic() -> float:
            return now[0]

        def fake_sleep(seconds: float) -> None:
            slept.append(seconds)
            now[0] += seconds

        calls = 0

        def fake_urlopen(req, timeout=30.0):
            nonlocal calls
            calls += 1
            return _FakeHttpResponse({"spannercg": {**_sample_spannercg(), "status": "indexing"}})

        env = {
            "SPANNERCG_PROJECT": "ordinality-spannercg",
            "SPANNERCG_INSTANCE": "spannercg-free",
            "SPANNERCG_REPO_ID": "Ordinality-Labs/ordinality",
            "SPANNERCG_API_URL": "https://spannercg.ordinality.test/v1/status",
            "SPANNERCG_ACCESS_TOKEN": "test-spannercg-token",
        }
        poll_stats: dict[str, object] = {}
        with (
            mock.patch("urllib.request.urlopen", side_effect=fake_urlopen),
            redirect_stderr(io.StringIO()),
        ):
            data = SYNC.fetch_spannercg_status(
                spannercg_json_path=None,
                env=env,
                commit_sha="a" * 40,
                dry_run=True,
                timeout=5.0,
                secrets=[],
                wait_for_index_seconds=15.0,
                poll_interval_seconds=5.0,
                initial_poll_interval_seconds=0.5,
                poll_stats=poll_stats,
                sleep_fn=fake_sleep,
                monotonic_fn=fake_monotonic,
            )

        self.assertEqual(data["status"], "indexing")
        self.assertEqual(slept, [0.5, 1.0, 2.0, 4.0, 5.0, 2.5])
        self.assertEqual(calls, 7)
        self.assertEqual(poll_stats["attempts"], 7)
        self.assertEqual(poll_stats["wait_s"], 15.0)

        # Verify early readiness is detected on the second poll after only 0.5s.
        early_slept: list[float] = []
        early_responses = [
            _FakeHttpResponse({"spannercg": {**_sample_spannercg(), "status": "indexing"}}),
            _FakeHttpResponse({"spannercg": {**_sample_spannercg(), "commit_sha": "b" * 40}}),
        ]

        def early_urlopen(req, timeout=30.0):
            return early_responses.pop(0)

        with (
            mock.patch("urllib.request.urlopen", side_effect=early_urlopen),
            redirect_stderr(io.StringIO()),
        ):
            ready = SYNC.fetch_spannercg_status(
                spannercg_json_path=None,
                env=env,
                commit_sha="b" * 40,
                dry_run=True,
                timeout=5.0,
                secrets=[],
                wait_for_index_seconds=120.0,
                poll_interval_seconds=5.0,
                initial_poll_interval_seconds=0.5,
                sleep_fn=early_slept.append,
                monotonic_fn=lambda: 0.0,
            )
        self.assertEqual(ready["status"], "ready")
        self.assertEqual(early_slept, [0.5])

        # CLI parser and fast parser accept --initial-poll-interval-seconds and default to None (fixed mode).
        parser = SYNC.build_parser()
        self.assertIsNone(parser.parse_args([]).initial_poll_interval_seconds)
        self.assertEqual(
            parser.parse_args(["--initial-poll-interval-seconds", "0.5"]).initial_poll_interval_seconds,
            0.5,
        )
        fast_parsed = SYNC._fast_parse_args(["--initial-poll-interval-seconds=0.5"])
        self.assertIsNotNone(fast_parsed)
        assert fast_parsed is not None
        self.assertEqual(fast_parsed.initial_poll_interval_seconds, 0.5)
        self.assertIsNone(SYNC._fast_parse_args(["--initial-poll-interval-seconds", "not-a-float"]))
        wf_text = (Path(__file__).resolve().parents[2] / ".github" / "workflows" / "stitch-loop-sync.yml").read_text(encoding="utf-8")
        self.assertIn("--initial-poll-interval-seconds 0.5", wf_text)

    def test_https_loopback_readiness_polling_reuses_single_tls_connection(self) -> None:
        import http.server
        import shutil
        import ssl
        import threading

        if not shutil.which("openssl"):
            self.skipTest("openssl binary not available for ephemeral loopback TLS certificate")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cert_path = tmp_path / "cert.pem"
            key_path = tmp_path / "key.pem"
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-keyout",
                    str(key_path),
                    "-out",
                    str(cert_path),
                    "-days",
                    "1",
                    "-nodes",
                    "-subj",
                    "/CN=127.0.0.1",
                    "-addext",
                    "subjectAltName=IP:127.0.0.1",
                ],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
            client_ctx = ssl.create_default_context(cafile=str(cert_path))

            commit_sha = "c" * 40
            state = {"tls_connections": 0, "requests": 0}
            state_lock = threading.Lock()

            class _KeepAliveHandler(http.server.BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def log_message(self, format: str, *args: object) -> None:
                    return None

                def do_POST(self) -> None:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length > 0:
                        self.rfile.read(length)
                    with state_lock:
                        state["requests"] += 1
                        req_num = state["requests"]
                    if req_num < 12:
                        body_obj = {"spannercg": {**_sample_spannercg(), "status": "indexing"}}
                    else:
                        body_obj = {"spannercg": {**_sample_spannercg(), "commit_sha": commit_sha}}
                    raw = json.dumps(body_obj).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Connection", "keep-alive")
                    self.end_headers()
                    self.wfile.write(raw)

            class _CountingHTTPSServer(http.server.ThreadingHTTPServer):
                def get_request(self):
                    sock, addr = super().get_request()
                    tls_sock = server_ctx.wrap_socket(sock, server_side=True)
                    with state_lock:
                        state["tls_connections"] += 1
                    return tls_sock, addr

            support = SYNC._import_support()
            with serve_http_server(_CountingHTTPSServer(("127.0.0.1", 0), _KeepAliveHandler)) as server:
                port = server.server_address[1]
                try:
                    env = {
                        "SPANNERCG_PROJECT": "ordinality-spannercg",
                        "SPANNERCG_INSTANCE": "spannercg-free",
                        "SPANNERCG_REPO_ID": "Ordinality-Labs/ordinality",
                        "SPANNERCG_API_URL": f"https://127.0.0.1:{port}/v1/status",
                        "SPANNERCG_ACCESS_TOKEN": "test-spannercg-token",
                    }
                    poll_stats: dict[str, object] = {}
                    clean_env = {
                        k: v
                        for k, v in os.environ.items()
                        if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")
                    }
                    with (
                        mock.patch.dict(os.environ, clean_env, clear=True),
                        redirect_stderr(io.StringIO()),
                    ):
                        result = SYNC.fetch_spannercg_status(
                            spannercg_json_path=None,
                            env=env,
                            commit_sha=commit_sha,
                            dry_run=True,
                            timeout=5.0,
                            secrets=[],
                            wait_for_index_seconds=60.0,
                            poll_interval_seconds=0.0,
                            initial_poll_interval_seconds=0.0,
                            poll_stats=poll_stats,
                            sleep_fn=lambda _: None,
                            monotonic_fn=lambda: 0.0,
                            ssl_context=client_ctx,
                        )
                    self.assertEqual(result["status"], "ready")
                    self.assertEqual(poll_stats["attempts"], 12)
                    self.assertEqual(state["requests"], 12)
                    self.assertEqual(state["tls_connections"], 1)
                finally:
                    support.close_http_pool()

    def test_stale_keep_alive_connection_discards_broken_socket_and_recovers_without_leaking_secrets(self) -> None:
        import http.server
        import threading

        state = {"connections": 0, "requests": 0, "drop_all": False}
        state_lock = threading.Lock()

        class _StaleCloseHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                if length > 0:
                    self.rfile.read(length)
                with state_lock:
                    if state["drop_all"]:
                        self.close_connection = True
                        return
                    state["requests"] += 1
                    seq = state["requests"]
                raw = json.dumps({"ok": True, "seq": seq}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                # Advertise keep-alive, but close the server socket after request 1
                # so the client pool holds a stale socket on request 2.
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(raw)
                self.wfile.flush()
                if seq == 1:
                    self.close_connection = True

        class _CountingHTTPServer(http.server.ThreadingHTTPServer):
            def get_request(self):
                sock, addr = super().get_request()
                with state_lock:
                    state["connections"] += 1
                return sock, addr

        support = SYNC._import_support()
        pool = support.KeepAliveConnectionPool()
        canary = "test-stale-keepalive-value-0000"
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")
        }
        with serve_http_server(_CountingHTTPServer(("127.0.0.1", 0), _StaleCloseHandler)) as server:
            port = server.server_address[1]
            url = f"http://127.0.0.1:{port}/v1/status?token={canary}"
            try:
                with mock.patch.dict(os.environ, clean_env, clear=True):
                    # Request 1 caches a keep-alive connection that the server then closes.
                    first = SYNC._http_json_request(
                        url,
                        payload=b"{}",
                        secrets=[canary],
                        max_retries=0,
                        pool=pool,
                    )
                    self.assertEqual(first, {"ok": True, "seq": 1})

                    # Give the server thread a brief moment to close the socket.
                    import time

                    time.sleep(0.05)

                    # Request 2 hits the stale socket, discards it, and recovers on a fresh socket.
                    second = SYNC._http_json_request(
                        url,
                        payload=b"{}",
                        secrets=[canary],
                        max_retries=0,
                        pool=pool,
                    )
                    self.assertEqual(second, {"ok": True, "seq": 2})
                    self.assertEqual(state["connections"], 2)

                    # Request 3 reuses the fresh healthy connection from request 2.
                    third = SYNC._http_json_request(
                        url,
                        payload=b"{}",
                        secrets=[canary],
                        max_retries=0,
                        pool=pool,
                    )
                    self.assertEqual(third, {"ok": True, "seq": 3})
                    self.assertEqual(state["connections"], 2)

                    # If the server drops all connections, retries exhaust cleanly without leaking secrets.
                    with state_lock:
                        state["drop_all"] = True
                    stderr_buf = io.StringIO()
                    with redirect_stderr(stderr_buf):
                        with self.assertRaises(SYNC.SyncError) as ctx:
                            SYNC._http_json_request(
                                url,
                                payload=b"{}",
                                secrets=[canary],
                                max_retries=1,
                                sleep_fn=lambda _: None,
                                pool=pool,
                            )
                    combined = str(ctx.exception) + stderr_buf.getvalue()
                    self.assertNotIn(canary, combined)
                    self.assertIn("[REDACTED]", combined)

                # Proxy env var triggers urllib fallback.
                with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://proxy.internal:8080"}, clear=True):
                    from urllib.parse import urlsplit

                    self.assertTrue(
                        support._should_use_urllib_fallback("https", urlsplit("https://spannercg.ordinality.test/v1/status"))
                    )
            finally:
                pool.close_all()

    def test_resolve_commit_sha_worktree_commondir_and_unusual_layout_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            with mock.patch.object(subprocess, "run", side_effect=AssertionError("expected .git/HEAD fast path")):
                sha = SYNC.resolve_commit_sha(repo)

            # Linked worktree (.git file + commondir) resolves detached HEAD and packed branch refs without subprocess.
            worktree_dir = tmp_path / "wt"
            subprocess.run(
                ["git", "worktree", "add", "--detach", str(worktree_dir), sha],
                cwd=str(repo),
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            with mock.patch.object(subprocess, "run", side_effect=AssertionError("expected worktree detached HEAD fast path")):
                self.assertEqual(SYNC.resolve_commit_sha(worktree_dir), sha)

            subprocess.run(
                ["git", "checkout", "-b", "wt-branch"],
                cwd=str(worktree_dir),
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            subprocess.run(["git", "pack-refs", "--all"], cwd=str(repo), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            with mock.patch.object(subprocess, "run", side_effect=AssertionError("expected worktree packed-refs fast path")):
                self.assertEqual(SYNC.resolve_commit_sha(worktree_dir), sha)

            # Unusual git layout (unresolvable ref) falls back cleanly to git rev-parse HEAD.
            unusual_repo = tmp_path / "unusual"
            (unusual_repo / ".git").mkdir(parents=True)
            (unusual_repo / ".git" / "HEAD").write_text("ref: refs/heads/missing-ref\n", encoding="utf-8")
            fake_proc = subprocess.CompletedProcess(
                args=["git", "rev-parse", "HEAD"],
                returncode=0,
                stdout=f"{sha}\n",
                stderr="",
            )
            with mock.patch.object(subprocess, "run", return_value=fake_proc) as mock_run:
                self.assertEqual(SYNC.resolve_commit_sha(unusual_repo), sha)
            mock_run.assert_called_once()

    def test_cli_mode_fetch_spannercg_status_validates_root_spannercg_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            cg_file = tmp_path / "status.json"
            cg_file.write_text(json.dumps(_sample_spannercg()), encoding="utf-8")

            # Valid root spannercg.json succeeds in CLI mode.
            result = SYNC.fetch_spannercg_status(
                spannercg_json_path=cg_file,
                env={},
                commit_sha="a" * 40,
                dry_run=True,
                timeout=5.0,
                secrets=[],
                repo_root=repo,
            )
            self.assertEqual(result["status"], "ready")

            # Missing root spannercg.json raises SyncError.
            config_path = repo / "spannercg.json"
            config_path.unlink()
            with self.assertRaisesRegex(SYNC.SyncError, "root spannercg.json not found"):
                SYNC.fetch_spannercg_status(
                    spannercg_json_path=cg_file,
                    env={},
                    commit_sha="a" * 40,
                    dry_run=True,
                    timeout=5.0,
                    secrets=[],
                    repo_root=repo,
                )

            # Malformed JSON or invalid exclude array raises SyncError.
            cases = (
                ("malformed_json", "{not-json", "invalid JSON in spannercg.json"),
                ("non_object", '["Cargo.lock"]', "must contain a JSON object"),
                ("missing_exclude", "{}", "non-empty 'exclude' array"),
                ("empty_exclude", '{"exclude": []}', "non-empty 'exclude' array"),
                ("non_string_entry", '{"exclude": ["Cargo.lock", 42]}', "non-empty pattern string"),
                ("blank_entry", '{"exclude": ["   "]}', "non-empty pattern string"),
            )
            for label, content, expected_regex in cases:
                with self.subTest(case=label):
                    config_path.write_text(content, encoding="utf-8")
                    with self.assertRaisesRegex(SYNC.SyncError, expected_regex):
                        SYNC.fetch_spannercg_status(
                            spannercg_json_path=cg_file,
                            env={},
                            commit_sha="a" * 40,
                            dry_run=True,
                            timeout=5.0,
                            secrets=[],
                            repo_root=repo,
                        )


if __name__ == "__main__":
    unittest.main()
