"""Unit tests for sync error hardening, placeholder URL rejection, bounded polling, and doc-drift opt-out."""

from __future__ import annotations

import http.client
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from scripts import stitch_loop_sync as SYNC
from scripts.automation import stitch_snapshot
from scripts.automation.test_stitch_loop_sync import (
    _FakeHttpResponse,
    _init_mini_git_repo,
    _sample_spannercg,
)


class _MidStreamFailResponse:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def read(self) -> bytes:
        raise self._exc

    def __enter__(self) -> _MidStreamFailResponse:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None


class StitchLoopSyncHardeningTest(unittest.TestCase):
    def test_midstream_http_exceptions_retry_redact_and_write_telemetry_on_exhaustion(self) -> None:
        secret = "midstream-secret-token-xyz"
        cases = (
            ("timeout", TimeoutError(f"read timed out with {secret}"), False),
            ("incomplete_read", http.client.IncompleteRead(f"partial-{secret}".encode("utf-8"), 12), True),
            ("remote_disconnected", http.client.RemoteDisconnected(f"closed {secret}"), True),
            ("connection_reset", ConnectionResetError(f"reset by peer {secret}"), True),
        )

        for name, exc, raise_in_read in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                repo = _init_mini_git_repo(tmp_path / "repo")
                telemetry_out = tmp_path / "telemetry.json"
                summary_out = tmp_path / "summary.md"

                # First verify retry-and-recover succeeds on second attempt.
                recover_calls = 0

                def recover_urlopen(req, timeout=30.0):
                    nonlocal recover_calls
                    recover_calls += 1
                    if recover_calls == 1:
                        if raise_in_read:
                            return _MidStreamFailResponse(exc)
                        raise exc
                    return _FakeHttpResponse({"ok": True})

                slept: list[float] = []
                stderr_recover = io.StringIO()
                with (
                    mock.patch("urllib.request.urlopen", side_effect=recover_urlopen),
                    redirect_stderr(stderr_recover),
                ):
                    result = SYNC._http_json_request(
                        f"https://spannercg.ordinality.test/v1/status?token={secret}",
                        secrets=[secret],
                        max_retries=2,
                        sleep_fn=slept.append,
                    )
                self.assertEqual(result, {"ok": True})
                self.assertEqual(recover_calls, 2)
                self.assertEqual(len(slept), 1)
                self.assertNotIn(secret, stderr_recover.getvalue())
                self.assertIn("[REDACTED]", stderr_recover.getvalue())

                # Next verify exhaustion inside run_sync() redacts secrets and writes telemetry & summary.
                exhaust_calls = 0

                def always_fail(req, timeout=30.0):
                    nonlocal exhaust_calls
                    exhaust_calls += 1
                    if raise_in_read:
                        return _MidStreamFailResponse(exc)
                    raise exc

                env = {
                    "PATH": os.environ.get("PATH", ""),
                    "SPANNERCG_PROJECT": "ordinality-spannercg",
                    "SPANNERCG_INSTANCE": "spannercg-free",
                    "SPANNERCG_REPO_ID": "Ordinality-Labs/ordinality",
                    "SPANNERCG_API_URL": f"https://spannercg.ordinality.test/v1/status?token={secret}",
                    "SPANNERCG_ACCESS_TOKEN": secret,
                    "STITCH_API_KEY": "real-stitch-key-12345",
                    "STITCH_API_URL": "https://stitch.ordinality.test/v1/snapshots",
                }
                stdout_buf = io.StringIO()
                stderr_buf = io.StringIO()
                with (
                    mock.patch("urllib.request.urlopen", side_effect=always_fail),
                    mock.patch.object(SYNC.time, "sleep"),
                    redirect_stdout(stdout_buf),
                    redirect_stderr(stderr_buf),
                ):
                    rc, telemetry = SYNC.run_sync(
                        repo_root=repo,
                        dry_run=False,
                        compact=True,
                        env=env,
                        telemetry_out=telemetry_out,
                        step_summary=summary_out,
                        max_retries=2,
                    )

                self.assertEqual(rc, 1)
                self.assertEqual(exhaust_calls, 3)
                self.assertEqual(telemetry["status"], "error")
                self.assertEqual(telemetry["http_retries"], 2)
                self.assertTrue(telemetry_out.is_file())
                self.assertTrue(summary_out.is_file())
                combined = (
                    stdout_buf.getvalue()
                    + stderr_buf.getvalue()
                    + telemetry_out.read_text(encoding="utf-8")
                    + summary_out.read_text(encoding="utf-8")
                )
                self.assertNotIn(secret, combined)
                self.assertIn("[REDACTED]", combined)
                self.assertIn("Stitch Loop Sync (FAIL)", summary_out.read_text(encoding="utf-8"))

    def test_unexpected_exception_in_run_sync_returns_1_with_redacted_telemetry_and_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            cg_file = tmp_path / "spannercg.json"
            cg_file.write_text(json.dumps(_sample_spannercg()), encoding="utf-8")
            telemetry_out = tmp_path / "telemetry.json"
            summary_out = tmp_path / "summary.md"
            canary = "test-crash-value-0000"

            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                mock.patch.object(
                    SYNC,
                    "fetch_spannercg_status",
                    side_effect=RuntimeError(f"unexpected failure leaking {canary}"),
                ),
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                rc, telemetry = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=True,
                    compact=True,
                    env={"PATH": os.environ.get("PATH", ""), "STITCH_API_KEY": canary},
                    spannercg_json=cg_file,
                    telemetry_out=telemetry_out,
                    step_summary=summary_out,
                )

            self.assertEqual(rc, 1)
            self.assertEqual(telemetry["status"], "error")
            self.assertIn("RuntimeError", telemetry["error"])
            self.assertTrue(telemetry_out.is_file())
            self.assertTrue(summary_out.is_file())
            combined = (
                stdout_buf.getvalue()
                + stderr_buf.getvalue()
                + telemetry_out.read_text(encoding="utf-8")
                + summary_out.read_text(encoding="utf-8")
            )
            self.assertNotIn(canary, combined)
            self.assertIn("[REDACTED]", combined)
            self.assertIn("Stitch Loop Sync (FAIL)", summary_out.read_text(encoding="utf-8"))

    def test_validate_required_env_rejects_placeholder_urls_on_update_without_http(self) -> None:
        base_env = {
            "SPANNERCG_PROJECT": "ordinality-spannercg",
            "SPANNERCG_INSTANCE": "spannercg-free",
            "SPANNERCG_REPO_ID": "Ordinality-Labs/ordinality",
            "STITCH_API_KEY": "real-stitch-key-12345",
        }
        for bad_url in (
            "https://spannercg.example/v1/status",
            "https://api.example.com/v1/status",
            "https://status.example.net/v1/status",
            "https://example.org/v1/status",
        ):
            with self.subTest(spannercg_url=bad_url):
                env = {**base_env, "SPANNERCG_API_URL": bad_url}
                with self.assertRaisesRegex(SYNC.SyncError, "placeholder"):
                    SYNC.validate_required_env(env, dry_run=False, using_spannercg_file=False)
                # dry_run=True must still allow placeholder URLs (Pulumi ESC dev default).
                SYNC.validate_required_env(env, dry_run=True, using_spannercg_file=False)

        # STITCH_API_URL placeholder is also rejected on --update.
        with self.assertRaisesRegex(SYNC.SyncError, "STITCH_API_URL.*placeholder"):
            SYNC.validate_required_env(
                {
                    **base_env,
                    "SPANNERCG_API_URL": "https://spannercg.ordinality.test/v1/status",
                    "STITCH_API_URL": "https://stitch.example.com/v1/snapshots",
                },
                dry_run=False,
                using_spannercg_file=False,
            )

        # End-to-end run_sync(--update) fails fast before making any HTTP calls.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_mini_git_repo(Path(tmp) / "repo")
            with (
                mock.patch("urllib.request.urlopen", side_effect=AssertionError("must not call HTTP")),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                rc, telemetry = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=False,
                    compact=True,
                    env={**base_env, "SPANNERCG_API_URL": "https://spannercg.example/v1/status"},
                )
            self.assertEqual(rc, 1)
            self.assertIn("placeholder", telemetry["error"])

    def test_bounded_polling_succeeds_after_indexing_and_stale_commit_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            head_sha = SYNC.resolve_commit_sha(repo)
            telemetry_out = tmp_path / "telemetry.json"
            summary_out = tmp_path / "summary.md"

            responses = [
                _FakeHttpResponse(
                    {
                        "spannercg": {
                            "repo": "Ordinality-Labs/ordinality",
                            "project": "ordinality-spannercg",
                            "status": "indexing",
                        }
                    }
                ),
                _FakeHttpResponse(
                    {"spannercg": {**_sample_spannercg(), "commit_sha": "0" * 40}}
                ),
                _FakeHttpResponse(
                    {"spannercg": {**_sample_spannercg(), "commit_sha": head_sha}}
                ),
            ]
            slept: list[float] = []

            def fake_urlopen(req, timeout=30.0):
                return responses.pop(0)

            env = {
                "PATH": os.environ.get("PATH", ""),
                "SPANNERCG_PROJECT": "ordinality-spannercg",
                "SPANNERCG_INSTANCE": "spannercg-free",
                "SPANNERCG_REPO_ID": "Ordinality-Labs/ordinality",
                "SPANNERCG_API_URL": "https://spannercg.ordinality.test/v1/status",
            }
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                mock.patch("urllib.request.urlopen", side_effect=fake_urlopen),
                mock.patch.object(SYNC.time, "sleep", side_effect=slept.append),
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                rc, telemetry = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=True,
                    compact=True,
                    env=env,
                    telemetry_out=telemetry_out,
                    step_summary=summary_out,
                    wait_for_index_seconds=30.0,
                    poll_interval_seconds=2.0,
                )

            self.assertEqual(rc, 0, stderr_buf.getvalue())
            self.assertEqual(telemetry["status"], "ok")
            self.assertEqual(telemetry["spannercg_poll_attempts"], 3)
            self.assertGreaterEqual(telemetry["spannercg_wait_s"], 0.0)
            self.assertEqual(len(slept), 2)
            summary_md = summary_out.read_text(encoding="utf-8")
            self.assertIn("SpannerCG Polling", summary_md)
            self.assertIn("attempts=3", summary_md)

    def test_bounded_polling_fails_fast_on_unhealthy_forbidden_and_retired_repo(self) -> None:
        fatal_payloads = (
            ("unhealthy_error", {**_sample_spannercg(), "status": "error"}),
            ("forbidden_key", {**_sample_spannercg(), "status": "indexing", "api_key": "nope"}),
            ("retired_repo", {**_sample_spannercg(), "status": "indexing", "repo": "danielrwhitaker/ordinality"}),
        )
        for name, cg_payload in fatal_payloads:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                repo = _init_mini_git_repo(Path(tmp) / "repo")
                calls = 0
                slept: list[float] = []

                def fake_urlopen(req, timeout=30.0, body=cg_payload):
                    nonlocal calls
                    calls += 1
                    return _FakeHttpResponse({"spannercg": body})

                env = {
                    "PATH": os.environ.get("PATH", ""),
                    "SPANNERCG_PROJECT": "ordinality-spannercg",
                    "SPANNERCG_INSTANCE": "spannercg-free",
                    "SPANNERCG_REPO_ID": "Ordinality-Labs/ordinality",
                    "SPANNERCG_API_URL": "https://spannercg.ordinality.test/v1/status",
                }
                with (
                    mock.patch("urllib.request.urlopen", side_effect=fake_urlopen),
                    mock.patch.object(SYNC.time, "sleep", side_effect=slept.append),
                    redirect_stdout(io.StringIO()),
                    redirect_stderr(io.StringIO()),
                ):
                    rc, telemetry = SYNC.run_sync(
                        repo_root=repo,
                        dry_run=True,
                        compact=True,
                        env=env,
                        wait_for_index_seconds=60.0,
                        poll_interval_seconds=2.0,
                    )

                self.assertEqual(rc, 1)
                self.assertEqual(calls, 1)
                self.assertEqual(slept, [])
                self.assertEqual(telemetry["spannercg_poll_attempts"], 1)

    def test_bounded_polling_fails_cleanly_on_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            telemetry_out = tmp_path / "telemetry.json"
            summary_out = tmp_path / "summary.md"

            now = [100.0]

            def fake_monotonic() -> float:
                return now[0]

            def fake_sleep(seconds: float) -> None:
                now[0] += seconds

            calls = 0

            def fake_urlopen(req, timeout=30.0):
                nonlocal calls
                calls += 1
                return _FakeHttpResponse({"spannercg": {**_sample_spannercg(), "status": "indexing"}})

            env = {
                "PATH": os.environ.get("PATH", ""),
                "SPANNERCG_PROJECT": "ordinality-spannercg",
                "SPANNERCG_INSTANCE": "spannercg-free",
                "SPANNERCG_REPO_ID": "Ordinality-Labs/ordinality",
                "SPANNERCG_API_URL": "https://spannercg.ordinality.test/v1/status",
            }
            with (
                mock.patch("urllib.request.urlopen", side_effect=fake_urlopen),
                mock.patch.object(SYNC.time, "monotonic", side_effect=fake_monotonic),
                mock.patch.object(SYNC.time, "sleep", side_effect=fake_sleep),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                rc, telemetry = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=True,
                    compact=True,
                    env=env,
                    telemetry_out=telemetry_out,
                    step_summary=summary_out,
                    wait_for_index_seconds=10.0,
                    poll_interval_seconds=4.0,
                )

            self.assertEqual(rc, 1)
            self.assertEqual(calls, 4)  # t=0, t=4, t=8, t=10
            self.assertEqual(telemetry["spannercg_poll_attempts"], 4)
            self.assertEqual(telemetry["spannercg_wait_s"], 10.0)
            self.assertIn("did not become ready within 10.0s", telemetry["error"])
            self.assertIn("attempts=4", summary_out.read_text(encoding="utf-8"))

    def test_skip_doc_drift_check_skips_check_context_doc_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            cg_file = tmp_path / "spannercg.json"
            cg_file.write_text(json.dumps(_sample_spannercg()), encoding="utf-8")

            with mock.patch.object(
                stitch_snapshot,
                "check_context_doc_drift",
                side_effect=AssertionError("check_context_doc_drift should be skipped"),
            ):
                payload = stitch_snapshot.build_snapshot(
                    repo,
                    spannercg=_sample_spannercg(),
                    compact=True,
                    check_doc_drift=False,
                )
                self.assertEqual(payload["schema"], "ordinality.stitch.snapshot.v1")

                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    rc, telemetry = SYNC.run_sync(
                        repo_root=repo,
                        dry_run=True,
                        compact=True,
                        env={"PATH": os.environ.get("PATH", "")},
                        spannercg_json=cg_file,
                        skip_doc_drift_check=True,
                    )
                self.assertEqual(rc, 0)
                self.assertEqual(telemetry["status"], "ok")

            # Verify CLI parser defaults and flags.
            parser = SYNC.build_parser()
            default_args = parser.parse_args([])
            self.assertEqual(default_args.wait_for_index_seconds, 0.0)
            self.assertEqual(default_args.poll_interval_seconds, 5.0)
            self.assertFalse(default_args.skip_doc_drift_check)

            parsed = parser.parse_args(
                ["--update", "--skip-doc-drift-check", "--wait-for-index-seconds", "120", "--poll-interval-seconds", "5"]
            )
            self.assertTrue(parsed.update)
            self.assertTrue(parsed.skip_doc_drift_check)
            self.assertEqual(parsed.wait_for_index_seconds, 120.0)
            self.assertEqual(parsed.poll_interval_seconds, 5.0)



    def test_spannercg_cli_status_json_is_normalized_and_accepted_by_dry_run(self) -> None:
        cli_payload = {
            "scope": "repo",
            "version": "0.1.19",
            "repo": {
                "identity": {
                    "repoId": "Ordinality-Labs/ordinality",
                    "graphDatabase": "cg-ordinality-labs-ordinality",
                },
                "freshness": {
                    "headShaShort": "fcd78a2f",
                    "headShaFull": "fcd78a2f58eaee07e418b93142dafd5efbb3913e",
                },
                "scale": {
                    "files": 1751,
                    "nodes": 67827,
                    "edges": 359513,
                },
                "quality": {
                    "refResolutionPct": 57.4,
                },
                "status": "healthy",
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mini_repo = _init_mini_git_repo(tmp_path / "repo")
            cg_file = tmp_path / "spannercg-cli.json"
            cg_file.write_text(json.dumps(cli_payload), encoding="utf-8")
            telemetry_file = tmp_path / "telemetry.json"
            rc, telemetry = SYNC.run_sync(
                repo_root=mini_repo,
                env={
                    "SPANNERCG_PROJECT": "ordinality-spannercg",
                    "SPANNERCG_INSTANCE": "spannercg-free",
                    "SPANNERCG_REPO_ID": "Ordinality-Labs/ordinality",
                },
                dry_run=True,
                compact=True,
                spannercg_json=cg_file,
                telemetry_out=telemetry_file,
                skip_doc_drift_check=True,
            )
            self.assertEqual(rc, 0, telemetry)
            self.assertEqual(telemetry["status"], "ok")
            self.assertEqual(telemetry["spannercg_status"], "healthy")
            self.assertEqual(telemetry["references_resolved_pct"], 57.4)

    def test_workflow_supports_keyless_wif_spannercg_cli_fallback(self) -> None:
        wf_text = (Path(__file__).resolve().parents[2] / ".github" / "workflows" / "stitch-loop-sync.yml").read_text(encoding="utf-8")
        self.assertIn("google-github-actions/auth@", wf_text)
        self.assertIn("@google-cloud/spannercg@", wf_text)
        self.assertIn('status_source="cli"', wf_text)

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
        import subprocess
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
                    "rsa:2048",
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

            server = _CountingHTTPSServer(("127.0.0.1", 0), _KeepAliveHandler)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            support = SYNC._import_support()
            try:
                env = {
                    "SPANNERCG_PROJECT": "ordinality-spannercg",
                    "SPANNERCG_INSTANCE": "spannercg-free",
                    "SPANNERCG_REPO_ID": "Ordinality-Labs/ordinality",
                    "SPANNERCG_API_URL": f"https://127.0.0.1:{port}/v1/status",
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
                server.shutdown()
                server.server_close()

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

        server = _CountingHTTPServer(("127.0.0.1", 0), _StaleCloseHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        support = SYNC._import_support()
        pool = support.KeepAliveConnectionPool()
        canary = "test-stale-keepalive-value-0000"
        url = f"http://127.0.0.1:{port}/v1/status?token={canary}"
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")
        }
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
            server.shutdown()
            server.server_close()

    def test_resolve_commit_sha_worktree_commondir_and_unusual_layout_fallback(self) -> None:
        import subprocess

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


if __name__ == "__main__":
    unittest.main()
