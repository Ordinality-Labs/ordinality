"""Unit tests for sync error hardening, placeholder URL rejection, bounded polling, and doc-drift opt-out."""

from __future__ import annotations

import http.client
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from scripts import stitch_loop_sync as SYNC
from scripts.automation import stitch_snapshot
from scripts.automation.test_stitch_loop_sync import (
    ROOT,
    SCRIPT_PATH,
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
            "SPANNERCG_ACCESS_TOKEN": "test-spannercg-token",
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
                # dry_run=True must also reject placeholder URLs when querying live API.
                with self.assertRaisesRegex(SYNC.SyncError, "placeholder"):
                    SYNC.validate_required_env(env, dry_run=True, using_spannercg_file=False)

        # STITCH_API_URL placeholder is also rejected on --update without recommending unsetting it.
        with self.assertRaisesRegex(SYNC.SyncError, "STITCH_API_URL.*placeholder") as placeholder_ctx:
            SYNC.validate_required_env(
                {
                    **base_env,
                    "SPANNERCG_API_URL": "https://spannercg.ordinality.test/v1/status",
                    "STITCH_API_URL": "https://stitch.example.com/v1/snapshots",
                },
                dry_run=False,
                using_spannercg_file=False,
            )
        self.assertNotIn("unset STITCH_API_URL", str(placeholder_ctx.exception))
        self.assertNotIn("default Stitch API", str(placeholder_ctx.exception))

        # End-to-end run_sync(--update and --dry-run) fail fast before making any HTTP calls.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_mini_git_repo(Path(tmp) / "repo")
            for is_dry_run in (False, True):
                with self.subTest(dry_run=is_dry_run):
                    with (
                        mock.patch("urllib.request.urlopen", side_effect=AssertionError("must not call HTTP")),
                        redirect_stdout(io.StringIO()),
                        redirect_stderr(io.StringIO()),
                    ):
                        rc, telemetry = SYNC.run_sync(
                            repo_root=repo,
                            dry_run=is_dry_run,
                            compact=True,
                            env={**base_env, "SPANNERCG_API_URL": "https://spannercg.example/v1/status"},
                        )
                    self.assertEqual(rc, 1)
                    self.assertIn("placeholder", telemetry["error"])

    def test_validate_required_env_requires_valid_https_stitch_api_url_on_update(self) -> None:
        base_env = {
            "SPANNERCG_PROJECT": "ordinality-spannercg",
            "SPANNERCG_INSTANCE": "spannercg-free",
            "SPANNERCG_REPO_ID": "Ordinality-Labs/ordinality",
            "SPANNERCG_API_URL": "https://spannercg.ordinality.test/v1/status",
            "SPANNERCG_ACCESS_TOKEN": "test-spannercg-token",
            "STITCH_API_KEY": "real-stitch-key-12345",
        }
        # dry_run=True succeeds without STITCH_API_URL.
        dry_cfg = SYNC.validate_required_env(base_env, dry_run=True, using_spannercg_file=False)
        self.assertEqual(dry_cfg["STITCH_API_URL"], "")

        # dry_run=False fails fast on missing or whitespace STITCH_API_URL.
        for missing_val in (None, "", "   "):
            with self.subTest(missing_val=missing_val):
                env = dict(base_env) if missing_val is None else {**base_env, "STITCH_API_URL": missing_val}
                with self.assertRaisesRegex(SYNC.SyncError, "missing STITCH_API_URL"):
                    SYNC.validate_required_env(env, dry_run=False, using_spannercg_file=False)

        # dry_run=False fails fast on non-HTTPS or hostless URLs.
        for bad_url in (
            "http://stitch.ordinality.test/v1/snapshots",
            "ftp://stitch.ordinality.test/v1/snapshots",
            "stitch.ordinality.test/v1/snapshots",
            "https://",
            "https:///v1/snapshots",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaisesRegex(SYNC.SyncError, "https://"):
                    SYNC.validate_required_env(
                        {**base_env, "STITCH_API_URL": bad_url},
                        dry_run=False,
                        using_spannercg_file=False,
                    )

        # dry_run=False succeeds with a valid https:// non-placeholder URL.
        ok_url = "https://stitch.ordinality.test/v1/snapshots"
        ok_cfg = SYNC.validate_required_env(
            {**base_env, "STITCH_API_URL": ok_url}, dry_run=False, using_spannercg_file=False
        )
        self.assertEqual(ok_cfg["STITCH_API_URL"], ok_url)

        # End-to-end run_sync(--update) fails fast with zero HTTP requests when STITCH_API_URL is missing or http://.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_mini_git_repo(Path(tmp) / "repo")
            for bad_url in ("", "http://stitch.ordinality.test/v1/snapshots"):
                with self.subTest(run_sync_bad_url=bad_url):
                    with (
                        mock.patch("urllib.request.urlopen", side_effect=AssertionError("must not call HTTP")),
                        redirect_stdout(io.StringIO()),
                        redirect_stderr(io.StringIO()),
                    ):
                        rc, telemetry = SYNC.run_sync(
                            repo_root=repo,
                            dry_run=False,
                            compact=True,
                            env={**base_env, "STITCH_API_URL": bad_url},
                        )
                    self.assertEqual(rc, 1)
                    self.assertIn("STITCH_API_URL", telemetry["error"])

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
                "SPANNERCG_ACCESS_TOKEN": "test-spannercg-token",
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
                    "SPANNERCG_ACCESS_TOKEN": "test-spannercg-token",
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
                "SPANNERCG_ACCESS_TOKEN": "test-spannercg-token",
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
        self.assertIn("actions/cache@", wf_text)
        self.assertIn("@google-cloud/spannercg@", wf_text)
        self.assertIn('status_source="cli"', wf_text)
        self.assertIn("SPANNER_DISABLE_BUILTIN_METRICS: 'true'", wf_text)
        self.assertIn("steps.spannercg_cli_cache.outputs.cache-hit != 'true'", wf_text)
        self.assertIn("~/.cache/spannercg-cli/node_modules/.bin/spannercg", wf_text)
        self.assertNotIn("npx --yes @google-cloud/spannercg@", wf_text)

    def test_resolve_commit_sha_fast_path_and_packed_refs_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_mini_git_repo(Path(tmp) / "repo")
            with mock.patch.object(subprocess, "run", side_effect=AssertionError("expected .git/HEAD fast path")):
                sha = SYNC.resolve_commit_sha(repo)
            self.assertEqual(len(sha), 40)
            subprocess.run(["git", "pack-refs", "--all"], cwd=str(repo), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(SYNC.resolve_commit_sha(repo), sha)
            subprocess.run(["git", "checkout", "--detach", sha], cwd=str(repo), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            with mock.patch.object(subprocess, "run", side_effect=AssertionError("expected detached HEAD fast path")):
                self.assertEqual(SYNC.resolve_commit_sha(repo), sha)

    def test_live_repo_compact_cli_median_latency_under_80ms(self) -> None:
        import statistics
        import time

        if os.name == "nt":
            self.skipTest("Windows process creation latency exceeds POSIX 80 ms target")
        with tempfile.TemporaryDirectory() as tmp:
            cg_file = Path(tmp) / "spannercg.json"
            cg_file.write_text(json.dumps(_sample_spannercg()), encoding="utf-8")
            cmd = [sys.executable, str(SCRIPT_PATH), "--dry-run", "--compact", "--allow-dirty", "--spannercg-json", str(cg_file)]
            warm = subprocess.run(cmd, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(warm.returncode, 0, warm.stderr)
            samples_ms: list[float] = []
            for _ in range(5):
                t0 = time.perf_counter()
                proc = subprocess.run(cmd, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                samples_ms.append((time.perf_counter() - t0) * 1000.0)
                self.assertEqual(proc.returncode, 0)
        budget_ms = 120.0 if os.environ.get("ORD_AUTOMATION_PARALLEL_RUNNER") else 80.0
        self.assertLess(statistics.median(samples_ms), budget_ms, f"compact CLI sync median exceeded {budget_ms:.0f} ms (samples={samples_ms})")

    @staticmethod
    def _extract_gate_bash_script() -> str:
        wf_text = (
            Path(__file__).resolve().parents[2]
            / ".github"
            / "workflows"
            / "stitch-loop-sync.yml"
        ).read_text(encoding="utf-8")
        lines = wf_text.splitlines()
        in_gate = False
        in_run = False
        script_lines: list[str] = []
        run_indent = 0
        for line in lines:
            if not in_gate:
                if line.strip() == "- name: Check live sync credentials":
                    in_gate = True
                continue
            if not in_run:
                if line.strip() == "run: |":
                    in_run = True
                    run_indent = len(line) - len(line.lstrip())
                continue
            if line.strip() == "":
                script_lines.append("")
                continue
            indent = len(line) - len(line.lstrip())
            if indent <= run_indent:
                break
            script_lines.append(line[run_indent + 2 :])
        assert script_lines, "failed to extract Check live sync credentials bash script"
        return "\n".join(script_lines) + "\n"

    def test_workflow_gate_fails_closed_on_schedule_dispatch_and_enforced_push(self) -> None:
        if os.name == "nt":
            self.skipTest("bash workflow gate execution test is POSIX-only")
        wf_text = (
            Path(__file__).resolve().parents[2]
            / ".github"
            / "workflows"
            / "stitch-loop-sync.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("HAS_SPANNERCG_TOKEN: ${{ secrets.SPANNERCG_ACCESS_TOKEN != '' }}", wf_text)
        self.assertIn("ENFORCE_PUSH: ${{ vars.STITCH_SYNC_ENFORCE_PUSH || '' }}", wf_text)
        self.assertIn("DISPATCH_MODE: ${{ inputs.mode || '' }}", wf_text)
        self.assertIn("HAS_STITCH_URL: ${{ secrets.STITCH_API_URL != '' || vars.STITCH_API_URL != '' }}", wf_text)
        self.assertIn("STITCH_API_URL: ${{ secrets.STITCH_API_URL || vars.STITCH_API_URL }}", wf_text)

        gate_script = self._extract_gate_bash_script()
        cases = (
            (
                "schedule_missing_all_secrets",
                {
                    "EVENT_NAME": "schedule",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "false",
                    "HAS_WIF_SA": "false",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "false",
                },
                1,
                "enabled=false",
                ("SPANNERCG_API_URL", "SPANNERCG_ACCESS_TOKEN", "STITCH_API_KEY"),
            ),
            (
                "workflow_dispatch_missing_spannercg_token_in_secrets_mode",
                {
                    "EVENT_NAME": "workflow_dispatch",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "false",
                    "HAS_WIF_SA": "false",
                    "HAS_SPANNERCG_URL": "true",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                },
                1,
                "enabled=false",
                ("SPANNERCG_ACCESS_TOKEN",),
            ),
            (
                "push_enforced_missing_credentials_fails_closed",
                {
                    "EVENT_NAME": "push",
                    "ENFORCE_PUSH": "true",
                    "HAS_WIF_PROVIDER": "false",
                    "HAS_WIF_SA": "false",
                    "HAS_SPANNERCG_URL": "true",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                },
                1,
                "enabled=false",
                ("SPANNERCG_ACCESS_TOKEN",),
            ),
            (
                "push_unenforced_missing_credentials_warns_and_skips",
                {
                    "EVENT_NAME": "push",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "false",
                    "HAS_WIF_SA": "false",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "false",
                },
                0,
                "enabled=false",
                ("SPANNERCG_API_URL", "SPANNERCG_ACCESS_TOKEN", "STITCH_API_KEY"),
            ),
            (
                "secrets_mode_complete_succeeds",
                {
                    "EVENT_NAME": "schedule",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "false",
                    "HAS_WIF_SA": "false",
                    "HAS_SPANNERCG_URL": "true",
                    "HAS_SPANNERCG_TOKEN": "true",
                    "HAS_STITCH_KEY": "true",
                },
                0,
                "enabled=true",
                (),
            ),
            (
                "oidc_mode_does_not_require_spannercg_token",
                {
                    "EVENT_NAME": "schedule",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_SA": "true",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                    "HAS_STITCH_URL": "false",
                },
                0,
                "enabled=true",
                (),
            ),
            (
                "push_unenforced_missing_stitch_url_warns_and_skips",
                {
                    "EVENT_NAME": "push",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_SA": "true",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                    "HAS_STITCH_URL": "false",
                },
                0,
                "enabled=false",
                ("STITCH_API_URL",),
            ),
            (
                "push_enforced_missing_stitch_url_fails_closed",
                {
                    "EVENT_NAME": "push",
                    "ENFORCE_PUSH": "true",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_SA": "true",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                    "HAS_STITCH_URL": "false",
                },
                1,
                "enabled=false",
                ("STITCH_API_URL",),
            ),
            (
                "workflow_dispatch_update_missing_stitch_url_fails_closed",
                {
                    "EVENT_NAME": "workflow_dispatch",
                    "DISPATCH_MODE": "update",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_SA": "true",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                    "HAS_STITCH_URL": "false",
                },
                1,
                "enabled=false",
                ("STITCH_API_URL",),
            ),
            (
                "workflow_dispatch_dry_run_without_stitch_url_succeeds",
                {
                    "EVENT_NAME": "workflow_dispatch",
                    "DISPATCH_MODE": "dry-run",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_SA": "true",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                    "HAS_STITCH_URL": "false",
                },
                0,
                "enabled=true",
                (),
            ),
            (
                "push_with_stitch_url_succeeds",
                {
                    "EVENT_NAME": "push",
                    "ENFORCE_PUSH": "true",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_SA": "true",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                    "HAS_STITCH_URL": "true",
                },
                0,
                "enabled=true",
                (),
            ),
        )
        for label, extra_env, expected_rc, expected_enabled, expected_missing in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                gh_out = Path(tmp) / "github_output.txt"
                gh_sum = Path(tmp) / "github_summary.md"
                gh_out.write_text("", encoding="utf-8")
                gh_sum.write_text("", encoding="utf-8")
                proc = subprocess.run(
                    ["bash", "-c", gate_script],
                    env={
                        "PATH": os.environ.get("PATH", ""),
                        "GITHUB_OUTPUT": str(gh_out),
                        "GITHUB_STEP_SUMMARY": str(gh_sum),
                        **extra_env,
                    },
                    check=False,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                self.assertEqual(proc.returncode, expected_rc, proc.stdout + proc.stderr)
                out_text = gh_out.read_text(encoding="utf-8")
                sum_text = gh_sum.read_text(encoding="utf-8")
                self.assertIn(expected_enabled, out_text)
                for key in expected_missing:
                    self.assertIn(key, sum_text)
                if expected_rc != 0:
                    self.assertIn("::error::", proc.stdout)

    def test_live_spannercg_url_requires_auth_before_fetch_spannercg_status(self) -> None:
        base_env = {
            "SPANNERCG_PROJECT": "ordinality-spannercg",
            "SPANNERCG_INSTANCE": "spannercg-free",
            "SPANNERCG_REPO_ID": "Ordinality-Labs/ordinality",
            "SPANNERCG_API_URL": "https://spannercg.ordinality.test/v1/status",
        }
        # No token and no OIDC -> fails fast with SyncError.
        with self.assertRaisesRegex(SYNC.SyncError, "authentication"):
            SYNC.validate_required_env(base_env, dry_run=True, using_spannercg_file=False)

        # Partial OIDC credentials -> still fails fast.
        with self.assertRaisesRegex(SYNC.SyncError, "authentication"):
            SYNC.validate_required_env(
                {**base_env, "GCP_WIF_PROVIDER": "projects/1/locations/global/workloadIdentityPools/p/providers/g"},
                dry_run=True,
                using_spannercg_file=False,
            )

        # End-to-end run_sync(--dry-run) fails before calling fetch_spannercg_status.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_mini_git_repo(Path(tmp) / "repo")
            with (
                mock.patch.object(
                    SYNC,
                    "fetch_spannercg_status",
                    side_effect=AssertionError("must fail before calling fetch_spannercg_status"),
                ),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                rc, telemetry = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=True,
                    compact=True,
                    env=base_env,
                )
            self.assertEqual(rc, 1)
            self.assertIn("authentication", telemetry["error"])

        # Direct call to fetch_spannercg_status without token/OIDC also fails fast before HTTP.
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("must not send unauthenticated HTTP")):
            with self.assertRaisesRegex(SYNC.SyncError, "authentication"):
                SYNC.fetch_spannercg_status(
                    spannercg_json_path=None,
                    env=base_env,
                    commit_sha="a" * 40,
                    dry_run=True,
                    timeout=5.0,
                    secrets=[],
                )

        # Valid auth modes pass validate_required_env.
        valid_auth_envs = (
            {"SPANNERCG_ACCESS_TOKEN": "tok-1"},
            {"GOOGLE_OAUTH_ACCESS_TOKEN": "tok-2"},
            {
                "GCP_WIF_PROVIDER": "projects/1/locations/global/workloadIdentityPools/p/providers/g",
                "GCP_WIF_SERVICE_ACCOUNT": "sa@proj.iam.gserviceaccount.com",
                "ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.actions.githubusercontent.com/id",
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "req-tok",
            },
        )
        for auth_vars in valid_auth_envs:
            SYNC.validate_required_env({**base_env, **auth_vars}, dry_run=True, using_spannercg_file=False)

    def test_offline_check_flags_pulumi_esc_placeholder_values(self) -> None:
        # Live repo tracked ESC template currently has placeholders and must be flagged.
        live_warnings: list[str] = []
        live_errors = stitch_snapshot.run_offline_check(
            Path(__file__).resolve().parents[2], warnings=live_warnings
        )
        self.assertEqual(live_errors, [])
        self.assertTrue(any("SPANNERCG_API_URL" in w and "placeholder" in w for w in live_warnings), live_warnings)
        self.assertTrue(any("STITCH_API_KEY" in w and "placeholder" in w for w in live_warnings), live_warnings)

        # Mini repo with configured non-placeholder values emits zero placeholder warnings and never leaks key.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_mini_git_repo(Path(tmp) / "repo")
            esc_file = repo / "infra" / "pulumi" / "esc" / "ordinality-dev.yaml"
            esc_file.parent.mkdir(parents=True, exist_ok=True)
            esc_file.write_text(
                "values:\n"
                "  environmentVariables:\n"
                '    STITCH_API_KEY: "PASTE_STITCH_API_KEY_HERE"\n'
                '    SPANNERCG_REPO_ID: "Ordinality-Labs/ordinality"\n'
                '    SPANNERCG_API_URL: "https://spannercg.example/v1/status"\n',
                encoding="utf-8",
            )
            stderr_buf = io.StringIO()
            stdout_buf = io.StringIO()
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                rc = stitch_snapshot.main(["check", "--repo-root", str(repo)])
            self.assertEqual(rc, 0)
            self.assertIn("SPANNERCG_API_URL", stderr_buf.getvalue())
            self.assertIn("STITCH_API_KEY", stderr_buf.getvalue())

            canary_secret = "never-log-this-key-value-999"
            esc_file.write_text(
                "values:\n"
                "  environmentVariables:\n"
                f'    STITCH_API_KEY: "{canary_secret}"\n'
                '    SPANNERCG_REPO_ID: "Ordinality-Labs/ordinality"\n'
                '    SPANNERCG_API_URL: "https://spannercg.ordinality.test/v1/status"\n',
                encoding="utf-8",
            )
            clean_warnings: list[str] = []
            clean_errors = stitch_snapshot.run_offline_check(repo, warnings=clean_warnings)
            self.assertEqual(clean_errors, [])
            self.assertEqual(clean_warnings, [])
            stderr_clean = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(stderr_clean):
                rc_clean = stitch_snapshot.main(["check", "--repo-root", str(repo)])
            self.assertEqual(rc_clean, 0)
            self.assertEqual(stderr_clean.getvalue(), "")
            self.assertNotIn(canary_secret, stderr_clean.getvalue())

    def test_spannercg_cli_status_preserves_scip_quality_metrics_and_summary(self) -> None:
        cli_payload = {
            "scope": "repo",
            "version": "0.1.19",
            "repo": {
                "identity": {
                    "repoId": "Ordinality-Labs/ordinality",
                    "graphDatabase": "cg-ordinality-labs-ordinality",
                },
                "freshness": {
                    "headShaShort": "00000000",
                    "headShaFull": "0" * 40,
                },
                "scale": {"files": 2533, "nodes": 98210, "edges": 512040},
                "quality": {
                    "refResolutionPct": 91.8,
                    "compilerVerifiedPct": 88.4,
                    "scipCoveragePct": 94.2,
                    "unresolvedRefs": 412,
                    "topUnresolvedRefs": [
                        {"name": "pqvcs_kernel::commit::CommitId", "count": 47},
                        {"name": "ord_mcp::protocol|Request", "count": 19},
                    ],
                },
                "status": "healthy",
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mini_repo = _init_mini_git_repo(tmp_path / "repo")
            cg_file = tmp_path / "spannercg-cli-scip.json"
            cg_file.write_text(json.dumps(cli_payload), encoding="utf-8")
            snapshot_file = tmp_path / "snapshot.json"
            telemetry_file = tmp_path / "telemetry.json"
            summary_file = tmp_path / "summary.md"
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
                snapshot_out=snapshot_file,
                telemetry_out=telemetry_file,
                step_summary=summary_file,
                skip_doc_drift_check=True,
            )
            self.assertEqual(rc, 0, telemetry)
            self.assertEqual(telemetry["references_resolved_pct"], 91.8)
            self.assertEqual(telemetry["compiler_verified_pct"], 88.4)
            self.assertEqual(telemetry["scip_coverage_pct"], 94.2)
            self.assertEqual(telemetry["unresolved_refs"], 412)
            self.assertEqual(
                telemetry["top_unresolved_refs"],
                [
                    {"name": "pqvcs_kernel::commit::CommitId", "count": 47},
                    {"name": "ord_mcp::protocol|Request", "count": 19},
                ],
            )
            snap = json.loads(snapshot_file.read_text(encoding="utf-8"))
            self.assertEqual(snap["spannercg"]["compiler_verified_pct"], 88.4)
            self.assertEqual(snap["spannercg"]["scip_coverage_pct"], 94.2)
            self.assertEqual(snap["spannercg"]["unresolved_refs"], 412)
            summary_md = summary_file.read_text(encoding="utf-8")
            self.assertIn("| Compiler Verified | `88.4%` |", summary_md)
            self.assertIn("| SCIP Coverage | `94.2%` |", summary_md)
            self.assertIn("| Unresolved References | `412` |", summary_md)
            self.assertIn("`pqvcs_kernel::commit::CommitId` (47)", summary_md)
            self.assertIn("`ord_mcp::protocol/Request` (19)", summary_md)

    def test_scip_quality_optional_and_null_fields_remain_backward_compatible(self) -> None:
        null_cli_payload = {
            "scope": "repo",
            "repo": {
                "identity": {"repoId": "Ordinality-Labs/ordinality"},
                "scale": {"files": 1751, "nodes": 67827, "edges": 359513},
                "quality": {
                    "refResolutionPct": 57.4,
                    "compilerVerifiedPct": None,
                    "scipCoveragePct": None,
                    "unresolvedRefs": None,
                    "topUnresolvedRefs": [],
                },
                "status": "healthy",
            },
        }
        normalized = SYNC._import_support().normalize_spannercg_cli_status(
            null_cli_payload,
            env={"SPANNERCG_PROJECT": "ordinality-spannercg", "SPANNERCG_INSTANCE": "spannercg-free"},
            canonical_repo="Ordinality-Labs/ordinality",
        )
        self.assertEqual(normalized["references_resolved_pct"], 57.4)
        self.assertNotIn("compiler_verified_pct", normalized)
        self.assertNotIn("scip_coverage_pct", normalized)
        self.assertNotIn("unresolved_refs", normalized)
        self.assertEqual(normalized["top_unresolved_refs"], [])
        self.assertEqual(stitch_snapshot.validate_spannercg_block(normalized), [])

        # Explicit None values and zero values are valid; invalid types/ranges fail.
        with_nulls = {
            **_sample_spannercg(),
            "compiler_verified_pct": None,
            "scip_coverage_pct": None,
            "unresolved_refs": None,
            "top_unresolved_refs": None,
        }
        self.assertEqual(stitch_snapshot.validate_spannercg_block(with_nulls), [])
        with_zeros = {
            **_sample_spannercg(),
            "compiler_verified_pct": 0.0,
            "scip_coverage_pct": 0,
            "unresolved_refs": 0,
            "top_unresolved_refs": [],
        }
        self.assertEqual(stitch_snapshot.validate_spannercg_block(with_zeros), [])
        for bad_field, bad_val in (
            ("compiler_verified_pct", -1),
            ("scip_coverage_pct", 101),
            ("unresolved_refs", -5),
            ("top_unresolved_refs", "not-a-list"),
        ):
            errs = stitch_snapshot.validate_spannercg_block({**_sample_spannercg(), bad_field: bad_val})
            self.assertTrue(any(bad_field in e for e in errs), f"{bad_field}={bad_val!r}: {errs}")

        summary_md = SYNC._import_support().render_step_summary({"status": "ok", "references_resolved_pct": 57.4})
        self.assertIn("| Compiler Verified | `n/a` |", summary_md)
        self.assertIn("| SCIP Coverage | `n/a` |", summary_md)
        self.assertIn("| Unresolved References | `n/a` |", summary_md)
        self.assertIn("| Top Unresolved References | `none` |", summary_md)

    def test_scip_index_workflow_covers_all_languages_and_preserves_workspace_boundaries(self) -> None:
        wf_path = ROOT / ".github" / "workflows" / "spannercg-scip-index.yml"
        self.assertTrue(wf_path.is_file(), "missing .github/workflows/spannercg-scip-index.yml")
        wf_text = wf_path.read_text(encoding="utf-8")
        for expected in (
            "google-github-actions/auth@",
            "./actions/setup-rust-toolchain",
            "rustup component add rust-analyzer",
            "rust-analyzer scip . --output",
            "rust-analyzer scip sidecars/ord-mcp --output",
            "rust-analyzer scip sidecars/ord-tui --output",
            "rust-analyzer scip sidecars/sentry-telemetry --output",
            "@sourcegraph/scip-python@",
            "--target-only scripts",
            "@sourcegraph/scip-typescript@",
            "--cwd editors/vscode",
            "@google-cloud/spannercg@0.1.19",
            "--scip \"$scip_dir\"",
            ".spannercgignore",
        ):
            self.assertIn(expected, wf_text)
        # Root Cargo.toml does not absorb standalone sidecars, and pinned rust-toolchain.toml / .gitignore remain intact.
        root_cargo_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        for sidecar in ("ord-mcp", "ord-tui", "sentry-telemetry"):
            self.assertNotIn(f"sidecars/{sidecar}", root_cargo_toml)
        self.assertIn('channel = "1.100.1"', (ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))
        self.assertIn("*.scip", (ROOT / ".gitignore").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
