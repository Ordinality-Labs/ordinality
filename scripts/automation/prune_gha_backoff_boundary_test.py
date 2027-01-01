"""Rate-limit backoff, Retry-After, shared cooldown, delete pacing, --max-deletes,
and aws-lc-primitive-boundary-* classification tests for scripts/prune-gha-target-caches.py."""

from __future__ import annotations

import subprocess
import threading
import time
from unittest import mock

from scripts import prune_gha_api as _prune_gha_api
from scripts import prune_gha_target_caches as _prune_gha_target_caches


class PruneGhaBackoffBoundaryMixin:
    def test_parse_gh_api_response_and_retry_after_headers(self) -> None:
        api = _prune_gha_api
        # Single-page HTTP/2.0 error with Retry-After delta seconds
        raw_out = (
            "HTTP/2.0 429 Too Many Requests\r\n"
            "Retry-After: 12\r\n"
            "X-RateLimit-Remaining: 0\r\n"
            "X-RateLimit-Reset: 2000\r\n"
            "\r\n"
            '{"message": "You have exceeded a secondary rate limit."}\n'
        )
        status, headers, body = api.parse_gh_api_response(raw_out, "gh: HTTP 429\n")
        self.assertEqual(status, 429)
        self.assertEqual(headers["retry-after"], "12")
        self.assertIn("secondary rate limit", body)
        self.assertEqual(api.parse_retry_after_secs(headers, now_epoch=1000.0), 12.0)

        # HTTP-date Retry-After parsing and max_wait_secs clamping
        date_headers = {"retry-after": "Tue, 29 Dec 2026 05:30:20 GMT"}
        # 2026-12-29T05:30:00Z = 1798522200.0
        self.assertAlmostEqual(
            api.parse_retry_after_secs(date_headers, now_epoch=1798522200.0),
            20.0,
            places=3,
        )
        self.assertEqual(
            api.parse_retry_after_secs({"retry-after": "3600"}, now_epoch=1000.0, max_wait_secs=60.0),
            60.0,
        )

        # Fallback to x-ratelimit-reset when Retry-After is absent
        self.assertEqual(
            api.parse_retry_after_secs({"x-ratelimit-reset": "1015"}, now_epoch=1000.0),
            15.0,
        )
        self.assertEqual(
            api.parse_retry_after_secs({"x-ratelimit-reset": "999999"}, now_epoch=1000.0, max_wait_secs=45.0),
            45.0,
        )

        # Multi-page --paginate --include strips all HTTP header blocks and preserves NDJSON body
        paginated = (
            "HTTP/2.0 200 OK\r\n"
            "Content-Type: application/json\r\n"
            "\r\n"
            '{"id": 1}\n'
            "HTTP/2.0 200 OK\r\n"
            "Content-Type: application/json\r\n"
            "\r\n"
            '{"id": 2}\n'
        )
        p_status, _p_hdrs, p_body = api.parse_gh_api_response(paginated, "")
        self.assertEqual(p_status, 200)
        self.assertEqual(p_body.splitlines(), ['{"id": 1}', '{"id": 2}'])

    def test_retry_on_429_403_secondary_and_5xx_and_no_retry_on_non_rate_limit_403(self) -> None:
        api = _prune_gha_api
        mod = _prune_gha_target_caches
        sleeps: list[float] = []
        clock = [1000.0]

        def fake_sleep(secs: float) -> None:
            sleeps.append(secs)
            clock[0] += secs

        coord = api.RateLimitCoordinator(
            delete_delay_secs=0.0,
            policy=api.RetryPolicy(
                max_retries=3,
                initial_backoff_secs=1.0,
                max_backoff_secs=8.0,
                max_retry_wait_secs=30.0,
                max_total_backoff_secs=60.0,
                jitter_ratio=0.0,
            ),
            monotonic_fn=lambda: clock[0],
            time_fn=lambda: clock[0],
            sleep_fn=fake_sleep,
            random_fn=lambda _a, _b: 0.0,
        )

        # 1. HTTP 429 with Retry-After: 5 on attempt 1 -> sleeps >= 5s and succeeds on attempt 2.
        responses_429 = iter(
            [
                subprocess.CompletedProcess(
                    [],
                    1,
                    "HTTP/2.0 429 Too Many Requests\r\nRetry-After: 5\r\n\r\n",
                    "gh: HTTP 429\n",
                ),
                subprocess.CompletedProcess([], 0, "HTTP/2.0 204 No Content\r\n\r\n", ""),
            ]
        )
        with mock.patch.object(api.subprocess, "run", side_effect=lambda *a, **kw: next(responses_429)):
            ok, reason = mod.delete_cache("owner/repo", 101, coordinator=coord)
        self.assertTrue(ok)
        self.assertEqual(reason, "")
        self.assertEqual(sleeps, [5.0])

        # 2. HTTP 403 secondary rate limit retries and succeeds; non-rate-limit 403 fails immediately.
        sleeps.clear()
        responses_403_rl = iter(
            [
                subprocess.CompletedProcess(
                    [],
                    1,
                    "HTTP/2.0 403 Forbidden\r\nX-RateLimit-Reset: 1009\r\n\r\n"
                    '{"message": "You have exceeded a secondary rate limit"}',
                    "gh: You have exceeded a secondary rate limit (HTTP 403)\n",
                ),
                subprocess.CompletedProcess([], 0, "a" * 40 + "\n", ""),
            ]
        )
        with mock.patch.object(api.subprocess, "run", side_effect=lambda *a, **kw: next(responses_403_rl)):
            sha = mod.get_ref_head_sha("owner/repo", "refs/heads/main", coordinator=coord)
        self.assertEqual(sha, "a" * 40)
        self.assertEqual(len(sleeps), 1)
        self.assertGreaterEqual(sleeps[0], 4.0)

        sleeps.clear()
        calls_403 = 0

        def fake_forbidden(*_a: object, **_kw: object) -> subprocess.CompletedProcess[str]:
            nonlocal calls_403
            calls_403 += 1
            return subprocess.CompletedProcess(
                [],
                1,
                "HTTP/2.0 403 Forbidden\r\n\r\n" '{"message": "Resource not accessible by integration"}',
                "gh: Resource not accessible by integration (HTTP 403)\n",
            )

        with mock.patch.object(api.subprocess, "run", side_effect=fake_forbidden):
            with self.assertRaises(RuntimeError):
                mod.delete_cache("owner/repo", 102, coordinator=coord)
        self.assertEqual(calls_403, 1)
        self.assertEqual(sleeps, [])

        # 3. HTTP 5xx retries with exponential backoff (1s, 2s) and succeeds on attempt 3 across list_caches,
        # list_open_pr_numbers, and get_pr_state.
        sleeps.clear()
        responses_502 = iter(
            [
                subprocess.CompletedProcess([], 1, "", "gh: Bad Gateway (HTTP 502)\n"),
                subprocess.CompletedProcess([], 1, "", "gh: Service Unavailable (HTTP 503)\n"),
                subprocess.CompletedProcess([], 0, '{"id": 1, "key": "k"}\n', ""),
            ]
        )
        with mock.patch.object(api.subprocess, "run", side_effect=lambda *a, **kw: next(responses_502)):
            caches = mod.list_caches("owner/repo", coordinator=coord)
        self.assertEqual(len(caches), 1)
        self.assertEqual(sleeps, [1.0, 2.0])

        sleeps.clear()
        responses_prs = iter(
            [
                subprocess.CompletedProcess([], 1, "", "gh: HTTP 429\n"),
                subprocess.CompletedProcess([], 0, "42\n", ""),
            ]
        )
        with mock.patch.object(api.subprocess, "run", side_effect=lambda *a, **kw: next(responses_prs)):
            open_prs = mod.list_open_pr_numbers("owner/repo", coordinator=coord)
        self.assertEqual(open_prs, {42})
        self.assertEqual(sleeps, [1.0])

        sleeps.clear()
        responses_pr_state = iter(
            [
                subprocess.CompletedProcess([], 1, "", "gh: Internal Server Error (HTTP 500)\n"),
                subprocess.CompletedProcess([], 0, "closed\n", ""),
            ]
        )
        with mock.patch.object(api.subprocess, "run", side_effect=lambda *a, **kw: next(responses_pr_state)):
            state = mod.get_pr_state("owner/repo", 42, coordinator=coord)
        self.assertEqual(state, "closed")
        self.assertEqual(sleeps, [1.0])

    def test_shared_cooldown_pauses_sibling_workers_and_delete_pacing_spaces_requests(self) -> None:
        api = _prune_gha_api
        # Shared cooldown test with real monotonic clock and short cooldown (0.08s)
        coord = api.RateLimitCoordinator(
            delete_delay_secs=0.0,
            policy=api.RetryPolicy(max_retries=1, initial_backoff_secs=0.08, jitter_ratio=0.0),
        )
        t0 = time.monotonic()
        worker1_hit_429 = threading.Event()
        worker2_dispatched_at: list[float] = []

        def worker1() -> None:
            coord.extend_cooldown(0.08)
            worker1_hit_429.set()

        def worker2() -> None:
            worker1_hit_429.wait(timeout=2.0)
            coord.wait_for_cooldown()
            worker2_dispatched_at.append(time.monotonic() - t0)

        th1 = threading.Thread(target=worker1)
        th2 = threading.Thread(target=worker2)
        th1.start()
        th2.start()
        th1.join(timeout=2.0)
        th2.join(timeout=2.0)
        self.assertEqual(len(worker2_dispatched_at), 1)
        self.assertGreaterEqual(worker2_dispatched_at[0], 0.06)

        # Delete pacing test: 3 deletes with 0.25s delay sleep 0.25s and 0.50s (or cumulative 0.25s spacing).
        pacer_clock = [100.0]
        pacer_sleeps: list[float] = []

        def fake_pacer_sleep(secs: float) -> None:
            pacer_sleeps.append(round(secs, 4))
            pacer_clock[0] += secs

        pacer = api.RateLimitCoordinator(
            delete_delay_secs=0.25,
            monotonic_fn=lambda: pacer_clock[0],
            sleep_fn=fake_pacer_sleep,
        )
        pacer.wait_for_delete_slot()
        pacer.wait_for_delete_slot()
        pacer.wait_for_delete_slot()
        self.assertEqual(pacer_sleeps, [0.25, 0.25])

    def test_max_deletes_prioritizes_largest_then_oldest_defers_with_exit_0_and_fails_on_error(self) -> None:
        caches = [
            # Keep newest (9705); plan 4 superseded deletions of differing sizes and ages
            self._cache_entry(9701, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-s1", "2026-12-20T01:00:00Z", "2026-12-20T01:00:00Z", 10_000_000),
            self._cache_entry(9702, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-s2", "2026-12-21T01:00:00Z", "2026-12-21T01:00:00Z", 50_000_000),
            self._cache_entry(9703, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-s3", "2026-12-22T01:00:00Z", "2026-12-22T01:00:00Z", 50_000_000),
            self._cache_entry(9704, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-s4", "2026-12-23T01:00:00Z", "2026-12-23T01:00:00Z", 90_000_000),
            self._cache_entry(9705, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-s5", "2026-12-24T01:00:00Z", "2026-12-24T01:00:00Z", 15_000_000),
        ]
        # Validation: negative --max-deletes or --delete-delay-ms exits 2
        val_cfg, _ = self.make_gh_stub(caches)
        self.assertEqual(self.run_script(val_cfg, "--max-deletes", "-1").returncode, 2)
        self.assertEqual(self.run_script(val_cfg, "--delete-delay-ms", "-1").returncode, 2)

        # --max-deletes 2 selects largest (9704: 90MB) then oldest among next-largest (9702: 50MB, Dec 21),
        # defers 9703 and 9701, logs deferral summary, and exits 0.
        cfg, deleted_log = self.make_gh_stub(caches)
        proc = self.run_script(cfg, "--max-deletes", "2", "--delete-delay-ms", "0", "--now", "2026-12-24T12:00:00Z")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(set(deleted_ids), {"9704", "9702"})
        self.assertIn("deferring 2 planned deletion(s)", proc.stdout)
        self.assertIn("deferred 2 to next run", proc.stdout)

        # Exhausting retries on a non-deferred deletion (9704) still exits with code 1.
        err_cfg, _ = self.make_gh_stub(caches, fail_ids={9704})
        err_proc = self.run_script(err_cfg, "--max-deletes", "2", "--delete-delay-ms", "0", "--now", "2026-12-24T12:00:00Z")
        self.assertEqual(err_proc.returncode, 1, err_proc.stdout + err_proc.stderr)
        self.assertIn("failed to delete cache 9704", err_proc.stderr)

    def test_classify_and_prune_aws_lc_primitive_boundary_caches(self) -> None:
        mod = _prune_gha_target_caches
        self.assertIn("aws-lc-primitive-boundary", mod.FAMILY_ORDER)
        self.assertNotIn("aws-lc-primitive-boundary", mod.AGE_ONLY_FAMILIES)

        for key, expected_group in (
            (
                "aws-lc-primitive-boundary-Linux-X64-tc1-lock1-src1",
                "aws-lc-primitive-boundary-Linux-X64",
            ),
            (
                "aws-lc-primitive-boundary-Windows-X64-tc1-lock1-src1",
                "aws-lc-primitive-boundary-Windows-X64",
            ),
            (
                "aws-lc-primitive-boundary-macOS-ARM64-tc1-lock1-src1",
                "aws-lc-primitive-boundary-macOS-ARM64",
            ),
        ):
            self.assertEqual(mod.classify_cache_key(key), ("aws-lc-primitive-boundary", expected_group), key)

        for unmanaged in (
            "aws-lc-primitive-boundary-Linux-X64",
            "aws-lc-primitive-boundary-Linux-X64-",
            "aws-lc-primitive-boundary-",
            "ord-verify-proof-toolchain-Linux-X64-tc1",
            "sccache-Linux-X64-0.10.0",
            "mold-Linux-X64-3.0.0",
            "cargo-deny-Linux-X64-0.22.3",
            "gitleaks-cache-Linux-X64-8.24.3",
            "cargo-nextest-Linux-X64-0.9.152",
        ):
            self.assertIsNone(mod.classify_cache_key(unmanaged), unmanaged)

        caches = [
            # Live-like Linux-X64 boundary caches on main: keep newest (12881244065), delete 2 superseded
            self._cache_entry(12851449456, "refs/heads/main", "aws-lc-primitive-boundary-Linux-X64-tc1-lock1-src1", "2026-12-26T10:00:00Z", "2026-12-26T10:00:00Z", 1_270_000),
            self._cache_entry(12868587439, "refs/heads/main", "aws-lc-primitive-boundary-Linux-X64-tc1-lock1-src2", "2026-12-27T10:00:00Z", "2026-12-27T10:00:00Z", 1_270_000),
            self._cache_entry(12881244065, "refs/heads/main", "aws-lc-primitive-boundary-Linux-X64-tc1-lock1-src3", "2026-12-28T10:00:00Z", "2026-12-28T10:00:00Z", 1_270_000),
            # Separate platform macOS-ARM64 keeps its own newest entry independently
            self._cache_entry(12881244070, "refs/heads/main", "aws-lc-primitive-boundary-macOS-ARM64-tc1-lock1-src1", "2026-12-27T10:00:00Z", "2026-12-27T10:00:00Z", 1_300_000),
            self._cache_entry(12881244071, "refs/heads/main", "aws-lc-primitive-boundary-macOS-ARM64-tc1-lock1-src2", "2026-12-28T10:00:00Z", "2026-12-28T10:00:00Z", 1_300_000),
            # Closed PR boundary cache -> deleted under stale-pr
            self._cache_entry(12881244080, "refs/pull/3479/merge", "aws-lc-primitive-boundary-Linux-X64-tc1-lock1-pr1", "2026-12-28T11:00:00Z", "2026-12-28T11:00:00Z", 1_270_000),
            # Pinned toolchain cache on main -> untouched
            self._cache_entry(12881244090, "refs/heads/main", "rust-toolchain-Linux-X64-1.100.1", "2026-11-01T00:00:00Z", "2026-11-01T00:00:00Z", 200_000_000),
        ]
        now_iso = "2026-12-28T21:00:00Z"
        plan = mod.plan_cache_pruning(
            caches,
            target_ref="refs/heads/main",
            keep=1,
            pr_states={3479: "closed"},
            now=mod.parse_iso_timestamp(now_iso),
        )
        self.assertEqual({e["id"] for e in plan.kept}, {12881244065, 12881244071, 12881244090})
        self.assertEqual(
            {a.entry["id"] for a in plan.to_delete},
            {12851449456, 12868587439, 12881244070, 12881244080},
        )
        self.assertEqual(
            {a.entry["id"] for a in plan.to_delete if a.family == "aws-lc-primitive-boundary"},
            {12851449456, 12868587439, 12881244070},
        )

        # Dry-run CLI output classifies aws-lc-primitive-boundary and reports planned deletions
        cfg, deleted_log = self.make_gh_stub(caches, pr_states={3479: "closed"})
        dry = self.run_script(cfg, "--ref", "refs/heads/main", "--keep", "1", "--dry-run", "--now", now_iso)
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        self.assertIn("family=aws-lc-primitive-boundary: keeping 2 (", dry.stdout)
        self.assertIn("pruning 3 (", dry.stdout)
        self.assertIn("[dry-run] would delete id=12851449456", dry.stdout)
        self.assertIn("[dry-run] would delete id=12868587439", dry.stdout)
        self.assertNotIn("id=12881244065", dry.stdout)
        self.assertEqual(deleted_log.read_text(encoding="utf-8").strip(), "")
