#!/usr/bin/env python3
"""End-to-end live parity tests against the real built Worker and www DNS gating."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent
if str(SITE_DIR) not in sys.path:
    sys.path.insert(0, str(SITE_DIR))

from test_live_parity import _load_worker_assets  # noqa: E402

LIVE_PARITY_SCRIPT = SITE_DIR / "live_parity.mjs"
ASSETS_SHIM_SCRIPT = SITE_DIR / "assets_shim.mjs"
WORKER_BUNDLE = SITE_DIR / "dist" / "worker.mjs"
PUBLIC_DIR = SITE_DIR / "dist" / "public"

EXPECTED_REFERRER_POLICY = "strict-origin-when-cross-origin"
EXPECTED_CONTENT_TYPE_OPTIONS = "nosniff"


class _RealWorkerHttpServer:
    """Local HTTP server backed by the real built site/dist/worker.mjs and site/assets_shim.mjs."""

    _SERVER_SCRIPT = (
        "import http from 'node:http'; import { pathToFileURL } from 'node:url';\n"
        "const worker = (await import(pathToFileURL(process.argv[1]).href)).default;\n"
        "const { createLocalAssetsEnv } = await import(pathToFileURL(process.argv[2]).href);\n"
        "const assetsEnv = createLocalAssetsEnv(process.argv[3]);\n"
        "const server = http.createServer(async (req, res) => {\n"
        "  try {\n"
        "    const url = `http://127.0.0.1:${server.address().port}${req.url || '/'}`;\n"
        "    const headers = new Headers();\n"
        "    for (const [k, v] of Object.entries(req.headers)) if (v !== undefined) headers.set(k, Array.isArray(v) ? v.join(', ') : v);\n"
        "    const workerRes = await worker.fetch(new Request(url, { method: req.method || 'GET', headers }), assetsEnv);\n"
        "    res.writeHead(workerRes.status, Object.fromEntries(workerRes.headers.entries()));\n"
        "    res.end(req.method === 'HEAD' ? undefined : Buffer.from(await workerRes.arrayBuffer()));\n"
        "  } catch (err) { res.writeHead(500); res.end(String(err)); }\n"
        "});\n"
        "server.listen(0, '127.0.0.1', () => process.stdout.write(`http://127.0.0.1:${server.address().port}\\n`));\n"
    )

    def __init__(self) -> None:
        self._proc: subprocess.Popen[str] | None = None
        self.origin = ""

    def __enter__(self) -> _RealWorkerHttpServer:
        self._proc = subprocess.Popen(
            [
                "node",
                "--input-type=module",
                "-e",
                self._SERVER_SCRIPT,
                str(WORKER_BUNDLE),
                str(ASSETS_SHIM_SCRIPT),
                str(PUBLIC_DIR),
            ],
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert self._proc.stdout is not None
        line = self._proc.stdout.readline().strip()
        if not line.startswith("http://127.0.0.1:"):
            stderr = self._proc.stderr.read() if self._proc.stderr else ""
            self._proc.kill()
            raise RuntimeError(
                f"Failed to start real worker HTTP server: stdout={line!r}, stderr={stderr!r}"
            )
        self.origin = line
        return self

    def __exit__(self, *_: object) -> None:
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5)
            for stream in (self._proc.stdout, self._proc.stderr):
                if stream:
                    stream.close()
            self._proc = None


class LiveParityRealWorkerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.assets, _ = _load_worker_assets()

    def _run_parity(
        self,
        origin: str,
        *,
        summary_path: Path | None = None,
        retries: int = 1,
        retry_delay_ms: int = 20,
        extra_args: list[str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [
            "node",
            str(LIVE_PARITY_SCRIPT),
            "--skip-build",
            "--origin",
            origin,
            "--retries",
            str(retries),
            "--retry-delay-ms",
            str(retry_delay_ms),
            "--json",
        ]
        if summary_path is not None:
            cmd.extend(["--step-summary", str(summary_path)])
        if extra_args:
            cmd.extend(extra_args)
        env = {k: v for k, v in os.environ.items() if k != "GITHUB_STEP_SUMMARY"}
        return subprocess.run(
            cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, env=env, check=False
        )

    def test_full_parity_passes_against_real_built_worker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            with _RealWorkerHttpServer() as server:
                with urllib.request.urlopen(f"{server.origin}/", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.headers.get("Referrer-Policy"), EXPECTED_REFERRER_POLICY)
                    self.assertEqual(
                        resp.headers.get("X-Content-Type-Options"), EXPECTED_CONTENT_TYPE_OPTIONS
                    )
                proc = self._run_parity(server.origin, summary_path=summary_path)
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            report = json.loads(proc.stdout)
            self.assertTrue(report["passed"], report["failures"])
            self.assertEqual(report["totalRoutes"], len(self.assets) - 1)
            self.assertEqual(report["matchedRoutes"], report["totalRoutes"])
            self.assertEqual(report["conditionalTotal"], report["totalRoutes"])
            self.assertEqual(report["conditionalPassed"], report["totalRoutes"])
            self.assertEqual(report["sitemapUrls"], 8)
            self.assertEqual(report["expectedSitemapUrls"], 8)
            self.assertTrue(report["sitemapOk"])
            self.assertEqual(report["redirectsTotal"], 28)
            self.assertEqual(report["redirectsPassed"], 28)
            self.assertEqual(report["originRedirectsTotal"], 0)
            self.assertTrue(report["headersOk"])
            self.assertTrue(report["notFoundPassed"])
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("Live Site Route Parity (PASS)", summary)

    def test_www_origin_probing_gated_on_dns_and_flag(self) -> None:
        node_script = (
            "import assert from 'node:assert/strict'; import { pathToFileURL } from 'node:url';\n"
            "const { parseArgs, resolveNonCanonicalOrigins } = await import(pathToFileURL(process.argv[1]).href);\n"
            "assert.equal(parseArgs([]).checkWww, false); assert.equal(parseArgs(['--check-www']).checkWww, true);\n"
            "const enotfound = async () => { const e = new Error('ENOTFOUND'); e.code = 'ENOTFOUND'; throw e; };\n"
            "const resolved = async () => ({ address: '203.0.113.10', family: 4 });\n"
            "const allOrigins = ['http://ordinality.dev', 'http://www.ordinality.dev', 'https://www.ordinality.dev'];\n"
            "const skipped = await resolveNonCanonicalOrigins({ checkWww: false, lookup: enotfound });\n"
            "assert.deepEqual(skipped.origins, ['http://ordinality.dev']);\n"
            "assert.equal(skipped.warnings.length, 1); assert.match(skipped.warnings[0], /www\\.ordinality\\.dev.*ENOTFOUND.*--check-www/);\n"
            "const forced = await resolveNonCanonicalOrigins({ checkWww: true, lookup: enotfound });\n"
            "assert.deepEqual(forced.origins, allOrigins); assert.deepEqual(forced.warnings, []);\n"
            "const auto = await resolveNonCanonicalOrigins({ checkWww: false, lookup: resolved });\n"
            "assert.deepEqual(auto.origins, allOrigins); assert.deepEqual(auto.warnings, []);\n"
        )
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", node_script, str(LIVE_PARITY_SCRIPT)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")


if __name__ == "__main__":
    unittest.main()
