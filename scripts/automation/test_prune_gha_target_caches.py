import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "prune-gha-target-caches.py"


def write_executable(path: Path, content: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    path.chmod(0o755)


class PruneGhaTargetCachesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def make_gh_stub(self, caches: list[dict], not_found_ids: set[int] | None = None) -> tuple[dict[str, str], Path]:
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir(exist_ok=True)
        caches_file = self.tmp_root / "caches.ndjson"
        deleted_log = self.tmp_root / "deleted.log"
        deleted_log.write_text("", encoding="utf-8")
        caches_file.write_text(
            "\n".join(json.dumps(c) for c in caches) + ("\n" if caches else ""),
            encoding="utf-8",
        )
        not_found_csv = ",".join(str(i) for i in sorted(not_found_ids or set()))

        stub_code = f"""#!{sys.executable}
import os, sys

args = sys.argv[1:]
if "--method" in args and "DELETE" in args:
    endpoint = args[-1]
    cache_id = endpoint.rsplit("/", 1)[-1]
    not_found = set(filter(None, "{not_found_csv}".split(",")))
    with open("{deleted_log}", "a", encoding="utf-8") as fh:
        fh.write(cache_id + "\\n")
    if cache_id in not_found:
        sys.stderr.write("gh: Not Found (HTTP 404)\\n")
        sys.exit(1)
    sys.exit(0)
else:
    with open("{caches_file}", "r", encoding="utf-8") as fh:
        sys.stdout.write(fh.read())
    sys.exit(0)
"""
        write_executable(bin_dir / "gh", stub_code)
        env = os.environ.copy()
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        return env, deleted_log

    def run_script(self, env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--repo", "danielrwhitaker/ordinality", *args],
            env=env,
            capture_output=True,
            text=True,
        )

    def test_prunes_older_entries_per_lane_and_preserves_other_caches(self) -> None:
        caches = [
            # Linux build: 3 entries on main (keep newest id=103, delete 101 and 102)
            {
                "id": 101,
                "ref": "refs/heads/main",
                "key": "rust-target-build-Linux-X64-tc1-lock1-oldsrc1",
                "created_at": "2026-12-16T10:00:00Z",
                "last_accessed_at": "2026-12-16T10:00:00Z",
                "size_in_bytes": 100_000_000,
            },
            {
                "id": 102,
                "ref": "refs/heads/main",
                "key": "rust-target-build-Linux-X64-tc1-lock1-2026-12-17",
                "created_at": "2026-12-17T08:00:00Z",
                "last_accessed_at": "2026-12-17T09:00:00Z",
                "size_in_bytes": 120_000_000,
            },
            {
                "id": 103,
                "ref": "refs/heads/main",
                "key": "rust-target-build-Linux-X64-tc1-lock2-2026-12-18",
                "created_at": "2026-12-18T01:00:00Z",
                "last_accessed_at": "2026-12-18T01:00:00Z",
                "size_in_bytes": 110_000_000,
            },
            # Windows FaultTests: 2 entries on main (keep 202, delete 201)
            {
                "id": 201,
                "ref": "refs/heads/main",
                "key": "rust-target-FaultTests-Windows-X64-tc1-lock1-2026-12-17",
                "created_at": "2026-12-17T08:00:00Z",
                "last_accessed_at": "2026-12-17T08:00:00Z",
                "size_in_bytes": 150_000_000,
            },
            {
                "id": 202,
                "ref": "refs/heads/main",
                "key": "rust-target-FaultTests-Windows-X64-tc1-lock1-2026-12-18",
                "created_at": "2026-12-18T00:05:00Z",
                "last_accessed_at": "2026-12-18T00:05:00Z",
                "size_in_bytes": 140_000_000,
            },
            # PR ref rust-target-* must NOT be deleted when pruning refs/heads/main
            {
                "id": 301,
                "ref": "refs/pull/42/merge",
                "key": "rust-target-build-Linux-X64-tc1-lock1-2026-12-17",
                "created_at": "2026-12-17T01:00:00Z",
                "last_accessed_at": "2026-12-17T01:00:00Z",
                "size_in_bytes": 90_000_000,
            },
            # Shared non-rust-target caches must NEVER be deleted
            {
                "id": 401,
                "ref": "refs/heads/main",
                "key": "v0-rust-cargo-registry-Linux-X64-tc1-abc",
                "created_at": "2026-12-15T00:00:00Z",
                "last_accessed_at": "2026-12-18T00:00:00Z",
                "size_in_bytes": 500_000_000,
            },
            {
                "id": 402,
                "ref": "refs/heads/main",
                "key": "mold-Linux-X64-3.0.0",
                "created_at": "2026-12-15T00:00:00Z",
                "last_accessed_at": "2026-12-18T00:00:00Z",
                "size_in_bytes": 20_000_000,
            },
            {
                "id": 403,
                "ref": "refs/heads/main",
                "key": "codeql-rust-target-Linux-X64-tc1",
                "created_at": "2026-12-15T00:00:00Z",
                "last_accessed_at": "2026-12-18T00:00:00Z",
                "size_in_bytes": 300_000_000,
            },
        ]

        env, deleted_log = self.make_gh_stub(caches)
        proc = self.run_script(env, "--ref", "refs/heads/main", "--keep", "1")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(set(deleted_ids), {"101", "102", "201"})

    def test_dry_run_makes_no_delete_calls_and_404_is_tolerated(self) -> None:
        caches = [
            {
                "id": 10,
                "ref": "refs/heads/main",
                "key": "rust-target-static-Linux-X64-tc1-lock1-2026-12-17",
                "created_at": "2026-12-17T01:00:00Z",
                "last_accessed_at": "2026-12-17T01:00:00Z",
                "size_in_bytes": 50_000_000,
            },
            {
                "id": 11,
                "ref": "refs/heads/main",
                "key": "rust-target-static-Linux-X64-tc1-lock1-2026-12-18",
                "created_at": "2026-12-18T01:00:00Z",
                "last_accessed_at": "2026-12-18T01:00:00Z",
                "size_in_bytes": 50_000_000,
            },
        ]

        env, deleted_log = self.make_gh_stub(caches, not_found_ids={10})

        dry = self.run_script(env, "--dry-run")
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        self.assertIn("[dry-run] would delete id=10", dry.stdout)
        self.assertEqual(deleted_log.read_text(encoding="utf-8").strip(), "")

        # Live run tolerates 404 from concurrent deletion.
        live = self.run_script(env)
        self.assertEqual(live.returncode, 0, live.stdout + live.stderr)
        self.assertIn("already deleted (404)", live.stdout)
        self.assertEqual(deleted_log.read_text(encoding="utf-8").strip(), "10")

    def test_keep_two_retains_two_newest_content_hashed_entries_per_lane(self) -> None:
        caches = [
            {
                "id": 501,
                "ref": "refs/heads/main",
                "key": "rust-target-build-Linux-X64-tc1-lock1-srchash1",
                "created_at": "2026-12-18T01:00:00Z",
                "last_accessed_at": "2026-12-18T01:00:00Z",
                "size_in_bytes": 140_000_000,
            },
            {
                "id": 502,
                "ref": "refs/heads/main",
                "key": "rust-target-build-Linux-X64-tc1-lock1-srchash2",
                "created_at": "2026-12-18T02:00:00Z",
                "last_accessed_at": "2026-12-18T02:00:00Z",
                "size_in_bytes": 140_000_000,
            },
            {
                "id": 503,
                "ref": "refs/heads/main",
                "key": "rust-target-build-Linux-X64-tc1-lock1-srchash3",
                "created_at": "2026-12-18T03:00:00Z",
                "last_accessed_at": "2026-12-18T03:00:00Z",
                "size_in_bytes": 140_000_000,
            },
            {
                "id": 601,
                "ref": "refs/heads/main",
                "key": "rust-target-NoDefaultTests-Windows-X64-tc1-lock1-srchash1",
                "created_at": "2026-12-18T01:00:00Z",
                "last_accessed_at": "2026-12-18T01:00:00Z",
                "size_in_bytes": 120_000_000,
            },
            {
                "id": 602,
                "ref": "refs/heads/main",
                "key": "rust-target-NoDefaultTests-Windows-X64-tc1-lock1-srchash2",
                "created_at": "2026-12-18T02:00:00Z",
                "last_accessed_at": "2026-12-18T02:00:00Z",
                "size_in_bytes": 120_000_000,
            },
        ]

        env, deleted_log = self.make_gh_stub(caches)
        proc = self.run_script(env, "--ref", "refs/heads/main", "--keep", "2")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(deleted_ids, ["501"])

    def test_groups_legacy_three_hash_and_script_versioned_four_hash_keys_in_same_lane(self) -> None:
        tc_hash = "a" * 64
        lock_hash = "b" * 64
        script_hash_v1 = "c" * 64
        script_hash_v2 = "d" * 64
        src_hash_1 = "1" * 64
        src_hash_2 = "2" * 64
        src_hash_3 = "3" * 64

        caches = [
            # Legacy 3-hash entries on Linux build (pre-migration)
            {
                "id": 701,
                "ref": "refs/heads/main",
                "key": f"rust-target-build-Linux-X64-{tc_hash}-{lock_hash}-{src_hash_1}",
                "created_at": "2026-12-19T04:16:00Z",
                "last_accessed_at": "2026-12-19T04:16:00Z",
                "size_in_bytes": 150_000_000,
            },
            {
                "id": 702,
                "ref": "refs/heads/main",
                "key": f"rust-target-build-Linux-X64-{tc_hash}-{lock_hash}-{src_hash_2}",
                "created_at": "2026-12-19T05:16:00Z",
                "last_accessed_at": "2026-12-19T05:16:00Z",
                "size_in_bytes": 150_000_000,
            },
            # New 4-hash script-versioned entries on the same Linux build lane
            {
                "id": 703,
                "ref": "refs/heads/main",
                "key": f"rust-target-build-Linux-X64-{tc_hash}-{lock_hash}-{script_hash_v1}-{src_hash_2}",
                "created_at": "2026-12-19T06:16:00Z",
                "last_accessed_at": "2026-12-19T06:16:00Z",
                "size_in_bytes": 150_000_000,
            },
            {
                "id": 704,
                "ref": "refs/heads/main",
                "key": f"rust-target-build-Linux-X64-{tc_hash}-{lock_hash}-{script_hash_v2}-{src_hash_3}",
                "created_at": "2026-12-19T07:16:00Z",
                "last_accessed_at": "2026-12-19T07:16:00Z",
                "size_in_bytes": 150_000_000,
            },
            # Windows NoDefaultTests: 2 legacy + 1 script-versioned -> keep newest 2 (802, 803), delete 801
            {
                "id": 801,
                "ref": "refs/heads/main",
                "key": f"rust-target-NoDefaultTests-Windows-X64-{tc_hash}-{lock_hash}-{src_hash_1}",
                "created_at": "2026-12-19T04:16:00Z",
                "last_accessed_at": "2026-12-19T04:16:00Z",
                "size_in_bytes": 120_000_000,
            },
            {
                "id": 802,
                "ref": "refs/heads/main",
                "key": f"rust-target-NoDefaultTests-Windows-X64-{tc_hash}-{lock_hash}-{src_hash_2}",
                "created_at": "2026-12-19T05:16:00Z",
                "last_accessed_at": "2026-12-19T05:16:00Z",
                "size_in_bytes": 120_000_000,
            },
            {
                "id": 803,
                "ref": "refs/heads/main",
                "key": f"rust-target-NoDefaultTests-Windows-X64-{tc_hash}-{lock_hash}-{script_hash_v1}-{src_hash_2}",
                "created_at": "2026-12-19T06:16:00Z",
                "last_accessed_at": "2026-12-19T06:16:00Z",
                "size_in_bytes": 120_000_000,
            },
        ]

        env, deleted_log = self.make_gh_stub(caches)
        proc = self.run_script(env, "--ref", "refs/heads/main", "--keep", "2")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(set(deleted_ids), {"701", "702", "801"})


if __name__ == "__main__":
    unittest.main()
