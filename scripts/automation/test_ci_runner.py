import datetime
import importlib.util
import io
import re
import shlex
import shutil
import subprocess
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
RUNNER_STALENESS = ROOT / "scripts" / "ci-runner" / "runner_staleness.py"
CONTAINERFILE = ROOT / "scripts" / "ci-runner" / "Containerfile"
RUN_SH = ROOT / "scripts" / "ci-runner" / "run.sh"
ENTRYPOINT_SH = ROOT / "scripts" / "ci-runner" / "entrypoint.sh"
WARM_CACHE_SH = ROOT / "scripts" / "ci-runner" / "warm-cache.sh"

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
FROM_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")


def _load_runner_staleness():
    spec = importlib.util.spec_from_file_location("runner_staleness", RUNNER_STALENESS)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RS = _load_runner_staleness()


def _utc(year: int, month: int, day: int, hour: int = 0, minute: int = 0, second: int = 0) -> datetime.datetime:
    return datetime.datetime(year, month, day, hour, minute, second, tzinfo=datetime.timezone.utc)


class RunnerStalenessTest(unittest.TestCase):
    def test_parse_time_utc_and_offset(self) -> None:
        parsed_z = RS.parse_time("2026-04-01T12:30:45Z")
        self.assertEqual(parsed_z, _utc(2026, 4, 1, 12, 30, 45))
        self.assertEqual(parsed_z.tzinfo, datetime.timezone.utc)

        parsed_offset = RS.parse_time("2026-04-01T14:30:45+02:00")
        self.assertEqual(parsed_offset, _utc(2026, 4, 1, 12, 30, 45))

        with self.assertRaises(ValueError):
            RS.parse_time("not-a-timestamp")

    def test_github_deadline_selection(self) -> None:
        self.assertIsNone(RS.github_deadline({}))
        self.assertIsNone(
            RS.github_deadline(
                {
                    "registration_deprecates_at": None,
                    "runtime_deprecates_at": "",
                }
            )
        )

        reg_only = RS.github_deadline({"registration_deprecates_at": "2026-06-01T00:00:00Z"})
        self.assertEqual(reg_only, (_utc(2026, 6, 1), "registering"))

        runtime_only = RS.github_deadline({"runtime_deprecates_at": "2026-06-15T00:00:00Z"})
        self.assertEqual(runtime_only, (_utc(2026, 6, 15), "sending jobs to"))

        # Picks whichever deadline comes first.
        reg_earlier = RS.github_deadline(
            {
                "registration_deprecates_at": "2026-06-01T00:00:00Z",
                "runtime_deprecates_at": "2026-06-15T00:00:00Z",
            }
        )
        self.assertEqual(reg_earlier, (_utc(2026, 6, 1), "registering"))

        runtime_earlier = RS.github_deadline(
            {
                "registration_deprecates_at": "2026-06-20T00:00:00Z",
                "runtime_deprecates_at": "2026-06-10T00:00:00Z",
            }
        )
        self.assertEqual(runtime_earlier, (_utc(2026, 6, 10), "sending jobs to"))

    def test_first_newer_release_filters_and_orders(self) -> None:
        pinned = {"tag_name": "v2.338.2", "published_at": "2026-04-01T00:00:00Z"}
        releases = [
            {"tag_name": "v2.338.1", "published_at": "2026-03-20T00:00:00Z"},
            {"tag_name": "v2.338.2", "published_at": "2026-04-01T00:00:00Z"},
            {"tag_name": "v2.339.0-rc1", "published_at": "2026-04-02T00:00:00Z", "prerelease": True},
            {"tag_name": "v2.339.0-draft", "published_at": "2026-04-03T00:00:00Z", "draft": True},
            {"tag_name": "v2.339.0-unpublished", "published_at": None},
            {"tag_name": "v2.340.0", "published_at": "2026-04-20T00:00:00Z"},
            {"tag_name": "v2.339.0", "published_at": "2026-04-10T00:00:00Z"},
        ]

        first = RS.first_newer_release(pinned, releases)
        self.assertIsNotNone(first)
        self.assertEqual(first["tag_name"], "v2.339.0")

        # Returns None when no newer stable release exists.
        self.assertIsNone(RS.first_newer_release(pinned, releases[:5]))

    def test_release_state_ok(self) -> None:
        pinned = {"tag_name": "v2.338.2", "published_at": "2026-04-01T00:00:00Z"}
        now = _utc(2026, 4, 15)

        state, details = RS.release_state(pinned, [pinned], {}, now)
        self.assertEqual(state, "ok")
        self.assertEqual(details, ["GitHub has scheduled no deadline", "no newer release"])

        # Distant deadline (> WARN_BEFORE) and recent newer release (< LOCAL_TARGET) remain ok.
        releases = [
            pinned,
            {"tag_name": "v2.339.0", "published_at": "2026-04-05T00:00:00Z"},
        ]
        schedule = {"registration_deprecates_at": "2026-05-15T00:00:00Z"}
        state, details = RS.release_state(pinned, releases, schedule, now)
        self.assertEqual(state, "ok")
        self.assertIn("GitHub stops registering it in 30 days, on 2026-05-15", details)
        self.assertIn("first newer release v2.339.0 is 10 days old, local target 21 days", details)

    def test_release_state_stale_from_deadline_or_local_target(self) -> None:
        pinned = {"tag_name": "v2.338.2", "published_at": "2026-04-01T00:00:00Z"}
        now = _utc(2026, 5, 1)

        # Within WARN_BEFORE (14 days) of GitHub deadline.
        state, details = RS.release_state(
            pinned,
            [pinned],
            {"registration_deprecates_at": "2026-05-15T00:00:00Z"},
            now,
        )
        self.assertEqual(state, "stale")
        self.assertIn("GitHub stops registering it in 14 days, on 2026-05-15", details)

        # At or past LOCAL_TARGET (21 days) behind first newer release with no deadline.
        releases = [
            pinned,
            {"tag_name": "v2.339.0", "published_at": "2026-04-10T00:00:00Z"},
        ]
        state, details = RS.release_state(pinned, releases, {}, now)
        self.assertEqual(state, "stale")
        self.assertIn("first newer release v2.339.0 is 21 days old, local target 21 days", details)

    def test_release_state_expired_takes_precedence_over_stale(self) -> None:
        pinned = {"tag_name": "v2.338.2", "published_at": "2026-04-01T00:00:00Z"}
        releases = [
            pinned,
            {"tag_name": "v2.339.0", "published_at": "2026-04-05T00:00:00Z"},
        ]
        schedule = {"runtime_deprecates_at": "2026-05-01T00:00:00Z"}

        for now in (_utc(2026, 5, 1), _utc(2026, 5, 10)):
            with self.subTest(now=now.isoformat()):
                state, details = RS.release_state(pinned, releases, schedule, now)
                self.assertEqual(state, "expired")
                self.assertIn("GitHub stopped sending jobs to it on 2026-05-01", details)

    def test_main_cli_usage_error(self) -> None:
        for argv in (
            ["runner_staleness.py"],
            ["runner_staleness.py", "2.338.2"],
            ["runner_staleness.py", "2.338.2", "owner/repo", "extra"],
        ):
            with self.subTest(argv=argv):
                stdout, stderr = io.StringIO(), io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    rc = RS.main(argv)
                self.assertEqual(rc, 2)
                self.assertEqual(stdout.getvalue(), "")
                self.assertIn("usage: runner_staleness.py RUNNER_VERSION OWNER/REPO", stderr.getvalue())

    def test_main_cli_success_ok_and_stale_with_mocked_gh_json(self) -> None:
        pinned = {"tag_name": "v2.338.2", "published_at": "2026-04-01T00:00:00Z"}
        responses_ok = {
            "repos/actions/runner/releases/tags/v2.338.2": pinned,
            "repos/actions/runner/releases?per_page=100": [pinned],
            "repos/owner/repo/actions/runners/deprecations/2.338.2": {},
        }

        def fake_gh_ok(path: str):
            return responses_ok[path]

        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(RS, "gh_json", side_effect=fake_gh_ok) as mocked:
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = RS.main(["runner_staleness.py", "2.338.2", "owner/repo"])

        self.assertEqual(rc, 0)
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn("actions-runner 2.338.2: ok", stdout.getvalue())
        self.assertNotIn("re-pin RUNNER_VERSION and rebuild", stdout.getvalue())
        self.assertEqual(
            [call.args[0] for call in mocked.call_args_list],
            [
                "repos/actions/runner/releases/tags/v2.338.2",
                "repos/actions/runner/releases?per_page=100",
                "repos/owner/repo/actions/runners/deprecations/2.338.2",
            ],
        )

        # Expired schedule triggers re-pin advice in stdout.
        responses_expired = dict(responses_ok)
        responses_expired["repos/owner/repo/actions/runners/deprecations/2.338.2"] = {
            "registration_deprecates_at": "2020-01-01T00:00:00Z",
        }
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(RS, "gh_json", side_effect=lambda path: responses_expired[path]):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = RS.main(["runner_staleness.py", "2.338.2", "owner/repo"])

        self.assertEqual(rc, 0)
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn("actions-runner 2.338.2: expired", stdout.getvalue())
        self.assertIn("; re-pin RUNNER_VERSION and rebuild", stdout.getvalue())

    def test_main_cli_handles_gh_errors(self) -> None:
        errors = (
            RuntimeError("gh api failed"),
            OSError("gh not found"),
            subprocess.TimeoutExpired(cmd=["gh", "api"], timeout=15),
            KeyError("published_at"),
            ValueError("bad json"),
        )
        for err in errors:
            with self.subTest(error=type(err).__name__):
                stdout, stderr = io.StringIO(), io.StringIO()
                with mock.patch.object(RS, "gh_json", side_effect=err):
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        rc = RS.main(["runner_staleness.py", "2.338.2", "owner/repo"])
                self.assertEqual(rc, 1)
                self.assertEqual(stdout.getvalue(), "")
                self.assertIn("actions-runner 2.338.2: staleness check failed:", stderr.getvalue())


@unittest.skipUnless(shutil.which("bash"), "bash is required for runner shell syntax checks")
class CiRunnerShellSyntaxTest(unittest.TestCase):
    def test_runner_shell_scripts_pass_bash_syntax_check(self) -> None:
        for script in (RUN_SH, ENTRYPOINT_SH, WARM_CACHE_SH):
            with self.subTest(script=script.name):
                proc = subprocess.run(
                    [shutil.which("bash"), "-n", script.as_posix()],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"bash -n failed for {script}: {proc.stdout}{proc.stderr}",
                )


class CiRunnerContractTest(unittest.TestCase):
    def test_containerfile_base_image_pinned_by_sha256_digest(self) -> None:
        from_lines = [
            line.strip()
            for line in CONTAINERFILE.read_text(encoding="utf-8").splitlines()
            if line.strip().upper().startswith("FROM ")
        ]
        self.assertTrue(from_lines, "Containerfile must declare at least one FROM instruction")
        for line in from_lines:
            tokens = [tok for tok in shlex.split(line)[1:] if not tok.startswith("--")]
            self.assertTrue(tokens, f"malformed FROM line: {line}")
            image_ref = tokens[0]
            self.assertRegex(
                image_ref,
                FROM_DIGEST_RE,
                f"FROM image must be pinned by @sha256 digest: {line}",
            )

    def test_containerfile_tool_archives_pin_sha256_checksums(self) -> None:
        text = CONTAINERFILE.read_text(encoding="utf-8")
        sha_args: dict[str, str] = {}
        for line in text.splitlines():
            match = re.match(r"^\s*ARG\s+([A-Z0-9_]+_SHA256)=([^\s]+)\s*$", line)
            if match:
                sha_args[match.group(1)] = match.group(2)

        expected_args = {
            "RUNNER_SHA256",
            "NEXTEST_SHA256",
            "CARGO_DENY_SHA256",
            "SCCACHE_SHA256",
        }
        self.assertTrue(
            expected_args.issubset(sha_args.keys()),
            f"missing expected SHA-256 ARG pins: {sorted(expected_args - set(sha_args.keys()))}",
        )
        for arg_name, digest in sorted(sha_args.items()):
            with self.subTest(arg=arg_name):
                self.assertRegex(
                    digest,
                    SHA256_HEX_RE,
                    f"{arg_name} must be a 64-character lowercase hex SHA-256 digest",
                )
                self.assertRegex(
                    text,
                    rf"\$\{{{arg_name}\}}[^\n]*\|\s*sha256sum\s+-c\s+-",
                    f"{arg_name} must be verified with sha256sum -c - in Containerfile",
                )

    def test_containerfile_copy_sources_exist(self) -> None:
        runner_dir = CONTAINERFILE.parent
        copy_sources: list[str] = []
        for line in CONTAINERFILE.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped.upper().startswith("COPY "):
                continue
            tokens = [tok for tok in shlex.split(stripped)[1:] if not tok.startswith("--")]
            self.assertGreaterEqual(len(tokens), 2, f"malformed COPY line: {stripped}")
            copy_sources.extend(tokens[:-1])

        self.assertIn("warm-cache.sh", copy_sources)
        self.assertIn("entrypoint.sh", copy_sources)
        for src in copy_sources:
            with self.subTest(copy_source=src):
                self.assertTrue(
                    (runner_dir / src).is_file(),
                    f"COPY source does not exist under scripts/ci-runner/: {src}",
                )

    def test_run_sh_parses_runner_version_from_containerfile(self) -> None:
        run_text = RUN_SH.read_text(encoding="utf-8")
        containerfile_text = CONTAINERFILE.read_text(encoding="utf-8")

        self.assertIn(
            'runner_version="$(sed -n \'s/^ARG RUNNER_VERSION=\\([^[:space:]]*\\).*/\\1/p\' "$HERE/Containerfile")"',
            run_text,
        )
        self.assertIn('"$HERE/runner_staleness.py"', run_text)

        matches = re.findall(r"^ARG RUNNER_VERSION=([^\s]+)", containerfile_text, flags=re.MULTILINE)
        self.assertEqual(len(matches), 1, "Containerfile must define exactly one ARG RUNNER_VERSION")
        self.assertRegex(matches[0], r"^\d+\.\d+\.\d+$")

    def test_entrypoint_sh_hardening_flags_and_token_unset(self) -> None:
        text = ENTRYPOINT_SH.read_text(encoding="utf-8")
        for flag in ("--ephemeral", "--disableupdate", "--no-default-labels"):
            with self.subTest(flag=flag):
                self.assertIn(flag, text)

        config_idx = text.find("./config.sh")
        unset_idx = text.find("unset RUNNER_TOKEN")
        exec_idx = text.find("exec ./run.sh")
        self.assertNotEqual(config_idx, -1, "entrypoint.sh must invoke ./config.sh")
        self.assertNotEqual(unset_idx, -1, "entrypoint.sh must unset RUNNER_TOKEN")
        self.assertNotEqual(exec_idx, -1, "entrypoint.sh must exec ./run.sh")
        self.assertLess(config_idx, unset_idx)
        self.assertLess(unset_idx, exec_idx)


if __name__ == "__main__":
    unittest.main()
