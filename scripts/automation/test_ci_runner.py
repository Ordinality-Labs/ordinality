import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCCACHE_PROBE = ROOT / "scripts" / "sccache-probe.sh"
RUN_SH = ROOT / "scripts" / "ci-runner" / "run.sh"
WARM_CACHE_SH = ROOT / "scripts" / "ci-runner" / "warm-cache.sh"
CONTAINERFILE = ROOT / "scripts" / "ci-runner" / "Containerfile"


def write_executable(path: Path, content: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    path.chmod(0o755)


def parse_kv(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            parsed[key] = value
    return parsed


@unittest.skipUnless(shutil.which("bash"), "sccache-probe.sh tests need bash")
class SccacheProbeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def run_probe(
        self,
        stats_payload: str | None,
        *,
        stats_exit: int = 0,
        start_server_exit: int = 0,
        include_jq: bool = True,
        include_python3: bool = True,
        sccache_present: bool = True,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[dict[str, str], dict[str, str], subprocess.CompletedProcess[str]]:
        bin_dir = self.tmp_root / f"bin_{len(list(self.tmp_root.iterdir()))}"
        bin_dir.mkdir()

        if sccache_present:
            payload_file = bin_dir / "stats.json"
            if stats_payload is not None:
                payload_file.write_text(stats_payload, encoding="utf-8")
            bash_bin = shutil.which("bash")
            write_executable(
                bin_dir / "sccache",
                f"""#!{bash_bin}
if [[ "${{1:-}}" == "--show-stats" ]]; then
    if [[ -f "{payload_file}" ]]; then
        printf '%s\\n' "$(<"{payload_file}")"
    fi
    exit {stats_exit}
elif [[ "${{1:-}}" == "--start-server" ]]; then
    exit {start_server_exit}
fi
exit 0
""",
            )

        if include_jq and shutil.which("jq"):
            os.symlink(shutil.which("jq"), bin_dir / "jq")
        if include_python3:
            os.symlink(sys.executable, bin_dir / "python3")

        # Keep PATH minimal so we can reliably test jq-absent and python3-fallback paths.
        env = {
            "PATH": str(bin_dir),
            "HOME": str(self.tmp_root),
        }
        github_env = bin_dir / "github_env"
        github_output = bin_dir / "github_output"
        github_env.write_text("", encoding="utf-8")
        github_output.write_text("", encoding="utf-8")
        env["GITHUB_ENV"] = str(github_env)
        env["GITHUB_OUTPUT"] = str(github_output)
        if extra_env:
            env.update(extra_env)

        result = subprocess.run(
            [shutil.which("bash"), str(SCCACHE_PROBE)],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return (
            parse_kv(github_env.read_text(encoding="utf-8")),
            parse_kv(github_output.read_text(encoding="utf-8")),
            result,
        )

    @unittest.skipUnless(shutil.which("jq"), "requires jq")
    def test_compact_json_with_jq_enables_sccache(self) -> None:
        gh_env, gh_out, _ = self.run_probe(
            '{"effective_cache_mode":"Local","stats":{"compile_requests":0}}\n',
            include_jq=True,
            include_python3=False,
            extra_env={"SCCACHE_DIR": "/tmp/sccache"},
        )
        self.assertEqual(gh_out.get("enabled"), "true")
        self.assertEqual(gh_env.get("RUSTC_WRAPPER"), "sccache")
        self.assertEqual(gh_env.get("CC"), "sccache cc")

    @unittest.skipUnless(shutil.which("jq"), "requires jq")
    def test_pretty_printed_json_with_jq_enables_sccache(self) -> None:
        pretty = '{\n  "stats": {\n    "compile_requests": 0\n  },\n  "effective_cache_mode": "Local"\n}\n'
        gh_env, gh_out, _ = self.run_probe(
            pretty,
            include_jq=True,
            include_python3=False,
        )
        self.assertEqual(gh_out.get("enabled"), "true")
        self.assertEqual(gh_env.get("RUSTC_WRAPPER"), "sccache")

    def test_pretty_printed_json_python3_fallback_when_jq_absent(self) -> None:
        pretty = '{\n  "effective_cache_mode" :  "Local"\n}\n'
        gh_env, gh_out, _ = self.run_probe(
            pretty,
            include_jq=False,
            include_python3=True,
        )
        self.assertEqual(gh_out.get("enabled"), "true")
        self.assertEqual(gh_env.get("RUSTC_WRAPPER"), "sccache")

    def test_null_or_empty_mode_disables_and_clears_wrappers(self) -> None:
        for payload in (
            '{"effective_cache_mode":null}\n',
            '{"effective_cache_mode":""}\n',
            '{"effective_cache_mode":123}\n',
            '{}\n',
            '[]\n',
            'not-json\n',
            '',
        ):
            for include_jq, include_py in ((True, False), (False, True)):
                if include_jq and not shutil.which("jq"):
                    continue
                with self.subTest(payload=payload, jq=include_jq, py=include_py):
                    gh_env, gh_out, _ = self.run_probe(
                        payload,
                        include_jq=include_jq,
                        include_python3=include_py,
                    )
                    self.assertEqual(gh_out.get("enabled"), "false")
                    self.assertEqual(gh_env.get("RUSTC_WRAPPER"), "")
                    self.assertEqual(gh_env.get("CARGO_BUILD_RUSTC_WRAPPER"), "")

    def test_missing_sccache_disables_and_clears_wrappers(self) -> None:
        gh_env, gh_out, _ = self.run_probe(None, sccache_present=False)
        self.assertEqual(gh_out.get("enabled"), "false")
        self.assertEqual(gh_env.get("RUSTC_WRAPPER"), "")
        self.assertEqual(gh_env.get("CARGO_BUILD_RUSTC_WRAPPER"), "")


@unittest.skipUnless(shutil.which("bash"), "warm-cache.sh tests need bash")
class WarmCacheScriptTest(unittest.TestCase):
    def test_warm_cache_invokes_all_linux_ci_lane_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            fake_home = tmp_root / "home"
            fake_bin = tmp_root / "bin"
            fake_bin.mkdir()
            log_file = tmp_root / "commands.log"

            # Build a tiny tar stream containing a mock scripts/check.sh.
            src_dir = tmp_root / "src"
            (src_dir / "scripts").mkdir(parents=True)
            write_executable(
                src_dir / "scripts" / "check.sh",
                f'#!/usr/bin/env bash\necho "check.sh $*" >> "{log_file}"\n',
            )
            tar_path = tmp_root / "repo.tar"
            with tarfile.open(tar_path, "w") as tf:
                tf.add(src_dir / "scripts" / "check.sh", arcname="scripts/check.sh")

            write_executable(
                fake_bin / "sccache",
                f'#!/usr/bin/env bash\necho "sccache $*" >> "{log_file}"\n',
            )
            write_executable(
                fake_bin / "cargo",
                f'#!/usr/bin/env bash\necho "cargo $*" >> "{log_file}"\n',
            )

            # Rewrite /home/runner/work to a writable temp path via a patched copy for the test.
            patched = tmp_root / "warm-cache.sh"
            patched.write_text(
                WARM_CACHE_SH.read_text(encoding="utf-8").replace(
                    "/home/runner/work", str(fake_home / "work")
                ),
                encoding="utf-8",
            )
            patched.chmod(0o755)

            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}:{env['PATH']}"
            env["SCCACHE_DIR"] = str(tmp_root / "sccache")
            with open(tar_path, "rb") as stdin_handle:
                result = subprocess.run(
                    ["bash", str(patched), "ordinality"],
                    stdin=stdin_handle,
                    env=env,
                    capture_output=True,
                )
            self.assertEqual(
                result.returncode,
                0,
                result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace"),
            )

            commands = log_file.read_text(encoding="utf-8").splitlines()
            self.assertIn("check.sh --compile-only", commands)
            self.assertIn("cargo build --locked -p pqvcs-e5-test-adapter", commands)
            self.assertIn("cargo build --locked -p pqvcs-feature-qualification-adapter", commands)
            self.assertIn(
                "cargo nextest run --locked --no-run --profile ci -p pqvcs-cli --features fault-injection --test fault_integration",
                commands,
            )
            self.assertIn(
                "cargo test --locked --no-run -p pqvcs-cli --lib --features hosted-client",
                commands,
            )

    def test_containerfile_keeps_warm_cache_root_owned(self) -> None:
        text = CONTAINERFILE.read_text(encoding="utf-8")
        copy_idx = text.index("COPY --chmod=0755 warm-cache.sh /usr/local/lib/ord-ci/")
        user_idx = text.index("USER runner")
        self.assertLess(copy_idx, user_idx)


@unittest.skipUnless(
    shutil.which("bash") and shutil.which("flock") and shutil.which("git"),
    "run.sh tests need bash, flock, and git",
)
class CiRunnerCoordinationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)
        self.bin_dir = self.tmp_root / "bin"
        self.bin_dir.mkdir()
        self.cache_dir = self.tmp_root / "cache"
        self.state_dir = self.tmp_root / "state"
        self.state_dir.mkdir()
        self.podman_log = self.state_dir / "podman.log"
        self.remote_sha_file = self.state_dir / "remote_sha"
        self.remote_sha_file.write_text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", encoding="utf-8")
        self.top_output_file = self.state_dir / "podman_top"
        self.top_output_file.write_text("COMMAND\nRunner.Listener\nRunner.Worker\n", encoding="utf-8")
        self.container_sleep_file = self.state_dir / "container_sleep"
        self.container_sleep_file.write_text("0\n", encoding="utf-8")
        self.warm_delay_file = self.state_dir / "warm_delay"
        self.warm_delay_file.write_text("0\n", encoding="utf-8")

        self._install_shims()

    def _install_shims(self) -> None:
        real_git = shutil.which("git")
        # Fake git intercepts ls-remote and bare clone against github.com, delegating everything else.
        write_executable(
            self.bin_dir / "git",
            f"""#!/usr/bin/env bash
set -euo pipefail
if [[ "${{1:-}}" == "ls-remote" ]]; then
    sha="$(cat "{self.remote_sha_file}")"
    printf '%s\\trefs/heads/main\\n' "$sha"
    exit 0
fi
if [[ "${{1:-}}" == "clone" ]]; then
    dest="${{@: -1}}"
    mkdir -p "$dest"
    "{real_git}" init --bare -q "$dest"
    sha="$(cat "{self.remote_sha_file}")"
    printf '%s\\n' "$sha" > "$dest/FAKE_MAIN_SHA"
    exit 0
fi
if [[ "${{1:-}}" == "-C" && "${{3:-}}" == "rev-parse" && -f "${{2:-}}/FAKE_MAIN_SHA" ]]; then
    cat "${{2}}/FAKE_MAIN_SHA"
    exit 0
fi
if [[ "${{1:-}}" == "-C" && "${{3:-}}" == "archive" && -f "${{2:-}}/FAKE_MAIN_SHA" ]]; then
    printf 'fake-tar-payload'
    exit 0
fi
exec "{real_git}" "$@"
""",
        )

        # Fake gh returns private repo visibility, disabled fork PRs, and a test token.
        write_executable(
            self.bin_dir / "gh",
            """#!/usr/bin/env bash
case "$*" in
  *"--jq .visibility"*) echo "private" ;;
  *"fork-pr-workflows-private-repos"*) echo "false" ;;
  *"registration-token"*) echo "FAKE_RUNNER_TOKEN" ;;
  *) echo "{}" ;;
esac
""",
        )

        # Fake podman logs invocations, supports image exists, top, stop, and run.
        write_executable(
            self.bin_dir / "podman",
            f"""#!/usr/bin/env bash
set -euo pipefail
sub="${{1:-}}"
shift || true
if [[ "$sub" == "image" && "${{1:-}}" == "exists" ]]; then
    exit 0
fi
if [[ "$sub" == "top" ]]; then
    cat "{self.top_output_file}"
    exit 0
fi
if [[ "$sub" == "stop" ]]; then
    cname="${{@: -1}}"
    echo "stop $cname" >> "{self.podman_log}"
    pid_file="{self.state_dir}/pid_$cname"
    if [[ -f "$pid_file" ]]; then
        kill -TERM "$(cat "$pid_file")" 2>/dev/null || true
    fi
    exit 0
fi
if [[ "$sub" == "run" ]]; then
    echo "run $*" >> "{self.podman_log}"
    is_warm=0
    cname=""
    prev=""
    for a in "$@"; do
        if [[ "$prev" == "--name" ]]; then
            cname="$a"
        fi
        if [[ "$a" == "/usr/local/lib/ord-ci/warm-cache.sh" ]]; then
            is_warm=1
        fi
        prev="$a"
    done
    if [[ "$is_warm" -eq 1 ]]; then
        cat >/dev/null
        delay="$(cat "{self.warm_delay_file}")"
        if [[ "$delay" != "0" ]]; then
            sleep "$delay"
        fi
        echo "warm_done" >> "{self.podman_log}"
        exit 0
    fi
    if [[ -n "$cname" ]]; then
        echo "$$" > "{self.state_dir}/pid_$cname"
        trap 'rm -f "{self.state_dir}/pid_$cname"; exit 143' TERM
    fi
    sleep_secs="$(cat "{self.container_sleep_file}")"
    if [[ "$sleep_secs" != "0" ]]; then
        sleep "$sleep_secs" &
        wait $! || true
    fi
    if [[ -n "$cname" ]]; then
        rm -f "{self.state_dir}/pid_$cname"
    fi
    exit 0
fi
exit 0
""",
        )

    def base_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["PATH"] = f"{self.bin_dir}:{env['PATH']}"
        env["ORD_REPO"] = "owner/ordinality"
        env["ORD_CACHE_DIR"] = str(self.cache_dir)
        env["ORD_REFRESH_CHECK_INTERVAL"] = "0.1"
        env["ORD_MAIN_POLL_INTERVAL"] = "0"
        return env

    def test_check_container_uses_overlay_mounts_and_never_rw(self) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        (self.cache_dir / ".warmed-sha").write_text(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", encoding="utf-8"
        )
        res = subprocess.run(
            ["bash", str(RUN_SH), "--once"],
            env=self.base_env(),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        log = self.podman_log.read_text(encoding="utf-8")
        check_runs = [line for line in log.splitlines() if line.startswith("run ") and "warm-cache.sh" not in line]
        self.assertEqual(len(check_runs), 1)
        self.assertIn("/home/runner/.cache/sccache:O", check_runs[0])
        self.assertIn("/home/runner/.cargo/registry:O", check_runs[0])
        self.assertNotIn(":rw", check_runs[0])

    def test_warm_cache_waits_for_active_container_and_updates_warmed_sha(self) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        (self.cache_dir / ".warmed-sha").write_text(
            "0000000000000000000000000000000000000000\n", encoding="utf-8"
        )
        lock_file = self.cache_dir / ".lock"
        lock_file.touch()

        # Hold a shared lock on .lock for 0.6s to simulate an active check container.
        holder = subprocess.Popen(
            ["flock", "-s", str(lock_file), "sleep", "0.6"],
        )
        time.sleep(0.15)
        try:
            res = subprocess.run(
                ["bash", str(RUN_SH), "--warm-cache", "--wait-timeout", "5"],
                env=self.base_env(),
                capture_output=True,
                text=True,
            )
        finally:
            holder.wait()

        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(
            (self.cache_dir / ".warmed-sha").read_text(encoding="utf-8").strip(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        log = self.podman_log.read_text(encoding="utf-8")
        self.assertIn("/home/runner/.cache/sccache:rw", log)
        self.assertIn("warm_done", log)

    def test_warm_cache_times_out_when_container_exceeds_wait_bound(self) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        lock_file = self.cache_dir / ".lock"
        lock_file.touch()

        holder = subprocess.Popen(
            ["flock", "-s", str(lock_file), "sleep", "3"],
        )
        time.sleep(0.15)
        try:
            res = subprocess.run(
                ["bash", str(RUN_SH), "--warm-cache", "--wait-timeout", "1"],
                env=self.base_env(),
                capture_output=True,
                text=True,
            )
        finally:
            holder.terminate()
            holder.wait()

        self.assertNotEqual(res.returncode, 0)
        self.assertIn("still in use", res.stderr)

    def test_warm_cache_if_stale_skips_when_already_warm(self) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        (self.cache_dir / ".warmed-sha").write_text(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", encoding="utf-8"
        )
        res = subprocess.run(
            ["bash", str(RUN_SH), "--warm-cache", "--if-stale", "--wait-timeout", "1"],
            env=self.base_env(),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("already warm", res.stdout)
        self.assertFalse(self.podman_log.exists())

    def test_runner_loop_drains_shared_lock_and_refreshes_warmed_sha(self) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        (self.cache_dir / ".warmed-sha").write_text(
            "0000000000000000000000000000000000000000\n", encoding="utf-8"
        )
        lock_file = self.cache_dir / ".lock"
        lock_file.touch()

        # Simulate another runner holding shared .lock briefly while this runner enters maybe_refresh_cache.
        holder = subprocess.Popen(
            ["flock", "-s", str(lock_file), "sleep", "0.5"],
        )
        time.sleep(0.15)
        try:
            res = subprocess.run(
                ["bash", str(RUN_SH), "--once", "--wait-timeout", "5"],
                env=self.base_env(),
                capture_output=True,
                text=True,
            )
        finally:
            holder.wait()

        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(
            (self.cache_dir / ".warmed-sha").read_text(encoding="utf-8").strip(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )

    def test_idle_container_stops_for_refresh_while_busy_container_finishes(self) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        (self.cache_dir / ".warmed-sha").write_text(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", encoding="utf-8"
        )
        # First container is idle (Runner.Listener only) and sleeps 10s unless stopped.
        self.top_output_file.write_text("COMMAND\nRunner.Listener\n", encoding="utf-8")
        self.container_sleep_file.write_text("10\n", encoding="utf-8")

        env = self.base_env()
        proc = subprocess.Popen(
            ["bash", str(RUN_SH), "--once", "--wait-timeout", "5"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        def advance_main() -> None:
            # Wait for the first check container to start, then advance main and make the next container short.
            deadline = time.time() + 5
            while time.time() < deadline:
                if self.podman_log.exists() and "run " in self.podman_log.read_text(encoding="utf-8"):
                    break
                time.sleep(0.05)
            self.container_sleep_file.write_text("0\n", encoding="utf-8")
            self.remote_sha_file.write_text(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n", encoding="utf-8"
            )

        t = threading.Thread(target=advance_main)
        t.start()
        stdout, stderr = proc.communicate(timeout=15)
        t.join()

        self.assertEqual(proc.returncode, 0, stdout + stderr)
        self.assertIn("stopping idle runner", stdout)
        self.assertEqual(
            (self.cache_dir / ".warmed-sha").read_text(encoding="utf-8").strip(),
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )

    def test_busy_container_is_not_stopped_by_warm_cache_drain(self) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        (self.cache_dir / ".warmed-sha").write_text(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", encoding="utf-8"
        )
        # Busy container has Runner.Worker running and finishes in 0.8s.
        self.top_output_file.write_text("COMMAND\nRunner.Listener\nRunner.Worker\n", encoding="utf-8")
        self.container_sleep_file.write_text("0.8\n", encoding="utf-8")

        runner = subprocess.Popen(
            ["bash", str(RUN_SH), "--once"],
            env=self.base_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        # Wait until the check container starts, then advance main and run --warm-cache.
        deadline = time.time() + 5
        while time.time() < deadline:
            if self.podman_log.exists() and "run " in self.podman_log.read_text(encoding="utf-8"):
                break
            time.sleep(0.05)

        self.remote_sha_file.write_text(
            "cccccccccccccccccccccccccccccccccccccccc\n", encoding="utf-8"
        )
        warmer = subprocess.run(
            ["bash", str(RUN_SH), "--warm-cache", "--wait-timeout", "5"],
            env=self.base_env(),
            capture_output=True,
            text=True,
        )
        stdout, stderr = runner.communicate(timeout=10)

        self.assertEqual(runner.returncode, 0, stdout + stderr)
        self.assertEqual(warmer.returncode, 0, warmer.stdout + warmer.stderr)
        self.assertNotIn("stopping idle runner", stdout)
        log = self.podman_log.read_text(encoding="utf-8")
        self.assertNotIn("stop ", log)
        self.assertEqual(
            (self.cache_dir / ".warmed-sha").read_text(encoding="utf-8").strip(),
            "cccccccccccccccccccccccccccccccccccccccc",
        )


if __name__ == "__main__":
    unittest.main()
