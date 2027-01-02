"""Static cargo metadata ordering and failure tests for scripts/check.sh --ci-static."""

from __future__ import annotations

import json
import os
import re
import subprocess
import textwrap
import unittest
from pathlib import Path

try:
    from scripts.automation.harness_helpers import write_stub_binary as _write_python_stub_binary
except ModuleNotFoundError:
    from harness_helpers import write_stub_binary as _write_python_stub_binary


class CheckShCiStaticAsyncMetadataMixin:
    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_ci_static_serializes_cargo_metadata_before_build_clippy_and_gates_consumers(self) -> None:
        repo = self._init_check_sh_repo("serial-meta-order", with_aux_scripts=True)
        bin_dir = self.tmp_root / "serial-meta-bin"
        bin_dir.mkdir()
        target_dir = self.tmp_root / "serial-meta-target"
        events_log = self.tmp_root / "serial-meta-events.jsonl"
        build_marker = self.tmp_root / "build-started.marker"
        clippy_marker = self.tmp_root / "clippy-started.marker"
        metadata_finished_marker = self.tmp_root / "metadata-finished.marker"

        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            import time
            from pathlib import Path

            args = sys.argv[1:]
            cmd = args[0] if args else ""
            events = Path(os.environ["STUB_EVENTS_LOG"])
            build_marker = Path(os.environ["STUB_BUILD_MARKER"])
            clippy_marker = Path(os.environ["STUB_CLIPPY_MARKER"])
            metadata_finished_marker = Path(os.environ["STUB_METADATA_FINISHED_MARKER"])
            debug_dir = Path(os.environ["CARGO_TARGET_DIR"]) / "debug"
            debug_dir.mkdir(parents=True, exist_ok=True)

            def log(entry):
                with events.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(entry) + "\\n")

            if cmd == "metadata":
                log({"event": "metadata_start", "args": args})
                time.sleep(0.05)
                saw_build = build_marker.exists()
                saw_clippy = clippy_marker.exists()
                metadata_finished_marker.write_text("ok\\n", encoding="utf-8")
                log(
                    {
                        "event": "metadata_finish",
                        "saw_build_before_finish": saw_build,
                        "saw_clippy_before_finish": saw_clippy,
                    }
                )
                print(json.dumps({"packages": [{"name": "pqvcs-kernel", "targets": []}]}))
                raise SystemExit(0)

            if cmd == "build":
                build_marker.write_text("1\\n", encoding="utf-8")
                log({"event": "build", "metadata_finished": metadata_finished_marker.exists()})
                if "pqvcs-build-firewall" in args:
                    fw = debug_dir / "pqvcs-build-firewall"
                    fw.write_text(
                        f"#!{sys.executable}\\n"
                        "import json, os, sys\\n"
                        "from pathlib import Path\\n"
                        "args = sys.argv[1:]\\n"
                        "meta = Path(args[args.index('--metadata-path') + 1])\\n"
                        "valid = meta.is_file() and bool(json.loads(meta.read_text(encoding='utf-8')).get('packages'))\\n"
                        "with Path(os.environ['STUB_EVENTS_LOG']).open('a', encoding='utf-8') as h:\\n"
                        "    h.write(json.dumps({'event': 'firewall', 'metadata_valid': valid}) + '\\\\n')\\n"
                        "if not valid:\\n"
                        "    raise SystemExit(42)\\n"
                        "print('firewall ok')\\n",
                        encoding="utf-8",
                    )
                    fw.chmod(0o755)
                if "pqvcs-sign" in args:
                    sign = debug_dir / "pqvcs-sign"
                    sign.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
                    sign.chmod(0o755)
                raise SystemExit(0)

            if cmd == "clippy":
                clippy_marker.write_text("1\\n", encoding="utf-8")
                log({"event": "clippy", "args": args, "metadata_finished": metadata_finished_marker.exists()})
                raise SystemExit(0)

            if cmd == "deny":
                meta = Path(args[args.index("--metadata-path") + 1])
                valid = meta.is_file() and bool(json.loads(meta.read_text(encoding="utf-8")).get("packages"))
                log({"event": "deny", "metadata_valid": valid})
                if not valid:
                    raise SystemExit(43)
                raise SystemExit(0)

            if cmd == "test":
                print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out")
                raise SystemExit(0)

            raise SystemExit(0)
            """
        )

        python_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            joined = " ".join(args)
            meta_str = ""
            if "--metadata-path" in args:
                meta_str = args[args.index("--metadata-path") + 1]
            elif os.environ.get("ORD_CARGO_METADATA_PATH"):
                meta_str = os.environ["ORD_CARGO_METADATA_PATH"]

            meta_valid = False
            if meta_str:
                meta_path = Path(meta_str)
                if meta_path.is_file():
                    try:
                        meta_valid = bool(json.loads(meta_path.read_text(encoding="utf-8")).get("packages"))
                    except (OSError, json.JSONDecodeError):
                        meta_valid = False

            with Path(os.environ["STUB_EVENTS_LOG"]).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"event": "python", "args": args, "metadata_valid": meta_valid}) + "\\n")

            if ("scripts/check_fmt.py" in joined or "scripts/test_check_fmt.py" in joined) and not meta_valid:
                print(f"missing metadata for: {joined}", file=sys.stderr)
                raise SystemExit(44)

            print(f"stub python ok: {joined}")
            raise SystemExit(0)
            """
        )

        _write_python_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_python_stub_binary(bin_dir, "python3", python_stub)

        env = os.environ.copy()
        env.update(
            {
                "PATH": f"{bin_dir}{os.pathsep}{env.get('PATH', '')}",
                "CARGO_TARGET_DIR": str(target_dir),
                "STUB_EVENTS_LOG": str(events_log),
                "STUB_BUILD_MARKER": str(build_marker),
                "STUB_CLIPPY_MARKER": str(clippy_marker),
                "STUB_METADATA_FINISHED_MARKER": str(metadata_finished_marker),
            }
        )
        env.pop("CI", None)

        proc = subprocess.run(
            ["bash", str(repo / "scripts" / "check.sh"), "--ci-static"],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        plain = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout)
        self.assertIn("==> cargo metadata (shared static graph)", plain)
        self.assertIn("Linux CI static checks passed.", plain)

        events = [json.loads(line) for line in events_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        meta_start_idx = next(i for i, e in enumerate(events) if e.get("event") == "metadata_start")
        meta_finish_idx = next(i for i, e in enumerate(events) if e.get("event") == "metadata_finish")
        build_indices = [i for i, e in enumerate(events) if e.get("event") == "build"]
        clippy_indices = [i for i, e in enumerate(events) if e.get("event") == "clippy"]
        self.assertTrue(build_indices, events)
        self.assertTrue(clippy_indices, events)
        self.assertLess(meta_start_idx, meta_finish_idx, events)
        self.assertLess(
            meta_finish_idx,
            build_indices[0],
            f"cargo metadata must finish before cargo build starts: {events}",
        )
        self.assertLess(
            meta_finish_idx,
            clippy_indices[0],
            f"cargo metadata must finish before cargo clippy starts: {events}",
        )
        self.assertFalse(events[meta_finish_idx]["saw_build_before_finish"], events[meta_finish_idx])
        self.assertFalse(events[meta_finish_idx]["saw_clippy_before_finish"], events[meta_finish_idx])
        for idx in build_indices:
            self.assertTrue(events[idx]["metadata_finished"], events[idx])
        for idx in clippy_indices:
            self.assertTrue(events[idx]["metadata_finished"], events[idx])

        fmt_events = [e for e in events if e.get("event") == "python" and e["args"][:1] == ["scripts/check_fmt.py"]]
        fmt_test_events = [
            e for e in events if e.get("event") == "python" and "scripts/test_check_fmt.py" in e["args"]
        ]
        fw_events = [e for e in events if e.get("event") == "firewall"]
        deny_events = [e for e in events if e.get("event") == "deny"]
        self.assertEqual(len(fmt_events), 1, fmt_events)
        self.assertTrue(fmt_events[0]["metadata_valid"], fmt_events)
        self.assertEqual(len(fmt_test_events), 1, fmt_test_events)
        self.assertTrue(fmt_test_events[0]["metadata_valid"], fmt_test_events)
        self.assertEqual(len(fw_events), 1, fw_events)
        self.assertTrue(fw_events[0]["metadata_valid"], fw_events)
        self.assertEqual(len(deny_events), 1, deny_events)
        self.assertTrue(deny_events[0]["metadata_valid"], deny_events)

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_ci_static_propagates_async_cargo_metadata_failure_and_fails_consumers_fast(self) -> None:
        repo = self._init_check_sh_repo("async-meta-fail", with_aux_scripts=True)
        bin_dir = self.tmp_root / "async-meta-fail-bin"
        bin_dir.mkdir()
        target_dir = self.tmp_root / "async-meta-fail-target"
        events_log = self.tmp_root / "async-meta-fail-events.jsonl"

        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            cmd = args[0] if args else ""
            events = Path(os.environ["STUB_EVENTS_LOG"])
            debug_dir = Path(os.environ["CARGO_TARGET_DIR"]) / "debug"
            debug_dir.mkdir(parents=True, exist_ok=True)

            with events.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"event": f"cargo_{cmd}", "args": args}) + "\\n")

            if cmd == "metadata":
                print("simulated cargo metadata failure", file=sys.stderr)
                raise SystemExit(1)

            if cmd == "build":
                if "pqvcs-build-firewall" in args:
                    fw = debug_dir / "pqvcs-build-firewall"
                    fw.write_text(
                        f"#!{sys.executable}\\n"
                        "import json, os\\n"
                        "from pathlib import Path\\n"
                        "with Path(os.environ['STUB_EVENTS_LOG']).open('a', encoding='utf-8') as h:\\n"
                        "    h.write(json.dumps({'event': 'firewall'}) + '\\\\n')\\n",
                        encoding="utf-8",
                    )
                    fw.chmod(0o755)
                if "pqvcs-sign" in args:
                    sign = debug_dir / "pqvcs-sign"
                    sign.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
                    sign.chmod(0o755)
                raise SystemExit(0)

            if cmd == "test":
                print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out")
                raise SystemExit(0)

            raise SystemExit(0)
            """
        )

        python_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            with Path(os.environ["STUB_EVENTS_LOG"]).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"event": "python", "args": args}) + "\\n")
            print(f"stub python ok: {' '.join(args)}")
            raise SystemExit(0)
            """
        )

        _write_python_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_python_stub_binary(bin_dir, "python3", python_stub)

        env = os.environ.copy()
        env.update(
            {
                "PATH": f"{bin_dir}{os.pathsep}{env.get('PATH', '')}",
                "CARGO_TARGET_DIR": str(target_dir),
                "STUB_EVENTS_LOG": str(events_log),
            }
        )
        env.pop("CI", None)

        proc = subprocess.run(
            ["bash", str(repo / "scripts" / "check.sh"), "--ci-static"],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        plain = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout)
        self.assertIn("FAILED: cargo metadata (shared static graph)", plain)
        self.assertIn("simulated cargo metadata failure", plain)
        self.assertIn("==> experiment-2 harness self-test", plain)
        self.assertNotIn("Linux CI static checks passed.", plain)

        events = [json.loads(line) for line in events_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertFalse(
            any(e.get("event") == "python" and e["args"][:1] == ["scripts/check_fmt.py"] for e in events),
            f"check_fmt.py must not run when metadata fails: {events}",
        )
        self.assertFalse(
            any(e.get("event") == "python" and "scripts/test_check_fmt.py" in e["args"] for e in events),
            f"test_check_fmt.py must not run when metadata fails: {events}",
        )
        self.assertFalse(
            any(e.get("event") == "firewall" for e in events),
            f"firewall must not run when metadata fails: {events}",
        )
        self.assertFalse(
            any(e.get("event") == "cargo_deny" for e in events),
            f"cargo deny must not run when metadata fails: {events}",
        )
        self.assertTrue(
            any(
                e.get("event") == "python" and e["args"][:2] == ["scripts/naming-guard.py", "--strict-baseline"]
                for e in events
            ),
            f"non-metadata checks must still run when metadata fails: {events}",
        )

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_ci_static_caps_worker_b_during_clippy_pass1_and_scales_up_after(self) -> None:
        repo = self._init_check_sh_repo("worker-b-cap", with_aux_scripts=True)
        bin_dir = self.tmp_root / "worker-b-cap-bin"
        bin_dir.mkdir()
        target_dir = self.tmp_root / "worker-b-cap-target"
        runner_tmp = self.tmp_root / "worker-b-cap-tmp"
        runner_tmp.mkdir()
        active_dir = self.tmp_root / "worker-b-active"
        active_dir.mkdir()
        clippy_running = self.tmp_root / "clippy-pass1.running"
        clippy_done = self.tmp_root / "clippy-pass1.finished"
        samples_log = self.tmp_root / "worker-b-concurrency.jsonl"

        nproc_stub = bin_dir / "nproc"
        self._write_executable(nproc_stub, "#!/bin/sh\necho 4\n")

        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            import time
            from pathlib import Path

            args = sys.argv[1:]
            cmd = args[0] if args else ""
            debug_dir = Path(os.environ["CARGO_TARGET_DIR"]) / "debug"
            debug_dir.mkdir(parents=True, exist_ok=True)

            if cmd == "metadata":
                print(json.dumps({"packages": [{"name": "pqvcs-kernel", "targets": []}]}))
                raise SystemExit(0)

            if cmd == "build":
                for name in ("pqvcs-build-firewall", "pqvcs-sign"):
                    if name in args:
                        stub = debug_dir / name
                        stub.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
                        stub.chmod(0o755)
                raise SystemExit(0)

            if cmd == "clippy" and "--features" not in args and "--no-default-features" not in args:
                running = Path(os.environ["STUB_CLIPPY_RUNNING"])
                done = Path(os.environ["STUB_CLIPPY_DONE"])
                running.write_text("1\\n", encoding="utf-8")
                time.sleep(0.35)
                running.unlink(missing_ok=True)
                done.write_text("1\\n", encoding="utf-8")
                raise SystemExit(0)

            if cmd == "test":
                print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out")
                raise SystemExit(0)

            raise SystemExit(0)
            """
        )

        python_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            import time
            from pathlib import Path

            args = sys.argv[1:]
            joined = " ".join(args)
            # Only track Worker B Python invocations (exclude Worker A's check_fmt.py).
            if "scripts/check_fmt.py" in joined:
                raise SystemExit(0)

            active_dir = Path(os.environ["STUB_ACTIVE_DIR"])
            running = Path(os.environ["STUB_CLIPPY_RUNNING"])
            done = Path(os.environ["STUB_CLIPPY_DONE"])
            samples = Path(os.environ["STUB_SAMPLES_LOG"])
            marker = active_dir / f"{os.getpid()}.pid"
            marker.write_text(joined, encoding="utf-8")
            try:
                time.sleep(0.08)
                concurrent = len(list(active_dir.glob("*.pid")))
                phase = "during_clippy" if running.exists() else ("after_clippy" if done.exists() else "other")
                with samples.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps({"phase": phase, "concurrent": concurrent, "cmd": joined}) + "\\n")
            finally:
                marker.unlink(missing_ok=True)
            raise SystemExit(0)
            """
        )

        _write_python_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_python_stub_binary(bin_dir, "python3", python_stub)

        env = os.environ.copy()
        env.update(
            {
                "PATH": f"{bin_dir}{os.pathsep}{env.get('PATH', '')}",
                "CARGO_TARGET_DIR": str(target_dir),
                "RUNNER_TEMP": str(runner_tmp),
                "STUB_ACTIVE_DIR": str(active_dir),
                "STUB_CLIPPY_RUNNING": str(clippy_running),
                "STUB_CLIPPY_DONE": str(clippy_done),
                "STUB_SAMPLES_LOG": str(samples_log),
            }
        )
        env.pop("CI", None)

        proc = subprocess.run(
            ["bash", str(repo / "scripts" / "check.sh"), "--ci-static"],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        records = [json.loads(line) for line in samples_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        during = [r["concurrent"] for r in records if r["phase"] == "during_clippy"]
        after = [r["concurrent"] for r in records if r["phase"] == "after_clippy"]
        self.assertTrue(during, f"expected Worker B samples during Clippy Pass 1: {records}")
        self.assertEqual(max(during), 1, f"Worker B exceeded 1 slot during Clippy Pass 1: {during}")
        self.assertTrue(after, f"expected Worker B samples after Clippy Pass 1: {records}")
        self.assertGreaterEqual(max(after), 2, f"Worker B did not scale up after Clippy Pass 1: {after}")
        self.assertEqual(list(runner_tmp.glob("ord-ci-static-*")), [], "temp static_tmp dir leaked after exit")

        # Verify --scope-linux-rust false runs Worker B uncapped at full bg_job_limit().
        samples_log.unlink()
        clippy_done.unlink(missing_ok=True)
        proc_no_rust = subprocess.run(
            ["bash", str(repo / "scripts" / "check.sh"), "--ci-static", "--scope-linux-rust", "false"],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc_no_rust.returncode, 0, proc_no_rust.stdout + proc_no_rust.stderr)
        no_rust_records = [
            json.loads(line) for line in samples_log.read_text(encoding="utf-8").splitlines() if line.strip()
        ]
        self.assertGreaterEqual(
            max(r["concurrent"] for r in no_rust_records),
            2,
            f"Worker B should run uncapped when --scope-linux-rust false: {no_rust_records}",
        )
        self.assertEqual(list(runner_tmp.glob("ord-ci-static-*")), [], "temp static_tmp dir leaked after exit")

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_ci_static_worker_a_runs_fmt_and_deny_concurrently_with_deterministic_flush(self) -> None:
        repo = self._init_check_sh_repo("worker-a-parallel", with_aux_scripts=True)
        bin_dir = self.tmp_root / "worker-a-parallel-bin"
        bin_dir.mkdir()
        target_dir = self.tmp_root / "worker-a-parallel-target"
        fmt_started = self.tmp_root / "worker-a-fmt.started"
        deny_started = self.tmp_root / "worker-a-deny.started"
        events_log = self.tmp_root / "worker-a-events.jsonl"

        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            import time
            from pathlib import Path

            args = sys.argv[1:]
            cmd = args[0] if args else ""
            debug_dir = Path(os.environ["CARGO_TARGET_DIR"]) / "debug"
            debug_dir.mkdir(parents=True, exist_ok=True)
            events = Path(os.environ["STUB_EVENTS_LOG"])

            if cmd == "metadata":
                print(json.dumps({"packages": [{"name": "pqvcs-kernel", "targets": []}]}))
                raise SystemExit(0)

            if cmd == "build":
                for name in ("pqvcs-build-firewall", "pqvcs-sign"):
                    if name in args:
                        stub = debug_dir / name
                        stub.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
                        stub.chmod(0o755)
                raise SystemExit(0)

            if cmd == "deny":
                fmt_started = Path(os.environ["STUB_FMT_STARTED"])
                deny_started = Path(os.environ["STUB_DENY_STARTED"])
                deny_started.write_text("1\\n", encoding="utf-8")
                deadline = time.monotonic() + 5.0
                while not fmt_started.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                saw_fmt = fmt_started.exists()
                with events.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps({"event": "deny_done", "saw_fmt_concurrent": saw_fmt}) + "\\n")
                print("stub cargo deny ok")
                raise SystemExit(0 if saw_fmt else 51)

            if cmd == "test":
                print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out")
                raise SystemExit(0)

            raise SystemExit(0)
            """
        )

        python_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            import time
            from pathlib import Path

            args = sys.argv[1:]
            if args[:1] == ["scripts/check_fmt.py"]:
                fmt_started = Path(os.environ["STUB_FMT_STARTED"])
                deny_started = Path(os.environ["STUB_DENY_STARTED"])
                events = Path(os.environ["STUB_EVENTS_LOG"])
                fmt_started.write_text("1\\n", encoding="utf-8")
                deadline = time.monotonic() + 5.0
                while not deny_started.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                saw_deny = deny_started.exists()
                # Let cargo deny finish first to verify flush order stays deterministic.
                time.sleep(0.05)
                with events.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps({"event": "fmt_done", "saw_deny_concurrent": saw_deny}) + "\\n")
                print("stub check_fmt ok")
                raise SystemExit(0 if saw_deny else 52)
            raise SystemExit(0)
            """
        )

        _write_python_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_python_stub_binary(bin_dir, "python3", python_stub)

        env = os.environ.copy()
        env.update(
            {
                "PATH": f"{bin_dir}{os.pathsep}{env.get('PATH', '')}",
                "CARGO_TARGET_DIR": str(target_dir),
                "STUB_FMT_STARTED": str(fmt_started),
                "STUB_DENY_STARTED": str(deny_started),
                "STUB_EVENTS_LOG": str(events_log),
            }
        )
        env.pop("CI", None)

        proc = subprocess.run(
            ["bash", str(repo / "scripts" / "check.sh"), "--ci-static"],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        events = [json.loads(line) for line in events_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        deny_event = next(e for e in events if e.get("event") == "deny_done")
        fmt_event = next(e for e in events if e.get("event") == "fmt_done")
        self.assertTrue(deny_event["saw_fmt_concurrent"], events)
        self.assertTrue(fmt_event["saw_deny_concurrent"], events)

        plain = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout)
        self.assertLess(
            plain.index("==> cargo fmt --check"),
            plain.index("==> cargo deny check"),
            plain,
        )
        self.assertIn("stub check_fmt ok", plain)
        self.assertIn("stub cargo deny ok", plain)
