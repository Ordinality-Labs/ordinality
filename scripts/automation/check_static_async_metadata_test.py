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
