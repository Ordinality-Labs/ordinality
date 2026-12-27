import io
import json
import os
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from scripts.automation import repair_worker as worker
from scripts.automation.installed_tool import installed_tool


class WorkerTest(unittest.TestCase):
    def test_only_absolute_installs_outside_checkout_are_considered(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            checkout = root / "work"
            checkout.mkdir()
            name = "helper.exe" if os.name == "nt" else "helper"
            for directory in (checkout, root):
                (directory / name).touch(mode=0o700)
            with patch.object(Path, "cwd", return_value=checkout), patch(
                "os.get_exec_path", return_value=[".", str(checkout), str(root)]
            ):
                self.assertEqual(installed_tool("helper"), str(root / name))

    def test_interrupted_session_write_is_not_a_completed_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            record = Path(tmp) / "session"
            binding = {"workspace": "worker1", "pr": "repo/pull/3"}
            thread = str(uuid.uuid4())
            with patch("os.fsync", side_effect=OSError), self.assertRaises(OSError):
                worker.save_thread(record, binding, thread)
            self.assertFalse(record.exists())
            with self.assertRaisesRegex(ValueError, "interrupted"):
                worker.previous_thread(record, binding)
            self.assertEqual(worker.previous_thread(record.with_suffix(".pending"), binding), thread)
            other = Path(tmp) / "other"
            worker.save_thread(other, binding, thread)
            with self.assertRaises(FileExistsError):
                worker.save_thread(other, binding, str(uuid.uuid4()))
            self.assertEqual(worker.previous_thread(other, binding), thread)

    def test_parallel_commands_are_not_double_counted(self):
        times = worker.Timings()
        for when, key, kind, output in [
            (1, "a", "started", ""),
            (2, "b", "started", ""),
            (5, "b", "completed", "  Summary [ 2.001s] 12 tests run: 12 passed\n"),
            (7, "a", "completed", "    Finished `test` profile [unoptimized] target(s) in 1m 2.4s"),
            (9, "c", "started", ""),
            (10, "c", "completed", ""),
        ]:
            times.observe({"type": "item." + kind, "item": {
                "type": "command_execution", "id": key, "aggregated_output": output,
            }}, when)
        self.assertEqual(times.busy, 7)
        self.assertEqual(times.count, 3)
        self.assertAlmostEqual(times.nextest_s, 2.001)
        self.assertAlmostEqual(times.build_s, 62.4)

    def test_session_cannot_cross_pr_or_workspace(self):
        record = Path.cwd().parent / "example-session.json"
        binding = {"workspace": "worker1", "pr": "repo/pull/3"}
        thread = str(uuid.uuid4())
        data = json.dumps({"binding": binding, "thread": thread})
        with patch.object(Path, "exists", return_value=True), patch.object(Path, "read_bytes", return_value=data):
            self.assertEqual(worker.previous_thread(record, binding), thread)
            for diff in [{"workspace": "worker2"}, {"pr": "repo/pull/4"}]:
                with self.assertRaises(ValueError):
                    worker.previous_thread(record, {**binding, **diff})

    @patch("scripts.automation.repair_worker.codex_command", new=lambda: ["codex"])
    @patch("scripts.automation.repair_worker.subprocess.Popen")
    def test_one_resume_with_all_fixes_and_no_silent_thread_fallback(self, popen):
        thread = str(uuid.uuid4())
        packet = {"unresolved": [{"path": "a.rs"}], "failures": [{"tests": ["b"]}]}
        proc = popen.return_value.__enter__.return_value
        proc.wait.return_value = 0
        proc.stdout = [json.dumps({"type": "thread.started", "thread_id": thread}),
                       json.dumps({"type": "turn.completed"})]
        stats = {}
        self.assertEqual(worker.run_worker(packet, thread, stats), thread)
        popen.assert_called_once()
        self.assertEqual(popen.call_args.args[0][-3:], ["resume", thread, "-"])
        self.assertIn(json.dumps(packet).encode(), proc.stdin.write.call_args.args[0])
        self.assertTrue(stats["resumed"])
        with self.assertRaises(ValueError):
            worker.run_worker(packet, str(uuid.uuid4()), {})

    @patch("scripts.automation.repair_worker.check_workspace")
    @patch("scripts.automation.repair_worker.run_worker")
    @patch("scripts.automation.repair_worker.fetch")
    @patch("scripts.automation.repair_worker.repair_packet")
    def test_no_dispatch_on_preview_or_incomplete_evidence(self, packet, fetch, run, check):
        fetch.return_value = [{}]
        packet.return_value = dict(head="head", failures=[{}], unresolved=[], incomplete=["checks"],
                                   mergeable="UNKNOWN", packages=[])
        with patch("sys.stderr", io.StringIO()), patch("sys.argv", ["worker", "123"]) as args:
            worker.main()
            check.assert_not_called()
            packet.assert_called_once_with({}, diagnostics=False)
            args.append("--run")
            with self.assertRaises(ValueError):
                worker.main()
        run.assert_not_called()
