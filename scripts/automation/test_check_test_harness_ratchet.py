"""Tests for the CLI Git export test-harness ratchet."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from scripts import check_test_harness_ratchet as guard


class TestHarnessRatchet(unittest.TestCase):
    def test_clean_scope_and_nested_module(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in (*guard.PILOT_FILES, guard.PILOT_MODULES / "nested/example.rs"):
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("fn test() { clock.advance(); }", encoding="utf-8")
            sibling = guard.INTEGRATION / "other.rs"
            (root / sibling).write_text("thread::sleep(duration);", encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(guard.main(["--root", tmp]), 0)
            self.assertIn("scanned 3 Rust file(s)", output.getvalue())

            nested = guard.PILOT_MODULES / "nested/example.rs"
            (root / nested).write_text("Instant::now();", encoding="utf-8")
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors):
                self.assertEqual(guard.main(["--root", tmp, str(guard.PILOT_MODULES)]), 1)
            self.assertIn(f"{nested.as_posix()}:1: wall-clock", errors.getvalue())

    def test_empty_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = io.StringIO()
            path = root / guard.PILOT_FILES[0]
            path.parent.mkdir(parents=True)
            path.write_text("std::thread::sleep(duration);", encoding="utf-8")
            with contextlib.redirect_stdout(output):
                self.assertEqual(guard.main(["--root", tmp, "unrelated.rs"]), 0)
            self.assertIn("scanned 0 Rust file(s)", output.getvalue())

    def test_banned_patterns(self) -> None:
        for call, rule, hint in (
            ("std::thread::sleep(duration)", "real-sleep", "GitProbe handshake"),
            ("tokio :: time :: sleep(duration).await", "real-sleep", "GitProbe handshake"),
            ("std::time::SystemTime::now()", "wall-clock", "FixedClock"),
            ("Instant::\nnow()", "wall-clock", "FixedClock"),
            ("std::env::set_var(key, value)", "global-env", "Command::env"),
            ("env /* comment */ :: remove_var(key)", "global-env", "Command::env"),
            ("std::process::Command::new(path)", "raw-command", "tracked helper"),
        ):
            with self.subTest(call=call):
                (message,) = guard.check_source(Path("test.rs"), f"fn example() {{\n    {call};\n}}")
                self.assertTrue(message.startswith(f"test.rs:2: {rule}: "), message)
                self.assertIn(hint, message)

    def test_comments_strings_and_unrelated_imports_ignored(self) -> None:
        source = '''
use std::{env, thread};
use crate::{env::set_var, thread::sleep};
// use std::thread::sleep;
// tokio::time::sleep(duration);
/* thread::sleep(duration); /* SystemTime::now(); */ */
const TEXT: &str = "env::set_var(key, value)";
const RAW: &str = r#"Command::new(path)"#;
'''
        self.assertEqual(guard.check_source(Path("test.rs"), source), [])

    def test_banned_function_imports(self) -> None:
        for statement, expected in (
            ("use std::thread::sleep;", ["real-sleep: thread::sleep"]),
            ("use tokio::time::sleep as nap;", ["real-sleep: tokio::time::sleep"]),
            ("pub use ::std::thread::sleep as nap;", ["real-sleep: thread::sleep"]),
            ("use std::env::set_var;", ["global-env: env::set_var"]),
            ("use std::env::remove_var;", ["global-env: env::remove_var"]),
            (
                "use std::{thread::{self, sleep}, env::{set_var, remove_var}};",
                ["global-env: env::remove_var", "global-env: env::set_var", "real-sleep: thread::sleep"],
            ),
            (
                "use std::env::{set_var as set, remove_var as remove,};",
                ["global-env: env::remove_var", "global-env: env::set_var"],
            ),
        ):
            with self.subTest(statement=statement):
                messages = guard.check_source(Path("test.rs"), statement)
                self.assertEqual(
                    messages,
                    [
                        f"test.rs:1: {rule} is disallowed. "
                        + ("Use a GitProbe handshake or advance a test clock."
                           if rule.startswith("real-sleep")
                           else "Use Command::env or Command::env_remove to configure the child.")
                        for rule in expected
                    ],
                )

    def test_import_allowances_are_timing_only_and_use_leaf_lines(self) -> None:
        source = """use std::{
    thread::sleep as nap, // test-harness-allow: real-sleep — Exercise OS timer resolution.
    env::set_var, // test-harness-allow: global-env — Not a timing API.
};
use tokio::time::sleep;"""
        messages = guard.check_source(Path("test.rs"), source)
        self.assertEqual(
            [message.split(": ", maxsplit=2)[:2] for message in messages],
            [["test.rs:3", "global-env"], ["test.rs:5", "real-sleep"]],
        )

    def test_allowances_are_reasoned_local_and_timing_only(self) -> None:
        source = '''
// test-harness-allow: wall-clock — Verify a real subprocess lock deadline.
let start = Instant::now();
thread::sleep(delay); // test-harness-allow: real-sleep -- Exercise OS timer resolution.
let unexpected = Instant::now(); // test-harness-allow: wall-clock
Instant::now(); SystemTime::now(); // test-harness-allow: wall-clock — One call only.
Command::new(path); // test-harness-allow: raw-command — Not a timing API.
const RAW: &str = r#"
// test-harness-allow: wall-clock — This is not a Rust comment.
    "#; Instant::now();
'''
        messages = guard.check_source(Path("test.rs"), source)
        self.assertEqual(
            [message.split(": ")[0] for message in messages],
            ["test.rs:5", "test.rs:6", "test.rs:7", "test.rs:10"],
        )


if __name__ == "__main__":
    unittest.main()
