"""Regression tests for agent navigation hygiene (tool hooks and .ignore rules).

Pure-stdlib checks so `python3 scripts/automation/run_tests.py`, `scripts/check.sh`,
and `scripts/check.ps1` run identically without `rg` or third-party dependencies.
"""

from __future__ import annotations

import fnmatch
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Sequence

ROOT = Path(__file__).resolve().parents[2]
COPILOT_HOOKS_PATH = ROOT / ".github" / "hooks" / "entire.json"
AGENTS_HOOKS_PATH = ROOT / ".agents" / "hooks.json"
CLAUDE_SETTINGS_PATH = ROOT / ".claude" / "settings.json"
FACTORY_SETTINGS_PATH = ROOT / ".factory" / "settings.json"
CURSOR_HOOKS_PATH = ROOT / ".cursor" / "hooks.json"
IGNORE_PATH = ROOT / ".ignore"
DOCS_DIR = ROOT / "docs"
AGENTS_MD_PATH = ROOT / "AGENTS.md"
CLAUDE_MD_PATH = ROOT / "CLAUDE.md"
ENTIRE_STREAM_GUIDE_PATH = ROOT / ".entire" / "stream-guide.md"
ENTIRE_AGENT_GUIDE_PATH = ROOT / ".entire" / "agent-guide.md"

TRACKED_HOOK_FILES: tuple[tuple[str, Path], ...] = (
    (".github/hooks/entire.json", COPILOT_HOOKS_PATH),
    (".agents/hooks.json", AGENTS_HOOKS_PATH),
    (".claude/settings.json", CLAUDE_SETTINGS_PATH),
    (".factory/settings.json", FACTORY_SETTINGS_PATH),
    (".cursor/hooks.json", CURSOR_HOOKS_PATH),
)

TOOL_HOOK_EVENTS = frozenset({"pretooluse", "posttooluse", "preinvocation"})
UNSCOPED_MATCHERS = frozenset({"", "*", ".*"})
WINDOWS_ONLY_SHELL_TOKENS = ("cmd.exe", "where.exe", "%systemroot%")
HOOK_COMMAND_KEYS = ("command", "bash")
MAX_UNIGNORED_DOCS_BYTES = 200 * 1024

REQUIRED_COPILOT_LIFECYCLE_HOOKS = (
    "agentStop",
    "errorOccurred",
    "sessionEnd",
    "sessionStart",
    "subagentStart",
    "subagentStop",
    "userPromptSubmitted",
)

REQUIRED_CLAUDE_LIFECYCLE_HOOKS = (
    "SessionStart",
    "SessionEnd",
    "Stop",
    "PostToolUse",
)
CLAUDE_EDIT_MATCHER_TOKENS = frozenset({"Edit", "Write", "MultiEdit", "NotebookEdit"})
MAX_CLAUDE_EDIT_HOOK_TIMEOUT = 10
MAX_CLAUDE_SESSION_START_TIMEOUT = 10
MAX_CLAUDE_COMMAND_HOOK_TIMEOUT = 120

ENTIRE_STREAM_GUIDE_FILES: tuple[tuple[str, Path], ...] = (
    ("AGENTS.md", AGENTS_MD_PATH),
    ("CLAUDE.md", CLAUDE_MD_PATH),
    (".entire/stream-guide.md", ENTIRE_STREAM_GUIDE_PATH),
)
FORBIDDEN_STREAM_GUIDE_PHRASES: tuple[str, ...] = (
    "ask to run them outside it",
    "ask to run it outside the sandbox",
    "don't try it there first",
    "proposing the prefix",
    "proposing the command prefix",
    "at the start of a task, run `entire stream list",
    "before editing files, run `entire stream list",
)
FORBIDDEN_AGENT_GUIDE_PHRASES: tuple[str, ...] = (
    "for that query only",
    "one failure does not retire the tool",
    "run it before deciding the task does not need it",
)

REQUIRED_IGNORE_ENTRIES = (
    "docs/m7/wire-vectors/manifest.json",
    "docs/m4/df09-vectors/manifest.json",
    "docs/m4/approved-wire-table.json",
    "docs/m5/proof-fixtures/**",
    "docs/m7/roster-transition-vectors/**",
    "docs/m8/compatibility-vectors/manifest.json",
    "docs/m8/compatibility-manifest.json",
    "docs/m8/case-fragments/**",
    "docs/m7/qualification-case-manifest.json",
    "docs/m9/corpus/**",
    "crates/pqvcs-kernel/vectors/**",
    "Cargo.lock",
    "sidecars/sentry-telemetry/Cargo.lock",
    "infra/pulumi/package-lock.json",
    "infra/pulumi/policy/package-lock.json",
)


def _iter_hook_maps(payload: Any) -> list[dict[str, Any]]:
    maps: list[dict[str, Any]] = []
    if not isinstance(payload, dict):
        return maps
    for key in ("hooks", "entire"):
        candidate = payload.get(key)
        if isinstance(candidate, dict):
            maps.append(candidate)
    if not maps:
        maps.append(payload)
    return maps


def find_unscoped_tool_hooks(payload: dict[str, Any], source: str) -> list[str]:
    """Return violation messages for any unscoped preToolUse/postToolUse/preInvocation entries."""
    violations: list[str] = []
    for hook_map in _iter_hook_maps(payload):
        for event_name, entries in hook_map.items():
            if not isinstance(event_name, str) or event_name.lower() not in TOOL_HOOK_EVENTS:
                continue
            if not isinstance(entries, list):
                violations.append(
                    f"{source}: {event_name!r} must be a list of hook entries, got {type(entries).__name__}"
                )
                continue
            for idx, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    violations.append(
                        f"{source}: {event_name}[{idx}] must be an object with an explicit matcher"
                    )
                    continue
                matcher = entry.get("matcher")
                if not isinstance(matcher, str) or matcher.strip() in UNSCOPED_MATCHERS:
                    violations.append(
                        f"{source}: {event_name}[{idx}] defines an unscoped tool hook "
                        f"(matcher={matcher!r})"
                    )
    return violations


def _iter_hook_commands(payload: dict[str, Any]) -> list[tuple[str, str]]:
    """Return (location, command_text) pairs for all hook commands in payload."""
    commands: list[tuple[str, str]] = []
    for hook_map in _iter_hook_maps(payload):
        for event_name, entries in hook_map.items():
            if not isinstance(event_name, str) or not isinstance(entries, list):
                continue
            for idx, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    continue
                for key in HOOK_COMMAND_KEYS:
                    value = entry.get(key)
                    if isinstance(value, str):
                        commands.append((f"{event_name}[{idx}].{key}", value))
                nested = entry.get("hooks")
                if isinstance(nested, list):
                    for nested_idx, nested_entry in enumerate(nested):
                        if not isinstance(nested_entry, dict):
                            continue
                        for key in HOOK_COMMAND_KEYS:
                            value = nested_entry.get(key)
                            if isinstance(value, str):
                                commands.append(
                                    (f"{event_name}[{idx}].hooks[{nested_idx}].{key}", value)
                                )
    return commands


def find_windows_only_hook_commands(payload: dict[str, Any], source: str) -> list[str]:
    """Return violation messages for any hook commands using Windows-only shell tokens."""
    violations: list[str] = []
    for location, command in _iter_hook_commands(payload):
        lowered = command.lower()
        matched_tokens = [token for token in WINDOWS_ONLY_SHELL_TOKENS if token in lowered]
        if matched_tokens:
            tokens_str = ", ".join(matched_tokens)
            violations.append(
                f"{source}: {location} uses Windows-only shell token(s) ({tokens_str}): {command!r}"
            )
    return violations


def parse_ignore_patterns(text: str) -> list[str]:
    """Parse non-empty, non-comment patterns from a .ignore file."""
    patterns: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


def _match_single_pattern(rel_path: str, pattern: str) -> bool:
    normalized_path = rel_path.replace("\\", "/").lstrip("/")
    pat = pattern.strip().lstrip("/")
    if not pat:
        return False

    if pat.endswith("/**"):
        prefix = pat[:-3].rstrip("/")
        return normalized_path == prefix or normalized_path.startswith(prefix + "/")

    if pat.endswith("/"):
        prefix = pat.rstrip("/")
        return normalized_path == prefix or normalized_path.startswith(prefix + "/")

    if "/" not in pat:
        basename = normalized_path.rsplit("/", 1)[-1]
        return fnmatch.fnmatchcase(normalized_path, pat) or fnmatch.fnmatchcase(basename, pat)

    return fnmatch.fnmatchcase(normalized_path, pat)


def is_ignored_by_patterns(rel_path: str, patterns: Sequence[str]) -> bool:
    """Evaluate .ignore patterns in order (gitignore/ripgrep last-match-wins semantics)."""
    ignored = False
    for raw_pattern in patterns:
        negated = raw_pattern.startswith("!")
        pattern = raw_pattern[1:] if negated else raw_pattern
        if _match_single_pattern(rel_path, pattern):
            ignored = not negated
    return ignored


def _is_valid_bounded_timeout(value: Any, max_seconds: int) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and 0 < value <= max_seconds
    )


def find_claude_hook_hygiene_violations(payload: dict[str, Any], source: str) -> list[str]:
    """Validate .claude/settings.json edit hooks are async and every command hook is bounded."""
    violations: list[str] = []
    hooks_map = payload.get("hooks")
    if not isinstance(hooks_map, dict):
        return [f"{source}: top-level 'hooks' must be an object"]

    for event in REQUIRED_CLAUDE_LIFECYCLE_HOOKS:
        entries = hooks_map.get(event)
        if not isinstance(entries, list) or not entries:
            violations.append(f"{source}: missing required lifecycle hook event {event!r}")

    saw_edit_pretool_hook = False
    for event_name, entries in hooks_map.items():
        if not isinstance(event_name, str) or not isinstance(entries, list):
            continue
        for idx, entry in enumerate(entries):
            if not isinstance(entry, dict):
                continue
            matcher = entry.get("matcher")
            matcher_tokens = (
                {tok.strip() for tok in matcher.split("|") if tok.strip()}
                if isinstance(matcher, str)
                else set()
            )
            is_edit_pretool = event_name == "PreToolUse" and bool(
                matcher_tokens & CLAUDE_EDIT_MATCHER_TOKENS
            )
            nested = entry.get("hooks")
            hook_items: list[tuple[str, dict[str, Any]]] = []
            if isinstance(nested, list):
                for n_idx, nested_entry in enumerate(nested):
                    if isinstance(nested_entry, dict):
                        hook_items.append((f"{event_name}[{idx}].hooks[{n_idx}]", nested_entry))
            elif entry.get("type") == "command" or any(k in entry for k in HOOK_COMMAND_KEYS):
                hook_items.append((f"{event_name}[{idx}]", entry))

            for loc, hook in hook_items:
                is_command = hook.get("type") == "command" or any(
                    isinstance(hook.get(k), str) for k in HOOK_COMMAND_KEYS
                )
                if not is_command:
                    continue
                timeout = hook.get("timeout")
                if not _is_valid_bounded_timeout(timeout, MAX_CLAUDE_COMMAND_HOOK_TIMEOUT):
                    violations.append(
                        f"{source}: {loc} must set a bounded positive numeric 'timeout' "
                        f"<= {MAX_CLAUDE_COMMAND_HOOK_TIMEOUT}s (got {timeout!r})"
                    )
                if event_name == "SessionStart" and not _is_valid_bounded_timeout(
                    timeout, MAX_CLAUDE_SESSION_START_TIMEOUT
                ):
                    violations.append(
                        f"{source}: {loc} SessionStart timeout must be <= "
                        f"{MAX_CLAUDE_SESSION_START_TIMEOUT}s (got {timeout!r})"
                    )
                if is_edit_pretool:
                    saw_edit_pretool_hook = True
                    if hook.get("async") is not True:
                        violations.append(
                            f"{source}: {loc} edit PreToolUse hook must set 'async': true "
                            f"(got {hook.get('async')!r})"
                        )
                    if not _is_valid_bounded_timeout(timeout, MAX_CLAUDE_EDIT_HOOK_TIMEOUT):
                        violations.append(
                            f"{source}: {loc} edit PreToolUse timeout must be <= "
                            f"{MAX_CLAUDE_EDIT_HOOK_TIMEOUT}s (got {timeout!r})"
                        )

    if not saw_edit_pretool_hook:
        violations.append(
            f"{source}: expected a PreToolUse hook matching Edit|Write|MultiEdit|NotebookEdit"
        )
    return violations


def find_entire_guide_hygiene_violations(guide_texts: dict[str, str]) -> list[str]:
    """Validate Entire guides are capability-gated and allow session retirement on failure."""
    violations: list[str] = []
    for rel_path, text in guide_texts.items():
        normalized = " ".join(text.lower().split())
        if rel_path == ".entire/agent-guide.md":
            forbidden = FORBIDDEN_AGENT_GUIDE_PHRASES
        else:
            forbidden = FORBIDDEN_STREAM_GUIDE_PHRASES
        for phrase in forbidden:
            if phrase in normalized:
                violations.append(
                    f"{rel_path}: contains forbidden sandbox-blocking or no-retire phrase {phrase!r}"
                )
        if (
            rel_path == "CLAUDE.md"
            and "@agents.md" in normalized
            and "entire-stream" not in normalized
            and "entire stream" not in normalized
        ):
            continue
        if "path" not in normalized or "retire" not in normalized:
            violations.append(
                f"{rel_path}: must document PATH capability gating and session retirement on failure"
            )
    return violations


def find_large_unignored_docs(
    repo_root: Path,
    patterns: Sequence[str],
    max_bytes: int = MAX_UNIGNORED_DOCS_BYTES,
) -> list[tuple[str, int]]:
    """Return sorted (rel_path, size_bytes) pairs for docs/ files exceeding max_bytes."""
    docs_root = repo_root / "docs"
    if not docs_root.is_dir():
        return []

    offenders: list[tuple[str, int]] = []
    for path in sorted(docs_root.rglob("*")):
        if not path.is_file():
            continue
        rel_path = path.relative_to(repo_root).as_posix()
        size = path.stat().st_size
        if size > max_bytes and not is_ignored_by_patterns(rel_path, patterns):
            offenders.append((rel_path, size))
    return offenders


class AgentNavigationHygieneTest(unittest.TestCase):
    def test_tracked_hook_configs_have_no_unscoped_tool_hooks(self) -> None:
        for rel_path, full_path in TRACKED_HOOK_FILES:
            with self.subTest(hook_config=rel_path):
                payload = json.loads(full_path.read_text(encoding="utf-8"))
                violations = find_unscoped_tool_hooks(payload, rel_path)
                self.assertEqual(violations, [], "\n".join(violations))

    def test_tracked_hook_configs_have_no_windows_only_commands(self) -> None:
        for rel_path, full_path in TRACKED_HOOK_FILES:
            with self.subTest(hook_config=rel_path):
                payload = json.loads(full_path.read_text(encoding="utf-8"))
                violations = find_windows_only_hook_commands(payload, rel_path)
                self.assertEqual(violations, [], "\n".join(violations))

    def test_copilot_hooks_preserve_session_and_subagent_lifecycle_hooks(self) -> None:
        payload = json.loads(COPILOT_HOOKS_PATH.read_text(encoding="utf-8"))
        hooks = payload.get("hooks", {})
        self.assertIsInstance(hooks, dict)
        for event in REQUIRED_COPILOT_LIFECYCLE_HOOKS:
            with self.subTest(event=event):
                self.assertIn(event, hooks)
                self.assertIsInstance(hooks[event], list)
                self.assertGreater(len(hooks[event]), 0)

    def test_unscoped_tool_hook_detector_catches_regressions(self) -> None:
        unscoped_payloads = (
            {
                "hooks": {
                    "preToolUse": [
                        {"type": "command", "bash": "sh -c 'exit 0'"},
                    ]
                }
            },
            {
                "hooks": {
                    "postToolUse": [
                        {"matcher": "", "hooks": [{"type": "command", "command": "echo hi"}]},
                    ]
                }
            },
            {
                "entire": {
                    "PreToolUse": [
                        {"matcher": "*", "hooks": [{"type": "command", "command": "echo hi"}]},
                    ]
                }
            },
            {
                "hooks": {
                    "PostToolUse": [
                        {"matcher": ".*", "hooks": [{"type": "command", "command": "echo hi"}]},
                    ]
                }
            },
            {
                "entire": {
                    "PreInvocation": [
                        {"type": "command", "command": "sh -c 'exit 0'"},
                    ]
                }
            },
            {
                "entire": {
                    "PreInvocation": [
                        {"matcher": "", "hooks": [{"type": "command", "command": "sh -c 'exit 0'"}]},
                    ]
                }
            },
            {
                "hooks": {
                    "preInvocation": [
                        {"matcher": "*", "hooks": [{"type": "command", "command": "sh -c 'exit 0'"}]},
                    ]
                }
            },
        )
        for payload in unscoped_payloads:
            with self.subTest(payload=payload):
                violations = find_unscoped_tool_hooks(payload, "synthetic.json")
                self.assertTrue(violations, f"expected violation for {payload!r}")

        scoped_payload = {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Edit|Write|MultiEdit|NotebookEdit",
                        "hooks": [{"type": "command", "command": "echo ok"}],
                    }
                ],
                "PostToolUse": [
                    {
                        "matcher": "Agent",
                        "hooks": [{"type": "command", "command": "echo ok"}],
                    }
                ],
                "PreInvocation": [
                    {
                        "matcher": "Edit|Write",
                        "hooks": [{"type": "command", "command": "echo ok"}],
                    }
                ],
                "SessionStart": [
                    {
                        "matcher": "",
                        "hooks": [{"type": "command", "command": "echo ok"}],
                    }
                ],
            }
        }
        self.assertEqual(find_unscoped_tool_hooks(scoped_payload, "scoped.json"), [])

        windows_only_payloads = (
            {
                "entire": {
                    "SessionStart": [
                        {
                            "type": "command",
                            "command": "set NoDefaultCurrentDirectoryInExePath=1& pushd %SystemRoot%& where.exe entire >nul 2>nul",
                        }
                    ]
                }
            },
            {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Task",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "%SystemRoot%\\System32\\cmd.exe /d /s /c \"echo hi\"",
                                }
                            ],
                        }
                    ]
                }
            },
            {
                "hooks": {
                    "agentStop": [
                        {
                            "type": "command",
                            "bash": "where.exe entire",
                        }
                    ]
                }
            },
            {
                "hooks": {
                    "Stop": [
                        {
                            "matcher": "",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "cmd.exe /c exit 0",
                                }
                            ],
                        }
                    ]
                }
            },
        )
        for payload in windows_only_payloads:
            with self.subTest(windows_payload=payload):
                violations = find_windows_only_hook_commands(payload, "synthetic-windows.json")
                self.assertTrue(violations, f"expected Windows-only violation for {payload!r}")

        portable_payload = {
            "hooks": {
                "SessionStart": [
                    {
                        "matcher": "",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "sh -c 'if ! command -v entire >/dev/null 2>&1; then exit 0; fi; exec entire hooks factoryai-droid session-start'",
                            }
                        ],
                    }
                ],
                "agentStop": [
                    {
                        "type": "command",
                        "bash": "sh -c 'if ! command -v entire >/dev/null 2>&1; then exit 0; fi; exec entire hooks copilot-cli agent-stop'",
                    }
                ],
            }
        }
        self.assertEqual(find_windows_only_hook_commands(portable_payload, "portable.json"), [])

    def test_ignore_excludes_corpus_fixtures_vectors_and_lockfiles(self) -> None:
        patterns = parse_ignore_patterns(IGNORE_PATH.read_text(encoding="utf-8"))
        for entry in REQUIRED_IGNORE_ENTRIES:
            with self.subTest(required_pattern=entry):
                self.assertIn(
                    entry,
                    patterns,
                    f".ignore must include {entry!r}",
                )

        expected_ignored_paths = (
            "docs/m9/corpus/thin.bundle",
            "docs/m9/corpus/manifest.json",
            "docs/m4/approved-wire-table.json",
            "docs/m5/proof-fixtures/sample.json",
            "docs/m7/roster-transition-vectors/manifest.json",
            "docs/m7/roster-transition-vectors/vector-01.bin",
            "docs/m8/case-fragments/fragment.json",
            "crates/pqvcs-kernel/vectors/sample.bin",
            "Cargo.lock",
            "sidecars/sentry-telemetry/Cargo.lock",
            "infra/pulumi/package-lock.json",
            "infra/pulumi/policy/package-lock.json",
        )
        for rel_path in expected_ignored_paths:
            with self.subTest(ignored_path=rel_path):
                self.assertTrue(
                    is_ignored_by_patterns(rel_path, patterns),
                    f"expected {rel_path!r} to be excluded by .ignore",
                )

        expected_searchable_paths = (
            "docs/m9/corpus_tool.py",
            "docs/m4/approved-wire-table.md",
            "docs/m8/independent_reader.py",
            "scripts/automation/run_tests.py",
        )
        for rel_path in expected_searchable_paths:
            with self.subTest(searchable_path=rel_path):
                self.assertFalse(
                    is_ignored_by_patterns(rel_path, patterns),
                    f"expected {rel_path!r} to remain searchable by default",
                )

    def test_no_large_unignored_corpus_bundles_under_docs(self) -> None:
        self.assertTrue(DOCS_DIR.is_dir(), "expected docs/ directory to exist")
        patterns = parse_ignore_patterns(IGNORE_PATH.read_text(encoding="utf-8"))
        offenders = find_large_unignored_docs(ROOT, patterns)
        self.assertEqual(
            offenders,
            [],
            "found unignored files over 200 KiB under docs/:\n"
            + "\n".join(f"  {path} ({size} bytes)" for path, size in offenders),
        )

    def test_large_unignored_docs_check_flags_unignored_bundles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            bundle = tmp_root / "docs" / "m10" / "corpus" / "giant.bundle"
            bundle.parent.mkdir(parents=True)
            bundle.write_bytes(b"x" * (MAX_UNIGNORED_DOCS_BYTES + 1))

            offenders = find_large_unignored_docs(tmp_root, ["docs/m9/corpus/**"])
            self.assertEqual(
                offenders,
                [("docs/m10/corpus/giant.bundle", MAX_UNIGNORED_DOCS_BYTES + 1)],
            )

            self.assertEqual(
                find_large_unignored_docs(tmp_root, ["docs/m10/corpus/**"]),
                [],
            )

    def test_claude_settings_edit_hooks_are_async_and_all_hooks_have_bounded_timeouts(self) -> None:
        payload = json.loads(CLAUDE_SETTINGS_PATH.read_text(encoding="utf-8"))
        violations = find_claude_hook_hygiene_violations(payload, ".claude/settings.json")
        self.assertEqual(violations, [], "\n".join(violations))

    def test_claude_hook_hygiene_detector_catches_regressions(self) -> None:
        base_payload: dict[str, Any] = {
            "hooks": {
                "PostToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "sh -c 'exit 0'",
                                "async": True,
                                "timeout": 10,
                            }
                        ],
                    }
                ],
                "PreToolUse": [
                    {
                        "matcher": "Edit|Write|MultiEdit|NotebookEdit",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "sh -c 'exit 0'",
                                "async": True,
                                "timeout": 5,
                            }
                        ],
                    }
                ],
                "SessionStart": [
                    {
                        "matcher": "",
                        "hooks": [{"type": "command", "command": "sh -c 'exit 0'", "timeout": 5}],
                    }
                ],
                "SessionEnd": [
                    {
                        "matcher": "",
                        "hooks": [{"type": "command", "command": "sh -c 'exit 0'", "timeout": 10}],
                    }
                ],
                "Stop": [
                    {
                        "matcher": "",
                        "hooks": [{"type": "command", "command": "sh -c 'exit 0'", "timeout": 120}],
                    }
                ],
            }
        }
        self.assertEqual(find_claude_hook_hygiene_violations(base_payload, "clean.json"), [])

        regressions: list[tuple[str, dict[str, Any]]] = []

        sync_edit = json.loads(json.dumps(base_payload))
        del sync_edit["hooks"]["PreToolUse"][0]["hooks"][0]["async"]
        regressions.append(("synchronous edit hook", sync_edit))

        slow_edit = json.loads(json.dumps(base_payload))
        slow_edit["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = 30
        regressions.append(("excessive edit timeout", slow_edit))

        unbounded_session_end = json.loads(json.dumps(base_payload))
        del unbounded_session_end["hooks"]["SessionEnd"][0]["hooks"][0]["timeout"]
        regressions.append(("unbounded SessionEnd", unbounded_session_end))

        slow_session_start = json.loads(json.dumps(base_payload))
        slow_session_start["hooks"]["SessionStart"][0]["hooks"][0]["timeout"] = 30
        regressions.append(("slow SessionStart", slow_session_start))

        unbounded_bash = json.loads(json.dumps(base_payload))
        del unbounded_bash["hooks"]["PostToolUse"][0]["hooks"][0]["timeout"]
        regressions.append(("unbounded PostToolUse Bash", unbounded_bash))

        missing_stop = json.loads(json.dumps(base_payload))
        del missing_stop["hooks"]["Stop"]
        regressions.append(("missing Stop lifecycle hook", missing_stop))

        for label, payload in regressions:
            with self.subTest(regression=label):
                violations = find_claude_hook_hygiene_violations(payload, f"{label}.json")
                self.assertTrue(violations, f"expected violation for {label}")

    def test_entire_guides_are_capability_gated_and_allow_session_retirement(self) -> None:
        guide_texts = {
            rel_path: path.read_text(encoding="utf-8")
            for rel_path, path in ENTIRE_STREAM_GUIDE_FILES
        }
        guide_texts[".entire/agent-guide.md"] = ENTIRE_AGENT_GUIDE_PATH.read_text(encoding="utf-8")
        violations = find_entire_guide_hygiene_violations(guide_texts)
        self.assertEqual(violations, [], "\n".join(violations))

    def test_entire_guide_hygiene_detector_catches_regressions(self) -> None:
        synthetic_regressions = (
            (
                "AGENTS.md init-agents overwrite",
                {
                    "AGENTS.md": (
                        "At the start of a task, run `entire stream list --live --json`.\n"
                        "In a sandbox they fail: ask to run them\noutside it from the start, "
                        "proposing the prefix `entire stream list --live`."
                    )
                },
            ),
            (
                "CLAUDE.md init-agents overwrite",
                {
                    "CLAUDE.md": (
                        "Before editing files, run `entire stream list --live --touching`.\n"
                        "ask to run them outside it from the start."
                    )
                },
            ),
            (
                "stream-guide.md unsandboxed request",
                {
                    ".entire/stream-guide.md": (
                        "Don't try it there first: ask to run it\noutside the sandbox from the start."
                    )
                },
            ),
            (
                "agent-guide.md no-retire regression",
                {
                    ".entire/agent-guide.md": (
                        "Run it before deciding the task does not need it.\n"
                        "Fall back FOR THAT QUERY ONLY. One failure does not retire the tool."
                    )
                },
            ),
            (
                "missing PATH/retire guidance",
                {
                    "AGENTS.md": "Run entire stream list when helpful.",
                },
            ),
        )
        for label, guide_texts in synthetic_regressions:
            with self.subTest(regression=label):
                violations = find_entire_guide_hygiene_violations(guide_texts)
                self.assertTrue(violations, f"expected violation for {label}")

        self.assertEqual(
            find_entire_guide_hygiene_violations(
                {
                    "CLAUDE.md": (
                        "Follow [AGENTS.md](AGENTS.md) (@AGENTS.md) for all repository workflow rules."
                    )
                }
            ),
            [],
        )


if __name__ == "__main__":
    unittest.main()
