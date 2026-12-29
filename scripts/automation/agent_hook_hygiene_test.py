"""Cross-editor agent hook hygiene validators and test mixin.

Split out of ``test_agent_navigation_hygiene.py`` to stay below the 1000-line
test-file size ratchet while keeping all hook checks in one unittest suite.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
COPILOT_HOOKS_PATH = ROOT / ".github" / "hooks" / "entire.json"
AGENTS_HOOKS_PATH = ROOT / ".agents" / "hooks.json"
CLAUDE_SETTINGS_PATH = ROOT / ".claude" / "settings.json"
FACTORY_SETTINGS_PATH = ROOT / ".factory" / "settings.json"
CURSOR_HOOKS_PATH = ROOT / ".cursor" / "hooks.json"

TRACKED_HOOK_FILES: tuple[tuple[str, Path], ...] = (
    (".github/hooks/entire.json", COPILOT_HOOKS_PATH),
    (".agents/hooks.json", AGENTS_HOOKS_PATH),
    (".claude/settings.json", CLAUDE_SETTINGS_PATH),
    (".factory/settings.json", FACTORY_SETTINGS_PATH),
    (".cursor/hooks.json", CURSOR_HOOKS_PATH),
)

try:
    from scripts.automation.agent_navigation_hygiene_support import (
        ASYNC_TOOL_MATCHER_TOKENS,
        CLAUDE_EDIT_MATCHER_TOKENS,
        CLAUDE_POST_TOOL_EXTENDED_MATCHERS,
        CLAUDE_STOP_HOOK_EVENTS,
        HOOK_COMMAND_KEYS,
        MAX_CLAUDE_COMMAND_HOOK_TIMEOUT,
        MAX_CLAUDE_EDIT_HOOK_TIMEOUT,
        MAX_CLAUDE_SESSION_START_TIMEOUT,
        _is_valid_bounded_timeout,
        _iter_hook_maps,
        find_claude_hook_hygiene_violations,
    )
except ModuleNotFoundError:
    from agent_navigation_hygiene_support import (
        ASYNC_TOOL_MATCHER_TOKENS,
        CLAUDE_EDIT_MATCHER_TOKENS,
        CLAUDE_POST_TOOL_EXTENDED_MATCHERS,
        CLAUDE_STOP_HOOK_EVENTS,
        HOOK_COMMAND_KEYS,
        MAX_CLAUDE_COMMAND_HOOK_TIMEOUT,
        MAX_CLAUDE_EDIT_HOOK_TIMEOUT,
        MAX_CLAUDE_SESSION_START_TIMEOUT,
        _is_valid_bounded_timeout,
        _iter_hook_maps,
        find_claude_hook_hygiene_violations,
    )

CLAUDE_STOP_HOOK_EVENTS_LOWER = frozenset(event.lower() for event in CLAUDE_STOP_HOOK_EVENTS)
ENTIRE_TOKEN_RE = re.compile(r"\bentire\b")
ENTIRE_VERSION_PROBE_RE = re.compile(r"\bentire\s+--version\b")

MAX_TOOL_HOOK_TIMEOUT = 10
MAX_NON_CLAUDE_HOOK_TIMEOUT = 30
MISSING_CLI_WARNING_MARKERS: tuple[str, ...] = (
    "entire cli is enabled",
    "not installed or not on path",
    "docs.entire.io/cli/installation",
    "installation guide:",
    "systemmessage",
)


def find_hook_hygiene_violations(payload: dict[str, Any], source: str) -> list[str]:
    """Validate bounded timeouts, async tool/stop/prompt hooks, SessionStart hygiene, and silent fallback."""
    if not isinstance(payload, dict):
        return [f"{source}: top-level hook config must be an object"]

    violations: list[str] = []
    normalized_source = source.replace("\\", "/")
    is_claude = normalized_source.endswith(".claude/settings.json")
    is_copilot = normalized_source.endswith(".github/hooks/entire.json")
    is_cursor = normalized_source.endswith(".cursor/hooks.json")
    supports_async = not is_cursor and not is_copilot

    for hook_map in _iter_hook_maps(payload):
        for event_name, entries in hook_map.items():
            if not isinstance(event_name, str) or not isinstance(entries, list):
                continue
            event_lower = event_name.lower()
            is_session_start = event_lower == "sessionstart"
            is_stop_hook = event_lower in CLAUDE_STOP_HOOK_EVENTS_LOWER
            is_prompt_submit = event_lower == "userpromptsubmit"
            sync_session_start_count = 0

            for idx, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    continue
                matcher = entry.get("matcher")
                matcher_tokens = (
                    {tok.strip() for tok in matcher.split("|") if tok.strip()}
                    if isinstance(matcher, str)
                    else set()
                )
                is_async_tool_hook = event_lower in {"pretooluse", "posttooluse"} and bool(
                    matcher_tokens & ASYNC_TOOL_MATCHER_TOKENS
                )
                is_claude_short_tool = is_claude and is_async_tool_hook and (
                    event_lower == "pretooluse"
                    or not (matcher_tokens & CLAUDE_POST_TOOL_EXTENDED_MATCHERS)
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

                    if is_session_start and hook.get("async") is not True:
                        sync_session_start_count += 1

                    timeout_key = (
                        "timeoutSec"
                        if is_copilot or ("bash" in hook and "command" not in hook)
                        else "timeout"
                    )
                    timeout = hook.get(timeout_key)
                    if is_session_start:
                        max_timeout = MAX_CLAUDE_SESSION_START_TIMEOUT
                    elif is_claude:
                        if is_claude_short_tool:
                            max_timeout = MAX_CLAUDE_EDIT_HOOK_TIMEOUT
                        else:
                            max_timeout = MAX_CLAUDE_COMMAND_HOOK_TIMEOUT
                    elif event_lower in {"pretooluse", "posttooluse"}:
                        max_timeout = MAX_TOOL_HOOK_TIMEOUT
                    else:
                        max_timeout = MAX_NON_CLAUDE_HOOK_TIMEOUT

                    if not _is_valid_bounded_timeout(timeout, max_timeout):
                        violations.append(
                            f"{source}: {loc} must set a bounded positive numeric "
                            f"{timeout_key!r} <= {max_timeout}s (got {timeout!r})"
                        )

                    if supports_async and is_async_tool_hook and hook.get("async") is not True:
                        violations.append(
                            f"{source}: {loc} {event_name} tool hook must set 'async': true "
                            f"(got {hook.get('async')!r})"
                        )

                    if supports_async and is_stop_hook and hook.get("async") is not True:
                        violations.append(
                            f"{source}: {loc} {event_name} hook must set 'async': true "
                            f"(got {hook.get('async')!r})"
                        )

                    if supports_async and is_prompt_submit and hook.get("async") is not True:
                        violations.append(
                            f"{source}: {loc} {event_name} hook must set 'async': true "
                            f"(got {hook.get('async')!r})"
                        )

                    for cmd_key in HOOK_COMMAND_KEYS:
                        cmd_value = hook.get(cmd_key)
                        if not isinstance(cmd_value, str):
                            continue
                        lowered = cmd_value.lower()
                        if is_session_start and "user-prompt-submit" in lowered:
                            violations.append(
                                f"{source}: {loc}.{cmd_key} invokes duplicate 'user-prompt-submit' "
                                f"under {event_name}; run it only in UserPromptSubmit"
                            )
                        if (
                            is_session_start
                            and ENTIRE_TOKEN_RE.search(lowered)
                            and not ENTIRE_VERSION_PROBE_RE.search(lowered)
                        ):
                            violations.append(
                                f"{source}: {loc}.{cmd_key} invokes 'entire' under {event_name} "
                                f"without an 'entire --version' liveness probe"
                            )
                        matched_markers = [
                            marker for marker in MISSING_CLI_WARNING_MARKERS if marker in lowered
                        ]
                        if matched_markers:
                            markers_str = ", ".join(matched_markers)
                            violations.append(
                                f"{source}: {loc}.{cmd_key} emits missing-CLI warning "
                                f"({markers_str}); missing 'entire' must exit silently"
                            )

            if is_session_start and sync_session_start_count > 1:
                violations.append(
                    f"{source}: {event_name} chains {sync_session_start_count} synchronous "
                    f"command hooks; expected at most 1"
                )
    return violations


class AgentHookHygieneMixin:
    def test_all_tracked_hook_configs_enforce_timeouts_async_edits_and_silent_fallback(
        self,
    ) -> None:
        for rel_path, full_path in TRACKED_HOOK_FILES:
            with self.subTest(hook_config=rel_path):
                payload = json.loads(full_path.read_text(encoding="utf-8"))
                violations = find_hook_hygiene_violations(payload, rel_path)
                self.assertEqual(violations, [], "\n".join(violations))

    def test_cross_editor_hook_hygiene_detector_catches_regressions(self) -> None:
        clean_cases: tuple[tuple[str, dict[str, Any]], ...] = (
            (
                ".agents/hooks.json",
                {
                    "entire": {
                        "SessionStart": [
                            {"type": "command", "command": "sh -c 'exit 0'", "timeout": 5}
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
                            },
                            {
                                "matcher": "Agent",
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": "sh -c 'exit 0'",
                                        "async": True,
                                        "timeout": 10,
                                    }
                                ],
                            },
                        ],
                        "Stop": [
                            {
                                "type": "command",
                                "command": "sh -c 'exit 0'",
                                "async": True,
                                "timeout": 30,
                            }
                        ],
                    }
                },
            ),
            (
                ".factory/settings.json",
                {
                    "hooks": {
                        "SessionStart": [
                            {
                                "matcher": "",
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": "sh -c 'if ! command -v entire >/dev/null 2>&1; then exit 0; fi; if ! entire --version </dev/null >/dev/null 2>&1; then exit 0; fi; exec entire hooks factoryai-droid session-start'",
                                        "timeout": 5,
                                    }
                                ],
                            }
                        ],
                        "Stop": [
                            {
                                "matcher": "",
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": "sh -c 'exit 0'",
                                        "async": True,
                                        "timeout": 30,
                                    }
                                ],
                            }
                        ],
                        "UserPromptSubmit": [
                            {
                                "matcher": "",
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
                    }
                },
            ),
            (
                ".cursor/hooks.json",
                {
                    "hooks": {
                        "sessionStart": [{"command": "sh -c 'exit 0'", "timeout": 5}],
                        "stop": [{"command": "sh -c 'exit 0'", "timeout": 30}],
                    },
                    "version": 1,
                },
            ),
            (
                ".github/hooks/entire.json",
                {
                    "hooks": {
                        "agentStop": [
                            {"type": "command", "bash": "sh -c 'exit 0'", "timeoutSec": 30}
                        ],
                        "sessionStart": [
                            {"type": "command", "bash": "sh -c 'exit 0'", "timeoutSec": 5}
                        ],
                    },
                    "version": 1,
                },
            ),
        )
        for source, payload in clean_cases:
            with self.subTest(clean=source):
                self.assertEqual(find_hook_hygiene_violations(payload, source), [])

        regressions: tuple[tuple[str, str, dict[str, Any]], ...] = (
            (
                "missing timeout in cursor hook",
                ".cursor/hooks.json",
                {"hooks": {"sessionStart": [{"command": "sh -c 'exit 0'"}]}},
            ),
            (
                "oversized Stop timeout in agents hook",
                ".agents/hooks.json",
                {
                    "entire": {
                        "Stop": [{"type": "command", "command": "sh -c 'exit 0'", "timeout": 300}]
                    }
                },
            ),
            (
                "oversized SessionStart timeout in factory hook",
                ".factory/settings.json",
                {
                    "hooks": {
                        "SessionStart": [
                            {
                                "matcher": "",
                                "hooks": [
                                    {"type": "command", "command": "sh -c 'exit 0'", "timeout": 60}
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "oversized PreToolUse timeout in factory hook",
                ".factory/settings.json",
                {
                    "hooks": {
                        "PreToolUse": [
                            {
                                "matcher": "Task",
                                "hooks": [
                                    {"type": "command", "command": "sh -c 'exit 0'", "timeout": 30}
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "synchronous edit PreToolUse hook in agents config",
                ".agents/hooks.json",
                {
                    "entire": {
                        "PreToolUse": [
                            {
                                "matcher": "Edit|Write|MultiEdit|NotebookEdit",
                                "hooks": [
                                    {"type": "command", "command": "sh -c 'exit 0'", "timeout": 5}
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "missing timeoutSec in copilot hook",
                ".github/hooks/entire.json",
                {
                    "hooks": {
                        "agentStop": [{"type": "command", "bash": "sh -c 'exit 0'"}]
                    }
                },
            ),
            (
                "wrong timeout key instead of timeoutSec in copilot hook",
                ".github/hooks/entire.json",
                {
                    "hooks": {
                        "agentStop": [{"type": "command", "bash": "sh -c 'exit 0'", "timeout": 30}]
                    }
                },
            ),
            (
                "oversized timeoutSec in copilot hook",
                ".github/hooks/entire.json",
                {
                    "hooks": {
                        "agentStop": [
                            {"type": "command", "bash": "sh -c 'exit 0'", "timeoutSec": 60}
                        ]
                    }
                },
            ),
            (
                "noisy missing-CLI warning in factory Stop hook",
                ".factory/settings.json",
                {
                    "hooks": {
                        "Stop": [
                            {
                                "matcher": "",
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": "sh -c 'printf \"%s\\n\" \"Entire CLI is enabled but not installed or not on PATH.\"; exit 0'",
                                        "timeout": 30,
                                    }
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "noisy systemMessage warning in claude SessionStart hook",
                ".claude/settings.json",
                {
                    "hooks": {
                        "SessionStart": [
                            {
                                "matcher": "",
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": "sh -c 'printf \"%s\\n\" \"{\\\"systemMessage\\\":\\\"Entire CLI is enabled\\\"}\"; exit 0'",
                                        "timeout": 5,
                                    }
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "synchronous Agent PreToolUse hook in agents config",
                ".agents/hooks.json",
                {
                    "entire": {
                        "PreToolUse": [
                            {
                                "matcher": "Agent",
                                "hooks": [
                                    {"type": "command", "command": "sh -c 'exit 0'", "timeout": 10}
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "synchronous Task PostToolUse hook in factory config",
                ".factory/settings.json",
                {
                    "hooks": {
                        "PostToolUse": [
                            {
                                "matcher": "Task",
                                "hooks": [
                                    {"type": "command", "command": "sh -c 'exit 0'", "timeout": 10}
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "synchronous Skill PostToolUse hook in claude config",
                ".claude/settings.json",
                {
                    "hooks": {
                        "PostToolUse": [
                            {
                                "matcher": "Skill",
                                "hooks": [
                                    {"type": "command", "command": "sh -c 'exit 0'", "timeout": 30}
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "synchronous Stop hook in claude config",
                ".claude/settings.json",
                {
                    "hooks": {
                        "Stop": [
                            {
                                "matcher": "",
                                "hooks": [
                                    {"type": "command", "command": "sh -c 'exit 0'", "timeout": 30}
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "120s timeout in claude Stop hook",
                ".claude/settings.json",
                {
                    "hooks": {
                        "Stop": [
                            {
                                "matcher": "",
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": "sh -c 'exit 0'",
                                        "async": True,
                                        "timeout": 120,
                                    }
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "chained synchronous SessionStart hooks in factory config",
                ".factory/settings.json",
                {
                    "hooks": {
                        "SessionStart": [
                            {
                                "matcher": "",
                                "hooks": [
                                    {"type": "command", "command": "sh -c 'exit 0'", "timeout": 10},
                                    {"type": "command", "command": "sh -c 'exit 0'", "timeout": 10},
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "duplicate user-prompt-submit under SessionStart in factory config",
                ".factory/settings.json",
                {
                    "hooks": {
                        "SessionStart": [
                            {
                                "matcher": "",
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": "sh -c 'exec entire hooks factoryai-droid user-prompt-submit'",
                                        "timeout": 10,
                                    }
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "synchronous Stop hook in factory config",
                ".factory/settings.json",
                {
                    "hooks": {
                        "Stop": [
                            {
                                "matcher": "",
                                "hooks": [
                                    {"type": "command", "command": "sh -c 'exit 0'", "timeout": 30}
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "synchronous Stop hook in agents config",
                ".agents/hooks.json",
                {
                    "entire": {
                        "Stop": [{"type": "command", "command": "sh -c 'exit 0'", "timeout": 30}]
                    }
                },
            ),
            (
                "SessionStart timeout above 5s in agents config",
                ".agents/hooks.json",
                {
                    "entire": {
                        "SessionStart": [
                            {"type": "command", "command": "sh -c 'exit 0'", "timeout": 10}
                        ]
                    }
                },
            ),
            (
                "SessionStart timeout above 5s in cursor config",
                ".cursor/hooks.json",
                {"hooks": {"sessionStart": [{"command": "sh -c 'exit 0'", "timeout": 10}]}},
            ),
            (
                "SessionStart timeoutSec above 5s in copilot config",
                ".github/hooks/entire.json",
                {
                    "hooks": {
                        "sessionStart": [
                            {"type": "command", "bash": "sh -c 'exit 0'", "timeoutSec": 10}
                        ]
                    }
                },
            ),
            (
                "missing entire --version probe in factory SessionStart hook",
                ".factory/settings.json",
                {
                    "hooks": {
                        "SessionStart": [
                            {
                                "matcher": "",
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": "sh -c 'if ! command -v entire >/dev/null 2>&1; then exit 0; fi; exec entire hooks factoryai-droid session-start'",
                                        "timeout": 5,
                                    }
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "missing entire --version probe in copilot sessionStart hook",
                ".github/hooks/entire.json",
                {
                    "hooks": {
                        "sessionStart": [
                            {
                                "type": "command",
                                "bash": "sh -c 'if ! command -v entire >/dev/null 2>&1; then exit 0; fi; exec entire hooks copilot-cli session-start'",
                                "timeoutSec": 5,
                            }
                        ]
                    }
                },
            ),
            (
                "synchronous UserPromptSubmit hook in claude config",
                ".claude/settings.json",
                {
                    "hooks": {
                        "UserPromptSubmit": [
                            {
                                "matcher": "",
                                "hooks": [
                                    {"type": "command", "command": "sh -c 'exit 0'", "timeout": 10}
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "synchronous UserPromptSubmit hook in factory config",
                ".factory/settings.json",
                {
                    "hooks": {
                        "UserPromptSubmit": [
                            {
                                "matcher": "",
                                "hooks": [
                                    {"type": "command", "command": "sh -c 'exit 0'", "timeout": 10}
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "synchronous UserPromptSubmit hook in agents config",
                ".agents/hooks.json",
                {
                    "entire": {
                        "UserPromptSubmit": [
                            {"type": "command", "command": "sh -c 'exit 0'", "timeout": 10}
                        ]
                    }
                },
            ),
        )
        for label, source, payload in regressions:
            with self.subTest(regression=label):
                violations = find_hook_hygiene_violations(payload, source)
                self.assertTrue(violations, f"expected violation for {label}")

    def test_claude_settings_edit_hooks_are_async_and_all_hooks_have_bounded_timeouts(self) -> None:
        payload = json.loads(CLAUDE_SETTINGS_PATH.read_text(encoding="utf-8"))
        violations = find_claude_hook_hygiene_violations(payload, ".claude/settings.json")
        self.assertEqual(violations, [], "\n".join(violations))

    def test_claude_hook_hygiene_detector_catches_regressions(self) -> None:
        self.assertEqual(MAX_CLAUDE_SESSION_START_TIMEOUT, 5)
        self.assertEqual(MAX_CLAUDE_COMMAND_HOOK_TIMEOUT, 30)
        base_payload: dict[str, Any] = {
            "hooks": {
                "PostToolUse": [
                    {
                        "matcher": "Agent",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "sh -c 'exit 0'",
                                "async": True,
                                "timeout": 30,
                            }
                        ],
                    },
                    {
                        "matcher": "Skill",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "sh -c 'exit 0'",
                                "async": True,
                                "timeout": 30,
                            }
                        ],
                    },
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
                    },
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
                    },
                    {
                        "matcher": "Agent",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "sh -c 'exit 0'",
                                "async": True,
                                "timeout": 10,
                            }
                        ],
                    },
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
                        "hooks": [
                            {
                                "type": "command",
                                "command": "sh -c 'exit 0'",
                                "async": True,
                                "timeout": 30,
                            }
                        ],
                    }
                ],
                "StopFailure": [
                    {
                        "matcher": "",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "sh -c 'exit 0'",
                                "async": True,
                                "timeout": 30,
                            }
                        ],
                    }
                ],
                "SubagentStop": [
                    {
                        "matcher": "",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "sh -c 'exit 0'",
                                "async": True,
                                "timeout": 30,
                            }
                        ],
                    }
                ],
                "UserPromptSubmit": [
                    {
                        "matcher": "",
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

        sync_pre_agent = json.loads(json.dumps(base_payload))
        del sync_pre_agent["hooks"]["PreToolUse"][1]["hooks"][0]["async"]
        regressions.append(("synchronous PreToolUse Agent hook", sync_pre_agent))

        slow_pre_agent = json.loads(json.dumps(base_payload))
        slow_pre_agent["hooks"]["PreToolUse"][1]["hooks"][0]["timeout"] = 30
        regressions.append(("excessive PreToolUse Agent timeout", slow_pre_agent))

        sync_post_agent = json.loads(json.dumps(base_payload))
        del sync_post_agent["hooks"]["PostToolUse"][0]["hooks"][0]["async"]
        regressions.append(("synchronous PostToolUse Agent hook", sync_post_agent))

        sync_post_skill = json.loads(json.dumps(base_payload))
        del sync_post_skill["hooks"]["PostToolUse"][1]["hooks"][0]["async"]
        regressions.append(("synchronous PostToolUse Skill hook", sync_post_skill))

        sync_post_bash = json.loads(json.dumps(base_payload))
        del sync_post_bash["hooks"]["PostToolUse"][2]["hooks"][0]["async"]
        regressions.append(("synchronous PostToolUse Bash hook", sync_post_bash))

        sync_stop = json.loads(json.dumps(base_payload))
        del sync_stop["hooks"]["Stop"][0]["hooks"][0]["async"]
        regressions.append(("synchronous Stop hook", sync_stop))

        sync_stop_failure = json.loads(json.dumps(base_payload))
        del sync_stop_failure["hooks"]["StopFailure"][0]["hooks"][0]["async"]
        regressions.append(("synchronous StopFailure hook", sync_stop_failure))

        sync_subagent_stop = json.loads(json.dumps(base_payload))
        del sync_subagent_stop["hooks"]["SubagentStop"][0]["hooks"][0]["async"]
        regressions.append(("synchronous SubagentStop hook", sync_subagent_stop))

        sync_prompt_submit = json.loads(json.dumps(base_payload))
        del sync_prompt_submit["hooks"]["UserPromptSubmit"][0]["hooks"][0]["async"]
        regressions.append(("synchronous UserPromptSubmit hook", sync_prompt_submit))

        slow_stop = json.loads(json.dumps(base_payload))
        slow_stop["hooks"]["Stop"][0]["hooks"][0]["timeout"] = 120
        regressions.append(("120s Claude Stop timeout", slow_stop))

        unbounded_session_end = json.loads(json.dumps(base_payload))
        del unbounded_session_end["hooks"]["SessionEnd"][0]["hooks"][0]["timeout"]
        regressions.append(("unbounded SessionEnd", unbounded_session_end))

        slow_session_start = json.loads(json.dumps(base_payload))
        slow_session_start["hooks"]["SessionStart"][0]["hooks"][0]["timeout"] = 30
        regressions.append(("slow SessionStart", slow_session_start))

        unbounded_bash = json.loads(json.dumps(base_payload))
        del unbounded_bash["hooks"]["PostToolUse"][2]["hooks"][0]["timeout"]
        regressions.append(("unbounded PostToolUse Bash", unbounded_bash))

        missing_stop = json.loads(json.dumps(base_payload))
        del missing_stop["hooks"]["Stop"]
        regressions.append(("missing Stop lifecycle hook", missing_stop))

        for label, payload in regressions:
            with self.subTest(regression=label):
                violations = find_claude_hook_hygiene_violations(payload, f"{label}.json")
                self.assertTrue(violations, f"expected violation for {label}")
