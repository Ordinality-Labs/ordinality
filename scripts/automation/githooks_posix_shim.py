"""POSIX sh fast-path shim and marker-backed test stubs for githooks tests."""

from __future__ import annotations

import sys
from pathlib import Path

NOOP_STUB_MARKER = "# no-op test stub"
POSIX_STUB_MARKER = "# posix-test-stub"
POSIX_STUB_END_MARKER = "# @end-posix-stub"

NOOP_UNITTEST_STUB = (
    f"{NOOP_STUB_MARKER}\n"
    "import unittest\n"
    "class NoopStubTest(unittest.TestCase):\n"
    "    def test_ok(self):\n"
    "        self.assertTrue(True)\n"
)


def _shell_path(path: Path | str) -> str:
    return str(path).replace("\\", "/")


def _header_lines(directives: list[tuple[str, str]]) -> list[str]:
    lines = [POSIX_STUB_MARKER]
    for key, value in directives:
        if "\n" in value or "\r" in value:
            raise ValueError(f"POSIX stub directive {key!r} cannot contain newlines")
        lines.append(f"# @{key}={value}")
    lines.append(POSIX_STUB_END_MARKER)
    return lines


def posix_arg_log_stub(log_env: str) -> str:
    """Return a marker-backed arg-logging stub that runs in POSIX sh or CPython."""
    lines = _header_lines([("log_args_env", log_env)])
    lines.extend(
        [
            "import json, os, sys",
            f"with open(os.environ[{log_env!r}], 'a', encoding='utf-8') as f:",
            "    f.write(json.dumps(sys.argv[1:]) + '\\n')",
        ]
    )
    return "\n".join(lines) + "\n"


def posix_guard_stub(
    *,
    rc: int = 0,
    rc_env: str = "",
    stdout: str = "",
    stderr_on_fail: str = "",
    sleep_s: str = "",
    log_index_env: str = "",
    log_index_prefix: str = "",
    log_env: str = "",
    log_line: str = "",
    log_json_line: str = "",
    json_stdout: str = "",
    fail_env: str = "",
    fail_value: str = "",
    fail_json_value: str = "",
    fail_rc: int = 1,
) -> str:
    """Return a marker-backed guard/runner stub that runs in POSIX sh or CPython."""
    directives: list[tuple[str, str]] = []
    if sleep_s:
        directives.append(("sleep", sleep_s))
    if log_index_env:
        directives.append(("log_index_env", log_index_env))
        directives.append(("log_index_prefix", log_index_prefix))
    if log_env:
        directives.append(("log_env", log_env))
    if log_line:
        directives.append(("log_line", log_line))
    if log_json_line:
        directives.append(("log_json_line", log_json_line))
    if stdout:
        directives.append(("stdout", stdout))
    if json_stdout:
        directives.append(("json_stdout", json_stdout))
    if rc != 0:
        directives.append(("rc", str(rc)))
    if rc_env:
        directives.append(("rc_env", rc_env))
    if fail_env:
        directives.append(("fail_env", fail_env))
        if fail_value:
            directives.append(("fail_value", fail_value))
        if fail_json_value:
            directives.append(("fail_json_value", fail_json_value))
        if fail_rc != 1:
            directives.append(("fail_rc", str(fail_rc)))
    if stderr_on_fail:
        directives.append(("stderr_on_fail", stderr_on_fail))

    lines = _header_lines(directives)
    lines.append("import os, sys, time")
    if sleep_s:
        lines.append(f"time.sleep({float(sleep_s)!r})")
    if log_index_env:
        lines.extend(
            [
                f"if os.environ.get({log_index_env!r}):",
                f"    with open(os.environ[{log_index_env!r}], 'a', encoding='utf-8') as h:",
                f"        h.write({log_index_prefix!r} + os.environ.get('GIT_INDEX_FILE', '') + '\\n')",
            ]
        )
    if log_env or fail_json_value or json_stdout:
        lines.append("has_json = '--json' in sys.argv[1:]")
    if log_env:
        lines.extend(
            [
                f"log_text = {log_json_line!r} if (has_json and {log_json_line!r}) else {log_line!r}",
                f"with open(os.environ[{log_env!r}], 'a', encoding='utf-8') as h:",
                "    h.write(log_text + '\\n')",
            ]
        )
    if stdout:
        lines.append(f"print({stdout!r})")
    lines.append(f"rc = {int(rc)}")
    if rc_env:
        lines.append(f"rc = int(os.environ.get({rc_env!r}, str(rc)) or str(rc))")
    if fail_env:
        lines.extend(
            [
                f"fail_key = {fail_json_value!r} if (has_json and {fail_json_value!r}) else {fail_value!r}",
                f"if fail_key and os.environ.get({fail_env!r}) == fail_key:",
                f"    rc = {int(fail_rc)}",
            ]
        )
    if stderr_on_fail:
        lines.extend(
            [
                "if rc != 0:",
                f"    print({stderr_on_fail!r}, file=sys.stderr)",
            ]
        )
    if json_stdout:
        lines.extend(
            [
                "if rc == 0 and has_json:",
                f"    print({json_stdout!r})",
            ]
        )
    lines.append("sys.exit(rc)")
    return "\n".join(lines) + "\n"


def posix_unittest_stub(
    *,
    rc: int = 0,
    rc_env: str = "",
    sleep_s: str = "",
    log_env: str = "",
    log_line: str = "",
    fail_env: str = "",
    fail_value: str = "",
    fail_message: str = "simulated unittest failure",
) -> str:
    """Return a marker-backed unittest stub that runs in POSIX sh or CPython unittest."""
    directives: list[tuple[str, str]] = []
    if sleep_s:
        directives.append(("sleep", sleep_s))
    if log_env:
        directives.append(("log_env", log_env))
    if log_line:
        directives.append(("log_line", log_line))
    if rc != 0:
        directives.append(("rc", str(rc)))
    if rc_env:
        directives.append(("rc_env", rc_env))
    if fail_env:
        directives.append(("fail_env", fail_env))
        if fail_value:
            directives.append(("fail_value", fail_value))
    if fail_message:
        directives.append(("stderr_on_fail", fail_message))

    lines = _header_lines(directives)
    lines.extend(
        [
            "import os, time, unittest",
            "",
            "class PosixStubTest(unittest.TestCase):",
            "    def test_ok(self):",
        ]
    )
    if sleep_s:
        lines.append(f"        time.sleep({float(sleep_s)!r})")
    if log_env:
        lines.extend(
            [
                f"        with open(os.environ[{log_env!r}], 'a', encoding='utf-8') as h:",
                f"            h.write({log_line!r} + '\\n')",
            ]
        )
    lines.append(f"        rc = {int(rc)}")
    if rc_env:
        lines.append(f"        rc = int(os.environ.get({rc_env!r}, str(rc)) or str(rc))")
    if fail_env:
        lines.extend(
            [
                f"        if os.environ.get({fail_env!r}) == {fail_value!r}:",
                "            rc = 1",
            ]
        )
    lines.extend(
        [
            "        if rc != 0:",
            f"            self.fail({fail_message!r})",
            "        self.assertTrue(True)",
        ]
    )
    return "\n".join(lines) + "\n"


def python3_noop_shim_script() -> str:
    """Return a POSIX sh wrapper that short-circuits marked test stubs and discovery."""
    return (
        "#!/bin/sh\n"
        "_is_valid_ident() {\n"
        '  case "$1" in\n'
        '    ""|[0-9]*|*[!A-Za-z0-9_]*) return 1 ;;\n'
        "  esac\n"
        "  return 0\n"
        "}\n"
        "_is_uint() {\n"
        '  case "$1" in\n'
        '    ""|*[!0-9]*) return 1 ;;\n'
        "  esac\n"
        "  return 0\n"
        "}\n"
        "_is_sleep_val() {\n"
        '  case "$1" in\n'
        '    ""|.|*[!0-9.]*|*.*.*) return 1 ;;\n'
        "  esac\n"
        "  return 0\n"
        "}\n"
        "_get_env() {\n"
        '  _is_valid_ident "$1" || return 1\n'
        '  eval "_env_val=\\${$1-}"\n'
        "  return 0\n"
        "}\n"
        "_is_noop_stub_file() {\n"
        '  [ -f "$1" ] || return 1\n'
        '  _line=""\n'
        "  {\n"
        "    IFS= read -r _line || return 1\n"
        f'    [ "$_line" = "{NOOP_STUB_MARKER}" ] || return 1\n'
        '    while IFS= read -r _line || [ -n "$_line" ]; do\n'
        '      [ -z "$_line" ] || return 1\n'
        "    done\n"
        '  } < "$1" 2>/dev/null || return 1\n'
        "  return 0\n"
        "}\n"
        "_is_noop_unittest_stub_file() {\n"
        '  _is_noop_stub_file "$1" && return 0\n'
        '  [ -f "$1" ] || return 1\n'
        '  _l1="" _l2="" _l3="" _l4="" _l5="" _extra=""\n'
        "  {\n"
        "    IFS= read -r _l1 || return 1\n"
        f'    [ "$_l1" = "{NOOP_STUB_MARKER}" ] || return 1\n'
        "    IFS= read -r _l2 || return 1\n"
        '    [ "$_l2" = "import unittest" ] || return 1\n'
        "    IFS= read -r _l3 || return 1\n"
        '    [ "$_l3" = "class NoopStubTest(unittest.TestCase):" ] || return 1\n'
        "    IFS= read -r _l4 || return 1\n"
        '    [ "$_l4" = "    def test_ok(self):" ] || return 1\n'
        "    IFS= read -r _l5 || return 1\n"
        '    [ "$_l5" = "        self.assertTrue(True)" ] || return 1\n'
        '    while IFS= read -r _extra || [ -n "$_extra" ]; do\n'
        '      [ -z "$_extra" ] || return 1\n'
        "    done\n"
        '  } < "$1" 2>/dev/null || return 1\n'
        "  return 0\n"
        "}\n"
        "_parse_posix_stub_file() {\n"
        '  [ -f "$1" ] && [ -r "$1" ] || return 1\n'
        '  _p_log_args_env="" _p_log_index_env="" _p_log_index_prefix=""\n'
        '  _p_log_env="" _p_log_line="" _p_log_json_line=""\n'
        '  _p_stdout="" _p_json_stdout="" _p_stderr_on_fail=""\n'
        '  _p_sleep="" _p_rc="0" _p_rc_env=""\n'
        '  _p_fail_env="" _p_fail_value="" _p_fail_json_value="" _p_fail_rc="1"\n'
        '  _found_end=0\n'
        '  _line=""\n'
        '  exec 3< "$1" || return 1\n'
        "  if ! IFS= read -r _line <&3; then\n"
        "    exec 3<&-\n"
        "    return 1\n"
        "  fi\n"
        f'  if [ "$_line" != "{POSIX_STUB_MARKER}" ]; then\n'
        "    exec 3<&-\n"
        "    return 1\n"
        "  fi\n"
        "  while IFS= read -r _line <&3; do\n"
        f'    if [ "$_line" = "{POSIX_STUB_END_MARKER}" ]; then\n'
        "      _found_end=1\n"
        "      break\n"
        "    fi\n"
        '    case "$_line" in\n'
        '      "# @log_args_env="*) _p_log_args_env=${_line#"# @log_args_env="}; _is_valid_ident "$_p_log_args_env" || { exec 3<&-; return 1; } ;;\n'
        '      "# @log_index_env="*) _p_log_index_env=${_line#"# @log_index_env="}; _is_valid_ident "$_p_log_index_env" || { exec 3<&-; return 1; } ;;\n'
        '      "# @log_index_prefix="*) _p_log_index_prefix=${_line#"# @log_index_prefix="} ;;\n'
        '      "# @log_env="*) _p_log_env=${_line#"# @log_env="}; _is_valid_ident "$_p_log_env" || { exec 3<&-; return 1; } ;;\n'
        '      "# @log_line="*) _p_log_line=${_line#"# @log_line="} ;;\n'
        '      "# @log_json_line="*) _p_log_json_line=${_line#"# @log_json_line="} ;;\n'
        '      "# @stdout="*) _p_stdout=${_line#"# @stdout="} ;;\n'
        '      "# @json_stdout="*) _p_json_stdout=${_line#"# @json_stdout="} ;;\n'
        '      "# @stderr_on_fail="*) _p_stderr_on_fail=${_line#"# @stderr_on_fail="} ;;\n'
        '      "# @sleep="*) _p_sleep=${_line#"# @sleep="}; _is_sleep_val "$_p_sleep" || { exec 3<&-; return 1; } ;;\n'
        '      "# @rc="*) _p_rc=${_line#"# @rc="}; _is_uint "$_p_rc" || { exec 3<&-; return 1; } ;;\n'
        '      "# @rc_env="*) _p_rc_env=${_line#"# @rc_env="}; _is_valid_ident "$_p_rc_env" || { exec 3<&-; return 1; } ;;\n'
        '      "# @fail_env="*) _p_fail_env=${_line#"# @fail_env="}; _is_valid_ident "$_p_fail_env" || { exec 3<&-; return 1; } ;;\n'
        '      "# @fail_value="*) _p_fail_value=${_line#"# @fail_value="} ;;\n'
        '      "# @fail_json_value="*) _p_fail_json_value=${_line#"# @fail_json_value="} ;;\n'
        '      "# @fail_rc="*) _p_fail_rc=${_line#"# @fail_rc="}; _is_uint "$_p_fail_rc" || { exec 3<&-; return 1; } ;;\n'
        "      *) exec 3<&-; return 1 ;;\n"
        "    esac\n"
        "  done\n"
        "  exec 3<&-\n"
        '  [ "$_found_end" -eq 1 ] || return 1\n'
        "  return 0\n"
        "}\n"
        "_run_posix_stub_file() {\n"
        '  _stub_file="$1"\n'
        "  shift\n"
        '  _parse_posix_stub_file "$_stub_file" || return 1\n'
        "  _has_json=0\n"
        '  for _arg in "$@"; do\n'
        '    [ "$_arg" = "--json" ] && _has_json=1\n'
        "  done\n"
        '  if [ -n "$_p_log_args_env" ]; then\n'
        '    _get_env "$_p_log_args_env" || return 1\n'
        '    [ -n "$_env_val" ] || return 1\n'
        '    _args_log_path="$_env_val"\n'
        '    _json_out="["\n'
        "    _first=1\n"
        '    for _arg in "$@"; do\n'
        '      case "$_arg" in\n'
        '        *\\"*|*\\\\*|*"\n"*) return 1 ;;\n'
        "      esac\n"
        '      if [ "$_first" -eq 1 ]; then\n'
        '        _json_out="${_json_out}\\"${_arg}\\""\n'
        "        _first=0\n"
        "      else\n"
        '        _json_out="${_json_out}, \\"${_arg}\\""\n'
        "      fi\n"
        "    done\n"
        '    _json_out="${_json_out}]"\n'
        '    printf \'%s\\n\' "$_json_out" >> "$_args_log_path"\n'
        "  fi\n"
        '  if [ -n "$_p_sleep" ]; then\n'
        '    sleep "$_p_sleep"\n'
        "  fi\n"
        '  if [ -n "$_p_log_index_env" ]; then\n'
        '    _get_env "$_p_log_index_env" || return 1\n'
        '    if [ -n "$_env_val" ]; then\n'
        '      printf \'%s%s\\n\' "$_p_log_index_prefix" "${GIT_INDEX_FILE:-}" >> "$_env_val"\n'
        "    fi\n"
        "  fi\n"
        '  if [ -n "$_p_log_env" ]; then\n'
        '    _get_env "$_p_log_env" || return 1\n'
        '    [ -n "$_env_val" ] || return 1\n'
        '    _log_text="$_p_log_line"\n'
        '    if [ "$_has_json" -eq 1 ] && [ -n "$_p_log_json_line" ]; then\n'
        '      _log_text="$_p_log_json_line"\n'
        "    fi\n"
        '    printf \'%s\\n\' "$_log_text" >> "$_env_val"\n'
        "  fi\n"
        '  if [ -n "$_p_stdout" ]; then\n'
        '    printf \'%s\\n\' "$_p_stdout"\n'
        "  fi\n"
        '  _posix_stub_rc="$_p_rc"\n'
        '  if [ -n "$_p_rc_env" ]; then\n'
        '    _get_env "$_p_rc_env" || return 1\n'
        '    if [ -n "$_env_val" ]; then\n'
        '      _is_uint "$_env_val" || return 1\n'
        '      _posix_stub_rc="$_env_val"\n'
        "    fi\n"
        "  fi\n"
        '  if [ -n "$_p_fail_env" ]; then\n'
        '    _get_env "$_p_fail_env" || return 1\n'
        '    _fail_key="$_p_fail_value"\n'
        '    if [ "$_has_json" -eq 1 ] && [ -n "$_p_fail_json_value" ]; then\n'
        '      _fail_key="$_p_fail_json_value"\n'
        "    fi\n"
        '    if [ -n "$_fail_key" ] && [ "$_env_val" = "$_fail_key" ]; then\n'
        '      _posix_stub_rc="$_p_fail_rc"\n'
        "    fi\n"
        "  fi\n"
        '  if [ "$_posix_stub_rc" -ne 0 ]; then\n'
        '    if [ -n "$_p_stderr_on_fail" ]; then\n'
        '      printf \'%s\\n\' "$_p_stderr_on_fail" >&2\n'
        "    fi\n"
        '  elif [ "$_has_json" -eq 1 ] && [ -n "$_p_json_stdout" ]; then\n'
        '    printf \'%s\\n\' "$_p_json_stdout"\n'
        "  fi\n"
        "  return 0\n"
        "}\n"
        "_maybe_noop_discover() {\n"
        "  shift 3\n"
        '  _dir=""\n'
        '  _pattern="test*.py"\n'
        '  while [ "$#" -gt 0 ]; do\n'
        '    case "$1" in\n'
        "      -s)\n"
        '        [ "$#" -ge 2 ] || return 1\n'
        '        _dir="$2"\n'
        "        shift 2\n"
        "        ;;\n"
        "      -p)\n"
        '        [ "$#" -ge 2 ] || return 1\n'
        '        _pattern="$2"\n'
        "        shift 2\n"
        "        ;;\n"
        "      *)\n"
        "        return 1\n"
        "        ;;\n"
        "    esac\n"
        "  done\n"
        '  [ -n "$_dir" ] && [ -d "$_dir" ] || return 1\n'
        '  case "$_pattern" in\n'
        '    ""|.*|*"/"*|*"|"*) return 1 ;;\n'
        "  esac\n"
        '  for _sub in "$_dir"/*; do\n'
        '    if [ -d "$_sub" ] && [ -f "$_sub/__init__.py" ]; then\n'
        "      return 1\n"
        "    fi\n"
        "  done\n"
        "  _matched=0\n"
        '  for _entry in "$_dir"/*; do\n'
        '    [ -e "$_entry" ] || continue\n'
        '    _base="${_entry##*/}"\n'
        '    case "$_base" in\n'
        "      $_pattern)\n"
        "        _matched=1\n"
        '        if ! _is_noop_unittest_stub_file "$_entry" && ! _parse_posix_stub_file "$_entry"; then\n'
        "          return 1\n"
        "        fi\n"
        "        ;;\n"
        "    esac\n"
        "  done\n"
        '  [ "$_matched" -eq 1 ] || return 1\n'
        "  _discover_rc=0\n"
        '  for _entry in "$_dir"/*; do\n'
        '    [ -e "$_entry" ] || continue\n'
        '    _base="${_entry##*/}"\n'
        '    case "$_base" in\n'
        "      $_pattern)\n"
        '        if _parse_posix_stub_file "$_entry"; then\n'
        '          _run_posix_stub_file "$_entry" || return 1\n'
        '          if [ "$_posix_stub_rc" -ne 0 ]; then\n'
        '            _discover_rc="$_posix_stub_rc"\n'
        "          fi\n"
        "        fi\n"
        "        ;;\n"
        "    esac\n"
        "  done\n"
        "  return 0\n"
        "}\n"
        'if [ "${1:-}" = "-m" ] && [ "${2:-}" = "unittest" ] && [ "${3:-}" = "discover" ]; then\n'
        '  if _maybe_noop_discover "$@"; then\n'
        '    exit "$_discover_rc"\n'
        "  fi\n"
        'elif [ "$#" -eq 3 ] && [ "${1:-}" = "-m" ] && [ "${2:-}" = "unittest" ]; then\n'
        '  if _run_posix_stub_file "$3"; then\n'
        '    exit "$_posix_stub_rc"\n'
        "  fi\n"
        "else\n"
        '  case "${1:-}" in\n'
        '    ""|-*) ;;\n'
        "    *)\n"
        '      if _is_noop_stub_file "$1"; then\n'
        "        exit 0\n"
        "      fi\n"
        '      if _run_posix_stub_file "$@"; then\n'
        '        exit "$_posix_stub_rc"\n'
        "      fi\n"
        "      ;;\n"
        "  esac\n"
        "fi\n"
        f'exec "{_shell_path(sys.executable)}" "$@"\n'
    )
