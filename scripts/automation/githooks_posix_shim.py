"""POSIX sh python3 shim and marker-backed test stub builders for githooks tests."""

from __future__ import annotations

import re
import sys

NOOP_STUB_MARKER = "# no-op test stub"
NOOP_UNITTEST_FAIL_STUB_MARKER = "# no-op test stub fail"
POSIX_SHIM_STUB_MARKER = "# posix-shim-stub"

NOOP_UNITTEST_STUB = (
    f"{NOOP_STUB_MARKER}\n"
    "import unittest\n"
    "class NoopStubTest(unittest.TestCase):\n"
    "    def test_ok(self):\n"
    "        self.assertTrue(True)\n"
)
NOOP_UNITTEST_FAIL_STUB = (
    f"{NOOP_UNITTEST_FAIL_STUB_MARKER}\n"
    "import unittest\n"
    "class NoopStubFailTest(unittest.TestCase):\n"
    "    def test_fail(self):\n"
    "        self.assertTrue(False)\n"
)

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SLEEP_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?$")


def _validate_ident(name: str, label: str) -> str:
    if not _IDENT_RE.match(name):
        raise ValueError(f"invalid {label} identifier: {name!r}")
    return name


def _validate_sleep(seconds: str) -> str:
    if not _SLEEP_RE.match(seconds):
        raise ValueError(f"invalid sleep_seconds: {seconds!r}")
    return seconds


def _validate_single_line(text: str, label: str) -> str:
    if "\n" in text or "\r" in text:
        raise ValueError(f"{label} must be single-line: {text!r}")
    return text


def posix_exit_stub(
    *,
    exit_code: int = 0,
    exit_env: str | None = None,
    stdout: str = "",
    stderr: str = "",
    log_env: str | None = None,
    sleep_seconds: str | None = None,
    log_env_var: tuple[str, str, str] | None = None,
) -> str:
    """Return a marked stub script short-circuited in POSIX sh and runnable by Python on Windows."""
    if exit_code < 0:
        raise ValueError(f"exit_code must be non-negative, got {exit_code}")
    header = [POSIX_SHIM_STUB_MARKER]
    if sleep_seconds is not None:
        header.append(f"# sleep: {_validate_sleep(sleep_seconds)}")
    if log_env is not None:
        header.append(f"# log-env: {_validate_ident(log_env, 'log_env')}")
    if log_env_var is not None:
        lv_log, lv_prefix, lv_var = log_env_var
        header.append(
            f"# log-var: {_validate_ident(lv_log, 'log_env_var[0]')} "
            f"{_validate_ident(lv_prefix, 'log_env_var[1]')} "
            f"{_validate_ident(lv_var, 'log_env_var[2]')}"
        )
    if exit_code != 0:
        header.append(f"# exit-code: {exit_code}")
    if exit_env is not None:
        header.append(f"# exit-env: {_validate_ident(exit_env, 'exit_env')}")
    if stdout:
        header.append(f"# stdout: {_validate_single_line(stdout, 'stdout')}")
    if stderr:
        header.append(f"# stderr: {_validate_single_line(stderr, 'stderr')}")

    body = ["import json, os, sys, time"]
    if sleep_seconds is not None:
        body.append(f"time.sleep({float(sleep_seconds)!r})")
    if log_env is not None:
        body.extend(
            [
                f"_p = os.environ.get({log_env!r}, '')",
                "if _p:",
                "    with open(_p, 'a', encoding='utf-8') as _f:",
                "        _f.write(json.dumps(sys.argv[1:]) + '\\n')",
            ]
        )
    if log_env_var is not None:
        lv_log, lv_prefix, lv_var = log_env_var
        body.extend(
            [
                f"_vp = os.environ.get({lv_log!r}, '')",
                "if _vp:",
                "    with open(_vp, 'a', encoding='utf-8') as _f:",
                f"        _f.write({lv_prefix + ':'!r} + os.environ.get({lv_var!r}, '') + '\\n')",
            ]
        )
    if stdout:
        body.append(f"print({stdout!r})")
    if stderr:
        body.append(f"print({stderr!r}, file=sys.stderr)")
    body.append(f"_rc = {exit_code}")
    if exit_env is not None:
        body.extend(
            [
                f"_env_rc = os.environ.get({exit_env!r}, '')",
                "if _env_rc:",
                "    _rc = int(_env_rc)",
            ]
        )
    body.append("raise SystemExit(_rc)")
    return "\n".join([*header, *body]) + "\n"


def posix_arg_log_stub(
    log_env: str,
    *,
    exit_code: int = 0,
    exit_env: str | None = None,
    stdout: str = "",
    stderr: str = "",
) -> str:
    """Return a marked arg-logging stub short-circuited in POSIX sh and runnable by Python on Windows."""
    return posix_exit_stub(
        exit_code=exit_code,
        exit_env=exit_env,
        stdout=stdout,
        stderr=stderr,
        log_env=log_env,
    )


def python3_noop_shim_script() -> str:
    """Return a POSIX sh wrapper that short-circuits marked test stubs and stub discovery."""
    py_exec = str(sys.executable).replace("\\", "/")
    return (
        "#!/bin/sh\n"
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
        "_is_noop_unittest_fail_stub_file() {\n"
        '  [ -f "$1" ] || return 1\n'
        '  _l1="" _l2="" _l3="" _l4="" _l5="" _extra=""\n'
        "  {\n"
        "    IFS= read -r _l1 || return 1\n"
        f'    [ "$_l1" = "{NOOP_UNITTEST_FAIL_STUB_MARKER}" ] || return 1\n'
        "    IFS= read -r _l2 || return 1\n"
        '    [ "$_l2" = "import unittest" ] || return 1\n'
        "    IFS= read -r _l3 || return 1\n"
        '    [ "$_l3" = "class NoopStubFailTest(unittest.TestCase):" ] || return 1\n'
        "    IFS= read -r _l4 || return 1\n"
        '    [ "$_l4" = "    def test_fail(self):" ] || return 1\n'
        "    IFS= read -r _l5 || return 1\n"
        '    [ "$_l5" = "        self.assertTrue(False)" ] || return 1\n'
        '    while IFS= read -r _extra || [ -n "$_extra" ]; do\n'
        '      [ -z "$_extra" ] || return 1\n'
        "    done\n"
        '  } < "$1" 2>/dev/null || return 1\n'
        "  return 0\n"
        "}\n"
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
        "_is_sleep_num() {\n"
        '  case "$1" in\n'
        '    ""|.*|*.|*.*.*|*[!0-9.]*) return 1 ;;\n'
        "  esac\n"
        "  return 0\n"
        "}\n"
        "_json_array_line() {\n"
        '  _out="["\n'
        "  _first=1\n"
        '  for _arg in "$@"; do\n'
        '    if [ "$_first" -eq 1 ]; then\n'
        "      _first=0\n"
        "    else\n"
        '      _out="${_out}, "\n'
        "    fi\n"
        '    case "$_arg" in\n'
        '      *\\\\*|*\\"*)\n'
        '        _esc="$(printf \'%s\' "$_arg" | sed \'s/\\\\/\\\\\\\\/g; s/"/\\\\"/g\')"\n'
        "        ;;\n"
        "      *)\n"
        '        _esc="$_arg"\n'
        "        ;;\n"
        "    esac\n"
        '    _out="${_out}\\"${_esc}\\""\n'
        "  done\n"
        "  printf '%s]\\n' \"$_out\"\n"
        "}\n"
        "_maybe_run_posix_shim_stub() {\n"
        '  _script="$1"\n'
        '  [ -f "$_script" ] || return 1\n'
        "  shift\n"
        '  _log_env="" _exit_code="0" _exit_env="" _stdout="" _stderr="" _sleep="" _lv_log="" _lv_prefix="" _lv_var="" _ok=0\n'
        '  while IFS= read -r _line || [ -n "$_line" ]; do\n'
        '    if [ "$_ok" -eq 0 ]; then\n'
        f'      [ "$_line" = "{POSIX_SHIM_STUB_MARKER}" ] || return 1\n'
        "      _ok=1\n"
        "      continue\n"
        "    fi\n"
        '    case "$_line" in\n'
        '      "# sleep: "*)\n'
        '        _sleep="${_line#\\# sleep: }"\n'
        '        _is_sleep_num "$_sleep" || return 1\n'
        "        ;;\n"
        '      "# log-env: "*)\n'
        '        _log_env="${_line#\\# log-env: }"\n'
        '        _is_valid_ident "$_log_env" || return 1\n'
        "        ;;\n"
        '      "# log-var: "*)\n'
        '        _lv_rest="${_line#\\# log-var: }"\n'
        '        _lv_log="${_lv_rest%% *}"\n'
        '        _lv_tail="${_lv_rest#*"$_lv_log"}"\n'
        '        case "$_lv_tail" in " "*) _lv_tail="${_lv_tail# }" ;; *) return 1 ;; esac\n'
        '        _lv_prefix="${_lv_tail%% *}"\n'
        '        _lv_var="${_lv_tail#*"$_lv_prefix"}"\n'
        '        case "$_lv_var" in " "*) _lv_var="${_lv_var# }" ;; *) return 1 ;; esac\n'
        '        case "$_lv_var" in *" "*) return 1 ;; esac\n'
        '        _is_valid_ident "$_lv_log" && _is_valid_ident "$_lv_prefix" && _is_valid_ident "$_lv_var" || return 1\n'
        "        ;;\n"
        '      "# exit-code: "*)\n'
        '        _exit_code="${_line#\\# exit-code: }"\n'
        '        _is_uint "$_exit_code" || return 1\n'
        "        ;;\n"
        '      "# exit-env: "*)\n'
        '        _exit_env="${_line#\\# exit-env: }"\n'
        '        _is_valid_ident "$_exit_env" || return 1\n'
        "        ;;\n"
        '      "# stdout: "*)\n'
        '        _stdout="${_line#\\# stdout: }"\n'
        "        ;;\n"
        '      "# stderr: "*)\n'
        '        _stderr="${_line#\\# stderr: }"\n'
        "        ;;\n"
        '      "# "*)\n'
        "        return 1\n"
        "        ;;\n"
        "      *)\n"
        "        break\n"
        "        ;;\n"
        "    esac\n"
        '  done < "$_script" 2>/dev/null || return 1\n'
        '  [ "$_ok" -eq 1 ] || return 1\n'
        '  _rc="$_exit_code"\n'
        '  if [ -n "$_exit_env" ]; then\n'
        '    eval "_env_rc=\\"\\${${_exit_env}:-}\\""\n'
        '    if [ -n "$_env_rc" ]; then\n'
        '      _is_uint "$_env_rc" || return 1\n'
        '      _rc="$_env_rc"\n'
        "    fi\n"
        "  fi\n"
        '  if [ -n "$_sleep" ]; then\n'
        '    sleep "$_sleep"\n'
        "  fi\n"
        '  if [ -n "$_log_env" ]; then\n'
        '    eval "_log_path=\\"\\${${_log_env}:-}\\""\n'
        '    if [ -n "$_log_path" ]; then\n'
        '      _json_array_line "$@" >> "$_log_path"\n'
        "    fi\n"
        "  fi\n"
        '  if [ -n "$_lv_log" ]; then\n'
        '    eval "_lv_path=\\"\\${${_lv_log}:-}\\""\n'
        '    if [ -n "$_lv_path" ]; then\n'
        '      eval "_lv_val=\\"\\${${_lv_var}:-}\\""\n'
        "      printf '%s:%s\\n' \"$_lv_prefix\" \"$_lv_val\" >> \"$_lv_path\"\n"
        "    fi\n"
        "  fi\n"
        '  if [ -n "$_stdout" ]; then\n'
        "    printf '%s\\n' \"$_stdout\"\n"
        "  fi\n"
        '  if [ -n "$_stderr" ]; then\n'
        "    printf '%s\\n' \"$_stderr\" >&2\n"
        "  fi\n"
        '  exit "$_rc"\n'
        "}\n"
        "_maybe_noop_discover() {\n"
        "  shift 3\n"
        '  _dir=""\n'
        '  _pattern="test*.py"\n'
        "  _discover_rc=0\n"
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
        '        if _is_noop_unittest_stub_file "$_entry"; then\n'
        "          :\n"
        '        elif _is_noop_unittest_fail_stub_file "$_entry"; then\n'
        "          _discover_rc=1\n"
        "        else\n"
        "          return 1\n"
        "        fi\n"
        "        ;;\n"
        "    esac\n"
        "  done\n"
        '  [ "$_matched" -eq 1 ] || return 1\n'
        "  return 0\n"
        "}\n"
        'if [ "${1:-}" = "-m" ] && [ "${2:-}" = "unittest" ] && [ "${3:-}" = "discover" ]; then\n'
        '  if _maybe_noop_discover "$@"; then\n'
        '    if [ "$_discover_rc" -ne 0 ]; then\n'
        "      printf 'FAIL: test_fail (NoopStubFailTest)\\n' >&2\n"
        "    fi\n"
        '    exit "$_discover_rc"\n'
        "  fi\n"
        "else\n"
        '  case "${1:-}" in\n'
        '    ""|-*) ;;\n'
        "    *)\n"
        '      if _is_noop_stub_file "$1"; then\n'
        "        exit 0\n"
        "      fi\n"
        '      _maybe_run_posix_shim_stub "$@"\n'
        "      ;;\n"
        "  esac\n"
        "fi\n"
        f'exec "{py_exec}" "$@"\n'
    )
