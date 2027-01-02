"""POSIX sh python3 shim and marker-backed test stub builders for githooks tests."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import sys

try:
    from scripts.automation.githooks_warm_python import CANONICAL_SCRIPT_BASENAMES
except ModuleNotFoundError:
    from githooks_warm_python import CANONICAL_SCRIPT_BASENAMES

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


def _validate_no_whitespace(text: str, label: str) -> str:
    if not text or any(ch.isspace() for ch in text):
        raise ValueError(f"{label} must be non-empty without whitespace: {text!r}")
    return text


def _sh_single_quote(text: str) -> str:
    return "'" + text.replace("'", "'\"'\"'") + "'"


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
        body.extend([
            f"_p = os.environ.get({log_env!r}, '')",
            "if _p:",
            "    with open(_p, 'a', encoding='utf-8') as _f:",
            "        _f.write(json.dumps(sys.argv[1:]) + '\\n')",
        ])
    if log_env_var is not None:
        lv_log, lv_prefix, lv_var = log_env_var
        body.extend([
            f"_vp = os.environ.get({lv_log!r}, '')",
            "if _vp:",
            "    with open(_vp, 'a', encoding='utf-8') as _f:",
            f"        _f.write({lv_prefix + ':'!r} + os.environ.get({lv_var!r}, '') + '\\n')",
        ])
    if stdout:
        body.append(f"print({stdout!r})")
    if stderr:
        body.append(f"print({stderr!r}, file=sys.stderr)")
    body.append(f"_rc = {exit_code}")
    if exit_env is not None:
        body.extend([f"_env_rc = os.environ.get({exit_env!r}, '')", "if _env_rc:", "    _rc = int(_env_rc)"])
    body.append("raise SystemExit(_rc)")
    return "\n".join([*header, *body]) + "\n"


def posix_arg_log_stub(
    log_env: str, *, exit_code: int = 0, exit_env: str | None = None, stdout: str = "", stderr: str = "",
) -> str:
    """Return a marked arg-logging stub short-circuited in POSIX sh and runnable by Python on Windows."""
    return posix_exit_stub(exit_code=exit_code, exit_env=exit_env, stdout=stdout, stderr=stderr, log_env=log_env)


def posix_key_log_stub(
    log_env: str,
    base_key: str,
    *,
    with_args: bool = False,
    json_key: str | None = None,
    fail_env: str | None = None,
    stdout_if_arg: tuple[str, str] | None = None,
) -> str:
    """Return a marked key-logging stub with optional fail-env and conditional stdout."""
    _validate_ident(log_env, "log_env")
    _validate_ident(base_key, "base_key")
    header = [
        POSIX_SHIM_STUB_MARKER,
        f"# log-key: {log_env} {base_key}" + (" with-args" if with_args else ""),
    ]
    if json_key is not None:
        header.append(f"# json-key: {_validate_ident(json_key, 'json_key')}")
    if fail_env is not None:
        header.append(f"# fail-env: {_validate_ident(fail_env, 'fail_env')}")
    if stdout_if_arg is not None:
        sia_flag, sia_text = stdout_if_arg
        _validate_no_whitespace(sia_flag, "stdout_if_arg[0]")
        _validate_single_line(sia_text, "stdout_if_arg[1]")
        if not sia_text:
            raise ValueError("stdout_if_arg[1] must be non-empty")
        header.append(f"# stdout-if-arg: {sia_flag} {sia_text}")

    body = ["import os, sys"]
    if json_key is not None:
        body.append("_args = ' '.join(sys.argv[1:])")
        body.append(
            f"_key = {json_key!r} if '--json' in sys.argv[1:] "
            f"else ({base_key + ':'!r} + _args if _args else {base_key!r})"
            if with_args
            else f"_key = {json_key!r} if '--json' in sys.argv[1:] else {base_key!r}"
        )
    elif with_args:
        body.append("_args = ' '.join(sys.argv[1:])")
        body.append(f"_key = {base_key + ':'!r} + _args if _args else {base_key!r}")
    else:
        body.append(f"_key = {base_key!r}")
    body.extend([
        f"_log_path = os.environ.get({log_env!r}, '')",
        "if _log_path:",
        "    with open(_log_path, 'a', encoding='utf-8') as _f:",
        "        _f.write(_key + '\\n')",
    ])
    if fail_env is not None:
        body.extend([
            f"_fail_target = os.environ.get({fail_env!r}, '')",
            f"if _fail_target and _fail_target in (_key, {base_key!r}):",
            "    sys.stderr.write(f'simulated failure: {_key}\\n')",
            "    raise SystemExit(1)",
        ])
    if stdout_if_arg is not None:
        sia_flag, sia_text = stdout_if_arg
        body.extend([f"if {sia_flag!r} in sys.argv[1:]:", f"    print({sia_text!r})"])
    return "\n".join([*header, *body]) + "\n"


def posix_unittest_key_log_stub(
    log_env: str,
    base_key: str,
    *,
    fail_env: str | None = None,
    class_name: str = "SiteStubTest",
) -> str:
    """Return a marked unittest stub short-circuited in POSIX sh and runnable by unittest on Windows."""
    _validate_ident(log_env, "log_env")
    _validate_ident(base_key, "base_key")
    _validate_ident(class_name, "class_name")
    header = [POSIX_SHIM_STUB_MARKER, f"# log-key: {log_env} {base_key}"]
    if fail_env is not None:
        header.append(f"# fail-env: {_validate_ident(fail_env, 'fail_env')}")
    body = [
        "import os, unittest",
        f"class {class_name}(unittest.TestCase):",
        "    def test_ok(self):",
        f"        _log_path = os.environ.get({log_env!r}, '')",
        "        if _log_path:",
        "            with open(_log_path, 'a', encoding='utf-8') as _f:",
        f"                _f.write({(base_key + chr(10))!r})",
    ]
    if fail_env is not None:
        body.extend([
            f"        if os.environ.get({fail_env!r}, '') == {base_key!r}:",
            f"            self.fail({f'simulated {base_key} failure'!r})",
        ])
    return "\n".join([*header, *body]) + "\n"


WARM_CLIENT_HELPER_NAME = "ord_warm_python_client.bash"


def warm_python_dispatch_sh_snippet(py_exec: str) -> str:
    """Return a POSIX-syntax-compatible bash snippet that routes eligible calls to the warm dispatcher."""
    env_bin = (shutil.which("env") or "env").replace("\\", "/")
    rm_bin = (shutil.which("rm") or "rm").replace("\\", "/")
    basenames_pat = "|".join(CANONICAL_SCRIPT_BASENAMES)
    return (
        "_maybe_warm_dispatch() {\n"
        '  [ -n "${ORD_WARM_PYTHON_ADDR:-}" ] && [ -n "${ORD_WARM_PYTHON_TOKEN:-}" ] && [ -n "${ORD_WARM_PYTHON_TMPDIR:-}" ] || return 1\n'
        "  _w_eligible=0\n"
        "  _w_needs_stdin=0\n"
        '  if [ "${1:-}" = "-m" ]; then\n'
        '    case "${2:-}" in\n'
        "      py_compile)\n"
        "        _w_eligible=1\n"
        '        for _w_a in "$@"; do\n'
        '          if [ "$_w_a" = "-" ]; then _w_needs_stdin=1; break; fi\n'
        "        done\n"
        "        ;;\n"
        "      zipfile)\n"
        "        _w_eligible=1\n"
        "        ;;\n"
        "    esac\n"
        "  else\n"
        '    case "${1:-}" in\n'
        '      ""|-*) ;;\n'
        "      *)\n"
        '        _w_base="${1##*/}"\n'
        '        case "$_w_base" in\n'
        f"          {basenames_pat})\n"
        '            if [ -f "$1" ]; then\n'
        "              _w_eligible=1\n"
        '              if [ "$_w_base" = "run_tests.py" ] || [ "$_w_base" = "doc_honesty_scanner.py" ]; then\n'
        '                for _w_a in "$@"; do\n'
        '                  if [ "$_w_a" = "--paths-stdin" ]; then _w_needs_stdin=1; break; fi\n'
        "                done\n"
        "              fi\n"
        "            fi\n"
        "            ;;\n"
        "        esac\n"
        "        ;;\n"
        "    esac\n"
        "  fi\n"
        '  [ "$_w_eligible" -eq 1 ] || return 1\n'
        '  _w_host="${ORD_WARM_PYTHON_ADDR%:*}"\n'
        '  _w_port="${ORD_WARM_PYTHON_ADDR##*:}"\n'
        '  if ! { exec 3<>"/dev/tcp/${_w_host}/${_w_port}"; } 2>/dev/null; then return 1; fi\n'
        '  _w_pfx="${ORD_WARM_PYTHON_TMPDIR}/r.$$"\n'
        '  _w_out="${_w_pfx}.out"\n'
        '  _w_err="${_w_pfx}.err"\n'
        '  _w_env="${_w_pfx}.env"\n'
        '  _w_in=""\n'
        f'  if ! "{env_bin}" -0 > "$_w_env" 2>/dev/null; then\n'
        '    exec 3<&- 3>&-\n'
        f'    "{rm_bin}" -f "$_w_env"\n'
        "    return 1\n"
        "  fi\n"
        '  if [ "$_w_needs_stdin" -eq 1 ]; then\n'
        '    _w_in="${_w_pfx}.in"\n'
        '    { _w_line=""; while IFS= read -r _w_line; do printf \'%s\\n\' "$_w_line"; done; [ -n "$_w_line" ] && printf \'%s\' "$_w_line"; } > "$_w_in"\n'
        "  fi\n"
        '  if ! printf \'%s\\0\' "$ORD_WARM_PYTHON_TOKEN" "$PWD" "$_w_out" "$_w_err" "$_w_in" "$_w_env" "$#" "$@" >&3 2>/dev/null; then\n'
        '    exec 3<&- 3>&-\n'
        f'    "{rm_bin}" -f "$_w_out" "$_w_err" "$_w_env"\n'
        '    if [ -n "$_w_in" ]; then exec 0< "$_w_in"; '
        f'"{rm_bin}" -f "$_w_in"; exec "{py_exec}" "$@"; fi\n'
        "    return 1\n"
        "  fi\n"
        '  _w_resp=""\n'
        '  IFS= read -r _w_resp <&3 || _w_resp="FALLBACK"\n'
        '  case "$_w_resp" in\n'
        '    "OK "*)\n'
        '      _w_rc="${_w_resp#OK }"\n'
        '      if [ -s "$_w_out" ]; then _w_buf=""; while IFS= read -r -d \'\' _w_buf; do printf \'%s\\0\' "$_w_buf"; done < "$_w_out"; [ -n "$_w_buf" ] && printf \'%s\' "$_w_buf"; fi\n'
        '      if [ -s "$_w_err" ]; then _w_buf=""; while IFS= read -r -d \'\' _w_buf; do printf \'%s\\0\' "$_w_buf" >&2; done < "$_w_err"; [ -n "$_w_buf" ] && printf \'%s\' "$_w_buf" >&2; fi\n'
        '      exec 3<&- 3>&-\n'
        '      exit "$_w_rc"\n'
        "      ;;\n"
        "  esac\n"
        '  exec 3<&- 3>&-\n'
        f'  "{rm_bin}" -f "$_w_out" "$_w_err" "$_w_env"\n'
        '  if [ -n "$_w_in" ]; then exec 0< "$_w_in"; '
        f'"{rm_bin}" -f "$_w_in"; exec "{py_exec}" "$@"; fi\n'
        "  return 1\n"
        "}\n"
    )


def warm_python_client_script(py_exec: str | None = None) -> str:
    """Return a standalone executable bash client for warm Python dispatch."""
    resolved_py = (str(sys.executable) if py_exec is None else str(py_exec)).replace("\\", "/")
    bash_bin = (shutil.which("bash") or "/usr/bin/env bash").replace("\\", "/")
    return (
        f"#!{bash_bin}\n"
        + warm_python_dispatch_sh_snippet(resolved_py)
        + '_maybe_warm_dispatch "$@"\n'
        + f'exec "{resolved_py}" "$@"\n'
    )


def python3_noop_shim_script(warm_client_path: str | Path | None = None) -> str:
    """Return a POSIX sh wrapper that short-circuits marked test stubs and routes eligible scripts to the warm dispatcher."""
    py_exec = str(sys.executable).replace("\\", "/")
    bash_bin = shutil.which("bash")
    bash_exec = bash_bin.replace("\\", "/") if bash_bin else ""
    basenames_pat = "|".join(CANONICAL_SCRIPT_BASENAMES)
    warm_dispatch_block = ""
    if bash_exec:
        if warm_client_path is not None:
            client_exec = str(warm_client_path).replace("\\", "/")
            warm_exec_line = f'  exec "{client_exec}" "$@"\n'
        else:
            warm_bash_body = (
                warm_python_dispatch_sh_snippet(py_exec)
                + '_maybe_warm_dispatch "$@"\n'
                + f'exec "{py_exec}" "$@"\n'
            )
            warm_exec_line = f'  exec "{bash_exec}" -c {_sh_single_quote(warm_bash_body)} _ "$@"\n'
        warm_dispatch_block = (
            "_is_warm_dispatch_eligible() {\n"
            '  [ -n "${ORD_WARM_PYTHON_ADDR:-}" ] && [ -n "${ORD_WARM_PYTHON_TOKEN:-}" ] && [ -n "${ORD_WARM_PYTHON_TMPDIR:-}" ] || return 1\n'
            '  if [ "${1:-}" = "-m" ]; then\n'
            '    case "${2:-}" in\n'
            "      py_compile|zipfile) return 0 ;;\n"
            "    esac\n"
            "    return 1\n"
            "  fi\n"
            '  case "${1:-}" in\n'
            '    ""|-*) return 1 ;;\n'
            "    *)\n"
            '      _w_base="${1##*/}"\n'
            '      case "$_w_base" in\n'
            f"        {basenames_pat})\n"
            '          [ -f "$1" ] && return 0\n'
            "          ;;\n"
            "      esac\n"
            "      ;;\n"
            "  esac\n"
            "  return 1\n"
            "}\n"
            'if _is_warm_dispatch_eligible "$@"; then\n'
            + warm_exec_line
            + "fi\n"
        )
    return (
        "#!/bin/sh\n"
        'case "${1:-}" in\n'
        '  ""|-*) ;;\n'
        "  *)\n"
        '    if [ -f "$1" ]; then\n'
        "      _noop_ok=0\n"
        "      {\n"
        '        _l=""\n'
        f'        if IFS= read -r _l && [ "$_l" = "{NOOP_STUB_MARKER}" ]; then\n'
        "          _noop_ok=1\n"
        '          while IFS= read -r _l || [ -n "$_l" ]; do\n'
        '            [ -z "$_l" ] || { _noop_ok=0; break; }\n'
        "          done\n"
        "        fi\n"
        '      } < "$1" 2>/dev/null\n'
        '      [ "$_noop_ok" -eq 1 ] && exit 0\n'
        "    fi\n"
        "    ;;\n"
        "esac\n"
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
        "_parse_posix_shim_stub() {\n"
        '  _script="$1"\n'
        '  [ -f "$_script" ] || return 1\n'
        '  _log_env="" _exit_code="0" _exit_env="" _stdout="" _stderr="" _sleep="" _lv_log="" _lv_prefix="" _lv_var=""\n'
        '  _lk_log="" _lk_base="" _lk_with_args=0 _json_key="" _fail_env="" _sia_flag="" _sia_text=""\n'
        '  _lev_log="" _lev_var="" _req_env="" _ok=0\n'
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
        '      "# log-key: "*)\n'
        '        _lk_rest="${_line#\\# log-key: }"\n'
        '        _lk_log="${_lk_rest%% *}"\n'
        '        _lk_tail="${_lk_rest#*"$_lk_log"}"\n'
        '        case "$_lk_tail" in " "*) _lk_tail="${_lk_tail# }" ;; *) return 1 ;; esac\n'
        '        _lk_base="${_lk_tail%% *}"\n'
        '        _lk_extra="${_lk_tail#*"$_lk_base"}"\n'
        '        if [ -n "$_lk_extra" ]; then\n'
        '          [ "$_lk_extra" = " with-args" ] || return 1\n'
        "          _lk_with_args=1\n"
        "        fi\n"
        '        _is_valid_ident "$_lk_log" && _is_valid_ident "$_lk_base" || return 1\n'
        "        ;;\n"
        '      "# json-key: "*)\n'
        '        _json_key="${_line#\\# json-key: }"\n'
        '        _is_valid_ident "$_json_key" || return 1\n'
        "        ;;\n"
        '      "# fail-env: "*)\n'
        '        _fail_env="${_line#\\# fail-env: }"\n'
        '        _is_valid_ident "$_fail_env" || return 1\n'
        "        ;;\n"
        '      "# stdout-if-arg: "*)\n'
        '        _sia_rest="${_line#\\# stdout-if-arg: }"\n'
        '        _sia_flag="${_sia_rest%% *}"\n'
        '        _sia_text="${_sia_rest#*"$_sia_flag"}"\n'
        '        case "$_sia_text" in " "*) _sia_text="${_sia_text# }" ;; *) return 1 ;; esac\n'
        '        [ -n "$_sia_flag" ] && [ -n "$_sia_text" ] || return 1\n'
        "        ;;\n"
        '      "# log-env-val: "*)\n'
        '        _lev_rest="${_line#\\# log-env-val: }"\n'
        '        _lev_log="${_lev_rest%% *}"\n'
        '        _lev_var="${_lev_rest#*"$_lev_log"}"\n'
        '        case "$_lev_var" in " "*) _lev_var="${_lev_var# }" ;; *) return 1 ;; esac\n'
        '        case "$_lev_var" in *" "*) return 1 ;; esac\n'
        '        _is_valid_ident "$_lev_log" && _is_valid_ident "$_lev_var" || return 1\n'
        "        ;;\n"
        '      "# require-env: "*)\n'
        '        _req_env="${_line#\\# require-env: }"\n'
        '        _is_valid_ident "$_req_env" || return 1\n'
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
        '  if [ -n "$_json_key" ] || [ -n "$_fail_env" ]; then\n'
        '    [ -n "$_lk_base" ] || return 1\n'
        "  fi\n"
        '  if [ -n "$_exit_env" ]; then\n'
        '    eval "_env_rc=\\"\\${${_exit_env}:-}\\""\n'
        '    if [ -n "$_env_rc" ]; then\n'
        '      _is_uint "$_env_rc" || return 1\n'
        "    fi\n"
        "  fi\n"
        "  return 0\n"
        "}\n"
        "_exec_posix_shim_stub() {\n"
        '  _stub_rc="$_exit_code"\n'
        '  if [ -n "$_exit_env" ]; then\n'
        '    eval "_env_rc=\\"\\${${_exit_env}:-}\\""\n'
        '    if [ -n "$_env_rc" ]; then\n'
        '      _stub_rc="$_env_rc"\n'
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
        '  if [ -n "$_lev_log" ]; then\n'
        '    eval "_lev_path=\\"\\${${_lev_log}:-}\\""\n'
        '    if [ -n "$_lev_path" ]; then\n'
        '      eval "_lev_val=\\"\\${${_lev_var}:-}\\""\n'
        "      printf '%s\\n' \"$_lev_val\" >> \"$_lev_path\"\n"
        "    fi\n"
        "  fi\n"
        '  if [ -n "$_req_env" ]; then\n'
        '    eval "_req_val=\\"\\${${_req_env}:-}\\""\n'
        '    if [ -z "$_req_val" ]; then\n'
        "      printf 'missing required env: %s\\n' \"$_req_env\" >&2\n"
        "      _stub_rc=1\n"
        "      return 0\n"
        "    fi\n"
        "  fi\n"
        '  if [ -n "$_lk_log" ]; then\n'
        "    _has_json=0\n"
        '    if [ -n "$_json_key" ]; then\n'
        '      for _a in "$@"; do\n'
        '        if [ "$_a" = "--json" ]; then\n'
        "          _has_json=1\n"
        "          break\n"
        "        fi\n"
        "      done\n"
        "    fi\n"
        '    if [ "$_has_json" -eq 1 ]; then\n'
        '      _key="$_json_key"\n'
        '    elif [ "$_lk_with_args" -eq 1 ] && [ "$#" -gt 0 ]; then\n'
        '      _args=""\n'
        "      _first=1\n"
        '      for _a in "$@"; do\n'
        '        if [ "$_first" -eq 1 ]; then\n'
        '          _args="$_a"\n'
        "          _first=0\n"
        "        else\n"
        '          _args="${_args} ${_a}"\n'
        "        fi\n"
        "      done\n"
        '      _key="${_lk_base}:${_args}"\n'
        "    else\n"
        '      _key="$_lk_base"\n'
        "    fi\n"
        '    eval "_lk_path=\\"\\${${_lk_log}:-}\\""\n'
        '    if [ -n "$_lk_path" ]; then\n'
        "      printf '%s\\n' \"$_key\" >> \"$_lk_path\"\n"
        "    fi\n"
        '    if [ -n "$_fail_env" ]; then\n'
        '      eval "_fail_val=\\"\\${${_fail_env}:-}\\""\n'
        '      if [ -n "$_fail_val" ] && { [ "$_fail_val" = "$_key" ] || [ "$_fail_val" = "$_lk_base" ]; }; then\n'
        "        printf 'simulated failure: %s\\n' \"$_key\" >&2\n"
        "        _stub_rc=1\n"
        "        return 0\n"
        "      fi\n"
        "    fi\n"
        "  fi\n"
        '  if [ -n "$_sia_flag" ]; then\n'
        '    for _a in "$@"; do\n'
        '      if [ "$_a" = "$_sia_flag" ]; then printf \'%s\\n\' "$_sia_text"; break; fi\n'
        "    done\n"
        "  fi\n"
        '  [ -n "$_stdout" ] && printf \'%s\\n\' "$_stdout"\n'
        '  [ -n "$_stderr" ] && printf \'%s\\n\' "$_stderr" >&2\n'
        "  return 0\n"
        "}\n"
        "_maybe_run_posix_shim_stub() {\n"
        '  _parse_posix_shim_stub "$1" || return 1\n'
        "  shift\n"
        '  _exec_posix_shim_stub "$@"\n'
        '  exit "$_stub_rc"\n'
        "}\n"
        "_maybe_noop_discover() {\n"
        "  shift 3\n"
        '  _dir=""\n'
        '  _pattern="test*.py"\n'
        "  _discover_rc=0\n"
        "  _discover_noop_fail=0\n"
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
        "          :\n"
        '        elif _parse_posix_shim_stub "$_entry"; then\n'
        "          :\n"
        "        else\n"
        "          return 1\n"
        "        fi\n"
        "        ;;\n"
        "    esac\n"
        "  done\n"
        '  [ "$_matched" -eq 1 ] || return 1\n'
        '  for _entry in "$_dir"/*; do\n'
        '    [ -e "$_entry" ] || continue\n'
        '    _base="${_entry##*/}"\n'
        '    case "$_base" in\n'
        "      $_pattern)\n"
        '        if _is_noop_unittest_stub_file "$_entry"; then\n'
        "          :\n"
        '        elif _is_noop_unittest_fail_stub_file "$_entry"; then\n'
        "          _discover_rc=1\n"
        "          _discover_noop_fail=1\n"
        '        elif _parse_posix_shim_stub "$_entry"; then\n'
        "          _exec_posix_shim_stub\n"
        '          if [ "$_stub_rc" -ne 0 ]; then\n'
        '            _discover_rc="$_stub_rc"\n'
        "          fi\n"
        "        fi\n"
        "        ;;\n"
        "    esac\n"
        "  done\n"
        "  return 0\n"
        "}\n"
        'if [ "${1:-}" = "-m" ] && [ "${2:-}" = "unittest" ]; then\n'
        '  if [ "${3:-}" = "discover" ]; then\n'
        '    if _maybe_noop_discover "$@"; then\n'
        '      if [ "$_discover_noop_fail" -eq 1 ]; then\n'
        "        printf 'FAIL: test_fail (NoopStubFailTest)\\n' >&2\n"
        "      fi\n"
        '      exit "$_discover_rc"\n'
        "    fi\n"
        '  elif [ "$#" -eq 3 ]; then\n'
        '    case "$3" in\n'
        '      ""|-*) ;;\n'
        "      *.py)\n"
        '        if _is_noop_unittest_stub_file "$3"; then\n'
        "          exit 0\n"
        '        elif _is_noop_unittest_fail_stub_file "$3"; then\n'
        "          printf 'FAIL: test_fail (NoopStubFailTest)\\n' >&2\n"
        "          exit 1\n"
        "        fi\n"
        '        _maybe_run_posix_shim_stub "$3"\n'
        "        ;;\n"
        "    esac\n"
        "  fi\n"
        "else\n"
        '  case "${1:-}" in\n'
        '    ""|-*) ;;\n'
        "    *)\n"
        '      _maybe_run_posix_shim_stub "$@"\n'
        "      ;;\n"
        "  esac\n"
        "fi\n"
        + warm_dispatch_block
        + f'exec "{py_exec}" "$@"\n'
    )
