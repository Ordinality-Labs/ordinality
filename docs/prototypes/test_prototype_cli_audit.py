#!/usr/bin/env python3
"""Regression tests for prototype `ord` CLI command extraction and required-argument validation."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from docs.prototypes import prototype_audit, prototype_audit_a11y, prototype_content_audit
from docs.prototypes.prototype_audit import CORE_VIEWS, PROTOTYPE_DIR, is_core_view_covered
from docs.prototypes.prototype_audit_a11y import (
    index_panel_interactive_controls,
    panel_has_interactive_controls,
)
from docs.prototypes.prototype_cli_coverage import (
    CLI_SUBCOMMAND_PROTOTYPE_EXCLUSIONS,
    _index_ord_commands,
    audit_cli_family_prototype_coverage,
    is_static_or_fixture_file,
)
from docs.prototypes.prototype_content_audit import (
    CLI_COMMAND_DIRS,
    CLI_SCAN_EXTENSIONS,
    audit_cli_commands,
    audit_live_prototype_execution,
    collect_prototype_files,
    extract_ord_commands_from_text,
    load_ord_cli_schema,
    validate_ord_command,
)
from docs.prototypes.test_prototype_warranted_audit import _WarrantedProofAuditMixin


class TestPrototypeCliAuditRegressions(_WarrantedProofAuditMixin, unittest.TestCase):
    def test_extracts_code_chip_quick_cmd_and_placeholder_from_html(self) -> None:
        html = (
            '<span class="code-chip">local-first</span>\n'
            '<span class="code-chip" id="conflict-queue-count">2</span>\n'
            '<button data-quick-cmd="ord log --actor agent">Bad log</button>\n'
            '<input placeholder="Run ord command (e.g. ord status, ord undo op_91f4c2)...">\n'
            '<span class="code-chip">ord op diff --stat</span>\n'
            '<span class="code-chip">ord blame --json</span>\n'
            '<span class="code-chip">ord op diff --from op_91f1d0 --to op_91f4c2 --stat</span>\n'
        )
        extracted = extract_ord_commands_from_text(Path("index.html"), html)
        cmds = [cmd for _, cmd in extracted]
        self.assertIn("ord log --actor agent", cmds)
        self.assertIn("ord status", cmds)
        self.assertIn("ord undo op_91f4c2", cmds)
        self.assertIn("ord op diff --stat", cmds)
        self.assertIn("ord blame --json", cmds)
        self.assertIn("ord op diff --from op_91f1d0 --to op_91f4c2 --stat", cmds)
        self.assertNotIn("local-first", cmds)
        self.assertNotIn("2", cmds)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "index.html").write_text(html, encoding="utf-8")
            report = audit_cli_commands(tmp)
            self.assertFalse(report["passed"])
            self.assertEqual(report["error_count"], 4, report)
            err_lines = {e["line"] for e in report["errors"]}
            self.assertEqual(err_lines, {3, 4, 5, 6}, report)

    def test_extracts_dollar_prefixed_and_help_strings_from_js(self) -> None:
        bad_js = (
            "appendCliLog('$ ord proof verify --offline .ord/proofs/' + bundleId + '.ocp', out);\n"
            "var help = 'Local prototype commands: ord status | ord log [--actor all|human|agent] | "
            "ord undo [--dry-run] [<op_id>|--op <op_id>] | ord proof verify --offline';\n"
        )
        extracted = extract_ord_commands_from_text(Path("app.js"), bad_js)
        cmds = [cmd for _, cmd in extracted]
        self.assertIn("ord proof verify --offline .ord/proofs/PLACEHOLDER.ocp", cmds)
        self.assertIn("ord status", cmds)
        self.assertIn("ord log --actor all", cmds)
        self.assertIn("ord undo --dry-run <op_id>", cmds)
        self.assertIn("ord undo --dry-run --op <op_id>", cmds)
        self.assertIn("ord proof verify --offline", cmds)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "app.js").write_text(bad_js, encoding="utf-8")
            report = audit_cli_commands(tmp)
            self.assertFalse(report["passed"])
            self.assertEqual(report["error_count"], 4, report)

        good_js = (
            "appendCliLog('$ ord proof verify .ord/proofs/' + bundleId + '.ocp --trust-anchors .ord/signers', out);\n"
            "var help = 'Local prototype commands: ord status | ord log [--author all|human|agent|bridge] | "
            "ord undo [--dry-run] [--op <op_id>|--run <run_id>] | "
            "ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers';\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "app.js").write_text(good_js, encoding="utf-8")
            report = audit_cli_commands(tmp)
            self.assertTrue(report["passed"], report)
            self.assertGreaterEqual(report["checked_command_count"], 5)

    def test_enforces_required_flags_and_required_positionals(self) -> None:
        global_flags, commands = load_ord_cli_schema()

        for bad_cmd in (
            "ord op diff --stat",
            "ord op diff --to op_91f4c2 --stat",
            "ord proof verify --json",
            "ord proof verify --trust-anchors .ord/signers",
            "ord blame --json",
            "ord tag show --json",
            "ord tag verify --json",
        ):
            with self.subTest(bad_cmd=bad_cmd):
                err = validate_ord_command(bad_cmd, global_flags, commands)
                self.assertIsNotNone(err, f"Expected `{bad_cmd}` to fail required-arg validation")

        for good_cmd in (
            "ord op diff --from op_91f1d0 --to op_91f4c2 --stat",
            "ord op diff --from op_91f1d0 --stat",
            "ord op diff --help",
            "ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers --json",
            "ord proof verify --help",
            "ord blame src/auth/token.rs --json",
            "ord log --author agent",
            "ord tag show v0.2.0-rc1",
            "ord tag verify v0.2.0-rc1",
        ):
            with self.subTest(good_cmd=good_cmd):
                err = validate_ord_command(good_cmd, global_flags, commands)
                self.assertIsNone(err, f"Expected `{good_cmd}` to pass validation, got: {err}")

    def test_prototype_audit_readme_anchors_only_passes_and_detects_broken_anchor(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        ok_proc = subprocess.run(
            [sys.executable, str(repo_root / "docs" / "prototypes" / "prototype_audit.py"), "--readme-anchors-only"],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        self.assertIn("README ANCHORS:", ok_proc.stdout)
        self.assertIn("errors=0", ok_proc.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            fake_repo = Path(tmp)
            (fake_repo / "docs" / "prototypes").mkdir(parents=True)
            for name in ("prototype_audit.py", "prototype_docs_audit.py"):
                shutil.copy2(repo_root / "docs" / "prototypes" / name, fake_repo / "docs" / "prototypes" / name)
            (fake_repo / "README.md").write_text(
                "# Demo\n\n## Existing Heading\n",
                encoding="utf-8",
            )
            (fake_repo / "docs" / "prototypes" / "Sample.html").write_text(
                '<a href="https://github.com/Ordinality-Labs/ordinality/blob/main/README.md#nonexistent-anchor-xyz">Broken</a>\n',
                encoding="utf-8",
            )
            bad_proc = subprocess.run(
                [sys.executable, str(fake_repo / "docs" / "prototypes" / "prototype_audit.py"), "--readme-anchors-only"],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(bad_proc.returncode, 0)
            self.assertIn("nonexistent-anchor-xyz", bad_proc.stderr + bad_proc.stdout)

    def test_load_ord_cli_schema_caches_repeated_calls_and_rejects_missing_path(self) -> None:
        from scripts import cli_contract_schema

        prototype_content_audit._load_ord_cli_schema_cached.cache_clear()
        with patch(
            "scripts.cli_contract_schema.parse_rust_structs_and_enums",
            wraps=cli_contract_schema.parse_rust_structs_and_enums,
        ) as mock_parse:
            first = load_ord_cli_schema()
            second = load_ord_cli_schema()
            third = load_ord_cli_schema(commands_dir=list(CLI_COMMAND_DIRS))
            shared = cli_contract_schema.load_ord_cli_schema()
            self.assertEqual(mock_parse.call_count, 1)
            self.assertEqual(first, second)
            self.assertEqual(first, third)
            self.assertEqual(first, shared)

            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                missing_cli = tmp_path / "missing_cli.rs"
                with self.assertRaises(FileNotFoundError):
                    load_ord_cli_schema(cli_rs=missing_cli)
                self.assertEqual(mock_parse.call_count, 1)

                custom_cli = tmp_path / "cli.rs"
                custom_cli.write_text(
                    "pub struct Cli { #[arg(long)] pub json: bool }\n"
                    "pub enum Command { Status }\n",
                    encoding="utf-8",
                )
                custom_cmds_dir = tmp_path / "commands"
                custom_cmds_dir.mkdir()
                custom_flags, custom_commands = load_ord_cli_schema(
                    cli_rs=custom_cli,
                    commands_dir=custom_cmds_dir,
                )
                self.assertEqual(mock_parse.call_count, 2)
                self.assertIn("--json", custom_flags)
                self.assertIn("status", custom_commands)

    def test_extracts_quick_cmd_placeholder_and_multiline_script_commands(self) -> None:
        html = (
            '<button data-quick-cmd="ord log --actor agent">Bad</button>\n'
            '<button data-quick-cmd="ord proof verify --offline">Bad2</button>\n'
            '<input placeholder="Run ord command (e.g. ord status, ord undo op_91f4c2)...">\n'
            "<script>\n"
            "var qsData = {\n"
            "  cli: '<div class=\"ord-cmd-line\"><span>$</span>ord log --bogus</div>',\n"
            "  raw: 'ord init\\nord proof verify --offline bundle.ocp'\n"
            "};\n"
            "var tmpl = `ord status\nord undo --bogus-flag`;\n"
            "</script>\n"
        )
        extracted = extract_ord_commands_from_text(Path("sample.html"), html)
        cmds = [cmd for _, cmd in extracted]
        self.assertIn("ord log --actor agent", cmds)
        self.assertIn("ord proof verify --offline", cmds)
        self.assertIn("ord status", cmds)
        self.assertIn("ord undo op_91f4c2", cmds)
        self.assertIn("ord log --bogus", cmds)
        self.assertIn("ord proof verify --offline bundle.ocp", cmds)
        self.assertIn("ord undo --bogus-flag", cmds)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "bad.html").write_text(html, encoding="utf-8")
            report = audit_cli_commands(tmp)
            self.assertFalse(report["passed"])
            self.assertGreaterEqual(report["error_count"], 5)
            err_lines = {(e["file"], e["line"]) for e in report["errors"]}
            self.assertIn(("bad.html", 1), err_lines)
            self.assertIn(("bad.html", 3), err_lines)

    def test_live_execution_runner_isolated_pass_and_failure_reporting(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo_root = tmp / "repo"
            scripts_dir = repo_root / "scripts"
            proto_dir = tmp / "prototypes"
            scripts_dir.mkdir(parents=True)
            proto_dir.mkdir()

            stub_ord = tmp / "fake-ord"
            stub_ord.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'if [ "${1-}" = "version" ]; then echo \'{"schema":"ordinality.cli.v1"}\'; exit 0; fi\n'
                'if [ "${1-}" = "init" ]; then touch .ord_inited; exit 0; fi\n'
                'if [ "${1-}" = "save" ]; then touch .ord_saved; exit 0; fi\n'
                'if [ "${1-}" = "agent" ] && [ "${2-}" = "list" ]; then echo "deadbeef  ended  now"; exit 0; fi\n'
                'if [ "${1-}" = "agent" ]; then exit 0; fi\n'
                'if [ "${1-}" = "undo" ] || [ "${1-}" = "git" ] || [ "${1-}" = "status" ]; then exit 0; fi\n'
                'if [ "${1-}" = "proof" ] && [ "${2-}" = "create" ]; then\n'
                '  if [ -f .ord_saved ]; then echo "ord: nothing to save" >&2; exit 1; fi\n'
                "  exit 0\n"
                "fi\n"
                'if [ "${1-}" = "proof" ] && [ "${2-}" = "verify" ]; then exit 0; fi\n'
                "exit 2\n",
                encoding="utf-8",
            )
            stub_ord.chmod(0o755)

            stub_installer = scripts_dir / "install-ord.sh"
            stub_installer.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'prefix=""\n'
                'bin_path=""\n'
                'while [ "$#" -gt 0 ]; do\n'
                '  case "$1" in\n'
                '    --prefix) prefix="$2"; shift ;;\n'
                '    --bin) bin_path="$2"; shift ;;\n'
                "  esac\n"
                "  shift\n"
                "done\n"
                '[ -n "$prefix" ] || { echo "missing --prefix" >&2; exit 1; }\n'
                '[ -n "$bin_path" ] || { echo "missing --bin" >&2; exit 1; }\n'
                'cp "$bin_path" "$prefix/ordinality"\n'
                'chmod +x "$prefix/ordinality"\n',
                encoding="utf-8",
            )
            stub_installer.chmod(0o755)

            good_tryit = (
                "<pre>scripts/install-ord.sh --bin target/release/ord --alias-only &amp;&amp; ordinality version --json</pre>\n"
                "<pre>bash scripts/install-ord.sh --alias-only</pre>\n"
                "<script>\n"
                "var qsRaw = {\n"
                "  install: 'git clone https://example.invalid/repo.git\\ncargo build --release\\n./target/release/ord version --json',\n"
                "  cli: 'ord init\\nord agent --name coder -- sh -c \\'true\\'\\nord agent list && ord undo --run <run-prefix> --dry-run',\n"
                "  proof: 'ord init\\nprintf \"hi\\\\n\" > NOTES.md && ord proof create -m \"checkpoint\" --output bundle.ocp\\nord proof verify --trust-anchors .ord/signers bundle.ocp'\n"
                "};\n"
                "</script>\n"
            )
            (proto_dir / "TryIt.html").write_text(good_tryit, encoding="utf-8")
            (proto_dir / "multiline.js").write_text(
                "var cmd = 'ord proof verify ' +\n"
                "  proofPath +\n"
                "  ' --trust-anchors .ord/signers --json';\n",
                encoding="utf-8",
            )
            pass_report = audit_live_prototype_execution(stub_ord, prototype_dir=proto_dir, repo_root=repo_root)
            self.assertTrue(pass_report["passed"], pass_report)
            self.assertGreaterEqual(pass_report["executed_step_count"], 7)

            combined_pass = audit_cli_commands(proto_dir, exec_ord_bin=stub_ord, repo_root=repo_root)
            self.assertTrue(combined_pass["passed"], combined_pass)
            self.assertTrue(combined_pass["live_execution"]["passed"], combined_pass)  # type: ignore[index]

            bad_tryit = good_tryit.replace(
                "proof: 'ord init\\nprintf \"hi\\\\n\" > NOTES.md && ord proof create",
                "proof: 'ord init\\nord save -m \"checkpoint\"\\nord proof create",
            )
            (proto_dir / "TryIt.html").write_text(bad_tryit, encoding="utf-8")
            fail_report = audit_cli_commands(proto_dir, exec_ord_bin=stub_ord, repo_root=repo_root)
            self.assertFalse(fail_report["passed"])
            self.assertTrue(
                any("nothing to save" in str(e["error"]) and e["file"] == "TryIt.html" for e in fail_report["errors"]),
                fail_report,
            )

    def test_shared_verifier_catches_all_six_blind_spot_classes_and_accepts_valid_inputs(self) -> None:
        from scripts.cli_contract_audit import audit_directory

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            # 1. Clean fixture covering valid commands, concat chains, handler flags,
            # canonical JSON envelope, inner proof schemas, and wire limits.
            (tmp / "clean.js").write_text(
                "const validConcat = 'ord resolve --take left --hunk ' + hId;\n"
                "const validTemplate = `ord proof verify --trust-anchors .ord/signers ${bundle}`;\n"
                "const validUndo = 'ord undo --run op_1234 --yes --json';\n"
                "const validHelp = 'ord proof verify --help';\n"
                "const validBareHelp = 'ord shelve show -h';\n"
                "const validEnvelope = JSON.stringify({ schema: 'ordinality.cli.v1', command: 'status', ok: true, data: {} });\n"
                "const validInner = { schema: 'pqvcs/change-proof/v1', alt: 'pqvcs/change-proof/v2' };\n"
                "const validWire = 'PCC_MAX_BYTES = 268,435,456 and PCC_V2_MAX_BYTES = 16,777,216';\n"
                "function handleLog(args) {\n"
                "  var idx = args.indexOf('--author');\n"
                "  return idx;\n"
                "}\n",
                encoding="utf-8",
            )
            clean_report = audit_directory(tmp)
            self.assertTrue(clean_report["passed"], clean_report)

            # 2. Negative fixtures covering all 6 blind-spot classes.
            (tmp / "drifted.js").write_text(
                # Class 2: Bare-command bypass (missing required positional/flags)
                "const bareVerify = 'ord proof verify';\n"
                "const bareShelve = 'ord shelve show';\n"
                # Class 3: Full JS + concatenation & template literal with trailing bad flag & # hunk comment
                "const concatBadFlag = 'ord log ' + '--actor' + ' agent';\n"
                "const concatHunkComment = 'ord resolve --take left ' + file + ' # hunk 1';\n"
                "const tmplBadFlag = `ord proof warrant --allow ${id}`;\n"
                # Class 4: Imperative JS handler flag extraction
                "function execCli(cmdHead, args) {\n"
                "  if (cmdHead === 'log') {\n"
                "    var a = args.indexOf('--actor');\n"
                "    var n = args.indexOf('--node');\n"
                "    return a + n;\n"
                "  }\n"
                "}\n"
                # Class 5: JSON envelope drift, unsupported --json command, draft inner proof schema, wrong wire constant
                "const badEnv = '{\"schema_version\":\"ordinality.cli.v1\",\"command\":\"status\",\"result\":{}}';\n"
                "const missingOkEnv = '{\"schema\":\"ordinality.cli.v1\",\"command\":\"status\",\"data\":{}}';\n"
                "const unsupportedJsonEnv = '{\"schema\":\"ordinality.cli.v1\",\"command\":\"completions\",\"ok\":true,\"data\":{}}';\n"
                "const draftProofSchema = 'ord/proof-show/v1-draft';\n"
                "const wrongWireLimit = bundle.envelopeBytes <= 1048576;\n"
                # Class 6: Runtime constraints & hidden commands
                "const verifyNoTrust = 'ord proof verify bundle.ocp';\n"
                "const undoJsonNoYes = 'ord undo --run op_1234 --json';\n"
                "const hiddenSparse = 'ord sparse list';\n"
                "const hiddenRehearsePr = 'ord rehearse pr 1786';\n",
                encoding="utf-8",
            )
            bad_report = audit_directory(tmp)
            self.assertFalse(bad_report["passed"])
            err_text = "\n".join(str(e.get("error", "")) for e in bad_report["errors"])
            self.assertIn("missing required positional argument for `ord proof verify`", err_text)
            self.assertIn("missing required positional argument for `ord shelve show`", err_text)
            self.assertIn("unknown flag `--actor`", err_text)
            self.assertIn("used instead of `--hunk <N>`", err_text)
            self.assertIn("unknown flag `--allow`", err_text)
            self.assertIn("imperative handler checks unknown flag `--actor`", err_text)
            self.assertIn("imperative handler checks unknown flag `--node`", err_text)
            self.assertIn("schema_version", err_text)
            self.assertIn('missing `"ok"`', err_text)
            self.assertIn("completions", err_text)
            self.assertIn("ord/proof-show/v1-draft", err_text)
            self.assertIn("1,048,576", err_text)
            self.assertIn("requires `--trust-anchors <PATH>` or `--repo <PATH>`", err_text)
            self.assertIn("requires `--yes`", err_text)
            self.assertIn("hidden `ord` subcommand `sparse`", err_text)
            self.assertIn("hidden `rehearse` subcommand `pr`", err_text)

    def test_key_list_json_support_matches_metadata_rs(self) -> None:
        from scripts.cli_contract_audit import audit_directory
        from scripts.cli_contract_json import JsonContract, command_supports_json, load_json_contract

        contract = load_json_contract()
        self.assertIsNone(contract.key_json_allowed_subcommands)
        self.assertTrue(command_supports_json(("key", "list"), set(), contract))
        self.assertTrue(command_supports_json(("key", "trust"), set(), contract))
        self.assertTrue(command_supports_json(("file", "show"), set(), contract))
        self.assertFalse(command_supports_json(("completions",), set(), contract))
        self.assertFalse(command_supports_json(("git", "lfs"), set(), contract))

        restricted = JsonContract(
            envelope_schema=contract.envelope_schema,
            unsupported_json_commands=frozenset(),
            key_json_allowed_subcommands=frozenset({"list"}),
            split_patch_rejects_json=True,
            proof_schemas=contract.proof_schemas,
            warrant_schema=contract.warrant_schema,
            pcc_max_bytes=contract.pcc_max_bytes,
            pcc_v2_max_bytes=contract.pcc_v2_max_bytes,
        )
        self.assertTrue(command_supports_json(("key", "list"), set(), restricted))
        self.assertFalse(command_supports_json(("key", "trust"), set(), restricted))

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "key_list.js").write_text(
                "const cmd = '$ ord key list --json';\n"
                "function buildKeyList(keys) {\n"
                "  return cliEnvelope('key list', { keys: keys });\n"
                "}\n",
                encoding="utf-8",
            )
            report = audit_directory(tmp)
            self.assertTrue(report["passed"], report["errors"])

    def test_workbench_cli_syntax_for_log_hunk_resolve_git_sparse_and_proof_verify(self) -> None:
        global_flags, commands = load_ord_cli_schema()

        for bad_cmd in (
            "ord log --actor agent",
            "ord log --node 4091",
        ):
            with self.subTest(bad_cmd=bad_cmd):
                err = validate_ord_command(bad_cmd, global_flags, commands)
                self.assertIsNotNone(err, f"Expected `{bad_cmd}` to fail validation")

        for good_cmd in (
            "ord log --author agent",
            "ord resolve --take ours --hunk 1 src/auth/token.rs",
            "ord resolve --take theirs --hunk 2 src/auth/token.rs",
            "ord resolve --mark-resolved src/auth/token.rs",
            "ord git sparse init --no-cone",
            "ord git sparse set --no-cone src/auth/**",
            "ord git sparse add Cargo.toml",
            "ord git sparse list",
            "ord git sparse disable",
            "ord shelve show wip-hunks",
            "ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers",
        ):
            with self.subTest(good_cmd=good_cmd):
                err = validate_ord_command(good_cmd, global_flags, commands)
                self.assertIsNone(err, f"Expected `{good_cmd}` to pass validation, got: {err}")

        self.assertNotIn("git sparse", CLI_SUBCOMMAND_PROTOTYPE_EXCLUSIONS)

        app_js = (PROTOTYPE_DIR / "app.js").read_text(encoding="utf-8")
        conflict_resolver_js = (PROTOTYPE_DIR / "view-conflict-resolver.js").read_text(encoding="utf-8")
        self.assertIn("--take ' + choice + ' --hunk ' + hunk.index", conflict_resolver_js)
        for source_text in (app_js, conflict_resolver_js):
            self.assertNotIn("# hunk ", source_text)
            self.assertNotIn("# combined hunk ", source_text)

        controls_js = (PROTOTYPE_DIR / "workbench-controls.js").read_text(encoding="utf-8")
        self.assertIn("ord git sparse init --no-cone", controls_js)
        self.assertNotIn("host.executeCommand('ord sparse ", controls_js)

        router_js = (PROTOTYPE_DIR / "command-router.js").read_text(encoding="utf-8")
        self.assertIn("ord git sparse list", router_js)
        self.assertIn("ord shelve show wip-hunks", router_js)
        self.assertIn("--trust-anchors .ord/signers", router_js)

        index_html = (PROTOTYPE_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn(
            'data-ord-cmd="ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers --evaluation-time 1797868330"',
            index_html,
        )

    def test_single_pass_cli_coverage_matches_legacy_regex_on_live_prototypes(self) -> None:
        _, commands = load_ord_cli_schema()
        visible_commands = {name: spec for name, spec in commands.items() if not spec.hidden}
        live_commands = sorted(visible_commands.keys())
        interactive_texts: list[tuple[str, str]] = []
        static_texts: list[tuple[str, str]] = []
        for path in collect_prototype_files(PROTOTYPE_DIR, CLI_SCAN_EXTENSIONS):
            rel = path.relative_to(PROTOTYPE_DIR).as_posix()
            text = path.read_text(encoding="utf-8", errors="ignore")
            if is_static_or_fixture_file(rel):
                static_texts.append((rel, text))
            else:
                interactive_texts.append((rel, text))

        report = audit_cli_family_prototype_coverage(PROTOTYPE_DIR)
        cmd_alt = "|".join(re.escape(cmd) for cmd in sorted(live_commands, key=len, reverse=True))
        cmd_re = re.compile(rf"(?=\bord\s+({cmd_alt})\b)")
        cmd_prefixes = {
            cmd: tuple(p for p in live_commands if cmd.startswith(f"{p}-"))
            for cmd in live_commands
        }
        interactive_cmd_hits: dict[str, list[str]] = {cmd: [] for cmd in live_commands}
        static_cmd_hits: dict[str, list[str]] = {cmd: [] for cmd in live_commands}
        for texts, bucket in ((interactive_texts, interactive_cmd_hits), (static_texts, static_cmd_hits)):
            for rel, text in texts:
                seen_cmds: set[str] = set()
                for match in cmd_re.finditer(text):
                    matched_cmd = match.group(1)
                    seen_cmds.add(matched_cmd)
                    seen_cmds.update(cmd_prefixes[matched_cmd])
                for matched_cmd in seen_cmds:
                    bucket[matched_cmd].append(rel)

        expected_covered_sources: dict[str, list[str]] = {}
        expected_doc_only_sources: dict[str, list[str]] = {}
        for cmd in live_commands:
            if interactive_cmd_hits[cmd]:
                expected_covered_sources[cmd] = interactive_cmd_hits[cmd]
            elif static_cmd_hits[cmd]:
                expected_doc_only_sources[cmd] = static_cmd_hits[cmd]

        self.assertEqual(report["covered_sources"], expected_covered_sources)
        self.assertEqual(report["doc_only_sources"], expected_doc_only_sources)
        self.assertEqual(report["interactive_file_count"], len(interactive_texts))
        self.assertEqual(report["static_file_count"], len(static_texts))

        covered_families = sorted(name for name in expected_covered_sources if visible_commands[name].subcommands)
        visible_subs_by_family: dict[str, list[str]] = {
            family: sorted(
                sub_name
                for sub_name, sub_spec in visible_commands[family].subcommands.items()
                if not sub_spec.hidden
            )
            for family in covered_families
        }
        all_subs = sorted(
            {sub for subs in visible_subs_by_family.values() for sub in subs},
            key=len,
            reverse=True,
        )
        interactive_sub_hits: dict[tuple[str, str], bool] = {}
        static_sub_hits: dict[tuple[str, str], list[str]] = {}
        if covered_families and all_subs:
            fam_alt = "|".join(re.escape(fam) for fam in sorted(covered_families, key=len, reverse=True))
            sub_alt = "|".join(re.escape(sub) for sub in all_subs)
            sub_re = re.compile(rf"(?=\bord\s+({fam_alt})\s+({sub_alt})\b)")
            valid_subs_set = {fam: set(subs) for fam, subs in visible_subs_by_family.items()}
            for rel, text in interactive_texts:
                for match in sub_re.finditer(text):
                    fam, sub = match.group(1), match.group(2)
                    if sub in valid_subs_set[fam]:
                        interactive_sub_hits[(fam, sub)] = True
                    for candidate in visible_subs_by_family[fam]:
                        if sub.startswith(f"{candidate}-"):
                            interactive_sub_hits[(fam, candidate)] = True
            for rel, text in static_texts:
                seen_pairs: set[tuple[str, str]] = set()
                for match in sub_re.finditer(text):
                    fam, sub = match.group(1), match.group(2)
                    if sub in valid_subs_set[fam]:
                        seen_pairs.add((fam, sub))
                    for candidate in visible_subs_by_family[fam]:
                        if sub.startswith(f"{candidate}-"):
                            seen_pairs.add((fam, candidate))
                for pair in seen_pairs:
                    static_sub_hits.setdefault(pair, []).append(rel)

        expected_sub_covered: dict[str, list[str]] = {}
        expected_doc_only_sub_sources: dict[str, list[str]] = {}
        for family in covered_families:
            covered_subs: list[str] = []
            for sub in visible_subs_by_family[family]:
                if interactive_sub_hits.get((family, sub)):
                    covered_subs.append(sub)
                else:
                    hits = static_sub_hits.get((family, sub), [])
                    if hits:
                        expected_doc_only_sub_sources[f"{family} {sub}"] = hits
            expected_sub_covered[family] = covered_subs

        self.assertEqual(report["subcommand_covered"], expected_sub_covered)
        self.assertEqual(report["doc_only_subcommand_sources"], expected_doc_only_sub_sources)

    def test_single_pass_token_index_matches_legacy_regex_on_edge_cases(self) -> None:
        samples = (
            "ord status\nord diff",
            "ord ord status",
            "ord git-custom",
            "ord git-custom status",
            "ord git- status",
            "ord   git\t\n  status",
            "ord key export-manifest-extra",
            "ord range-diff --json",
            "word status record diff ord_status",
            "ord status_extra ord git_custom",
            "ord --help ord.status ord/diff",
            "ord pr\ncreate\nord pr list-all",
        )
        probe_commands = ("status", "diff", "ord", "git", "git-custom", "key", "range-diff", "pr")
        probe_subcommands = (
            ("git", "status"),
            ("git-custom", "status"),
            ("key", "export"),
            ("key", "export-manifest"),
            ("key", "export-manifest-extra"),
            ("pr", "create"),
            ("pr", "list"),
            ("pr", "list-all"),
            ("status", "ord"),
            ("ord", "status"),
        )
        for sample in samples:
            cmds_seen, subs_seen = _index_ord_commands(sample)
            for cmd in probe_commands:
                expected = bool(re.search(rf"\bord\s+{re.escape(cmd)}\b", sample))
                with self.subTest(sample=sample, cmd=cmd):
                    self.assertEqual(cmd in cmds_seen, expected)
            for family, sub in probe_subcommands:
                expected = bool(re.search(rf"\bord\s+{re.escape(family)}\s+{re.escape(sub)}\b", sample))
                with self.subTest(sample=sample, sub=f"{family} {sub}"):
                    self.assertEqual((family, sub) in subs_seen, expected)

    def test_single_pass_panel_index_matches_per_panel_parser_and_parses_once_in_audit(self) -> None:
        html_text = (PROTOTYPE_DIR / "index.html").read_text(encoding="utf-8")
        app_js_text = prototype_audit.read_prototype_sources(prototype_audit.APP_SCRIPT_FILES)
        panel_index = index_panel_interactive_controls(html_text)
        for name, marker in CORE_VIEWS:
            with self.subTest(view=name):
                legacy = is_core_view_covered(name, marker, html_text, app_js_text)
                indexed = is_core_view_covered(name, marker, html_text, app_js_text, panel_index=panel_index)
                self.assertEqual(indexed, legacy)
                if marker.startswith('data-view-panel="'):
                    self.assertEqual(
                        panel_has_interactive_controls(name, html_text, app_js_text, panel_index=panel_index),
                        panel_has_interactive_controls(name, html_text, app_js_text),
                    )

        synthetic_html = (
            '<section data-view-panel="outer"><div id="outer-mount"></div>'
            '<section data-view-panel="inner"><button>Run</button></section></section>'
            '<section data-view-panel="passive"><p>Static only</p></section>'
            '<section data-view-panel="js-bound"><div id="js-target"></div></section>'
            '<section data-view-panel="split"><p>First</p></section>'
            '<section data-view-panel="split"><a href="#go">Second</a></section>'
        )
        synthetic_js = 'document.getElementById("js-target").addEventListener("click", () => {});'
        synthetic_index = index_panel_interactive_controls(synthetic_html)
        for panel in ("outer", "inner", "passive", "js-bound", "split", "missing"):
            with self.subTest(synthetic_panel=panel):
                self.assertEqual(
                    panel_has_interactive_controls(panel, synthetic_html, synthetic_js, panel_index=synthetic_index),
                    panel_has_interactive_controls(panel, synthetic_html, synthetic_js),
                )

        ok_report: dict[str, object] = {
            "passed": True,
            "error_count": 0,
            "errors": [],
            "violation_count": 0,
            "violations": [],
            "staging_violation_count": 0,
            "staging_violations": [],
            "uncategorized_count": 0,
        }
        with (
            patch(
                "docs.prototypes.prototype_audit.index_panel_interactive_controls",
                wraps=index_panel_interactive_controls,
            ) as mock_index,
            patch(
                "docs.prototypes.prototype_audit_a11y._AllPanelsInteractiveControlParser",
                wraps=prototype_audit_a11y._AllPanelsInteractiveControlParser,
            ) as mock_parser,
            patch("docs.prototypes.prototype_audit.audit_prototype_html_a11y", return_value=[]),
            patch("docs.prototypes.prototype_audit.audit_walkthrough_structural_a11y", return_value=[]),
            patch("docs.prototypes.prototype_audit.audit_home_workbench", return_value=ok_report),
            patch("docs.prototypes.prototype_audit.audit_token_contrast", return_value=ok_report),
            patch("docs.prototypes.prototype_audit.audit_forbidden_crypto", return_value=ok_report),
            patch("docs.prototypes.prototype_audit.audit_prototype_cli_contract", return_value=ok_report),
            patch("docs.prototypes.prototype_audit.audit_cli_commands", return_value=ok_report),
            patch("docs.prototypes.prototype_audit.audit_cli_family_prototype_coverage", return_value=ok_report),
            patch("docs.prototypes.prototype_audit.audit_json_envelopes", return_value=ok_report),
            patch("docs.prototypes.prototype_audit.audit_readme_anchors", return_value=ok_report),
            patch("docs.prototypes.prototype_audit.audit_walkthrough_pages", return_value=ok_report),
            patch("docs.prototypes.prototype_audit.audit_html_dag_viewer", return_value=ok_report),
            patch("docs.prototypes.prototype_audit.audit_html_rehearse_viewer", return_value=ok_report),
            patch("docs.prototypes.prototype_audit.audit_html_op_timeline_viewer", return_value=ok_report),
            patch("docs.prototypes.prototype_audit.audit_html_shared_viewer", return_value=ok_report),
            patch("docs.prototypes.prototype_audit.audit_site_assets", return_value=ok_report),
            patch("docs.prototypes.prototype_audit.audit_design_tokens", return_value=ok_report),
            patch("docs.prototypes.prototype_audit.audit_control_states", return_value=ok_report),
            patch("docs.prototypes.prototype_audit.audit_distribution_honesty", return_value=[]),
        ):
            report = prototype_audit.audit()
            self.assertTrue(report["passed"], report)
            self.assertEqual(mock_index.call_count, 1)
            self.assertEqual(mock_parser.call_count, 1)

    def test_hidden_commands_rejected_in_interactive_prototypes_only(self) -> None:
        global_flags, commands = load_ord_cli_schema()
        self.assertTrue(commands["sparse"].hidden)
        self.assertTrue(commands["rehearse"].subcommands["pr"].hidden)
        self.assertFalse(commands["hosted"].hidden)
        self.assertFalse(commands["git"].subcommands["sparse"].hidden)
        self.assertFalse(commands["pr"].subcommands["view"].hidden)

        self.assertIsNotNone(
            validate_ord_command("ord sparse list", global_flags, commands, reject_hidden=True)
        )
        self.assertIsNotNone(
            validate_ord_command("ord rehearse pr 1786", global_flags, commands, reject_hidden=True)
        )
        self.assertIsNone(
            validate_ord_command("ord git sparse list", global_flags, commands, reject_hidden=True)
        )
        self.assertIsNone(
            validate_ord_command("ord pr view 1786", global_flags, commands, reject_hidden=True)
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "controls.js").write_text(
                "host.executeCommand('ord sparse list');\n"
                "host.executeCommand('ord rehearse pr 1786');\n",
                encoding="utf-8",
            )
            (tmp / "README.md").write_text(
                "Legacy shims `ord sparse list` and `ord rehearse pr 1786` are deprecated.\n",
                encoding="utf-8",
            )
            report = audit_cli_commands(tmp)
            self.assertFalse(report["passed"])
            self.assertEqual(report["error_count"], 2, report)
            err_files = {e["file"] for e in report["errors"]}
            self.assertEqual(err_files, {"controls.js"}, report)

    def test_prose_closing_quote_does_not_capture_trailing_does_not_support_flags(self) -> None:
        from scripts.cli_contract_audit import audit_directory
        from scripts.cli_contract_audit import extract_ord_commands_from_text as shared_extract

        prose_js = (
            "const msg1 = \"Error: 'ord split -p' does not support --json\";\n"
            "const msg2 = 'Error: \"ord split -p\" does not support --json';\n"
            "const msg3 = 'Error: `ord split -p` does not support --json';\n"
            "const msg4 = 'Error: ord split -p does not support --json';\n"
            "const msg5 = \"Run 'ord split -p' in interactive mode (not --json).\";\n"
            "const msg6 = \"Use 'ord save -m \\\"fix bug\\\"' to record changes.\";\n"
        )
        for label, extractor in (
            ("shared", shared_extract),
            ("prototype_content", extract_ord_commands_from_text),
        ):
            with self.subTest(extractor=label):
                cmds = [cmd for _, cmd in extractor(Path("hunk-patch-engine.js"), prose_js)]
                self.assertFalse(any("--json" in c for c in cmds), cmds)
                self.assertFalse(any("does not support" in c for c in cmds), cmds)
                self.assertIn("ord split -p", cmds)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "hunk-patch-engine.js").write_text(prose_js, encoding="utf-8")
            shared_report = audit_directory(tmp)
            self.assertTrue(shared_report["passed"], shared_report)
            content_report = audit_cli_commands(tmp)
            self.assertTrue(content_report["passed"], content_report)

            # Invalid flags inside the quoted command itself must still be caught.
            (tmp / "bad-quoted.js").write_text(
                "const bad1 = \"Run 'ord split -p --json' to test.\";\n"
                "const bad2 = \"Run 'ord log --actor agent' to inspect.\";\n",
                encoding="utf-8",
            )
            bad_report = audit_directory(tmp)
            self.assertFalse(bad_report["passed"])
            err_text = "\n".join(str(e.get("error", "")) for e in bad_report["errors"])
            self.assertIn("does not support `--json`", err_text)
            self.assertIn("unknown flag `--actor`", err_text)


if __name__ == "__main__":
    unittest.main()
