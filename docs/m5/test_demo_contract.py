#!/usr/bin/env python3
"""Contract and harness self-tests for M5-0.1."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]

from docs.m5 import demo_contract

MANIFEST_PATH = REPO / "docs" / "m5" / "demo-contract-manifest.json"
DOC_PATH = REPO / "docs" / "m5" / "demo-contract.md"
RUNNER_PATH = REPO / "docs" / "m5" / "demo_contract.py"
SH_PATH = REPO / "scripts" / "m5-demo-contract.sh"
PS1_PATH = REPO / "scripts" / "m5-demo-contract.ps1"
DEMAND_KIT_PATH = REPO / "docs" / "m5" / "demand-test-kit.md"
FIVE_MINUTE_DEMO_PATH = REPO / "docs" / "guides" / "five-minute-demo.md"


def load_manifest() -> dict:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


class ContractManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = load_manifest()

    def test_manifest_identity_and_budget(self) -> None:
        self.assertEqual(self.manifest["schema"], demo_contract.CONTRACT_SCHEMA)
        self.assertEqual(self.manifest["task"], "M5-0.1")
        self.assertEqual(self.manifest["status"], "frozen-review-oracle")
        self.assertEqual(self.manifest["timeBudgetSeconds"], demo_contract.TIME_BUDGET_SECONDS)

    def test_six_required_steps_in_order(self) -> None:
        steps = self.manifest["steps"]
        self.assertEqual([step["id"] for step in steps], [1, 2, 3, 4, 5, 6])
        self.assertTrue(all(step["required"] for step in steps))
        self.assertIn("fresh repository", steps[0]["name"])
        self.assertIn("positive in-scope", steps[1]["name"])
        self.assertIn("proof-producing", steps[2]["name"])
        self.assertIn("fresh-process", steps[3]["name"])
        self.assertIn("out-of-scope refusal", steps[4]["name"])
        self.assertIn("network unavailable", steps[5]["name"])

    def test_actor_and_warrant_scope(self) -> None:
        actor = self.manifest["actor"]
        self.assertEqual(actor["agentName"], "demo")
        self.assertEqual(actor["positivePath"], demo_contract.ALLOWED_PATH)
        self.assertEqual(actor["outOfScopePath"], demo_contract.OUT_OF_SCOPE_PATH)
        refusal = self.manifest["steps"][4]["expectedRefusal"]
        self.assertEqual(refusal["code"], "ERR_ACW_SCOPE")
        self.assertEqual(refusal["field"], "warrant.paths")
        self.assertEqual(refusal["path"], demo_contract.OUT_OF_SCOPE_PATH)
        self.assertEqual(refusal["expected_scope"], [demo_contract.ALLOWED_PATH])

    def test_evidence_and_zero_mutation_fields_match_runner(self) -> None:
        step4 = self.manifest["steps"][3]
        self.assertEqual(tuple(step4["evidenceCategories"]), demo_contract.EVIDENCE_CATEGORIES)
        zero = self.manifest["zeroMutationFields"]
        self.assertEqual(tuple(zero["durableAcceptance"]), demo_contract.ZERO_DURABLE_FIELDS)
        self.assertEqual(tuple(zero["gitPublication"]), demo_contract.ZERO_GIT_FIELDS)

    def test_wire_schemas_match_runner(self) -> None:
        wires = self.manifest["wireContracts"]
        self.assertEqual(wires["cliEnvelope"], "ordinality.cli.v1")
        self.assertEqual(wires["legacyProofJsonEnv"], "ORD_LEGACY_PROOF_JSON=1")
        self.assertEqual(wires["proofBundle"], "pqvcs/change-proof/v1")
        self.assertEqual(wires["agentChangeWarrant"], "pqvcs/agent-change-warrant/v1")
        self.assertEqual(wires["proofCreateResult"], demo_contract.CREATE_SCHEMA)
        self.assertEqual(wires["proofRefusal"], demo_contract.REFUSAL_SCHEMA)
        self.assertEqual(wires["proofVerifyResult"], demo_contract.VERIFY_SCHEMA)
        self.assertEqual(wires["harnessResult"], demo_contract.RESULT_SCHEMA)

    def test_manifest_documents_legacy_env_and_verify_flags(self) -> None:
        step1_env = self.manifest["steps"][0]["environment"]
        self.assertEqual(step1_env["ORD_LEGACY_PROOF_JSON"], "1")
        step4_cmd = self.manifest["steps"][3]["command"]
        self.assertIn("--trust-anchors", step4_cmd)
        self.assertIn("--evaluation-time", step4_cmd)
        step6_cmds = "\n".join(self.manifest["steps"][5]["commands"])
        self.assertIn("--trust-anchors", step6_cmds)
        self.assertIn("--evaluation-time", step6_cmds)

    def test_no_committed_key_or_nonce_literals(self) -> None:
        manifest_text = MANIFEST_PATH.read_text(encoding="utf-8")
        runner_text = RUNNER_PATH.read_text(encoding="utf-8")
        for forbidden in ("BEGIN PRIVATE KEY", "BEGIN ML-DSA", "hard-coded nonce"):
            self.assertNotIn(forbidden, manifest_text)
            self.assertNotIn(forbidden, runner_text)


class HarnessValidationTests(unittest.TestCase):
    def valid_refusal(self) -> dict:
        return {
            "schema": demo_contract.REFUSAL_SCHEMA,
            "accepted": False,
            "code": "ERR_ACW_SCOPE",
            "field": "warrant.paths",
            "path": demo_contract.OUT_OF_SCOPE_PATH,
            "rule": "canonical-path-coverage",
            "expected_scope": [demo_contract.ALLOWED_PATH],
            "next_action": demo_contract.EXPECTED_NEXT_ACTION,
            "evidence": {
                "repository": {"status": "verified"},
                "proposal": {"status": "verified"},
                "policy": {"status": "verified"},
                "warrant": {"status": "refused"},
                "authorization": {"status": "not_checked"},
                "integration": {"status": "not_checked"},
                "durability": {"status": "not_checked"},
                "publication": {"status": "not_checked"},
            },
        }

    def test_expected_refusal_is_accepted(self) -> None:
        demo_contract.validate_refusal(self.valid_refusal())

    def test_wrong_refusal_code_fails_closed(self) -> None:
        refusal = self.valid_refusal()
        refusal["code"] = "ERR_ACW_ONE_USE"
        with self.assertRaises(demo_contract.HarnessFailure) as raised:
            demo_contract.validate_refusal(refusal)
        self.assertEqual(raised.exception.code, "ERR_M5_NEGATIVE_REFUSAL")

    def test_success_shaped_refusal_fails_closed(self) -> None:
        refusal = self.valid_refusal()
        refusal["proof_path"] = ".ord/proofs/fake.ocp"
        with self.assertRaises(demo_contract.HarnessFailure):
            demo_contract.validate_refusal(refusal)

    def test_zero_mutation_comparison(self) -> None:
        before = {
            "ordinal_head_revision": "revision-a",
            "save_operations": 1,
            "proof_tree_digest": "digest-a",
            "object_tree_digest": "objects-a",
            "git_head": "git-a",
            "git_refs_digest": "refs-a",
            "git_commit_count": 2,
            "git_mapping_digest": "mapping-a",
            "git_export_operations": 1,
            "operation_type_counts": {"save": 1, "git export": 1},
        }
        after = dict(before)
        after["operation_type_counts"] = {
            "save": 1,
            "git export": 1,
            "run end": 1,
        }
        self.assertEqual(
            demo_contract.assert_zero_mutations(before, after),
            {"durable_acceptance": [], "git_publication": []},
        )
        after["operation_type_counts"]["snapshot"] = 1
        with self.assertRaises(demo_contract.HarnessFailure) as raised:
            demo_contract.assert_zero_mutations(before, after)
        self.assertEqual(raised.exception.code, "ERR_M5_ZERO_MUTATION")
        del after["operation_type_counts"]["snapshot"]
        after["operation_type_counts"]["save"] = 2
        with self.assertRaises(demo_contract.HarnessFailure) as raised:
            demo_contract.assert_zero_mutations(before, after)
        self.assertEqual(raised.exception.code, "ERR_M5_ZERO_MUTATION")
        after["operation_type_counts"]["save"] = 1
        after["git_commit_count"] = 3
        with self.assertRaises(demo_contract.HarnessFailure) as raised:
            demo_contract.assert_zero_mutations(before, after)
        self.assertEqual(raised.exception.code, "ERR_M5_ZERO_MUTATION")


    def test_windows_offline_runner_command_line_parsing(self) -> None:
        cases = (
            (
                r"C:\tools\isolate.exe --net",
                [r"C:\tools\isolate.exe", "--net"],
            ),
            (
                r'"C:\Program Files\isolate.exe" --net',
                [r"C:\Program Files\isolate.exe", "--net"],
            ),
            (
                'runner "a b" plain',
                ["runner", "a b", "plain"],
            ),
            (
                'runner "a\\"b"',
                ["runner", 'a"b'],
            ),
        )
        for command_line, expected in cases:
            self.assertEqual(demo_contract.split_windows_command_line(command_line), expected)

    def test_offline_runner_command_line_parsing(self) -> None:
        self.assertEqual(
            demo_contract.split_command_prefix('runner --flag "two words"'),
            ["runner", "--flag", "two words"],
        )

    def test_split_command_prefix_propagates_value_error_on_unbalanced_quotes(self) -> None:
        with mock.patch.object(demo_contract.harness_common.os, "name", "posix"):
            with self.assertRaises(ValueError):
                demo_contract.split_command_prefix('runner "unterminated')

    def test_base_env_does_not_create_keys_dir_or_reject_hosted_env(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name)
            with mock.patch.dict(os.environ, {"ORD_HOSTED_ACCOUNT": "ignored-in-m5"}, clear=False):
                env = demo_contract.base_env(root)
            self.assertFalse((root / "keys").exists())
            self.assertEqual(env["PQVCS_KEY_DIR"], str(root / "keys"))
            self.assertTrue((root / "empty-gitconfig").is_file())
            self.assertEqual(env["GIT_AUTHOR_NAME"], "Ordinality Demo")
            self.assertEqual(env["GIT_AUTHOR_EMAIL"], "demo@ord.invalid")

    def test_precheck_archive_dir_rejects_file_path_without_running_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            not_a_dir = Path(temp_name) / "existing-file"
            not_a_dir.write_text("occupied\n", encoding="utf-8")
            stdout = io.StringIO()
            stderr = io.StringIO()
            with (
                mock.patch.object(
                    demo_contract,
                    "run_contract_detailed",
                    side_effect=AssertionError("run_contract_detailed should not be called"),
                ),
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                returncode = demo_contract.main(
                    ["--mode", "self-test", "--json", "--archive-dir", str(not_a_dir)]
                )
            self.assertNotEqual(returncode, 0)
            refusal = json.loads(stderr.getvalue())
            self.assertEqual(refusal["schema"], demo_contract.RESULT_SCHEMA)
            self.assertFalse(refusal["passed"])
            self.assertEqual(refusal["code"], "ERR_M5_ARCHIVE_WRITE")

    def test_precheck_archive_dir_does_not_create_dir_when_contract_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            archive = Path(temp_name) / "not-created"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                returncode = demo_contract.main(
                    ["--ord", "definitely-not-an-ord-binary", "--json", "--archive-dir", str(archive)]
                )
            self.assertNotEqual(returncode, 0)
            self.assertFalse(archive.exists())
            refusal = json.loads(stderr.getvalue())
            self.assertEqual(refusal["code"], "ERR_M5_COMMAND_MISSING")
            self.assertIn(
                "cargo build --locked --profile release-dist -p pqvcs-cli -p pqvcs-sign",
                refusal["next_action"],
            )

    def test_select_ord_bin_prefers_release_dist_over_release_and_debug(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name)
            release_dist_bin = root / "target" / "release-dist" / "ord"
            release_bin = root / "target" / "release" / "ord"
            debug_bin = root / "target" / "debug" / "ord"
            for candidate in (release_dist_bin, release_bin, debug_bin):
                candidate.parent.mkdir(parents=True)
                candidate.write_text("", encoding="utf-8")
            selected = demo_contract.select_ord_bin(
                None, env={}, is_windows=False, base_dir=root
            )
            self.assertEqual(selected, str(release_dist_bin))

    def test_select_ord_bin_prefers_release_over_debug(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name)
            release_bin = root / "target" / "release" / "ord"
            debug_bin = root / "target" / "debug" / "ord"
            release_bin.parent.mkdir(parents=True)
            debug_bin.parent.mkdir(parents=True)
            release_bin.write_text("", encoding="utf-8")
            debug_bin.write_text("", encoding="utf-8")
            selected = demo_contract.select_ord_bin(
                None, env={}, is_windows=False, base_dir=root
            )
            self.assertEqual(selected, str(release_bin))

    def test_select_ord_bin_falls_back_to_debug_when_release_missing(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name)
            debug_bin = root / "target" / "debug" / "ord"
            debug_bin.parent.mkdir(parents=True)
            debug_bin.write_text("", encoding="utf-8")
            selected = demo_contract.select_ord_bin(
                None, env={}, is_windows=False, base_dir=root
            )
            self.assertEqual(selected, str(debug_bin))

    def test_select_ord_bin_handles_windows_exe_candidates(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name)
            release_dist_exe = root / "target" / "release-dist" / "ord.exe"
            release_exe = root / "target" / "release" / "ord.exe"
            debug_exe = root / "target" / "debug" / "ord.exe"
            debug_exe.parent.mkdir(parents=True)
            debug_exe.write_text("", encoding="utf-8")
            self.assertEqual(
                demo_contract.select_ord_bin(None, env={}, is_windows=True, base_dir=root),
                str(debug_exe),
            )
            release_exe.parent.mkdir(parents=True)
            release_exe.write_text("", encoding="utf-8")
            self.assertEqual(
                demo_contract.select_ord_bin(None, env={}, is_windows=True, base_dir=root),
                str(release_exe),
            )
            release_dist_exe.parent.mkdir(parents=True)
            release_dist_exe.write_text("", encoding="utf-8")
            self.assertEqual(
                demo_contract.select_ord_bin(None, env={}, is_windows=True, base_dir=root),
                str(release_dist_exe),
            )

    def test_select_ord_bin_precedence_cli_over_env_over_autodetect(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name)
            release_bin = root / "target" / "release" / "ord"
            release_bin.parent.mkdir(parents=True)
            release_bin.write_text("", encoding="utf-8")
            self.assertEqual(
                demo_contract.select_ord_bin(
                    "/explicit/ord",
                    env={"ORD_BIN": "/env/ord"},
                    is_windows=False,
                    base_dir=root,
                ),
                "/explicit/ord",
            )
            self.assertEqual(
                demo_contract.select_ord_bin(
                    None,
                    env={"ORD_BIN": "/env/ord"},
                    is_windows=False,
                    base_dir=root,
                ),
                "/env/ord",
            )
            self.assertEqual(
                demo_contract.select_ord_bin(
                    None,
                    env={"ORD_BIN": ""},
                    is_windows=False,
                    base_dir=root,
                ),
                str(release_bin),
            )

    def test_select_ord_bin_falls_back_to_path_when_target_missing(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name)
            path_dir = root / "bin"
            path_dir.mkdir()
            host_is_windows = os.name == "nt" or sys.platform == "win32"
            path_ord = path_dir / ("ord.exe" if host_is_windows else "ord")
            path_ord.write_text("#!/bin/sh\n", encoding="utf-8")
            if not host_is_windows:
                path_ord.chmod(0o755)
            selected = demo_contract.select_ord_bin(
                None,
                env={"PATH": str(path_dir)},
                is_windows=host_is_windows,
                base_dir=root,
            )
            self.assertEqual(selected, str(path_ord))

    def test_select_ord_bin_prefers_local_build_artifacts_over_path(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name)
            path_dir = root / "bin"
            path_dir.mkdir()
            path_ord = path_dir / "ord"
            path_ord.write_text("#!/bin/sh\n", encoding="utf-8")
            path_ord.chmod(0o755)
            debug_bin = root / "target" / "debug" / "ord"
            debug_bin.parent.mkdir(parents=True)
            debug_bin.write_text("", encoding="utf-8")
            self.assertEqual(
                demo_contract.select_ord_bin(
                    None,
                    env={"PATH": str(path_dir)},
                    is_windows=False,
                    base_dir=root,
                ),
                str(debug_bin),
            )
            release_bin = root / "target" / "release" / "ord"
            release_bin.parent.mkdir(parents=True)
            release_bin.write_text("", encoding="utf-8")
            self.assertEqual(
                demo_contract.select_ord_bin(
                    None,
                    env={"PATH": str(path_dir)},
                    is_windows=False,
                    base_dir=root,
                ),
                str(release_bin),
            )

    def test_default_ord_next_action_mentions_path_flag_and_cargo(self) -> None:
        self.assertIn("PATH", demo_contract.DEFAULT_ORD_NEXT_ACTION)
        self.assertIn("--ord /path/to/ord", demo_contract.DEFAULT_ORD_NEXT_ACTION)
        self.assertIn(
            "cargo build --locked --profile release-dist -p pqvcs-cli -p pqvcs-sign",
            demo_contract.DEFAULT_ORD_NEXT_ACTION,
        )

    def test_is_linux_network_isolated_accepts_loopback_only_and_rejects_networked(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name)
            sys_net = root / "sys_class_net"
            lo_dir = sys_net / "lo"
            lo_dir.mkdir(parents=True)
            (lo_dir / "type").write_text("772\n", encoding="utf-8")

            proc_route = root / "route"
            proc_route.write_text(
                "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n",
                encoding="utf-8",
            )
            proc_ipv6 = root / "ipv6_route"
            proc_ipv6.write_text(
                "00000000000000000000000000000001 80 00000000000000000000000000000000 00 "
                "00000000000000000000000000000000 00000000 00000003 00000000 80200001 lo\n",
                encoding="utf-8",
            )

            self.assertTrue(
                demo_contract.harness_common.is_linux_network_isolated(
                    sys_class_net=sys_net,
                    proc_net_route=proc_route,
                    proc_net_ipv6_route=proc_ipv6,
                )
            )
            # Also accepted when ipv6_route does not exist (IPv6 disabled).
            self.assertTrue(
                demo_contract.harness_common.is_linux_network_isolated(
                    sys_class_net=sys_net,
                    proc_net_route=proc_route,
                    proc_net_ipv6_route=root / "missing_ipv6_route",
                )
            )

            # Administratively down kernel fallback tunnel device (e.g. sit0) is allowed.
            sit0_dir = sys_net / "sit0"
            sit0_dir.mkdir()
            (sit0_dir / "type").write_text("776\n", encoding="utf-8")
            (sit0_dir / "flags").write_text("0x80\n", encoding="utf-8")
            (sit0_dir / "operstate").write_text("down\n", encoding="utf-8")
            self.assertTrue(
                demo_contract.harness_common.is_linux_network_isolated(
                    sys_class_net=sys_net,
                    proc_net_route=proc_route,
                    proc_net_ipv6_route=proc_ipv6,
                )
            )
            # If sit0 is brought up, fail closed.
            (sit0_dir / "flags").write_text("0x81\n", encoding="utf-8")
            self.assertFalse(
                demo_contract.harness_common.is_linux_network_isolated(
                    sys_class_net=sys_net,
                    proc_net_route=proc_route,
                    proc_net_ipv6_route=proc_ipv6,
                )
            )
            (sit0_dir / "flags").write_text("0x80\n", encoding="utf-8")

            # Non-loopback IPv6 route must fail closed.
            proc_ipv6.write_text(
                "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 "
                "00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n",
                encoding="utf-8",
            )
            self.assertFalse(
                demo_contract.harness_common.is_linux_network_isolated(
                    sys_class_net=sys_net,
                    proc_net_route=proc_route,
                    proc_net_ipv6_route=proc_ipv6,
                )
            )

            # Non-loopback IPv4 route must fail closed.
            proc_route.write_text(
                "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
                "eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n",
                encoding="utf-8",
            )
            self.assertFalse(
                demo_contract.harness_common.is_linux_network_isolated(
                    sys_class_net=sys_net,
                    proc_net_route=proc_route,
                    proc_net_ipv6_route=None,
                )
            )

            # Restore empty route table, add non-loopback interface -> must fail closed.
            proc_route.write_text(
                "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n",
                encoding="utf-8",
            )
            eth0_dir = sys_net / "eth0"
            eth0_dir.mkdir()
            (eth0_dir / "type").write_text("1\n", encoding="utf-8")
            self.assertFalse(
                demo_contract.harness_common.is_linux_network_isolated(
                    sys_class_net=sys_net,
                    proc_net_route=proc_route,
                    proc_net_ipv6_route=None,
                )
            )

            # Missing /sys/class/net or /proc/net/route must fail closed.
            self.assertFalse(
                demo_contract.harness_common.is_linux_network_isolated(
                    sys_class_net=root / "missing_net",
                    proc_net_route=proc_route,
                    proc_net_ipv6_route=None,
                )
            )
            self.assertFalse(
                demo_contract.harness_common.is_linux_network_isolated(
                    sys_class_net=sys_net,
                    proc_net_route=root / "missing_route",
                    proc_net_ipv6_route=None,
                )
            )

    def test_resolve_offline_command_detects_linux_container_network_none(self) -> None:
        demo_contract.harness_common.reset_linux_unshare_probe_cache()
        self.addCleanup(demo_contract.harness_common.reset_linux_unshare_probe_cache)

        def failing_probe(
            argv: list[str], cwd: Path, env: dict[str, str]
        ) -> demo_contract.CommandResult:
            return demo_contract.CommandResult(
                argv=argv, cwd=cwd, exit_code=1, stdout="", stderr="unshare: EPERM"
            )

        command = ["/usr/local/bin/ord", "proof", "verify", "proof.ocp", "--json"]
        with (
            mock.patch.object(demo_contract.harness_common.sys, "platform", "linux"),
            mock.patch.object(
                demo_contract.harness_common.shutil, "which", return_value="/usr/bin/unshare"
            ),
            mock.patch.object(
                demo_contract.harness_common, "is_linux_network_isolated", return_value=True
            ),
        ):
            resolved, label = demo_contract.harness_common.resolve_offline_command(
                command,
                offline_runner="",
                probe_cwd=Path("."),
                env={"PATH": "/usr/bin"},
                split_prefix=demo_contract.split_command_prefix,
                run_probe=failing_probe,
                empty_code="ERR_M5_OFFLINE_RUNNER_EMPTY",
                empty_detail="empty",
                unavailable_code="ERR_M5_OFFLINE_ISOLATION_UNAVAILABLE",
            )
        self.assertEqual(resolved, command)
        self.assertEqual(label, "linux-container-network-none")

    def test_resolve_offline_command_fails_closed_with_network_none_hint_when_networked(self) -> None:
        demo_contract.harness_common.reset_linux_unshare_probe_cache()
        self.addCleanup(demo_contract.harness_common.reset_linux_unshare_probe_cache)

        def failing_probe(
            argv: list[str], cwd: Path, env: dict[str, str]
        ) -> demo_contract.CommandResult:
            return demo_contract.CommandResult(
                argv=argv, cwd=cwd, exit_code=1, stdout="", stderr="unshare: EPERM"
            )

        with (
            mock.patch.object(demo_contract.harness_common.sys, "platform", "linux"),
            mock.patch.object(
                demo_contract.harness_common.shutil, "which", return_value="/usr/bin/unshare"
            ),
            mock.patch.object(
                demo_contract.harness_common, "is_linux_network_isolated", return_value=False
            ),
        ):
            with self.assertRaises(demo_contract.HarnessFailure) as raised:
                demo_contract.harness_common.resolve_offline_command(
                    ["/usr/local/bin/ord", "proof", "verify", "proof.ocp", "--json"],
                    offline_runner="",
                    probe_cwd=Path("."),
                    env={"PATH": "/usr/bin"},
                    split_prefix=demo_contract.split_command_prefix,
                    run_probe=failing_probe,
                    empty_code="ERR_M5_OFFLINE_RUNNER_EMPTY",
                    empty_detail="empty",
                    unavailable_code="ERR_M5_OFFLINE_ISOLATION_UNAVAILABLE",
                )
        self.assertEqual(raised.exception.code, "ERR_M5_OFFLINE_ISOLATION_UNAVAILABLE")
        self.assertIn("--network=none", raised.exception.next_action)
        self.assertIn("--offline-runner", raised.exception.next_action)

    def test_render_human_fallback_includes_key_summary_fields(self) -> None:
        for production_evidence, expected_mode in (
            (True, "compiled ord binary (local preview)"),
            (False, "harness self-test rehearsal (simulated binary)"),
        ):
            summary = {
                "production_evidence": production_evidence,
                "proof_digest": "sha384:" + "0" * 96,
                "negative_code": "ERR_ACW_SCOPE",
                "offline_identical": True,
                "elapsed_seconds": 1.25,
                "time_budget_seconds": 300,
                "steps": [{"step": 1, "name": "fresh repository and disposable key store", "status": "passed"}],
            }
            rendered = demo_contract.render_human(summary)
            for required in (
                f"Ordinality five-minute demo passed ({expected_mode})",
                "proof fingerprint (SHA-384 digest): sha384:",
                "durable receipt: present",
                "negative refusal: ERR_ACW_SCOPE",
                "zero durable acceptance mutations: yes",
                "zero Git publication mutations: yes",
                "offline copied-bundle verification identical: true",
            ):
                self.assertIn(required, rendered)
            lowered = rendered.lower()
            self.assertNotIn("demand-test", lowered)
            self.assertNotIn("production evidence", lowered)
            self.assertNotIn("M5-0.1", rendered)


class HarnessArtifactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._shared_temp = tempfile.TemporaryDirectory()
        cls.shared_temp_name = cls._shared_temp.name
        cls.shared_archive = Path(cls.shared_temp_name) / "archive"
        env = dict(os.environ)
        existing_pp = env.get("PYTHONPATH")
        env["PYTHONPATH"] = f"{REPO}{os.pathsep}{existing_pp}" if existing_pp else str(REPO)
        cls.shared_proc = subprocess.run(
            [
                sys.executable,
                str(RUNNER_PATH),
                "--mode",
                "self-test",
                "--json",
                "--archive-dir",
                str(cls.shared_archive),
            ],
            cwd=REPO,
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        cls.shared_run: demo_contract.ContractRun | None = None
        if cls.shared_proc.returncode == 0:
            summary = json.loads(cls.shared_proc.stdout)
            transcript = (cls.shared_archive / demo_contract.ARCHIVE_TRANSCRIPT_FILE).read_text(
                encoding="utf-8"
            )
            cls.shared_run = demo_contract.ContractRun(summary, transcript)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._shared_temp.cleanup()

    def _run_main(self, argv: list[str]) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            returncode = demo_contract.main(argv)
        return returncode, stdout.getvalue(), stderr.getvalue()

    def test_scripts_exist_and_reference_runner(self) -> None:
        shell = SH_PATH.read_text(encoding="utf-8")
        powershell = PS1_PATH.read_text(encoding="utf-8")
        self.assertIn("docs/m5/demo_contract.py", shell)
        self.assertIn("docs/m5/demo_contract.py", powershell)
        self.assertIn("set -euo pipefail", shell)
        self.assertIn('$ErrorActionPreference = "Stop"', powershell)
        self.assertIn("ORD_M5_OFFLINE_RUNNER", powershell)
        self.assertIn("m7-offline.py", powershell)

    def test_dockerfile_bundles_demo_harness_and_wrapper(self) -> None:
        dockerfile = (REPO / "Dockerfile").read_text(encoding="utf-8")
        for required in (
            "/opt/ordinality/scripts/m5-demo-contract.sh",
            "/opt/ordinality/docs/harness_common.py",
            "/opt/ordinality/docs/m5/demo_contract.py",
            "/opt/ordinality/docs/m5/demo-contract-manifest.json",
            "/usr/local/bin/ord-demo",
        ):
            self.assertIn(required, dockerfile)

    def test_embedded_agent_helper_is_valid_python(self) -> None:
        compile(demo_contract.AGENT_HELPER, "agent_action.py", "exec")

    def test_text_artifacts_use_lf_and_portable_relative_paths(self) -> None:
        for path in (MANIFEST_PATH, DOC_PATH, DEMAND_KIT_PATH, RUNNER_PATH, SH_PATH, PS1_PATH):
            data = path.read_bytes()
            self.assertNotIn(b"\r\n", data, path.as_posix())
            self.assertTrue(data.endswith(b"\n"), path.as_posix())
        self.assertNotIn("docs\\m5", SH_PATH.read_text(encoding="utf-8"))

    def test_shared_harness_common_uses_lf_line_endings(self) -> None:
        shared_path = REPO / "docs" / "harness_common.py"
        data = shared_path.read_bytes()
        self.assertNotIn(b"\r\n", data, shared_path.as_posix())
        self.assertTrue(data.endswith(b"\n"), shared_path.as_posix())

    def test_documentation_freezes_required_contract_terms(self) -> None:
        text = DOC_PATH.read_text(encoding="utf-8")
        for required in (
            "ord proof warrant",
            "ord proof create --json --warrant <issued warrant_path>",
            "ERR_ACW_SCOPE",
            "zero-mutation",
            "network access actually removed",
            "production_evidence: false",
            "300-second",
            "twelve-section capsule",
            ".m5*",
        ):
            self.assertIn(required, text)

    def test_demand_kit_documents_presenter_output_and_archive(self) -> None:
        text = DEMAND_KIT_PATH.read_text(encoding="utf-8")
        normalized = " ".join(text.split())
        for required in (
            "--archive-dir",
            "m5-demo-transcript.txt",
            "m5-demo-summary.json",
            "m5-demo-digests.json",
            "refuses to overwrite",
            "pwsh scripts/m5-demo-contract.ps1",
            "scripts/m7-offline.py",
            "--offline-runner",
            "ORD_M5_OFFLINE_RUNNER",
            "network access actually removed",
            "never count a self-test run as customer evidence",
        ):
            self.assertIn(required, normalized)
        self.assertNotIn("$OfflineRunner", text)

        guide_text = FIVE_MINUTE_DEMO_PATH.read_text(encoding="utf-8")
        self.assertIn("scripts/m7-offline.py", guide_text)
        self.assertNotIn("$OfflineRunner", guide_text)

    def test_self_test_mode_passes_and_is_not_product_evidence(self) -> None:
        proc = self.shared_proc
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertEqual(result["schema"], demo_contract.RESULT_SCHEMA)
        self.assertTrue(result["passed"])
        self.assertFalse(result["production_evidence"])
        self.assertEqual(result["negative_code"], "ERR_ACW_SCOPE")
        self.assertEqual(result["zero_mutations"], {"durable_acceptance": [], "git_publication": []})
        self.assertTrue(result["offline_identical"])
        self.assertEqual(
            sorted(result["initial_state"]),
            ["authoritative_revision", "authoritative_tree", "policy_digest", "repository_id"],
        )
        self.assertEqual([step["step"] for step in result["steps"]], [1, 2, 3, 4, 5, 6])
        self.assertLessEqual(result["elapsed_seconds"], demo_contract.TIME_BUDGET_SECONDS)

    def test_human_output_is_customer_ready_and_host_neutral(self) -> None:
        self.assertEqual(self.shared_proc.returncode, 0, self.shared_proc.stderr)
        self.assertIsNotNone(self.shared_run)
        with mock.patch.object(demo_contract, "run_contract_detailed", return_value=self.shared_run):
            returncode, output, stderr = self._run_main(["--mode", "self-test"])
        self.assertEqual(returncode, 0, stderr)
        for required in (
            "Ordinality five-minute demo transcript",
            "Execution mode: harness self-test rehearsal (simulated binary)",
            "1. Fresh repository and disposable key store: passed",
            "2. Positive in-scope agent change: passed",
            "3. Proof-producing save/sync flow: passed",
            "Inside the same agent run: ord proof create --json --warrant <issued warrant_path>",
            "4. Fresh-process proof verification: passed",
            "5. Out-of-scope refusal with zero mutations: passed",
            "6. Copied-bundle verification with network unavailable: passed",
            "Proof fingerprint (SHA-384 digest): sha384:",
            "Refusal: ERR_ACW_SCOPE at demo/out-of-scope.txt",
            "Durable acceptance mutations: none",
            "Git publication mutations: none",
            "Offline result identical to step 4: true",
            "Compiled ord binary verified: false",
        ):
            self.assertIn(required, output)
        for forbidden in ("demand-test", "production evidence"):
            self.assertNotIn(forbidden, output.lower())
        self.assertNotIn("M5-0.1", output)
        self.assertNotIn(str(REPO), output)
        self.assertNotIn(str(Path(tempfile.gettempdir()).resolve()), output)
        self.assertNotIn("\r\n", output)

        assert self.shared_run is not None
        impl_summary = dict(self.shared_run.summary, mode="implementation", production_evidence=True)
        impl_transcript = demo_contract.render_demand_transcript(
            impl_summary,
            {"warrant_path": ".ord/proofs/warrants/demo.acw", "proof_path": ".ord/proofs/demo.ocp"},
            {"code": "ERR_ACW_SCOPE", "path": "demo/out-of-scope.txt"},
        )
        for required in (
            "Ordinality five-minute demo transcript",
            "Execution mode: compiled ord binary (local preview)",
            "Compiled ord binary verified: true",
        ):
            self.assertIn(required, impl_transcript)
        for forbidden in ("demand-test", "production evidence"):
            self.assertNotIn(forbidden, impl_transcript.lower())
        self.assertNotIn("M5-0.1", impl_transcript)
        self.assertNotIn("\r\n", impl_transcript)

        help_text = demo_contract.build_parser().format_help()
        for forbidden in ("demand-test", "production evidence"):
            self.assertNotIn(forbidden, help_text.lower())
        self.assertNotIn("M5-0.1", help_text)

    def test_archive_mode_writes_summary_transcript_and_digests(self) -> None:
        proc = self.shared_proc
        archive = self.shared_archive
        temp_name = self.shared_temp_name
        self.assertEqual(proc.returncode, 0, proc.stderr)
        stdout_summary = json.loads(proc.stdout)
        summary_bytes = (archive / demo_contract.ARCHIVE_SUMMARY_FILE).read_bytes()
        transcript_bytes = (archive / demo_contract.ARCHIVE_TRANSCRIPT_FILE).read_bytes()
        digests_bytes = (archive / demo_contract.ARCHIVE_DIGESTS_FILE).read_bytes()
        self.assertEqual(json.loads(summary_bytes), stdout_summary)
        self.assertEqual(summary_bytes.decode("utf-8"), proc.stdout)
        transcript = transcript_bytes.decode("utf-8")
        for required in (
            "Ordinality five-minute demo transcript",
            "Proof fingerprint (SHA-384 digest): " + stdout_summary["proof_digest"],
            "Refusal: ERR_ACW_SCOPE at demo/out-of-scope.txt",
            "Offline result identical to step 4: true",
        ):
            self.assertIn(required, transcript)
        self.assertNotIn(temp_name, transcript)
        self.assertNotIn(str(REPO), transcript)
        digests = json.loads(digests_bytes)
        self.assertEqual(digests["schema"], demo_contract.ARCHIVE_DIGESTS_SCHEMA)
        self.assertEqual(digests["contract"], demo_contract.CONTRACT_SCHEMA)
        self.assertEqual(digests["mode"], "self-test")
        self.assertTrue(digests["passed"])
        self.assertFalse(digests["production_evidence"])
        self.assertEqual(digests["repository_id"], stdout_summary["initial_state"]["repository_id"])
        self.assertEqual(
            digests["authoritative_revision"],
            stdout_summary["initial_state"]["authoritative_revision"],
        )
        self.assertEqual(
            digests["authoritative_tree"],
            stdout_summary["initial_state"]["authoritative_tree"],
        )
        self.assertEqual(digests["policy_digest"], stdout_summary["initial_state"]["policy_digest"])
        self.assertEqual(digests["proof_digest"], stdout_summary["proof_digest"])
        self.assertEqual(digests["capsule_digest"], stdout_summary["capsule_digest"])
        self.assertEqual(digests["negative_code"], "ERR_ACW_SCOPE")
        self.assertEqual(digests["zero_mutations"], stdout_summary["zero_mutations"])
        self.assertEqual(
            digests["summary_digest"],
            "sha384:" + hashlib.sha384(summary_bytes).hexdigest(),
        )
        self.assertEqual(
            digests["transcript_digest"],
            "sha384:" + hashlib.sha384(transcript_bytes).hexdigest(),
        )
        for payload in (summary_bytes, transcript_bytes, digests_bytes):
            self.assertNotIn(b"\r\n", payload)
            self.assertTrue(payload.endswith(b"\n"))

    def test_archive_human_output_is_exactly_the_archived_transcript(self) -> None:
        self.assertEqual(self.shared_proc.returncode, 0, self.shared_proc.stderr)
        self.assertIsNotNone(self.shared_run)
        with tempfile.TemporaryDirectory() as temp_name:
            archive = Path(temp_name) / "archive"
            with mock.patch.object(demo_contract, "run_contract_detailed", return_value=self.shared_run):
                returncode, stdout, stderr = self._run_main(
                    ["--mode", "self-test", "--archive-dir", str(archive)]
                )
            self.assertEqual(returncode, 0, stderr)
            transcript = (archive / demo_contract.ARCHIVE_TRANSCRIPT_FILE).read_text(encoding="utf-8")
            self.assertEqual(stdout, transcript)

    def test_archive_mode_refuses_to_overwrite_evidence(self) -> None:
        self.assertEqual(self.shared_proc.returncode, 0, self.shared_proc.stderr)
        with mock.patch.object(
            demo_contract,
            "run_contract_detailed",
            side_effect=AssertionError("run_contract_detailed should not be called"),
        ):
            returncode, _stdout, stderr = self._run_main(
                ["--mode", "self-test", "--json", "--archive-dir", str(self.shared_archive)]
            )
        self.assertNotEqual(returncode, 0)
        refusal = json.loads(stderr)
        self.assertEqual(refusal["schema"], demo_contract.RESULT_SCHEMA)
        self.assertFalse(refusal["passed"])
        self.assertEqual(refusal["code"], "ERR_M5_ARCHIVE_EXISTS")

    def test_missing_implementation_fails_closed_with_stable_code(self) -> None:
        returncode, _stdout, stderr = self._run_main(
            ["--ord", "definitely-not-an-ord-binary", "--json"]
        )
        self.assertNotEqual(returncode, 0)
        result = json.loads(stderr)
        self.assertEqual(result["schema"], demo_contract.RESULT_SCHEMA)
        self.assertFalse(result["passed"])
        self.assertEqual(result["code"], "ERR_M5_COMMAND_MISSING")


if __name__ == "__main__":
    unittest.main()
