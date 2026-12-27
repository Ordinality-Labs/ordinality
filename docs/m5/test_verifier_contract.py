#!/usr/bin/env python3
"""Fresh-process contract tests for the M5 read-only verifier harness."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

M5_DIR = Path(__file__).resolve().parent
SCRIPT = M5_DIR / "verifier_contract.py"
FIXTURES = M5_DIR / "proof-fixtures"
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))

from docs.m5 import proof_fixture_reader, verifier_contract


_SOCKET_GUARD_ATTRS = (
    "socket",
    "create_connection",
    "getaddrinfo",
    "gethostbyname",
    "gethostbyname_ex",
    "gethostbyaddr",
)


def run_verifier(*args: str, cwd: Path | None = None, script: Path = SCRIPT) -> subprocess.CompletedProcess[bytes]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    repo_root = str(M5_DIR.parents[1])
    existing_pp = env.get("PYTHONPATH")
    env["PYTHONPATH"] = f"{repo_root}{os.pathsep}{existing_pp}" if existing_pp else repo_root
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def run_verifier_in_process(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[bytes]:
    saved_socket = {name: getattr(socket, name) for name in _SOCKET_GUARD_ATTRS}
    saved_stdout = sys.stdout
    saved_stderr = sys.stderr
    saved_cwd = Path.cwd() if cwd is not None else None
    stdout_bytes = io.BytesIO()
    stdout_stream = io.TextIOWrapper(stdout_bytes, encoding="utf-8", write_through=True)
    stderr_stream = io.StringIO()
    try:
        if cwd is not None:
            os.chdir(cwd)
        sys.stdout = stdout_stream
        sys.stderr = stderr_stream
        try:
            returncode = verifier_contract.main(list(args))
        except SystemExit as exc:
            if exc.code is None:
                returncode = 0
            elif isinstance(exc.code, int):
                returncode = exc.code
            else:
                stderr_stream.write(f"{exc.code}\n")
                returncode = 1
        stdout_stream.flush()
        raw_stdout = stdout_bytes.getvalue()
        raw_stderr = stderr_stream.getvalue().encode("utf-8")
    finally:
        sys.stdout = saved_stdout
        sys.stderr = saved_stderr
        stdout_stream.detach()
        if saved_cwd is not None:
            os.chdir(saved_cwd)
        for name, value in saved_socket.items():
            setattr(socket, name, value)
    return subprocess.CompletedProcess(
        args=[str(SCRIPT), *args],
        returncode=returncode,
        stdout=raw_stdout,
        stderr=raw_stderr,
    )


def output(process: subprocess.CompletedProcess[bytes]) -> dict:
    if process.stderr:
        raise AssertionError(process.stderr.decode("utf-8", "replace"))
    try:
        return json.loads(process.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AssertionError(f"verifier output is not JSON: {process.stdout!r}") from exc


def write_projection(path: Path, data: object) -> None:
    path.write_bytes((json.dumps(data, sort_keys=True, indent=2) + "\n").encode("utf-8"))


def tree_snapshot(root: Path) -> dict[str, bytes]:
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


class VerifierContractTest(unittest.TestCase):
    def verify(self, fixture: Path, *args: str, cwd: Path | None = None) -> tuple[int, dict, bytes]:
        process = run_verifier_in_process("verify-fixture", str(fixture), *args, cwd=cwd)
        return process.returncode, output(process), process.stdout

    def test_positive_fixture_accepted_in_fresh_process(self) -> None:
        code, result, raw = self.verify(FIXTURES / "positive-agent-change.json")
        self.assertEqual(code, 0)
        self.assertEqual(result["schema"], "pqvcs/proof-verify-result/v1")
        self.assertEqual(result["contract"], "pqvcs/read-only-verifier-contract/v1")
        self.assertEqual(result["status"], "accepted")
        self.assertIs(result["accepted"], True)
        self.assertEqual(result["code"], "OK")
        self.assertNotIn("field", result)
        self.assertNotIn("next_action", result)
        self.assertEqual(result["missing_dependencies"], [])
        self.assertEqual(
            result["evidence"],
            {
                "authorization": {"status": "verified"},
                "durability": {"status": "verified"},
                "integration": {"status": "verified"},
                "policy": {"status": "verified"},
                "proposal": {"status": "verified"},
                "publication": {"status": "verified"},
                "repository": {"status": "verified"},
                "warrant": {"status": "verified"},
            },
        )
        fixture_bytes = (FIXTURES / "positive-agent-change.json").read_bytes()
        self.assertEqual(result["proof_digest"], "sha384:" + hashlib.sha384(fixture_bytes).hexdigest())
        self.assertNotEqual(
            result["proof_digest"],
            "sha384:"
            + json.loads(fixture_bytes.decode("utf-8"))["bundle"]["result"]["digests"]["changeProofEnvelopeDigest"],
        )
        self.assertTrue(result["capsule_digest"].startswith("sha384:"))
        self.assertIsInstance(result["verifier_status"], dict)
        self.assertIn("time_tier", result["verifier_status"])
        self.assertNotIn("timeTier", result["verifier_status"])
        self.assertEqual(
            result["input"],
            {
                "canonical": False,
                "digest_basis": "m5-wave0-fixture-projection",
                "format": "m5-proof-fixture/v1",
            },
        )
        self.assertNotIn("proofPath", result)
        self.assertNotIn(b".ord/proofs", raw)

        second = self.verify(FIXTURES / "positive-agent-change.json")[2]
        self.assertEqual(raw, second, "verifier JSON output must be byte deterministic")

    def test_every_wave0_mutant_maps_to_first_stable_refusal(self) -> None:
        for row in MANIFEST["fixtures"]:
            fixture = FIXTURES / row["path"]
            code, result, _ = self.verify(fixture)
            expected = json.loads(fixture.read_text(encoding="utf-8"))["fixture"]["expected"]
            with self.subTest(fixture=row["id"]):
                if row["kind"] == "positive":
                    self.assertEqual(code, 0)
                    self.assertIs(result["accepted"], True)
                    continue
                self.assertEqual(code, 1)
                self.assertEqual(result["status"], "refused")
                self.assertIs(result["accepted"], False)
                self.assertEqual(result["code"], expected["code"])
                self.assertEqual(result["field"], expected["field"])
                self.assertEqual(result["path"], expected["path"])
                self.assertIsNotNone(result["next_action"])
                self.assertNotEqual(
                    result["next_action"],
                    expected["nextAction"],
                    "output uses a machine token, not prose",
                )
                self.assertNotIn("proofPath", result)
                self.assertNotIn("proof_path", result)
                self.assertNotIn("proof_digest", result)
                self.assertNotIn("capsule_digest", result)

    def test_every_wave0_mutant_refuses_before_publication(self) -> None:
        """A refusal must leave the verifier directory publication-free."""

        for row in MANIFEST["fixtures"]:
            if row["kind"] == "positive":
                continue
            fixture = FIXTURES / row["path"]
            expected = json.loads(fixture.read_text(encoding="utf-8"))["fixture"]["expected"]
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                copied = root / fixture.name
                shutil.copyfile(fixture, copied)
                before = tree_snapshot(root)
                code, result, _ = self.verify(copied, cwd=root)
                after = tree_snapshot(root)
            with self.subTest(fixture=row["id"]):
                self.assertEqual(code, 1)
                self.assertEqual(result["code"], expected["code"])
                self.assertEqual(result["field"], expected["field"])
                self.assertFalse(result["accepted"])
                self.assertEqual(before, after)
                self.assertNotIn("proof_path", result)
                self.assertNotIn("proofPath", result)

    def test_multi_mutation_failures_follow_contract_order(self) -> None:
        def leaf(value: object, path: str) -> object:
            current = value
            for part in path.removeprefix("bundle.").split("."):
                match = re.fullmatch(r"([^\[]+)(?:\[(\d+)\])?", part)
                self.assertIsNotNone(match)
                assert match is not None
                current = current[match.group(1)]  # type: ignore[index]
                if match.group(2) is not None:
                    current = current[int(match.group(2))]  # type: ignore[index]
            return current

        def replace_leaf(value: object, path: str, replacement: object) -> None:
            parts = path.removeprefix("bundle.").split(".")
            current = value
            for part in parts[:-1]:
                match = re.fullmatch(r"([^\[]+)(?:\[(\d+)\])?", part)
                assert match is not None
                current = current[match.group(1)]  # type: ignore[index]
                if match.group(2) is not None:
                    current = current[int(match.group(2))]  # type: ignore[index]
            match = re.fullmatch(r"([^\[]+)(?:\[(\d+)\])?", parts[-1])
            assert match is not None
            if match.group(2) is None:
                current[match.group(1)] = replacement  # type: ignore[index]
            else:
                current[match.group(1)][int(match.group(2))] = replacement  # type: ignore[index]

        rows = {row["id"]: row for row in MANIFEST["fixtures"]}
        loaded = {
            row["id"]: json.loads((FIXTURES / row["path"]).read_text(encoding="utf-8"))
            for row in MANIFEST["fixtures"]
        }
        ordering = [
            ("mutant-repository-id", "mutant-policy-bytes", "ERR_PCC_REPOSITORY_MISMATCH"),
            ("mutant-policy-bytes", "mutant-warrant-scope", "ERR_PCC_POLICY_MISMATCH"),
            ("mutant-warrant-scope", "mutant-integration-result", "ERR_ACW_SCOPE"),
            ("mutant-integration-result", "mutant-durability-receipt", "ERR_PCC_INTEGRATION_MISMATCH"),
            ("mutant-durability-receipt", "mutant-publication-mapping", "ERR_PCC_DURABILITY_MISMATCH"),
            ("mutant-publication-mapping", "mutant-capsule-bytes", "ERR_PCC_PUBLICATION_MISMATCH"),
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for first, second, expected in ordering:
                data = json.loads(json.dumps(loaded["positive-agent-change"]))
                for mutant in (first, second):
                    path = rows[mutant]["mutationField"]
                    replace_leaf(data["bundle"], path, leaf(loaded[mutant]["bundle"], path))
                combined = root / f"{first}+{second}.json"
                write_projection(combined, data)
                code, result, _ = self.verify(combined)
                with self.subTest(first=first, second=second):
                    self.assertEqual((code, result["code"]), (1, expected))

    def test_integration_replay_precedes_authorization_and_durability_order(self) -> None:
        positive = json.loads((FIXTURES / "positive-agent-change.json").read_text(encoding="utf-8"))
        integration_mutant = json.loads((FIXTURES / "mutant-integration-result.json").read_text(encoding="utf-8"))
        durability_mutant = json.loads((FIXTURES / "mutant-durability-receipt.json").read_text(encoding="utf-8"))
        cases = []
        data = json.loads(json.dumps(positive))
        data["bundle"]["integration"]["integratedTreeHex"] = integration_mutant["bundle"]["integration"][
            "integratedTreeHex"
        ]
        data["bundle"]["authorization"]["decision"] = "deny"
        cases.append(("integration-before-authorization", data, "ERR_PCC_INTEGRATION_MISMATCH"))
        data = json.loads(json.dumps(positive))
        data["bundle"]["authorization"]["decision"] = "deny"
        data["bundle"]["durability"]["appendReceipt"]["operationIdHex"] = durability_mutant["bundle"]["durability"][
            "appendReceipt"
        ]["operationIdHex"]
        cases.append(("authorization-before-durability", data, "ERR_PCC_AUTHORIZATION_DENIED"))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name, fixture_data, expected in cases:
                path = root / f"{name}.json"
                write_projection(path, fixture_data)
                code, result, _ = self.verify(path)
                with self.subTest(name=name):
                    self.assertEqual((code, result["code"]), (1, expected))

    def test_merge_engine_mismatch_refuses_with_engine_code(self) -> None:
        positive = json.loads((FIXTURES / "positive-agent-change.json").read_text(encoding="utf-8"))
        integration_mutant = json.loads((FIXTURES / "mutant-integration-result.json").read_text(encoding="utf-8"))
        cases = [
            ("wrong-engine-id", {"mergeEngineId": "pqvcs-merge"}),
            ("wrong-engine-version-zero", {"mergeEngineVersion": 0}),
            ("wrong-engine-version-two", {"mergeEngineVersion": 2}),
            (
                "engine-mismatch-before-tree-mismatch",
                {
                    "mergeEngineId": "pqvcs-merge",
                    "integratedTreeHex": integration_mutant["bundle"]["integration"]["integratedTreeHex"],
                },
            ),
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name, updates in cases:
                data = json.loads(json.dumps(positive))
                data["bundle"]["integration"].update(updates)
                path = root / f"{name}.json"
                write_projection(path, data)
                code, result, _ = self.verify(path)
                with self.subTest(name=name):
                    self.assertEqual(code, 1)
                    self.assertEqual(result["code"], "ERR_PCC_MERGE_ENGINE_MISMATCH")
                    self.assertEqual(result["field"], "integration.mergeEngineId")
                    self.assertEqual(result["next_action"], "use-recorded-engine")

    def test_non_integer_merge_engine_version_is_structural_failure(self) -> None:
        positive = json.loads((FIXTURES / "positive-agent-change.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name, bad_version in (
                ("string", "m4-deterministic/v1"),
                ("boolean-true", True),
                ("boolean-false", False),
                ("negative", -1),
            ):
                data = json.loads(json.dumps(positive))
                data["bundle"]["integration"]["mergeEngineVersion"] = bad_version
                path = root / f"bad-version-{name}.json"
                write_projection(path, data)
                code, result, _ = self.verify(path)
                with self.subTest(version=bad_version):
                    self.assertEqual((code, result["code"]), (1, "ERR_PCC_NONCANONICAL"))

    def test_out_of_scope_next_action_is_machine_token(self) -> None:
        code, result, _ = self.verify(FIXTURES / "mutant-warrant-scope.json")
        self.assertEqual(code, 1)
        self.assertEqual(result["code"], "ERR_ACW_SCOPE")
        self.assertEqual(result["path"], "src/main.rs")
        self.assertEqual(result["next_action"], "narrow-change-or-reissue")
        self.assertEqual(result["rule"], "canonical-path-coverage")
        self.assertIsInstance(result["expected_scope"], list)
        self.assertNotIn(result["path"], result["expected_scope"])
        self.assertIn(result["path"], result["next_action_detail"])

    def test_maximum_one_use_window_is_enforced(self) -> None:
        data = json.loads((FIXTURES / "positive-agent-change.json").read_text(encoding="utf-8"))
        data["bundle"]["warrant"]["maximumOneUseWindow"] = 299
        with tempfile.TemporaryDirectory() as temporary:
            mutant = Path(temporary) / "window.json"
            write_projection(mutant, data)
            code, result, _ = self.verify(mutant)
        self.assertEqual((code, result["code"], result["field"]), (1, "ERR_ACW_WINDOW_INVALID", "warrant.notBefore"))

    def test_explicit_evaluation_time_bounds_without_wall_clock(self) -> None:
        fixture = FIXTURES / "positive-agent-change.json"
        for timestamp in ("1765920000", "1765920300"):
            code, result, _ = self.verify(fixture, "--evaluation-time", timestamp)
            self.assertEqual((code, result["code"]), (0, "OK"))
        code, result, _ = self.verify(fixture, "--evaluation-time", "1765919999")
        self.assertEqual((code, result["code"], result["field"]), (1, "ERR_ACW_NOT_YET_VALID", "warrant.notBefore"))
        code, result, _ = self.verify(fixture, "--evaluation-time", "1765920301")
        self.assertEqual((code, result["code"], result["field"]), (1, "ERR_ACW_EXPIRED", "warrant.expiry"))

    def test_network_guard_blocks_socket_use_in_fresh_process(self) -> None:
        program = "\n".join(
            [
                "import socket",
                "from docs.m5 import verifier_contract as v",
                "v.disable_network()",
                "ok = False",
                "try:",
                "    socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
                "except v.NetworkDisabledError:",
                "    try:",
                "        socket.create_connection(('203.0.113.1', 9), timeout=0.1)",
                "    except v.NetworkDisabledError:",
                "        ok = True",
                "raise SystemExit(0 if ok else 1)",
            ]
        )
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        repo_root = str(M5_DIR.parents[1])
        existing_pp = env.get("PYTHONPATH")
        env["PYTHONPATH"] = f"{repo_root}{os.pathsep}{existing_pp}" if existing_pp else repo_root
        process = subprocess.run(
            [sys.executable, "-c", program],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(process.returncode, 0, process.stderr.decode("utf-8", "replace"))

    def test_read_only_fresh_process_leaves_working_directory_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            copied = root / "positive-agent-change.json"
            shutil.copyfile(FIXTURES / "positive-agent-change.json", copied)
            copied_script = root / "verifier_contract.py"
            shutil.copyfile(SCRIPT, copied_script)
            shutil.copyfile(M5_DIR / "proof_fixture_reader.py", root / "proof_fixture_reader.py")
            before = tree_snapshot(root)
            process = run_verifier("verify-fixture", str(copied), cwd=root, script=copied_script)
            code, result = process.returncode, output(process)
            after = tree_snapshot(root)
            self.assertEqual((code, result["status"]), (0, "accepted"))
            self.assertEqual(before, after)
            self.assertEqual(process.stdout, self.verify(FIXTURES / "positive-agent-change.json")[2])

    def test_lone_surrogate_is_structural_failure_not_crash(self) -> None:
        data = json.loads((FIXTURES / "positive-agent-change.json").read_text(encoding="utf-8"))
        data["bundle"]["proposal"]["paths"][0] = "bad" + chr(0xD800) + "path"
        with tempfile.TemporaryDirectory() as temporary:
            mutant = Path(temporary) / "surrogate.json"
            write_projection(mutant, data)
            code, result, _ = self.verify(mutant)
            self.assertEqual((code, result["code"]), (1, "ERR_PCC_NONCANONICAL"))

    def test_wrong_nested_projection_types_fail_closed_without_traceback(self) -> None:
        base = json.loads((FIXTURES / "positive-agent-change.json").read_text(encoding="utf-8"))
        mutations = [
            lambda data: data.__setitem__("bundle", []),
            lambda data: data["bundle"].__setitem__("proposal", []),
            lambda data: data["bundle"]["authorization"].__setitem__("action", []),
            lambda data: data["bundle"]["capsule"].__setitem__("sections", ["x"]),
            lambda data: data["bundle"]["durability"].__setitem__("dataSync", "false"),
            lambda data: data["bundle"]["repository"]["gitObservation"].__setitem__("present", "true"),
            lambda data: data.__setitem__("bundle", 1),
            lambda data: data["bundle"]["authorization"].__setitem__("action", 1),
            lambda data: data["bundle"]["capsule"].__setitem__("sections", 1),
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for index, mutate in enumerate(mutations):
                data = json.loads(json.dumps(base))
                mutate(data)
                mutant = root / f"wrong-type-{index}.json"
                write_projection(mutant, data)
                process = run_verifier_in_process("verify-fixture", str(mutant))
                with self.subTest(index=index):
                    self.assertEqual(process.returncode, 1)
                    self.assertEqual(process.stderr, b"")
                    self.assertEqual(output(process)["code"], "ERR_PCC_NONCANONICAL")

    def test_unknown_nested_action_field_is_structural_failure(self) -> None:
        data = json.loads((FIXTURES / "positive-agent-change.json").read_text(encoding="utf-8"))
        data["bundle"]["authorization"]["action"]["unknown"] = True
        with tempfile.TemporaryDirectory() as temporary:
            mutant = Path(temporary) / "nested-unknown.json"
            write_projection(mutant, data)
            code, result, _ = self.verify(mutant)
            self.assertEqual((code, result["code"]), (1, "ERR_PCC_UNKNOWN_FIELD"))
            self.assertEqual(result["field"], "authorization.action")

    def test_truncated_and_trailing_projection_bytes_are_distinct(self) -> None:
        source = (FIXTURES / "positive-agent-change.json").read_bytes()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = [
                ("truncated.json", source[: len(source) // 2], "ERR_PCC_TRUNCATED", "supply-complete-bytes"),
                ("trailing.json", source + b"garbage", "ERR_PCC_TRAILING_BYTES", "remove-trailing-bytes"),
            ]
            for name, data, expected_code, expected_action in cases:
                path = root / name
                path.write_bytes(data)
                code, result, _ = self.verify(path)
                with self.subTest(name=name):
                    self.assertEqual(code, 1)
                    self.assertEqual(result["code"], expected_code)
                    self.assertEqual(result["next_action"], expected_action)

    def test_unknown_projection_field_is_structural_first_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            data = json.loads((FIXTURES / "positive-agent-change.json").read_text(encoding="utf-8"))
            data["unknown"] = True
            mutant = root / "unknown-field.json"
            write_projection(mutant, data)
            code, result, _ = self.verify(mutant)
            self.assertEqual(code, 1)
            self.assertEqual(result["status"], "refused")
            self.assertEqual(result["code"], "ERR_PCC_UNKNOWN_FIELD")
            self.assertEqual(result["next_action"], "remove-unknown-field")
            self.assertTrue(all(row["status"] == "not_checked" for row in result["evidence"].values()))

    def test_path_budget_boundary_is_exact_and_overuse_refuses(self) -> None:
        base = json.loads((FIXTURES / "positive-agent-change.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = [("a" * 255, 0, "OK"), ("a" * 256, 1, "ERR_PCC_RESOURCE_LIMIT")]
            for index, (path_text, expected_exit, expected_code) in enumerate(cases):
                data = json.loads(json.dumps(base))
                data["bundle"]["proposal"]["paths"] = [path_text]
                data["bundle"]["warrant"]["paths"] = [path_text]
                data["bundle"]["authorization"]["action"]["paths"] = [path_text]
                mutant = root / f"path-budget-{index}.json"
                write_projection(mutant, data)
                code, result, _ = self.verify(mutant)
                with self.subTest(length=len(path_text)):
                    self.assertEqual((code, result["code"]), (expected_exit, expected_code))

    def test_path_count_budget_boundary_is_exact_and_overuse_refuses(self) -> None:
        base = json.loads((FIXTURES / "positive-agent-change.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for count, expected_exit, expected_code in (
                (verifier_contract.MAX_PATHS, 0, "OK"),
                (verifier_contract.MAX_PATHS + 1, 1, "ERR_PCC_RESOURCE_LIMIT"),
            ):
                paths = [f"p{index:04d}" for index in range(count)]
                data = json.loads(json.dumps(base))
                data["bundle"]["proposal"]["paths"] = paths
                data["bundle"]["warrant"]["paths"] = paths
                data["bundle"]["authorization"]["action"]["paths"] = paths
                mutant = root / f"path-count-{count}.json"
                write_projection(mutant, data)
                code, result, _ = self.verify(mutant)
                with self.subTest(count=count):
                    self.assertEqual((code, result["code"]), (expected_exit, expected_code))

    def test_non_w3_path_characters_are_structural_failure(self) -> None:
        data = json.loads((FIXTURES / "positive-agent-change.json").read_text(encoding="utf-8"))
        for key_path in (
            (data["bundle"]["proposal"], "paths"),
            (data["bundle"]["warrant"], "paths"),
            (data["bundle"]["authorization"]["action"], "paths"),
        ):
            key_path[0][key_path[1]] = ["bad path"]
        with tempfile.TemporaryDirectory() as temporary:
            mutant = Path(temporary) / "bad-wire-path.json"
            write_projection(mutant, data)
            code, result, _ = self.verify(mutant)
            self.assertEqual((code, result["code"]), (1, "ERR_PCC_NONCANONICAL"))
            self.assertEqual(result["field"], "proposal.paths[0]")

    def test_integer_width_is_structural_failure(self) -> None:
        data = json.loads((FIXTURES / "positive-agent-change.json").read_text(encoding="utf-8"))
        data["bundle"]["warrant"]["expiry"] = 18_446_744_073_709_551_616
        with tempfile.TemporaryDirectory() as temporary:
            mutant = Path(temporary) / "wide-int.json"
            write_projection(mutant, data)
            code, result, _ = self.verify(mutant)
            self.assertEqual((code, result["code"]), (1, "ERR_PCC_NONCANONICAL"))

    def test_nonfinite_json_number_is_structural_failure(self) -> None:
        source = (FIXTURES / "positive-agent-change.json").read_bytes()
        marker = b'"mutation": null'
        self.assertIn(marker, source)
        with tempfile.TemporaryDirectory() as temporary:
            mutant = Path(temporary) / "nan.json"
            mutant.write_bytes(source.replace(marker, b'"mutation": NaN', 1))
            code, result, _ = self.verify(mutant)
            self.assertEqual((code, result["code"]), (1, "ERR_PCC_NONCANONICAL"))

    def test_json_nesting_budget_is_enforced_before_shape(self) -> None:
        self.assertEqual(verifier_contract.json_nesting_depth(b'{"text":"[[[","x":[]}'), 2)
        self.assertEqual(verifier_contract.json_nesting_depth(b'{"text":"a\\"[[[\\"b","x":[]}'), 2)
        self.assertEqual(verifier_contract.json_nesting_depth(b'{"text":"a\\\\","x":[[]]}'), 3)
        self.assertEqual(verifier_contract.json_nesting_depth(b'{"text":"[[[[['), 1)
        self.assertEqual(verifier_contract.json_nesting_depth(b'{"text":"[[[\\'), 1)
        self.assertEqual(verifier_contract.json_nesting_depth(b'{"text":"[[[\\"'), 1)
        self.assertEqual(
            verifier_contract.json_nesting_depth(b"[" * (verifier_contract.MAX_NESTING + 10)),
            verifier_contract.MAX_NESTING + 1,
        )
        data = json.loads((FIXTURES / "positive-agent-change.json").read_text(encoding="utf-8"))
        nested: object = None
        for _ in range(verifier_contract.MAX_NESTING + 1):
            nested = [nested]
        data["fixture"]["mutation"] = nested
        with tempfile.TemporaryDirectory() as temporary:
            mutant = Path(temporary) / "deep.json"
            write_projection(mutant, data)
            code, result, _ = self.verify(mutant)
            self.assertEqual((code, result["code"]), (1, "ERR_PCC_RESOURCE_LIMIT"))
            self.assertEqual(result["field"], "fixture")

    def test_fused_tree_refusal_precedence_and_helpers(self) -> None:
        # Standalone helpers remain callable.
        self.assertEqual(verifier_contract.json_node_count({"a": [1, 2]}), 4)
        self.assertFalse(verifier_contract.contains_lone_surrogate({"a": "plain", "b": "caf\u00e9"}))
        self.assertTrue(verifier_contract.contains_lone_surrogate({"a": "\ud800"}))
        self.assertTrue(verifier_contract.contains_lone_surrogate({"\ud800": "ok"}))
        with self.assertRaisesRegex(
            proof_fixture_reader.FixtureError,
            r"fixture\.items\[1\]: integer outside unsigned 64-bit width",
        ):
            verifier_contract.validate_uint64_width({"items": [True, -1]})

        # Lone surrogate takes precedence over uint64 width errors.
        surrogate_and_wide = {
            "a": -1,
            "b": "\ud800",
        }
        with self.assertRaises(proof_fixture_reader.FixtureError) as caught:
            verifier_contract.load_fixture_bytes(proof_fixture_reader.canonical_json(surrogate_and_wide))
        report = verifier_contract.structural_failure(caught.exception)
        self.assertEqual(report["code"], "ERR_PCC_NONCANONICAL")
        self.assertIn("Unicode scalar data", str(caught.exception))

        # MAX_FRAMED_ITEMS overuse takes precedence over uint64 width errors.
        with mock.patch.object(verifier_contract, "MAX_FRAMED_ITEMS", 8):
            over_items_and_wide = {
                "a": -1,
                "items": [0] * 8,
            }
            with self.assertRaises(proof_fixture_reader.FixtureError) as caught:
                verifier_contract.load_fixture_bytes(proof_fixture_reader.canonical_json(over_items_and_wide))
            report = verifier_contract.structural_failure(caught.exception)
            self.assertEqual(report["code"], "ERR_PCC_RESOURCE_LIMIT")
            self.assertIn("framed-item bound", str(caught.exception))

            # Lone surrogate takes precedence even when MAX_FRAMED_ITEMS is also exceeded.
            over_items_and_surrogate = {
                "items": [0] * 8,
                "z": "\ud800",
            }
            with self.assertRaises(proof_fixture_reader.FixtureError) as caught:
                verifier_contract.load_fixture_bytes(proof_fixture_reader.canonical_json(over_items_and_surrogate))
            report = verifier_contract.structural_failure(caught.exception)
            self.assertEqual(report["code"], "ERR_PCC_NONCANONICAL")
            self.assertIn("Unicode scalar data", str(caught.exception))

    def test_missing_required_witness_is_incomplete_exit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            data = json.loads((FIXTURES / "positive-agent-change.json").read_text(encoding="utf-8"))
            data["bundle"]["publication"]["witnessRequirement"]["required"] = True
            data["bundle"]["publication"]["witnessResults"] = []
            mutant = root / "missing-witness.json"
            write_projection(mutant, data)
            code, result, _ = self.verify(mutant)
            self.assertEqual(code, 3)
            self.assertEqual(result["schema"], "pqvcs/proof-incomplete/v1")
            self.assertEqual(result["status"], "incomplete")
            self.assertIs(result["accepted"], False)
            self.assertEqual(result["code"], "ERR_PCC_WITNESS_REQUIRED")
            self.assertEqual(
                result["missing_dependencies"],
                [{"category": "witness-evidence", "field": "publication.witnessResults"}],
            )
            self.assertEqual(result["evidence"]["publication"], {"status": "not_checked"})

    def test_exit_and_schema_constants_match_cli_contract(self) -> None:
        self.assertEqual(verifier_contract.CLI_ENVELOPE_SCHEMA, "ordinality.cli.v1")
        self.assertEqual(verifier_contract.LEGACY_PROOF_JSON_ENV, "ORD_LEGACY_PROOF_JSON")
        self.assertEqual(verifier_contract.EXIT_ACCEPTED, 0)
        self.assertEqual(verifier_contract.EXIT_REFUSED, 1)
        self.assertEqual(verifier_contract.EXIT_INCOMPLETE, 3)
        self.assertEqual(verifier_contract.EXIT_USAGE, 64)
        self.assertEqual(verifier_contract.EXIT_INPUT, 74)

    def test_negative_evaluation_time_is_usage_error(self) -> None:
        process = run_verifier_in_process(
            "verify-fixture",
            str(FIXTURES / "positive-agent-change.json"),
            "--evaluation-time",
            "-1",
        )
        self.assertEqual(process.returncode, 64)
        self.assertEqual(process.stdout, b"")

    def test_input_io_error_is_not_a_verdict(self) -> None:
        process = run_verifier_in_process("verify-fixture", "does-not-exist.json")
        self.assertEqual(process.returncode, 74)
        self.assertEqual(process.stdout, b"")
        self.assertNotEqual(process.stderr, b"")

    def test_framed_item_overuse_maps_to_resource_limit(self) -> None:
        report = verifier_contract.structural_failure(
            proof_fixture_reader.FixtureError("fixture: JSON item count exceeds M4 framed-item bound")
        )
        self.assertEqual(report["code"], "ERR_PCC_RESOURCE_LIMIT")
        self.assertEqual(report["next_action"], "reduce-input-or-budget")

    def test_next_action_inventory_matches_schema_test_plan(self) -> None:
        planned = {}
        for line in (M5_DIR / "schema-test-plan.md").read_text(encoding="utf-8").splitlines():
            parts = [part.strip() for part in line.split("|")]
            if len(parts) >= 5 and parts[1].startswith("`ERR_") and parts[-2].startswith("`"):
                planned[parts[1].strip("`")] = parts[-2].strip("`")
        self.assertEqual(verifier_contract.NEXT_ACTIONS, planned)

    def test_usage_error_is_not_a_verdict(self) -> None:
        process = run_verifier_in_process()
        self.assertEqual(process.returncode, 64)
        self.assertEqual(process.stdout, b"")
        self.assertIn(b"usage:", process.stderr)


if __name__ == "__main__":
    unittest.main()
