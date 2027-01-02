#!/usr/bin/env python3
"""Offline Rust-to-JS contract parity tests for workbench proof refusal and exit codes."""

from __future__ import annotations

from pathlib import Path
import json
import re
import subprocess
import unittest

PROTOTYPES_DIR = Path(__file__).resolve().parent
REPO_ROOT = PROTOTYPES_DIR.parent.parent
REFUSAL_RS = REPO_ROOT / "crates" / "pqvcs-wire-proofs" / "src" / "change_proof" / "refusal.rs"
PROOF_VERIFY_RS = REPO_ROOT / "crates" / "pqvcs-cli-proof" / "src" / "commands" / "proof_verify.rs"
PROOF_CREATE_ARGS_RS = (
    REPO_ROOT / "crates" / "pqvcs-cli-proof" / "src" / "commands" / "proof_create" / "cli_args.rs"
)
PROOF_OUTPUT_RS = REPO_ROOT / "crates" / "pqvcs-cli-proof" / "src" / "commands" / "proof_output" / "mod.rs"
PROOF_PROTECT_RS = REPO_ROOT / "crates" / "pqvcs-cli-proof" / "src" / "commands" / "proof_protect.rs"
PROOF_SHOW_RS = REPO_ROOT / "crates" / "pqvcs-cli-proof" / "src" / "commands" / "proof_show.rs"

REMOVED_INVENTED_REFUSAL_CODES = (
    "ENVELOPE_SIZE_EXCEEDED",
    "UNTRUSTED_SIGNER_KEY",
    "SHA384_TREE_HASH_MISMATCH",
    "WARRANT_SCOPE_VIOLATION",
)
REMOVED_INVENTED_PROOF_FLAGS = ("--scope", "--out")

_ERR_CODE_RE = re.compile(r"['\"](ERR_(?:PCC|ACW)_[A-Z0-9_]+)['\"]")
_VERDICT_EXIT_RE = re.compile(r"\b(ACCEPTED|REFUSED|INCOMPLETE)\s*\((?:EXIT|exit)\s+(\d+)\)")
_REFUSAL_OBJ_CODE_RE = re.compile(
    r"refusal\s*:\s*[^;]*?\{[^{}]*?code\s*:\s*['\"]([A-Z0-9_]+)['\"]",
    re.DOTALL,
)
_REFUSAL_OBJ_RE = re.compile(
    r"refusal\s*:\s*[^;]*?\{([^{}]+)\}",
    re.DOTALL,
)
_INCOMPLETE_EXIT_CODE_RE = re.compile(
    r"verdict\s*:\s*['\"]incomplete['\"][^{}]*?exitCode\s*:\s*(\d+)",
    re.DOTALL,
)
_DRAWER_INCOMPLETE_EXIT_RE = re.compile(
    r"verification\.verdict\s*===\s*['\"]incomplete['\"]\s*\)\s*\{\s*proofExitCode\s*=\s*(\d+)\s*;",
    re.DOTALL,
)
_SNAKE_WIRE_FIELD_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*$")


def parse_canonical_refusal_codes(refusal_rs_text: str) -> set[str]:
    match = re.search(
        r"pub\s+const\s+fn\s+as_str\s*\(\s*self\s*\)\s*->\s*&'static\s+str\s*\{(?P<body>.*?)\n    \}",
        refusal_rs_text,
        re.DOTALL,
    )
    if not match:
        raise ValueError("Could not locate RefusalCode::as_str in refusal.rs")
    codes = set(re.findall(r'"(ERR_(?:PCC|ACW)_[A-Z0-9_]+)"', match.group("body")))
    if not codes:
        raise ValueError("Parsed zero canonical refusal codes from RefusalCode::as_str")
    return codes


def parse_rust_proof_verify_exit_codes(proof_verify_rs_text: str) -> dict[str, int]:
    incomplete_match = re.search(
        r"ProofVerdict::Incomplete\([^)]*\)\s*=>\s*Err\(proof_output::verify_error\(.*?,\s*(\d+)\s*,\s*ctx\.is_json\(\)",
        proof_verify_rs_text,
        re.DOTALL,
    )
    if not incomplete_match:
        raise ValueError("Could not parse ProofVerdict::Incomplete exit code from proof_verify.rs")
    refused_match = re.search(
        r"ProofVerdict::Refused\([^)]*\)\s*=>\s*\{.*?proof_output::verify_error\(.*?,\s*(\d+)\s*,\s*ctx\.is_json\(\)",
        proof_verify_rs_text,
        re.DOTALL,
    )
    if not refused_match:
        raise ValueError("Could not parse ProofVerdict::Refused exit code from proof_verify.rs")
    return {
        "ACCEPTED": 0,
        "REFUSED": int(refused_match.group(1)),
        "INCOMPLETE": int(incomplete_match.group(1)),
    }


def parse_clap_args_flags(rs_text: str, struct_name: str) -> dict[str, set[str]]:
    match = re.search(
        rf"impl\s+clap::Args\s+for\s+{re.escape(struct_name)}\s*\{{(?P<body>.*?)\n\}}",
        rs_text,
        re.DOTALL,
    )
    if not match:
        raise ValueError(f"Could not locate impl clap::Args for {struct_name}")
    body = match.group("body")
    long_flags = {f"--{name}" for name in re.findall(r'\.long\("([^"]+)"\)', body)}
    short_flags = {f"-{ch}" for ch in re.findall(r"\.short\('([^']+)'\)", body)}
    required_flags: set[str] = set()
    for arg_block in re.split(r"cmd\s*=\s*cmd\.arg\(", body)[1:]:
        if ".required(true)" not in arg_block:
            continue
        long_m = re.search(r'\.long\("([^"]+)"\)', arg_block)
        if long_m:
            required_flags.add(f"--{long_m.group(1)}")
        else:
            pos_m = re.search(r'cli_args::\w+\("([^"]+)"\)', arg_block)
            if pos_m:
                required_flags.add(pos_m.group(1))
    return {
        "long_flags": long_flags,
        "short_flags": short_flags,
        "required_flags": required_flags,
    }


def parse_rust_warrant_json_fields(proof_output_rs_text: str) -> set[str]:
    match = re.search(
        r"fn\s+format_warrant_created\b(?P<body>.*?)\n\}",
        proof_output_rs_text,
        re.DOTALL,
    )
    if not match:
        raise ValueError("Could not locate format_warrant_created in proof_output/mod.rs")
    fields = set(re.findall(r'obj\.field_\w+\(\s*"([^"]+)"', match.group("body")))
    if not fields:
        raise ValueError("Parsed zero fields from format_warrant_created")
    return fields


def parse_rust_create_json_schema(proof_output_rs_text: str) -> dict[str, set[str]]:
    match = re.search(
        r"fn\s+format_create_accepted\b(?P<body>.*?)\n\}",
        proof_output_rs_text,
        re.DOTALL,
    )
    if not match:
        raise ValueError("Could not locate format_create_accepted in proof_output/mod.rs")
    body = match.group("body")
    top_fields = set(re.findall(r'obj\.field_\w+\(\s*"([^"]+)"', body)) - {"schema"}
    repo_m = re.search(r'ev\.field_object\("repository",\s*\|repo_ev\|\s*\{(?P<b1>.*?)\n\s*\}\);', body, re.DOTALL)
    pol_m = re.search(r'ev\.field_object\("policy",\s*\|pol\|\s*\{(?P<b2>.*?)\n\s*\}\);', body, re.DOTALL)
    war_m = re.search(r'ev\.field_object\("warrant",\s*\|w_ev\|\s*\{(?P<b3>.*?)\n\s*\}\);', body, re.DOTALL)
    if not (repo_m and pol_m and war_m):
        raise ValueError("Could not locate repository/policy/warrant evidence blocks in format_create_accepted")
    repo_fields = set(re.findall(r'repo_ev\.field_\w+\(\s*"([^"]+)"', repo_m.group("b1")))
    pol_fields = set(re.findall(r'pol\.field_\w+\(\s*"([^"]+)"', pol_m.group("b2")))
    war_fields = set(re.findall(r'w_ev\.field_\w+\(\s*"([^"]+)"', war_m.group("b3")))
    return {
        "top_fields": top_fields,
        "evidence_repository": repo_fields,
        "evidence_policy": pol_fields,
        "evidence_warrant_human": war_fields,
    }


def parse_rust_protect_json_fields(proof_protect_rs_text: str) -> set[str]:
    match = re.search(
        r'print_success_stream\(ctx,\s*"proof protect",\s*\|w\|\s*\{(?P<body>.*?)\n\s*\}\)\?;',
        proof_protect_rs_text,
        re.DOTALL,
    )
    if not match:
        raise ValueError("Could not locate proof protect JSON block in proof_protect.rs")
    fields = set(re.findall(r'obj\.field_\w+\(\s*"([^"]+)"', match.group("body")))
    if not fields:
        raise ValueError("Parsed zero fields from proof_protect.rs JSON block")
    return fields


def parse_rust_show_json_schema(proof_show_rs_text: str) -> dict[str, object]:
    match = re.search(
        r"fn\s+write_projection_json\b(?P<body>.*?)\n\}",
        proof_show_rs_text,
        re.DOTALL,
    )
    if not match:
        raise ValueError("Could not locate write_projection_json in proof_show.rs")
    body = match.group("body")
    top_fields = set(re.findall(r'(?:w\.field_\w+|write_\w+_field)\(\s*(?:w,\s*)?"([^"]+)"', body))
    ref_m = re.search(r'w\.field_object\("first_refusal",\s*\|obj\|\s*\{(?P<ref>.*?)\n\s*\}\);', body, re.DOTALL)
    if not ref_m:
        raise ValueError("Could not locate first_refusal block in write_projection_json")
    ref_body = ref_m.group("ref")
    ref_fields = set(re.findall(r'obj\.field_\w+\(\s*"([^"]+)"', ref_body))
    src_m = re.search(r'obj\.field_str\("source",\s*"([^"]+)"\)', ref_body)
    if not src_m:
        raise ValueError("Could not locate first_refusal.source literal in write_projection_json")
    return {
        "top_fields": top_fields,
        "first_refusal_fields": ref_fields,
        "first_refusal_source": src_m.group(1),
    }


def _extract_js_flag_literals(js_text: str, var_name: str) -> set[str]:
    match = re.search(
        rf"var\s+{re.escape(var_name)}\s*=\s*Object\.freeze\(\s*\{{(?P<body>[^}}]*)\}}\s*\)",
        js_text,
        re.DOTALL,
    )
    if not match:
        return set()
    return set(re.findall(r"['\"](--?[a-z0-9-]+)['\"]", match.group("body")))


def audit_workbench_js_proof_contract(
    js_sources: dict[str, str],
    canonical_codes: set[str],
    expected_exit_codes: dict[str, int],
    rust_contracts: dict[str, object] | None = None,
) -> list[str]:
    errors: list[str] = []
    expected_incomplete = expected_exit_codes["INCOMPLETE"]
    expected_refusal_source = (
        rust_contracts["show_schema"]["first_refusal_source"]
        if rust_contracts and "show_schema" in rust_contracts
        else "producer_result_record"
    )
    expected_refusal_fields = (
        rust_contracts["show_schema"]["first_refusal_fields"]
        if rust_contracts and "show_schema" in rust_contracts
        else {"source", "code", "field"}
    )

    for filename, text in sorted(js_sources.items()):
        for invented in REMOVED_INVENTED_REFUSAL_CODES:
            if invented in text:
                errors.append(f"{filename}: contains removed invented refusal code '{invented}'")

        for code in _ERR_CODE_RE.findall(text):
            if code not in canonical_codes:
                errors.append(f"{filename}: refusal code '{code}' is not in Rust RefusalCode::as_str")

        for verdict, exit_str in _VERDICT_EXIT_RE.findall(text):
            exit_num = int(exit_str)
            expected_num = expected_exit_codes[verdict]
            if exit_num != expected_num:
                errors.append(
                    f"{filename}: {verdict} reports exit {exit_num}, expected Rust verifier exit {expected_num}"
                )

        if filename == "ord-cli-builders.js":
            for bad_flag in REMOVED_INVENTED_PROOF_FLAGS:
                if f"'{bad_flag}'" in text or f'"{bad_flag}"' in text:
                    errors.append(f"{filename}: contains removed non-Rust proof flag '{bad_flag}'")
            if rust_contracts:
                for var_pair, rust_key in (
                    (("PROOF_CREATE_VALUE_FLAGS", "PROOF_CREATE_BOOL_FLAGS"), "create_args"),
                    (("PROOF_WARRANT_VALUE_FLAGS", "PROOF_WARRANT_BOOL_FLAGS"), "warrant_args"),
                    (("PROOF_PROTECT_VALUE_FLAGS", "PROOF_PROTECT_BOOL_FLAGS"), "protect_args"),
                ):
                    js_flags = (
                        _extract_js_flag_literals(text, var_pair[0])
                        | _extract_js_flag_literals(text, var_pair[1])
                    ) - {"--json"}
                    rust_args = rust_contracts[rust_key]
                    expected_flags = rust_args["long_flags"] | rust_args["short_flags"]
                    if js_flags != expected_flags:
                        errors.append(
                            f"{filename}: {rust_key} flags {sorted(js_flags)} != Rust {sorted(expected_flags)}"
                        )

        if filename == "view-offline-proofs.js":
            proj_m = re.search(
                r"function\s+buildDiagnosticProjectionEntries\b(?P<body>.*?)\n    \}",
                text,
                re.DOTALL,
            )
            if proj_m and "missing_dependencies" in proj_m.group("body"):
                errors.append(f"{filename}: buildDiagnosticProjectionEntries must not inject 'missing_dependencies'")

        if filename == "view-offline-proofs-eval.js":
            refusal_codes = _REFUSAL_OBJ_CODE_RE.findall(text)
            if not refusal_codes:
                errors.append(f"{filename}: failed to find refusal code entries in evaluateProofBundle")
            for code in refusal_codes:
                if code not in canonical_codes:
                    errors.append(f"{filename}: refusal object code '{code}' is not in Rust RefusalCode::as_str")

            for obj_body in _REFUSAL_OBJ_RE.findall(text):
                keys = set(re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*:", obj_body))
                if keys != expected_refusal_fields:
                    errors.append(
                        f"{filename}: refusal object keys {sorted(keys)} != Rust {sorted(expected_refusal_fields)}"
                    )
                src_m = re.search(r"source\s*:\s*['\"]([^'\"]+)['\"]", obj_body)
                if not src_m or src_m.group(1) != expected_refusal_source:
                    got_src = src_m.group(1) if src_m else None
                    errors.append(
                        f"{filename}: refusal source '{got_src}', expected '{expected_refusal_source}'"
                    )
                fld_m = re.search(r"field\s*:\s*['\"]([^'\"]+)['\"]", obj_body)
                if not fld_m or not _SNAKE_WIRE_FIELD_RE.match(fld_m.group(1)):
                    got_fld = fld_m.group(1) if fld_m else None
                    errors.append(
                        f"{filename}: refusal field '{got_fld}' must be canonical snake_case wire path"
                    )

            incomplete_exits = [int(v) for v in _INCOMPLETE_EXIT_CODE_RE.findall(text)]
            if not incomplete_exits:
                errors.append(f"{filename}: failed to find incomplete verdict exitCode")
            for code_num in incomplete_exits:
                if code_num != expected_incomplete:
                    errors.append(
                        f"{filename}: incomplete verdict exitCode is {code_num}, expected {expected_incomplete}"
                    )

        if filename == "cli-drawer.js":
            drawer_exits = [int(v) for v in _DRAWER_INCOMPLETE_EXIT_RE.findall(text)]
            if not drawer_exits:
                errors.append(f"{filename}: failed to find incomplete verdict proofExitCode")
            for code_num in drawer_exits:
                if code_num != expected_incomplete:
                    errors.append(
                        f"{filename}: incomplete verdict proofExitCode is {code_num}, expected {expected_incomplete}"
                    )

    return errors


def load_rust_proof_contracts() -> dict[str, object]:
    create_args_text = PROOF_CREATE_ARGS_RS.read_text(encoding="utf-8")
    output_text = PROOF_OUTPUT_RS.read_text(encoding="utf-8")
    protect_text = PROOF_PROTECT_RS.read_text(encoding="utf-8")
    show_text = PROOF_SHOW_RS.read_text(encoding="utf-8")
    return {
        "create_args": parse_clap_args_flags(create_args_text, "ProofCreateArgs"),
        "warrant_args": parse_clap_args_flags(create_args_text, "ProofWarrantArgs"),
        "protect_args": parse_clap_args_flags(protect_text, "ProofProtectArgs"),
        "warrant_json_fields": parse_rust_warrant_json_fields(output_text),
        "create_json_schema": parse_rust_create_json_schema(output_text),
        "protect_json_fields": parse_rust_protect_json_fields(protect_text),
        "show_schema": parse_rust_show_json_schema(show_text),
    }


def run_node_proof_builder_probe() -> dict[str, object]:
    script = """
const fs = require('fs');
const vm = require('vm');
const protoDir = process.argv[1];
const env = require(protoDir + '/cli-envelope.js');
const ctx = { window: { OrdCliEnvelope: env }, Date, Number, Boolean, String, Array, Object, RegExp, Math };
ctx.globalThis = ctx.window;
vm.runInNewContext(fs.readFileSync(protoDir + '/ord-cli-builders.js', 'utf8'), ctx);
const b = ctx.window.OrdCliBuilders;
const run = (cmd) => {
  const res = b.dispatchProofCommand(cmd, { envelope: env });
  let parsed = null;
  try { parsed = JSON.parse(res.output); } catch (_e) {}
  return { exitCode: res.exitCode, ok: res.ok, parsed, output: res.output };
};
console.log(JSON.stringify({
  warrant_scope_err: run('ord proof warrant --scope src/auth/*'),
  warrant_out_err: run('ord proof warrant --out w.acw'),
  warrant_missing_output: run('ord proof warrant --run 8f2a'),
  warrant_mutex_err: run('ord proof warrant --run 8f2a --latest -o w.acw'),
  warrant_ok: run('ord proof warrant --run 8f2a -o .ord/proofs/warrants/acw.acw --json'),
  warrant_latest_ok: run('ord proof warrant --latest --output .ord/proofs/warrants/latest.acw --json'),
  protect_bare_err: run('ord proof protect .ord/proofs/pcc_8f2a9c41.ocp'),
  protect_no_anchors_err: run('ord proof protect .ord/proofs/p.ocp --descriptor d --reconciliation r --evaluation-time 1797868330000 -o out.ocp --json'),
  protect_out_err: run('ord proof protect .ord/proofs/p.ocp --descriptor d --reconciliation r --evaluation-time 1797868330000 --trust-anchors .ord/signers --out out.ocp'),
  protect_ok: run('ord proof protect .ord/proofs/p.ocp --descriptor d --reconciliation r --evaluation-time 1797868330000 --trust-anchors .ord/signers -o .ord/proofs/p_v2.ocp --json'),
  protect_non_strict_ok: run('ord proof protect .ord/proofs/p.ocp --descriptor d --reconciliation r --evaluation-time 1797868330000 --repo . -o .ord/proofs/p_v2.ocp --non-strict-witness --json'),
  create_out_err: run('ord proof create --out .ord/proofs/pcc_01.ocp --json'),
  create_mutex_err: run('ord proof create -m "msg" --run 8f2a'),
  create_human_ok: run('ord proof create -o .ord/proofs/pcc_01.ocp --json'),
  create_warrant_ok: run('ord proof create --warrant .ord/proofs/warrants/acw.acw -o .ord/proofs/pcc_01.ocp --json'),
}));
"""
    proc = subprocess.run(
        ["node", "-e", script, str(PROTOTYPES_DIR)],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(proc.stdout)


def run_repo_workbench_proof_contract_audit() -> list[str]:
    canonical_codes = parse_canonical_refusal_codes(REFUSAL_RS.read_text(encoding="utf-8"))
    expected_exit_codes = parse_rust_proof_verify_exit_codes(PROOF_VERIFY_RS.read_text(encoding="utf-8"))
    rust_contracts = load_rust_proof_contracts()
    js_sources = {
        path.name: path.read_text(encoding="utf-8")
        for path in sorted(PROTOTYPES_DIR.glob("*.js"))
    }
    return audit_workbench_js_proof_contract(
        js_sources, canonical_codes, expected_exit_codes, rust_contracts
    )


class WorkbenchProofContractParityTest(unittest.TestCase):
    def test_rust_contract_sources_parse_expected_codes_and_exit_statuses(self) -> None:
        canonical_codes = parse_canonical_refusal_codes(REFUSAL_RS.read_text(encoding="utf-8"))
        for required in (
            "ERR_PCC_RESOURCE_LIMIT",
            "ERR_PCC_ACTION_SIGNATURE_INVALID",
            "ERR_PCC_DIGEST_MISMATCH",
            "ERR_PCC_MISSING_OBJECT",
            "ERR_ACW_SCOPE",
            "ERR_ACW_NOT_YET_VALID",
        ):
            self.assertIn(required, canonical_codes)

        exit_codes = parse_rust_proof_verify_exit_codes(PROOF_VERIFY_RS.read_text(encoding="utf-8"))
        self.assertEqual(exit_codes, {"ACCEPTED": 0, "REFUSED": 1, "INCOMPLETE": 3})

        contracts = load_rust_proof_contracts()
        self.assertEqual(contracts["warrant_json_fields"], {"warrant_id", "warrant_path"})
        self.assertEqual(
            contracts["protect_json_fields"],
            {"output_path", "bytes_written", "evaluation_time", "strict_witness"},
        )
        self.assertEqual(contracts["show_schema"]["first_refusal_source"], "producer_result_record")
        self.assertNotIn("missing_dependencies", contracts["show_schema"]["top_fields"])

    def test_workbench_js_matches_rust_proof_verifier_contract(self) -> None:
        errors = run_repo_workbench_proof_contract_audit()
        self.assertEqual(errors, [], "\n".join(errors))

    def test_workbench_runtime_proof_builders_match_rust_schemas_and_exit_codes(self) -> None:
        contracts = load_rust_proof_contracts()
        probe = run_node_proof_builder_probe()

        for err_key in (
            "warrant_scope_err",
            "warrant_out_err",
            "warrant_missing_output",
            "warrant_mutex_err",
            "protect_bare_err",
            "protect_no_anchors_err",
            "protect_out_err",
            "create_out_err",
            "create_mutex_err",
        ):
            self.assertEqual(probe[err_key]["exitCode"], 2, f"{err_key}: {probe[err_key]}")

        w_ok = probe["warrant_ok"]
        self.assertEqual(w_ok["exitCode"], 0)
        self.assertEqual(w_ok["parsed"]["command"], "proof warrant")
        self.assertEqual(set(w_ok["parsed"]["data"].keys()), contracts["warrant_json_fields"])
        self.assertEqual(w_ok["parsed"]["data"]["warrant_path"], ".ord/proofs/warrants/acw.acw")
        self.assertEqual(probe["warrant_latest_ok"]["exitCode"], 0)

        p_ok = probe["protect_ok"]
        self.assertEqual(p_ok["exitCode"], 0)
        self.assertEqual(p_ok["parsed"]["command"], "proof protect")
        self.assertEqual(set(p_ok["parsed"]["data"].keys()), contracts["protect_json_fields"])
        self.assertTrue(p_ok["parsed"]["data"]["strict_witness"])
        self.assertEqual(probe["protect_non_strict_ok"]["exitCode"], 0)
        self.assertFalse(probe["protect_non_strict_ok"]["parsed"]["data"]["strict_witness"])

        c_schema = contracts["create_json_schema"]
        c_human = probe["create_human_ok"]
        self.assertEqual(c_human["exitCode"], 0)
        self.assertEqual(set(c_human["parsed"]["data"].keys()), c_schema["top_fields"])
        ev_h = c_human["parsed"]["data"]["evidence"]
        self.assertEqual(set(ev_h["repository"].keys()), c_schema["evidence_repository"])
        self.assertEqual(set(ev_h["policy"].keys()), c_schema["evidence_policy"])
        self.assertEqual(set(ev_h["warrant"].keys()), c_schema["evidence_warrant_human"])
        self.assertIs(ev_h["warrant"]["present"], False)
        self.assertEqual(ev_h["warrant"]["absence"], "explicit_human_device")

        c_war = probe["create_warrant_ok"]
        self.assertEqual(c_war["exitCode"], 0)
        self.assertEqual(set(c_war["parsed"]["data"]["evidence"]["warrant"].keys()), {"status"})

    def test_parity_audit_rejects_invented_codes_flags_and_drifted_show_schema(self) -> None:
        canonical_codes = parse_canonical_refusal_codes(REFUSAL_RS.read_text(encoding="utf-8"))
        exit_codes = parse_rust_proof_verify_exit_codes(PROOF_VERIFY_RS.read_text(encoding="utf-8"))
        contracts = load_rust_proof_contracts()
        bad_sources = {
            "ord-cli-builders.js": (
                "var PROOF_VALUE_FLAGS = Object.freeze({ '--scope': true, '--out': true });\n"
                "var PROOF_CREATE_VALUE_FLAGS = Object.freeze({ '--out': true });\n"
                "var PROOF_CREATE_BOOL_FLAGS = Object.freeze({ '--json': true });\n"
                "var PROOF_WARRANT_VALUE_FLAGS = Object.freeze({ '--scope': true });\n"
                "var PROOF_WARRANT_BOOL_FLAGS = Object.freeze({ '--json': true });\n"
                "var PROOF_PROTECT_VALUE_FLAGS = Object.freeze({ '--out': true });\n"
                "var PROOF_PROTECT_BOOL_FLAGS = Object.freeze({ '--json': true });\n"
            ),
            "view-offline-proofs.js": (
                "    function buildDiagnosticProjectionEntries() {\n"
                "      entries.push({ key: 'missing_dependencies', value: [] });\n"
                "    }\n"
            ),
            "view-offline-proofs-eval.js": (
                "refusal: { source: 'offline_verifier', code: 'WARRANT_SCOPE_VIOLATION', field: 'warrantScope.paths' };\n"
                "return { verdict: 'incomplete', exitCode: 2, badgeText: 'INCOMPLETE (EXIT 2)' };\n"
            ),
            "cli-drawer.js": (
                "if (verification.verdict === 'incomplete') { proofExitCode = 1; "
                "code = 'ERR_PCC_MISSING_DEPENDENCY'; }\n"
            ),
        }
        errors = audit_workbench_js_proof_contract(bad_sources, canonical_codes, exit_codes, contracts)
        self.assertTrue(any("WARRANT_SCOPE_VIOLATION" in err for err in errors), errors)
        self.assertTrue(any("ERR_PCC_MISSING_DEPENDENCY" in err for err in errors), errors)
        self.assertTrue(any("--scope" in err for err in errors), errors)
        self.assertTrue(any("--out" in err for err in errors), errors)
        self.assertTrue(any("missing_dependencies" in err for err in errors), errors)
        self.assertTrue(any("producer_result_record" in err for err in errors), errors)
        self.assertTrue(any("snake_case" in err for err in errors), errors)
        self.assertTrue(any("INCOMPLETE reports exit 2, expected Rust verifier exit 3" in err for err in errors), errors)
        self.assertTrue(any("incomplete verdict exitCode is 2, expected 3" in err for err in errors), errors)
        self.assertTrue(any("incomplete verdict proofExitCode is 1, expected 3" in err for err in errors), errors)


if __name__ == "__main__":
    unittest.main()
