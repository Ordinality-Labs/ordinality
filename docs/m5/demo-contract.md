# M5-0.1 frozen five-minute demo contract

This document and [`demo-contract-manifest.json`](demo-contract-manifest.json) freeze the five-minute Ordinality Proof demo required by requirements.md section 6 and tasks.md M5-0.1. The executable oracle is [`demo_contract.py`](demo_contract.py), exposed as:

- Linux/POSIX: `bash scripts/m5-demo-contract.sh`
- PowerShell: `pwsh scripts/m5-demo-contract.ps1`

The harness always uses a fresh temporary root, a fresh Git-colocated repository, and a fresh disposable `PQVCS_KEY_DIR`. No keys, nonces, host paths, repository-specific identities, or timestamps are embedded in the committed artifacts.

## Evidence status

Implementation mode is the only product-evidence mode:

```sh
bash scripts/m5-demo-contract.sh --ord target/debug/ord
```

It fails closed with `ERR_M5_CAPABILITY_MISSING` until the selected `ord` implements the M5 `ord proof` surface. This failure is intentional: freezing the contract in Wave 0 must not pretend that an M4-only binary already satisfies M5.

`--mode self-test` exercises the harness sequencing, refusal shape, zero-mutation comparison, copied-bundle comparison, and schema constants using a local double. That output has `production_evidence: false` and is never valid AC-01, AC-02, or AC-03 evidence.

## Frozen sequence

The six steps are the required review oracle for later M5 waves. By default, `ord proof create --json` and `ord proof verify --json` emit `ordinality.cli.v1` envelopes (stdout on success, stderr on failure). To assert the frozen legacy M5 stdout schemas (`pqvcs/proof-create-result/v1`, `pqvcs/proof-verify-result/v1`, `pqvcs/proof-refusal/v1`), the demo oracle (`demo_contract.py` via `docs/harness_common.py`) explicitly sets `ORD_LEGACY_PROOF_JSON=1` in the child environment.

1. **Fresh repository and key store.** Create `repo` below a fresh temporary root with `git init --quiet --template= -b main`, set only demo-local Git author identity, set `PQVCS_KEY_DIR` to `<temporary root>/keys`, set `ORD_LEGACY_PROOF_JSON=1` for legacy stdout schema projection, and run `ord init --git`. Read the fresh repository ID from `.ord/config`; the positive proof must bind that ID and must record the pre-change authoritative revision/tree and policy digest as its exact step-1 boundary.
2. **Positive in-scope agent change.** Run `ord agent --name demo -- <agent action>`. The first in-run agent action writes exactly `demo/allowed.txt` with `accepted Ordinality Proof demo change\n` and its positive proof-create attempt exits zero.
3. **Proof-producing save/sync flow.** Outside the agent environment, the harness issues the warrant with `ord proof warrant`; inside the same agent run, execute `ord proof create --json --warrant <issued warrant_path>` (with `ORD_LEGACY_PROOF_JSON=1` set for legacy stdout projection; default CLI mode wraps the same fields in `ordinality.cli.v1`). The output must be schema `pqvcs/proof-create-result/v1`, report `accepted: true` and `code: "OK"`, and contain `warrant_id`, `warrant_path`, `proof_path`, SHA-384 `proof_digest` and `capsule_digest`, a non-empty `durable_receipt`, a non-empty `git_mapping`, and all eight evidence categories with `status: "verified"`. Repository evidence must contain the step-1 `repository_id` plus SHA-384 `authoritative_revision` and `authoritative_tree` strings; policy evidence must contain `policy_id`, non-negative `policy_epoch`, and SHA-384 `policy_digest`. `proof_path` must be an `.ocp` file below `.ord/proofs` and use the self-contained wire contract `pqvcs/change-proof/v1`; `warrant_path` must be an `.acw` file below `.ord/proofs/warrants` using `pqvcs/agent-change-warrant/v1`.
4. **Fresh-process verification.** In a new process, run `ord proof verify <proof_path> --trust-anchors <repo>/.ord/signers --evaluation-time <ms> --json` (passing `--trust-anchors` or `--repo` for signer verification and `--evaluation-time` for warranted proof evaluation, with `ORD_LEGACY_PROOF_JSON=1` set for legacy stdout projection). The output must be schema `pqvcs/proof-verify-result/v1`, exit zero, report `accepted: true`, `code: "OK"`, SHA-384 `proof_digest` and `capsule_digest`, a non-empty orthogonal `verifier_status` object, and exactly these eight evidence categories, each with `status: "verified"`: `repository`, `proposal`, `policy`, `warrant`, `authorization`, `integration`, `durability`, `publication`.
5. **Negative out-of-scope agent change.** Start a second, independent proof-create attempt inside the same active demo agent run. That attempt writes exactly `demo/out-of-scope.txt` and invokes `ord proof create --json --warrant <positive warrant_path>` (with `ORD_LEGACY_PROOF_JSON=1` set; default CLI mode emits `ordinality.cli.v1` `proof_refused` on stderr). It must exit nonzero before acceptance and emit schema `pqvcs/proof-refusal/v1` with `accepted: false`, `code: "ERR_ACW_SCOPE"`, `field: "warrant.paths"`, `path: "demo/out-of-scope.txt"`, `rule: "canonical-path-coverage"`, `expected_scope: ["demo/allowed.txt"]`, and a `next_action` naming `demo/out-of-scope.txt`. Its evidence object must contain all eight categories with statuses `repository`/`proposal`/`policy: "verified"`, `warrant: "refused"`, and `authorization`/`integration`/`durability`/`publication: "not_checked"`. It must not carry success-shaped `proof_path` or `proof_digest` fields.
6. **Copied-bundle verification with network unavailable.** Copy the positive proof bundle to a verifier-only directory as `copied-proof.ocp` along with only the public signer trust anchors directory (`.ord/signers` copied to `signers`). Do not copy private keys, object roots, repository configuration, or policy state. In a fresh process with network access actually removed, run `ord proof verify copied-proof.ocp --trust-anchors signers --evaluation-time <ms> --json` (using the same evaluation time as step 4 and `ORD_LEGACY_PROOF_JSON=1`). It must exit zero and return a JSON object exactly equal to the step-4 object. If strong isolation is unavailable, the harness must fail closed instead of weakening the offline predicate.

The whole sequence has a hard 300-second budget. A timing miss is a product signal and must never be fixed by weakening any predicate above.

## Negative-case mechanism

The positive warrant is passed to the negative proof-create attempt only as a scope oracle. This is deliberate: the warrant already covers `demo/allowed.txt`, so reusing it in a proposal that adds `demo/out-of-scope.txt` must reach the scope predicate. The harness keeps both attempts in the same exact `ord agent` run because `pqvcs/agent-change-warrant/v1` binds the run, delegation, agent key, repository, and target before path coverage. A fresh second `ord agent` invocation would fail run binding first and could not isolate the required out-of-scope oracle. Implementations must evaluate canonical path coverage before proposal/result, one-use, revision freshness, or other warrant/state predicates so the first stable refusal is `ERR_ACW_SCOPE`. This does not authorize replay and does not change the one-use semantics of `pqvcs/agent-change-warrant/v1`; the negative attempt is refused before any acceptance predicate can consume or mutate state.

The generated agent action pauses after the accepted positive proof. The outer harness independently verifies the positive proof and captures the pre-negative state, then releases the same in-run action to make the negative attempt. This preserves a real process boundary for verification and an external before/after measurement boundary for the negative case.

## Explicit zero-mutation oracle

Immediately before and immediately after the negative agent command, the harness captures:

- durable acceptance state: the authoritative head revision row, `save` operation count, `.ord/proofs` tree digest, and `.ord/objects` tree digest;
- Git publication state: Git `HEAD`, sorted refs digest, commit count, `ord git mapping --json` output digest, and `git export` operation count.

Every captured field must be unchanged. The harness also diffs operation-type counts: after the negative attempt, the only new operation kind permitted is the existing agent-lifecycle `run end` record caused by closing the containing run. Any new `save`, `snapshot`, `git export`, proof-acceptance, or other operation kind fails the oracle. The generated action removes `demo/out-of-scope.txt` immediately after the refused proof-create attempt, so a correct agent shutdown has no new end snapshot and cannot hide an object mutation. Unreferenced working-copy snapshot objects may exist only if they are not referenced by an accepted proof, durable receipt, or Git publication. Any other interpretation is scope drift and fails the contract.

## Offline isolation

On Linux the runner first tries `unshare --user --map-root-user --net` and then `unshare --net`, probing that the selected isolation mechanism can execute a process. On Windows, the `scripts/m5-demo-contract.ps1` wrapper automatically configures `scripts/m7-offline.py run` (Windows Sandbox or a zero-network AppContainer) when neither `--offline-runner` nor `ORD_M5_OFFLINE_RUNNER` is provided. When invoking `docs/m5/demo_contract.py` directly on Windows, or in environments where no built-in isolation mechanism is available, the caller must supply `--offline-runner` or `ORD_M5_OFFLINE_RUNNER` with a command prefix that truly removes network access. Merely setting a proxy variable, hoping no network call occurs, or testing loopback-only behavior is not sufficient.

## Determinism and transcript boundaries

Fresh keys and fresh repository/object identifiers are intentionally random per run. The stable oracle is therefore predicate-based: command exit status, stable schemas and refusal fields, digest shape, relative proof location, exact evidence category set, exact copied-bundle verification equality, and zero-mutation equality. Diagnostic output must not depend on wall-clock time or host-specific absolute paths. JSON objects are compared semantically after parsing, not by object-key insertion order.

The harness does not copy or print private key material. Temporary keys are deleted with the temporary root at process exit.

## M4 boundaries

M5-0.1 does not implement or alter M4 behavior. In particular it must not:

- weaken any M4 refusal;
- change the twelve-section capsule byte format;
- change M4 wire identifiers or canonicalization rules;
- change Ordinality head semantics, Git mapping semantics, or signer attribution;
- commit `.m5*` scratch files or secrets.

## Self-test command

```sh
bash scripts/m5-demo-contract.sh --mode self-test --json
```

A passing self-test returns exit zero, six passed steps, `negative_code: "ERR_ACW_SCOPE"`, empty durable and Git mutation lists, `offline_identical: true`, `offline_isolation: "self-test-socket-denied"`, and `production_evidence: false`.
