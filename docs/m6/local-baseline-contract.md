# M6-0.1 local proof baseline contract

This document freezes the local baseline required before hosted Operations work:
clean standalone and colocated proofs for human and agent actors, the same-run
`ERR_ACW_SCOPE` refusal oracle, and copied-proof verification output. It is the
M6 evidence baseline for AC-02. It does not enroll a tenant, create an account,
check a subscription, start a daemon, upload evidence, or use hosted policy,
witness, retention, or coordination configuration.

The executable oracle is `docs/m6/local_baseline.py`, with host wrappers
`scripts/m6-local-baseline.sh` and `scripts/m6-local-baseline.ps1`. The manifest
`docs/m6/local-baseline-manifest.json` is part of the contract. Run the oracle
against an implementation build of this checkout; there is deliberately no
self-test evidence mode. A fixture or self-test can exercise harness code, but
it can never satisfy G0, M6-0.1, or the final rehearsal.

## Required matrix

The harness creates four independent fresh repositories under one temporary run
root. All keys come from a disposable `PQVCS_KEY_DIR` below that root. Git
configuration is isolated and uses synthetic author/committer identities.

| row | repository | actor | initialization | proof creation |
| --- | --- | --- | --- | --- |
| standalone-human | no Git bridge | device-signed human | `ord init --no-git` | `ord proof create --json` |
| standalone-agent | no Git bridge | delegated local agent | `ord init --no-git` | inside `ord agent`, write the row input then `ord proof create --json` |
| colocated-human | Git-colocated | device-signed human | `git init` then `ord init --git` | `ord proof create --json` |
| colocated-agent | Git-colocated | delegated local agent | `git init` then `ord init --git` | inside `ord agent`, write the row input then `ord proof create --json` |

Each row writes exactly its pinned text input below `baseline/`. The input path
and content SHA-384 are recorded as input pins. The selected `ord` binary is
recorded only as a SHA-384 binary digest. The fresh `.ord/config` repository ID
must equal the repository ID in the proof evidence. Local configuration is
scanned for account, enrollment, subscription, tenant, or hosted-service state;
finding any of it fails the baseline.

Every proof-create result must use `pqvcs/proof-create-result/v1`, exit zero,
report `accepted: true` and `code: "OK"`, and carry SHA-384 proof and capsule
fingerprints plus all eight evidence categories. Human rows have `warrant_id`
and `warrant_path` set to null. Their warrant evidence status remains
`verified` because the intentional absence is verified, with
`present: false` and `absence: "explicit_human_device"`. Agent rows carry a
real `pqvcs/agent-change-warrant/v1` artifact and warrant evidence status
`verified`. Standalone rows report
`git_mapping.present: false`; colocated rows report it `true`.

## Copied-proof JSON oracle

For each row the harness verifies the proof once in a fresh process, copies only
the `.ocp` proof bundle into a separate verifier-only directory, and verifies
that copy in another fresh process with network access actually removed. Keys,
the repository object root, `.ord` configuration, Git state, and hosted
configuration are not copied. The copied verification JSON object must be
byte-for-byte equivalent as a JSON object to the first verification result. If
strong network isolation is unavailable, the harness fails closed rather than
weakening the offline predicate.

On Linux the default isolation is `unshare --user --map-root-user --net`, with
`unshare --net` as fallback. Windows callers must supply `--offline-runner` or
set `ORD_M6_OFFLINE_RUNNER` to a command prefix that actually removes network
access. `ORD_M5_OFFLINE_RUNNER` is accepted as a compatibility fallback because
the same isolation primitive is used by the M5 refusal oracle.

The canonical copied verifier output is recorded in `m6-copied-proof.json` and
embedded in the machine-readable summary as `copied_proof_json`. The canonical
row is `colocated-agent`, the same row shape used by the M5 positive/negative
oracle.

## Same-run refusal oracle

The baseline invokes the frozen M5 demo contract in implementation mode. That
contract keeps the positive in-scope proof-create attempt and the negative
out-of-scope attempt inside one active agent run, reusing the positive warrant
only as a scope oracle. The negative result must be
`pqvcs/proof-refusal/v1` with `code: "ERR_ACW_SCOPE"` and no success-shaped
proof fields. The M5 mutation counters must prove zero durable-acceptance and
zero Git-publication mutations, and its copied-proof verification must be
identical online and offline. The M5 archive is copied into the M6 archive so
the refusal evidence is inspectable without rerunning the scenario.

## Archive and redaction

`--archive-dir <fresh directory>` writes exactly these evidence files and
refuses to overwrite any of them:

- `m6-local-baseline-summary.json` — machine-readable matrix results, input
  pins, exit codes, digests, verifier output, refusal summary, hosted-state
  assertion, elapsed time, and budget;
- `m6-local-baseline-transcript.txt` — host-neutral human transcript;
- `m6-local-baseline-digests.json` — schema
  `pqvcs/m6-local-baseline-archive-digests/v1` digest index;
- `m6-copied-proof.json` — canonical copied verifier JSON;
- `m6-refusal-summary.json`, `m6-refusal-transcript.txt`, and
  `m6-refusal-digests.json` — the copied M5 implementation-mode refusal
  evidence.

The archive records synthetic inputs, public fingerprints, exit codes, and
before/after mutation results. It must not contain private keys, secret key
text, customer data, host absolute paths, or scratch `.m6*`/`.m5*` files.
Temporary repositories and disposable keys remain in the harness temporary
root and are deleted when the run exits.

## Reproduction

Linux or POSIX:

```sh
cargo build --locked -p pqvcs-cli
bash scripts/m6-local-baseline.sh --ord target/debug/ord --json --archive-dir <fresh-archive>
```

Windows PowerShell 7:

```powershell
cargo build --locked -p pqvcs-cli
pwsh scripts/m6-local-baseline.ps1 --ord target\debug\ord.exe --json --archive-dir <fresh-archive> --offline-runner <isolation-prefix>
```

The complete baseline must finish within 300 seconds on each host. The summary
schema is `pqvcs/m6-local-baseline-result/v1`, `production_evidence` must be
true, and `hosted_configuration` must be `none`. M6-0.1 evidence is valid only
when the matrix, copied-proof equality, same-run refusal, zero-mutation oracle,
and archive checks all pass in the same implementation-mode run.
