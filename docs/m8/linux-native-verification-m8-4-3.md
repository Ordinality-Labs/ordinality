# M8-4.3 native Linux verification record

**Status:** **BLOCKED / incomplete** at the verified candidate because the
`REPLAY` label command is not registered. `FULL-LINUX`, `NATIVE`, and `JOURNEY`
passed exactly as recorded below; no part of this record upgrades the blocked
`REPLAY` result or any other lane.

**Verified candidate:** `3872576c7e3d987f222432bfdd20c5d5cb5ebd5e`
(`3872576c`), branch `m8/wave4-m8-4.3`, tree
`c3432cc1ce01abf63a9f850710288c865621d726`. The worktree was clean before the
verification commands and remained clean immediately after them. This document
is an evidence-only descendant added after those runs; it does not alter the
verified candidate.

## Boundary

- All evidence here is synthetic, local-only Linux evidence. External G1 remains
  closed/prohibited, no external tenant data was used, G3 remains ineligible,
  and no unauthorized 1.0 wire-freeze, release, rollout, or production claim is
  made.
- During these runs, the separately owned M8-3.2 through M8-3.6 `--mode real`
  worker process `PID 3015246` was active in the separate worktree
  `/home/dwhit/ordinality-active/m8-wave3-integrated`. Its
  `ord-m8-w3-pg-primary` and `ord-m8-w3-pg-standby` containers were left
  running; they were not used as evidence and were not disturbed. This record
  uses **no** unlanded real-mode Wave 3 evidence from that parallel worker.
- No `deny.toml`, build-firewall, Gitleaks, approved-graph, privacy, or other
  security/compliance gate was weakened or bypassed.

## Host and toolchain

| Item | Recorded value |
| --- | --- |
| OS | Omarchy 4.6.0 |
| Kernel/platform | Linux 7.3.6-11-omarchy, x86_64 |
| Python | 3.14.10 |
| Rust/Cargo | rustc 1.100.1 (20ddd0171 2026-11-25); cargo 1.100.1 (3acc79c0c 2026-11-05) |
| cargo-nextest | 0.9.152 (26ebeda79b9ae1d008cf64ddb01984bcaa6e1239) |
| cargo-deny | 0.22.3 |
| Namespace tool | `/usr/bin/unshare` |
| Cargo.lock digest | `sha384:a110733abaaa8ebfd5353bd6fc712e483b0f5f7b94822ac6ed367b171c40cff2f89d5b7f5f53b73cc02a9f05bac9eb32` |
| rust-toolchain.toml digest | `sha384:ab4c8ec76baa1e108bec3dbf47556c0ef2223e28f05f1a0afb8cce45b8d119e20293990f2f88215b23e7d1ea946dbe0f` |

## Label results

| Label | Exact command | Result | Evidence summary |
| --- | --- | --- | --- |
| `FULL-LINUX` | `LC_ALL=C bash scripts/check.sh` | **PASS**, exit 0 | Started 2026-12-19T16:30:00Z, finished 2026-12-19T16:35:52Z. Full log digest `sha384:f8ed488ce2fbefe1eb0bf1ed2b1b0b01d58fec2d32aa0b13c236f22a16cbaf9fecb52bb5d7fed7a583361322bb640da9` (777,785 bytes). |
| `NATIVE` | `python3 scripts/m7-qualify.py native --mode real` | **PASS**, exit 0 | Started 2026-12-19T16:36:46Z, finished 2026-12-19T16:37:41Z. Four Linux cases and 12 assertions passed on backend `linux-unshare-user-net`. |
| `JOURNEY` | `cargo test --locked -p pqvcs-cli --test backend_integration m7_protected_journey -- --test-threads=1` | **PASS**, exit 0 | Started 2026-12-19T16:36:05Z, finished 2026-12-19T16:36:40Z. `1 passed; 0 failed; 1 ignored; 46 filtered out`; the ignored test is the module's explicitly `#[ignore]`d child-process helper, while `protected_agent_journey_across_two_roster_rotation_cuts` passed. |
| `REPLAY` | `python3 scripts/m8-check.py replay` | **BLOCKED**, exit 1 | Started and finished 2026-12-19T16:30:26Z with machine-readable `ERR_M8_PREREQUISITE`: `replay runner is owned by M8-2.2 and is not registered by M8-0.2` at `$.commands.replay`. |
| Static hygiene | `cargo fmt --all -- --check`; `git diff --check`; `git diff --cached --check`; `git status --short` | **PASS**, all four commands exit 0 | Started 2026-12-19T16:34:00Z, finished 2026-12-19T16:34:08Z on `3872576c`; `git status --short` printed no entries. |

## `FULL-LINUX` details

The full Linux suite completed with `All checks passed.` Important counts from
the exact log are:

- Build firewall: `PASS (16 workspace crates, 213 resolved packages; locked graph: 197 registry + 16 workspace packages)`.
- Clippy: workspace, fault-injection, and no-default-features lanes all passed.
- E5 qualified-test comparison: `modules=7 selectors=147 cases=147 positive=34 mutants=122 at_c19=108`; nextest summary `147 tests run: 147 passed, 1900 skipped`.
- Feature qualification exact-selector comparison: `runs=4 selectors=5438 executable=5422 ignored=16 feature_refusals=9 startup_refusals=2`.
  - Default workspace: `4884 tests run: 4884 passed, 13 skipped`.
  - Production refusals: `11 tests run: 11 passed, 3148 skipped`.
  - No-default backend: `501 tests run: 501 passed, 652 skipped`. The historical
    no-default-backend selector failure therefore did not reproduce on this
    candidate in this full run.
  - Fault injection: `26 tests run: 26 passed, 0 skipped`.
- Doctests: 2 passed; three other doctest-enabled packages had zero doctests.
- Standalone format publication conformance: 17 tests, `OK`.
- M5/M6 mutation, refusal, demo, and baseline corpus: 104 tests run, `OK (skipped=5)`.
- Experiment-2 harness self-test: all checks passed.
- Signing action tests: default profile 54/54 checks passed; strict profile 54/54 checks passed.
- `cargo deny --locked --all-features check`: `advisories ok, bans ok, licenses ok, sources ok`.
- The default-workspace lane also passed
  `pqvcs-cli::cli_integration m8_protected::m8_protected_compose_and_replay_both_closure_encodings`
  at log line 1728 (1.696 seconds; test 1227/4884) and
  `m8_protected::m8_protected_missing_dependency_and_exact_witness_mismatch`
  at log line 1649 (0.983 seconds; test 1148/4884). These are full-suite test
  results only; they do not relabel the separate `REPLAY` command.

## `NATIVE` details

The command returned `status=passed`, `suite=native`, `mode=real`,
`caseCount=4`, and `assertionCount=12`. Executed cases were the inherited Linux
native cases `M7Q-NATIVE-LINUX-001` through `M7Q-NATIVE-LINUX-004` selected by
the registered native command. The run summary recorded:

- backend `linux-unshare-user-net`; host lane and lane both `linux`;
- `syntheticOnly=true`, `externalTenantData=false`,
  `g2ApprovalClaimed=false`, `hostFirewallModified=false`;
- clean-source provenance: revision `3872576c7e3d987f222432bfdd20c5d5cb5ebd5e`,
  branch `m8/wave4-m8-4.3`, `gitDirty=false`, `gitStatusEntryCount=0`, and the
  empty-status digest;
- run directory `/home/dwhit/ordinality-active/m8-wave4-m8-4.3/target/m7-native-rehearsal/native-1797698207039`;
- native summary digest `sha384:7ed1cb3b47f73abaced362e20f07d0ee813dc9a3fcfd0e360cde0d7f28d0fa731066c37f0fd3fafc48e2241d6d55f150`;
- default `ord` binary at `target/debug/ord`: 61,155,280 bytes,
  `sha384:0fbe25e5b2e09e46c76a2ce58cf5e5c26443b30f821bce441c7f58a6488feab936c344714d2643174fa0b9cf1547bdf6`.

All ten native steps exited 0:

| Case | Steps and results |
| --- | --- |
| `M7Q-NATIVE-LINUX-001` | `cargo-build-cli`; `m7-offline-probe` (`ok=true`, backend `linux-unshare-user-net`, all probe checks true); `m5-demo-contract` (`passed=true`, `ERR_ACW_SCOPE` negative, zero mutations, copied proof identical offline); `m6-local-baseline` (`passed=true`, copied proof identical offline). |
| `M7Q-NATIVE-LINUX-002` | `hosted-disabled-unenrolled-cli` 1/1 passed; `m6-complete-exit-journey` 1/1 passed; `m6-pilot-walkthrough` 1/1 passed. |
| `M7Q-NATIVE-LINUX-003` | `m7-protected-service-journey` 1/1 passed; `m7-exit-cutoff-restart-drill` 1/1 passed. |
| `M7Q-NATIVE-LINUX-004` | `m6-export-replay-matrix` 6/6 passed, covering positive disconnected replay without writes, missing/mutated-object incompleteness, mutated embedded evidence refusal, unsafe inventory/name refusal, oversize refusal, and cancellation/cutoff preservation. |

The M5 implementation demo completed in 0.626 seconds and the M6 baseline in
2.427 seconds in this run, both within the 300-second native budget. The case
004 result is genuine native evidence for those inherited export-replay tests,
but it is **not** a substitute for the separate M8 `REPLAY` command below.

## `REPLAY` blocker

`python3 scripts/m8-check.py replay` did not stage or execute either
disconnected export form. The current validator exits before execution with:

```json
{"error":{"code":"ERR_M8_PREREQUISITE","message":"replay runner is owned by M8-2.2 and is not registered by M8-0.2","path":"$.commands.replay"},"schema":"pqvcs/m8-check-error/v1"}
```

This is a label-registration blocker, not a successful replay and not a
product replay failure. Source inspection shows that the lower-level runner
`scripts/m8_replay.py` exists and requires an explicitly pinned binary through
`--ord-binary` plus `--ord-sha384` (or the corresponding environment variables)
and at least one pre-staged `--export` directory containing `change.ocp`,
optional `objects/`, and optional `replay.json` metadata. The required label
command exposes no replay-specific input path and exits before invoking that
runner, so the immediate blocker is the `scripts/m8-check.py` registration gap,
not a namespace failure and not evidence that the lower-level runner itself
failed.

The full Linux log does contain supporting test-level evidence: the passed
`m8_protected_compose_and_replay_both_closure_encodings` test invokes
`scripts/m8_replay.py` for external/object-root and inline/self-contained
exports and checks positive, missing-dependency, and altered-inventory rows.
That evidence remains inside `FULL-LINUX`; it is not a substitute for the exact
`REPLAY` label, which did not stage or execute the required samples through
`python3 scripts/m8-check.py replay`. Consequently M8-4.3 must remain
blocked/incomplete even though the other three labels passed.

## Local log binding

The full transcripts are local ignored build artifacts under
`target/m8-4.3-verification/` and the native run directory; they are not
committed to the repository. Their digests bind the exact local output without
copying large logs into the repository:

| Artifact | SHA-384 | Bytes |
| --- | --- | ---: |
| `target/m8-4.3-verification/full-linux.log` | `sha384:f8ed488ce2fbefe1eb0bf1ed2b1b0b01d58fec2d32aa0b13c236f22a16cbaf9fecb52bb5d7fed7a583361322bb640da9` | 777,785 |
| `target/m8-4.3-verification/native.log` | `sha384:388e3046398f4fdef6681ccfc0f2da6d8b6642efdba54d710e919df66d814c797d1394015ae216e97883dfb8f9c5c875` | 1,782 |
| `target/m7-native-rehearsal/native-1797698207039/native-summary.json` | `sha384:7ed1cb3b47f73abaced362e20f07d0ee813dc9a3fcfd0e360cde0d7f28d0fa731066c37f0fd3fafc48e2241d6d55f150` | 46,895 |
| `target/m8-4.3-verification/journey.log` | `sha384:a65a9a9edb280d9ea92131ec02b3672ca12c484cb96a8e8df08afa10acdcfa69a952d528ba198e5d7923cfb390b54f31` | 1,699 |
| `target/m8-4.3-verification/replay.log` | `sha384:6a9fc82a5d0c4d33badad3b12b846161a8544af5de22bd1f0ae28cfe190ee50e325ff41ec2479aaa30719c218ca20e2b` | 347 |
| `target/m8-4.3-verification/static-checks.log` | `sha384:d2684aa41df7a75a09459a4b251d74321c71d72604db3249d7ff366d6b8d1448a9afad9e15e088bfcc8f58d17f75efa9` | 246 |
| `target/m8-4.3-verification/environment.log` | `sha384:7d45ce7c0a3abb35b51fc75de49c90a16693e248d62944204998b394a18b7993a2883f6481bede4b35f8ca816189bd6c` | 485 |

## Conclusion

At `3872576c`, native Linux evidence supports `FULL-LINUX`, `NATIVE`, and
`JOURNEY`; `REPLAY` is blocked by an unregistered label command. The
correct M8-4.3 disposition is therefore **blocked/incomplete**, not passed.
