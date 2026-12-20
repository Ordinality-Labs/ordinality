# M8-4.1 independent audit — wire and offline compatibility

**Audit artifact status:** complete non-author audit record; **not** an engineering pass, founder decision, external-admission decision, rollout approval, or 1.0 wire freeze.
**Audited candidate:** `3872576c7e3d987f222432bfdd20c5d5cb5ebd5e` (`origin/m8/wave3-integrated`).
**Reviewer:** Devin CLI (SWE-2.1 Max), an independent machine reviewer in this session. I did not author or commit any part of the audited candidate.
**Input inventory:** `audit-wire-input-manifest.json` pins 51 reviewed inputs. **Machine evidence envelope:** `audit-wire.json`.

## 1. Independence, method, and boundary

Entire live-session collision checks were attempted at task start and again before editing. Both failed because the local Entire installation is not authenticated (`entire login` required); no setup or authentication action was taken. Brain retrieval was available but supplied only older M4 memories, so this audit relied on current source, current tests, M6/M7 records, and executable evidence.

I traced the M8 wire, CLI, corpus, profile, migration, offline-replay, diagnostic, mutation, checkpoint-trust and evidence-pin surfaces rather than sampling only documentation. The principal source files were `change_proof.rs`, `protected_proof.rs`, `roster_transition.rs`, `m8_wire.rs`, `m8_cutover.rs`, `protected_compose.rs`, `proof_protect.rs`, `proof_verify.rs`, `independent_reader.py`, `generate_compatibility_vectors.py`, `m8_matrix.py` and `m8_replay.py`. I reconciled them against the M7 dossier/audits, the M6 post-fix ledger, `docs/m8/wire-compatibility.md`, `requirements.md`, `design.md` and `tasks.md`.

The boundary is unchanged: synthetic/local-only, external G1 closed, no external tenant data, G3 ineligible, and no unauthorized 1.0 wire-freeze claim. At the time of audit `M8-3.2..M8-3.6 --mode real` was running in parallel on the same base commit under `PID 3015246`, with `ord-m8-w3-pg-*` containers present. I did not disturb that process or those containers and I do **not** claim any unlanded real-mode W3 evidence here.

## 2. Reconciled M6/M7 history and gate state

- The M6 post-fix ledger completed all eleven rows and closed the SCRUM-253/254 prior findings while completing skipped SCRUM-255/256 reviews; it did not certify Windows independently from Linux.
- The M7 audit completed the 117-file implementation review and left production transport, real adapter/profile, live PostgreSQL/custody, final Windows confirmation and audit-chain gaps open.
- The current tree registers 11 `M7Q-AUDIT-M6-*` cases and 7 `M7Q-AUDIT-M7-*` cases in `docs/m7/qualification-case-manifest.json`. Therefore the audit-registration half of M7A-F-06 is reconciled as later M6/M7 evidence.
- M7A-F-07 remains a boundary confirmation, not a defect waiver: the historical record had no G1 tenant data, G2 Continue, G3, launch or freeze. M8 now records Daniel Whitaker's 2026-12-18 **G2 Continue** in `docs/m8/README.md`, `requirements.md` and `tasks.md`, limited to hosted-proof continuation because offline replay works without the host. That decision supersedes only the historical pending status. It does not open G1, does not make G3 eligible, and does not freeze bytes.

## 3. Wire, corpus and diagnostic-location audit

Positive evidence located and independently rechecked:

1. `change-proof/v2` uses the two NUL-separated v2 digest domains. The publication digest excludes field 14 from the reduced publication preimage; the envelope digest covers the actual tag/record-count/framed-record prefix through Capsule; Result and the trailing checksum are outside that prefix. Rust tests in `m8_wire.rs` compare these bytes against independently constructed preimages rather than only round-trip counts.
2. Field 13 is bytes-shaped exactly one canonical `witnessevidence/v1`; list-shaped input is structurally refused. Field 15 is mandatory for semantic v2 authority. Empty field 15 remains only an explicit codec control and refuses as `ERR_WITNESS_RECONCILIATION_REQUIRED` in Python or `ERR_PCC_WITNESS_REQUIRED` at the Rust semantic layer; the vocabularies are not merged.
3. The independent Python reader shares no implementation with `docs/m7/m7_wire.py` or Rust, parses exact frames, constructs preimages itself, tracks offsets, and distinguishes byte round-trip from authority. The frozen M8 corpus contains 105 object pins and 43 cases covering both profiles, epochs 0/1/2, all 11 evidence kinds, 64/65 chain boundaries and authority-versus-round-trip distinctions.
4. The M7 immutable corpora remain intact: 76 wire objects / 47 cases and 28 roster-transition cases. The M8 manifest pins their digests rather than editing old evidence green.
5. Exact mutation outcomes are pinned. `docs/m8/test_independent_reader.py` checks code, field and byte/path offset for the 14 negative compatibility vectors, including offset-0 mixed-version refusals, publication field-13 shape, wrong digest domain, stripped flags, descriptor mutations and transition mutations. Roster vectors separately retain kind/field/offset vocabulary such as `Malformed/chain/0` for the chain-bound corpus case.
6. A MATRIX-only caveat is visible: `scripts/m8_matrix.py` checks negative mutation **codes** but does not itself assert every exact field/offset. This is not currently a hole in the aggregate evidence because the separate READER/PINS recheck does assert them, but MATRIX should not be cited alone as proof of exact diagnostic locations.

## 4. Package-ceiling interpretations

Both ceiling interpretations are present and correctly separated:

- The compatibility unit/activation path enforces the proposed narrow complete-package ceiling of **262,144 bytes** (`M8_UNIT_TRANSITION_PACKAGE_BYTES`). The exact boundary is tested at 262,144 accepted for shape validation and 262,145, 1,048,576 and 1,048,579 refused with `ERR_M8_TRANSITION_PACKAGE_BOUND`.
- The historical standalone Rust decoder retains its separate **1,048,576-byte** ceiling (`MAX_TRANSITION_PACKAGE_BYTES`) and is not silently widened or narrowed. The independent Python reader exposes both interpretations through `candidate_unit=True/False`.
- `docs/m8/compatibility-manifest.json` records the discrepancy and boundary probe values, and `test_compatibility_manifest.py` verifies both constants directly against the Rust source.

This is founder-overridable before freeze, not a silently resolved or hidden incompatibility.

## 5. Profile and migration audit

- Strict and composite/default profiles are distinct pins. Strict requires ML-DSA-87; default requires ordered ML-DSA-87 then ECDSA P-384 components. Cross-profile rotation, component reorder, wrong profile and downgrade negotiation are refused. Interim composite replay is preserved while an interim/no-context build never signs under the RFC ID; MATRIX executed both kernel boundary tests.
- `m8_cutover.rs` implements the all-or-none capability unit, readers-first shadow window, laggard deadline abort, atomic activation CAS, durable writer floor, forward-only restore and uncertain-commit reread rules. Legacy v1 and under-generation protected writers are fenced after activation; exact completed retry remains read-only/inert.
- The 64-transition verification path is inclusive: 64 passes, and the 65th element (zero-based index 64) refuses `ERR_TRANSITION_CHAIN_BOUND`. Rust and independent Python paths agree.
- Checkpoint trust is not a supplied-suffix shortcut. A checkpoint must match scope, policy, roster epoch/digest, last transition, cut, quorum, continuity floor and profile; independent authority evidence must verify; prior-anchor and checkpoint overlap outcome digests must agree; export digests must be nonzero; and retained-history digest must match. Re-anchoring retains the complete old prefix, is idempotent on exact retry, and preserves genesis reachability. Negative tests cover rejected authority, empty evidence, wrong overlap outcome, truncated history and wrong checkpoint digest.

## 6. CLI and offline compatibility audit

- `ord proof protect` is offline and explicit. It requires a verified canonical v1 proof, caller-supplied descriptor, reconciliation state, evaluation time and object closure; it reprojects v2 digests, validates the composed v2 proof before returning, and uses create-new output semantics. It performs no network or hosted mutation.
- `ord proof verify` remains read-only, supports `--object-root` and explicit evaluation time, projects accepted/refused/incomplete JSON distinctly, and does not treat producer Result as authority.
- MATRIX built the unchanged historical binary from `2e211afb2597bed7be01506a45f5795f6ca7d705` and candidate binary from `22d4a6ab68b7bb0af17c7397348b936cfb358847` using `git archive`. Wave-3 service commits after `22d4a6a` did not change the core wire/CLI files, although `scripts/m8_matrix.py` and the compatibility manifest did change. The current MATRIX run passed all 15 rows.
- `scripts/m8_replay.py` is a real local runner for pinned binaries/exports and negative missing/altered object controls. However, see finding M8W4-F-01: the registered `scripts/m8-check.py replay` acceptance command still fails closed as unintegrated.

## 7. Evidence pins, security gates and dependency boundary

No weakening of `deny.toml`, `pqvcs-build-firewall`, Gitleaks or `supply-chain/approved-graph.toml` was found. `deny.toml` and the Gitleaks workflow are unchanged in the audited range. The approved graph expands for the rustls/aws-lc-rs TLS dependency closure and records feature-disabled/inert edges; the firewall adds a narrow reachability exception for the feature-disabled optional `ring` edge of `rustls-webpki`, while keeping other secondary cryptography refused. This is an expansion/qualification of the approved graph, not removal of a gate. I did not modify any security or compliance gate.

## 8. Finding

| ID | Severity | Status | Finding |
| --- | --- | --- | --- |
| M8W4-F-01 | major acceptance/integration gap | **open** | `scripts/m8_replay.py` exists, but the registered acceptance command `python3 scripts/m8-check.py replay` still returns exit 1 with `ERR_M8_PREREQUISITE` and the stale message “replay runner is owned by M8-2.2 and is not registered by M8-0.2”. `docs/m8/tasks.md` defines REPLAY as that `m8-check.py` command and says M8-2.2 supplies it. This is fail-closed rather than false evidence, but it blocks the offline replay integration row and prevents an honest W4 acceptance claim until the owning integration is repaired and independently rechecked. |

No implementation repair was made in this audit: the repair belongs to the replay/integrator owner, and making the auditor also the fix author would weaken the non-author evidence boundary.

## 9. Independent verification executed in this session

| Command/check | Exit/result |
| --- | --- |
| `python3 scripts/m8-check.py matrix` | **exit 0**; status `passed`; 15/15 rows passed. Historical binary SHA-384 `sha384:ffe444e0bda8acfa2637f2f708ff0393d2b8ac56aa48d1e49893aa83a6c0c0a729fbf1c48849454d3d8428226fe6e033`; candidate binary SHA-384 `sha384:89b572634a4e6a75da90d42114e4c73d91be0cacefe6e8ee30de71db23eb05bc109d51e6085ea386b3d8b87acd69d587`. Output digest `sha384:ca2f0e0b2b15d0b7620c01c11baf8e0991e04d1684c0d3de9734a8a7a184605fc22ea0c4bff5b277c23cd6648a8a0556`. |
| `python3 -m unittest discover -s docs/m7 -p 'test_wire_*.py'` | **exit 0**; 22/22 passed. |
| `python3 -m unittest docs/m7/test_roster_transition_vectors.py` | **exit 0**; 4/4 passed; frozen vectors. |
| `python3 -m unittest docs/m8/test_independent_reader.py docs/m8/test_compatibility_manifest.py` | **exit 0**; 31/31 passed; corpus frozen. Independent post-fix/diagnostic/pins recheck. |
| `python3 scripts/m8-check.py replay` | **exit 1**; `ERR_M8_PREREQUISITE`; see open finding M8W4-F-01. |
| `cargo fmt --all -- --check` | **exit 0**. |
| `git diff --check` | **exit 0** at the initially clean candidate. |
| `python3 scripts/m8-check.py audit-wire --evidence docs/m8/audit-wire.json` | **exit 1**; validator refused the honest envelope with `ERR_M8_EVIDENCE` at `$.findings[].status` because M8W4-F-01 is open. This is fail-closed validation evidence, not an accepted closure. |

## 10. Audit conclusion

The wire and migration evidence is strong synthetic/local compatibility evidence: exact preimages, dual digest domains, both profiles, mutation locations, chain bound, checkpoint trust, both package ceilings and historical/current binary behavior are reproducible. It does **not** become a 1.0 freeze and does **not** use or claim the still-running real-mode W3 lanes.

Wire/offline compatibility cannot be accepted as complete for W4 while M8W4-F-01 remains open. The correct disposition is blocked/pending repair, not a waived pass. All other audited wire, corpus, profile and migration rows are pass at synthetic/local scope within the evidence limits stated above.
