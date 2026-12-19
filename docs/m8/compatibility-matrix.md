# M8-3.1 upgrade/downgrade compatibility matrix record

Status: synthetic local compatibility evidence only; G1 closed; no external tenant data; no 1.0 wire-freeze claim.

Executable command: `python3 scripts/m8-check.py matrix`. The runner is `scripts/m8_matrix.py`; exact source pins are in `docs/m8/compatibility-matrix-pins.json`. It builds the unchanged historical v1-only verifier from `2e211afb2597bed7be01506a45f5795f6ca7d705` (the M8 audit delta base, before `change-proof/v2` existed) and the candidate verifier from `22d4a6ab68b7bb0af17c7397348b936cfb358847` (`origin/m8/wave2-integrated`). Both are materialized with `git archive`; no binary is downloaded, inferred, or substituted. Their resulting binary SHA-384 values are recorded in `compatibility-matrix-result.json`.

## Wire-compatibility section 6 cells

| Wire section 6 cell | Executed evidence |
| --- | --- |
| original v1 -> original v1/V2-only parser | `original-v1-independent-reader` is byte-exact with the historical transport-digest projection; `original-v1-to-v2-only` refuses with `ERR_PCC_SCHEMA_VERSION` at offset 0. |
| original v1 -> unchanged legacy binary and dual/candidate binary | `original-v1-legacy-and-dual`: both pinned binaries exit 0 with byte-identical `accepted=true`, `code=OK` JSON and no filesystem mutation. |
| protected v2 -> unchanged v1-only consumer | `protected-v2-to-v1-only` gives the parser-level offset-0 refusal; `protected-v2-historical-consumer` runs strict and composite epoch-1 inputs against the unchanged binary and requires nonzero refusal, no acceptance, and no writes. |
| protected v2 -> v2/dual readers | `protected-v2-exact-and-empty-field15`: strict and composite epochs 0, 1 and 2 all re-encode byte-exactly in the independent reader. `protected-v2-candidate-boundary` also proves the candidate does not falsely accept an incomplete proof-object closure. |
| successor policy release, transition and witness state -> partial-capability peer | `m8-cutover-rollout-state-machine` includes the all-or-none capability unit and `m8_cutover_failed_partial_peer_and_conflicting_cas_leave_state_unchanged`; partial peers cannot activate, mutate durable state, or negotiate a downgrade. |
| valid transition package -> Rust and independent readers | `transition-authority-agreement` checks all three valid pinned authority paths and 25 refusals in the independent reader; `m7-roster-transition-rust-authority` includes `m7_roster_transition_frozen_vectors_agree_with_python_reader`. |
| interim composite -> default/RFC reader; default RFC -> interim build | `interim-rfc-composite-build-cells` runs the kernel default-build RFC relabelling refusal and the `--no-default-features` backend test proving an interim build never signs under the RFC ID. Legacy corpus replay is separately pinned by the required LEGACY command. |
| unknown/mixed/stripped/profile-swap/future-version inputs | `unknown-mixed-stripped-malformed-refusals` executes all 14 pinned negative corpus vectors; `m8-wire-corpus-rust-authority` includes mixed-version dispatch at tag offset 0 and `m8_cutover_cross_profile_rotation_is_refused` covers profile crossing. |
| 64/65 transition path bound | `transition-chain-64-65`: 64 transitions pass inclusively and the 65th (zero-based index 64) refuses with `ERR_TRANSITION_CHAIN_BOUND`; `m7_roster_transition_sixty_four_transitions_are_the_path_bound` and `m8_cutover_transition_path_bound_checkpoint_overlap_and_reanchor` execute the same bound in Rust. |
| new checkpoint pin after the bound | `m8_cutover_transition_path_bound_checkpoint_overlap_and_reanchor` installs independent authority evidence, verifies overlap, re-anchors explicitly, retains the complete old prefix, makes exact retry inert, and then continues at epochs 65/66. |
| empty field 15 | `protected-v2-exact-and-empty-field15`: all six strict/composite epoch vectors have empty field 15 as codec controls and refuse semantic authority with `ERR_WITNESS_RECONCILIATION_REQUIRED`; the same boundary is in the `m8_wire` Rust corpus tests. |
| partial capability | `m8_cutover_unit_is_all_or_none_and_profiles_are_exact` and `m8_cutover_failed_partial_peer_and_conflicting_cas_leave_state_unchanged`; no partial activation or state mutation. |
| failed shadow deadline | `m8_cutover_readers_first_laggard_deadline_and_reviewed_retry`, `m8_cutover_exact_drain_fence_retry_is_inert_even_after_deadline`, and `m8_cutover_divergent_shadow_control_cannot_activate`; deadline expiry aborts rather than activates. |
| restart before/after activation CAS | `restart-before-after-cas` runs `m8_operators_cutover_crash_before_or_after_cas_recovers_without_double_activation`; `m8_cutover_activation_commit_is_atomic_irreversible_and_fences_writers` and `m8_cutover_restore_and_uncertain_commit_are_forward_only` cover the state-machine invariants. |
| legacy writer after activation | `m8_cutover_activation_commit_is_atomic_irreversible_and_fences_writers` refuses both legacy v1 and under-generation protected writers with `ERR_M8_WRITER_FLOOR`. |
| shadow-only new writer before activation | `m8_cutover_shadow_reads_are_readers_first_and_writes_stay_pre_cut` and `m8_cutover_shadow_admits_mixed_readers_but_blocks_nonreader_leapfrog`; protected writes remain shadow-only before CAS. |
| post-activation restore/rollback | `m8_cutover_restore_and_uncertain_commit_are_forward_only`: missing authoritative rereads, stale writer floors and rollback images quarantine; only exact current state forward-recovers. |

## Pin repair in this execution

The inherited wave-2 tree failed PINS before any matrix execution because `docs/m7/m7_wire.py` had legitimately grown in `a0ff664` (M8 protected CLI compose/replay) while `docs/m8/compatibility-manifest.json` still carried the older byte length and SHA-384. This task does not revert or weaken that oracle; it updates only the stale pin to the actual wave-2 file (`45,192` bytes, `sha384:78cae0d44aa48063675b7af93f4b19ee1b0aaaeadbe614f1d92cd203c04927c486eef2ef0dd701153328beb2d07674a0`) and regenerates the dependent compatibility-vector source digest. The fail-closed pin check then passes against the real files.

## Result artifact

`compatibility-matrix-result.json` is the machine-readable output of one exact MATRIX command recorded with this task. Each row has pass/fail status, and the artifact records command exit codes, output digests, source revisions, built binary digests, and the synthetic boundary. Round-trip success is explicitly not digest or transition authority; authority rows are separately identified above.

Hygiene note: the committed result artifact redacts each checkout-local absolute path prefix as `<repo-root>`. That redaction does not change source revisions, binary digests, command exit codes, output digests, row outcomes, or the synthetic boundary; the local prefix is not part of any committed digest or schema pin. The candidate `sourceRevision` remains `22d4a6ab68b7bb0af17c7397348b936cfb358847` verbatim, and the matrix did not run on `3872576c7e3d987f222432bfdd20c5d5cb5ebd5e`.
