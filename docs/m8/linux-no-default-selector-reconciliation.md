# Linux no-default backend selector reconciliation

**Status:** reconciled on Linux at `89d385f32606b03ce4b89ead1271b305632a2ffb`.
This is the M8-0.4 implementation record. It is not a 1.0 freeze claim, a
production qualification, or an external admission decision.

## Scope and boundary

M8-0.4 owns the Linux reconciliation of the historical `pqvcs-keystore` and
`pqvcs-sign` no-default-backend exact-selector failures recorded by the M7-4.2
audit. The relevant acceptance surfaces are AC-02 and AC-14. The work remains
synthetic and local-only: external G1 is closed, no external tenant data was
used, and no unauthorized 1.0 freeze claim is made. No dependency policy,
build-firewall, secret-scanning, or other security gate is weakened by this
record.

## Historical failing names preserved

The M7-4.2 audit recorded eight no-default-backend failures, and the M7
final-candidate dossier preserved these exact failing console outcomes in a
lane with 497 passes, 8 failures, and 664 skips. The canonical evidence ID is
the exact key used in the current nextest evidence JSON; it differs from
console display only by the `$` separator after the test binary name.

| Historical console outcome | Canonical evidence ID | Current result |
| --- | --- | --- |
| `pqvcs-keystore::integration backend_file_store::an_rfc_bound_key_is_context_unavailable_not_damaged_in_an_interim_build` | `pqvcs-keystore::integration$backend_file_store::an_rfc_bound_key_is_context_unavailable_not_damaged_in_an_interim_build` | passed |
| `pqvcs-keystore::integration backend_file_store::entry_names_per_algorithm_binding` | `pqvcs-keystore::integration$backend_file_store::entry_names_per_algorithm_binding` | passed |
| `pqvcs-sign::integration backend_cli_json_quiet::version_json_and_quiet` | `pqvcs-sign::integration$backend_cli_json_quiet::version_json_and_quiet` | passed |
| `pqvcs-sign::integration backend_cli_keys::an_rfc_bound_laptop_key_gets_the_default_build_message_in_an_interim_build` | `pqvcs-sign::integration$backend_cli_keys::an_rfc_bound_laptop_key_gets_the_default_build_message_in_an_interim_build` | passed |
| `pqvcs-sign::integration backend_cli_keys::default_profile_key_uses_the_build_composite_algorithm` | `pqvcs-sign::integration$backend_cli_keys::default_profile_key_uses_the_build_composite_algorithm` | passed |
| `pqvcs-sign::integration backend_cli_keys::interim_build_says_so_next_to_a_new_key_id` | `pqvcs-sign::integration$backend_cli_keys::interim_build_says_so_next_to_a_new_key_id` | passed |
| `pqvcs-sign::integration backend_cli_verify::success_prints_digest_key_profile_statement_and_labelled_claims` | `pqvcs-sign::integration$backend_cli_verify::success_prints_digest_key_profile_statement_and_labelled_claims` | passed |
| `pqvcs-sign::integration backend_cli_version::version_reports_an_interim_build` | `pqvcs-sign::integration$backend_cli_version::version_reports_an_interim_build` | passed |

The current results above are from the M8-0.4 `LINUX-SELECT` evidence file
`target/m8-linux-selector/no-default-backend.json` (`exit status: 0`, 504
listed tests, 506 raw recorded outcome events). The two raw outcome rows
without matching list rows are compile-time-ignored tests emitted by nextest
although they do not match the selector. The adapter discards those nonmatches
when serialized lane evidence is merged for exact comparison, leaving one
canonical outcome for every listed test; the direct four-lane comparison in
this reconciliation accepted the no-default evidence.

## Confirmed cause and already-present repair

The cause was Cargo feature unification through the test dependency graph, not
a missing test filter and not a mutable-selector exclusion.

The no-default lane selects `pqvcs-kernel`, `pqvcs-sign`, `pqvcs-cli`, and
`pqvcs-keystore` with `--no-default-features`, the target forms `--lib`,
`--test integration`, and `--test backend_integration`, and the exact nextest
selector `test(backend_)`. Before the M7 repair, the `pqvcs-cli` integration
test graph also included `pqvcs-hosted-service` as a dev-dependency, and the
service reached `pqvcs-kernel` through the workspace dependency with kernel
default features enabled. Because the lane compiles one Cargo unit graph, that
dev-graph edge unified `pqvcs-kernel/mldsa-context` back into the kernel used
by the `pqvcs-keystore` and `pqvcs-sign` test binaries. The binary selected
through `CARGO_BIN_EXE_pqvcs-sign` therefore truthfully reported a default/RFC
build while the interim-compiled assertions required the interim algorithm
string.

The confirmed repair is present in this baseline. In the M7 pull-request
history it is commit `8ac472e158846ebe45a8c8fc2c415009fe51b12b`
("Repair M7 CI feature isolation and Windows qualification"), merged into the
mainline squashed M7 baseline `78722bb0348794bec062ef55e02685144e2b1f81`.
It made both sides of the feature boundary explicit:

1. `pqvcs-hosted-service` depends on
   `pqvcs-kernel = { path = "../pqvcs-kernel", default-features = false }`
   and exposes its own opt-in `mldsa-context = ["pqvcs-kernel/mldsa-context"]`
   feature; and
2. the `pqvcs-cli` dev-dependency is
   `pqvcs-hosted-service = { path = "../pqvcs-hosted-service", default-features = false }`.

Consequently M8-0.4 does not add another source repair. Re-editing the same
cause would be redundant, and weakening or excluding the interim assertions
would violate the task. Both the default-build and interim-build assertions
remain in place with no exclusions.

## Comparison at the reconciled revision

### Selected binaries

The lane's target selection contains eight test binaries and 1,153 total test
cases. The adapter lists with `--run-ignored all`, so matching compile-time
ignored rows are visible as selected evidence even though nextest does not
execute them. "Listed" below means rows whose filter status is `matches` for
`test(backend_)`.

| Test binary | Total cases in binary | Listed | Compile-time ignored in listed rows |
| --- | ---: | ---: | ---: |
| `pqvcs-cli::backend_integration` | 48 | 46 | 2 |
| `pqvcs-cli::pqvcs_cli` | 529 | 59 | 0 |
| `pqvcs-kernel::integration` | 88 | 75 | 1 |
| `pqvcs-kernel::pqvcs_kernel` | 334 | 197 | 0 |
| `pqvcs-keystore::integration` | 28 | 28 | 0 |
| `pqvcs-keystore::pqvcs_keystore` | 6 | 0 | 0 |
| `pqvcs-sign::integration` | 102 | 96 | 0 |
| `pqvcs-sign::pqvcs_sign` | 18 | 3 | 0 |
| **Total** | **1,153** | **504** | **3** |

The arithmetic matches the console summary exactly: 504 listed rows minus the
3 compile-time ignored rows leaves 501 executed tests, and 1,153 total cases
minus those 501 executed tests leaves the reported 652 skips.

### Compiler feature cfgs

Verbose `cargo rustc --locked -p pqvcs-sign` compiler invocations were compared
for the default and `--no-default-features` builds. The selected feature cfgs
are disjoint in the decisive place: the kernel has `mldsa-context` only in the
default build.

| Build | `pqvcs_kernel` lib cfgs | `pqvcs_keystore` lib cfgs | `pqvcs_sign` lib cfgs | `pqvcs_sign` bin cfgs |
| --- | --- | --- | --- | --- |
| default | `mldsa-context` | `mldsa-context` | `default`, `mldsa-context` | `default`, `mldsa-context` |
| `--no-default-features` | none | none | none | none |

### Backend strings

The `target/debug/pqvcs-sign` binary was rebuilt in each profile and queried
immediately after that build:

| Build | Exact `--version` output |
| --- | --- |
| default | `pqvcs-sign 0.1.0 (default build; signs with id-MLDSA87-ECDSA-P384-SHA512)` |
| `--no-default-features` | `pqvcs-sign 0.1.0 (interim build; signs with pqvcs-interim-MLDSA87-ECDSA-P384-SHA512; can't verify RFC 10073 signatures)` |

## Clean non-reproduction evidence

The historical failure did **not** reproduce at
`89d385f32606b03ce4b89ead1271b305632a2ffb`:

1. The isolated no-default lane was run after deliberately overwriting
   `target/debug/pqvcs-sign` with a default-features binary. The lane recompiled
   its own no-default unit graph before execution and passed: 501 run, 501
   passed, 652 skipped. This rules out a stale ambient binary as a sufficient
   explanation at this revision.
2. The direct four-lane feature qualification matrix was run in the same
   sequential order used by the adapter: default workspace, production
   refusals, no-default backend, then fault injection. It completed with
   `runs=4 selectors=5306 executable=5290 ignored=16 feature_refusals=9 startup_refusals=2`;
   the no-default phase passed all 501 executed tests.
3. The exact M8-0.4 `LINUX-SELECT` command passed:
   `bash scripts/check.sh --ci-lane NoDefaultBackend --evidence-dir target/m8-linux-selector`.
   It recorded `lane=no-default-backend listed=504 outcomes=506` and ended with
   "Linux CI lane NoDefaultBackend checks passed."
4. The exact M8-0.4 `NATIVE` command and result are recorded in the final
   verification section below.

No reproduction at this revision means no new code repair is justified. The
reconciliation is the documented confirmation that the M7 feature-isolation
repair is present, effective, and dynamically rechecked by the exact Linux
selector lane.

## Final M8-0.4 verification

| Label | Command | Result |
| --- | --- | --- |
| `LINUX-SELECT` | `bash scripts/check.sh --ci-lane NoDefaultBackend --evidence-dir target/m8-linux-selector` | passed, exit 0 |
| `NATIVE` | `python scripts/m7-qualify.py native --mode real` | passed, exit 0; 4 Linux cases and 12 assertions passed on `linux-unshare-user-net`; summary digest `sha384:4af6bd9c28ec2a114b174a5981c1f92a2b50899bd455aa897c8a4c2c669967c9fb914ef7a6e2e9c2379889f50c72915e` |
