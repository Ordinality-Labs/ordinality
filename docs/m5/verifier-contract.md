# M5 read-only verifier contract

**Status:** Wave 1 contract for task M5-1.5

**Schema pins:** `ordinality.cli.v1` (default `--json` CLI envelope),
`pqvcs/read-only-verifier-contract/v1`, and opt-in legacy stdout projections
`pqvcs/proof-verify-result/v1`, `pqvcs/proof-refusal/v1`, and
`pqvcs/proof-incomplete/v1` (enabled via `ORD_LEGACY_PROOF_JSON=1` and used
directly by the Wave 1 `verify-fixture` adapter)

This contract is normative for the independent verifier used by
`ord proof verify`. It separates four things that must never be conflated:

1. the canonical `pqvcs/change-proof/v1` and `pqvcs/change-proof/v2` byte envelopes;
2. strict JSON diagnostic projections of that logical envelope;
3. the read-only verifier process contract; and
4. the machine-readable verifier result projection.

The M5-0.2 corpus contains only diagnostic JSON projections. Those projections
are useful test input, but they are not canonical proof bytes, are not signed or
hashed as JSON, and must be rejected if offered directly as canonical `.ocp`
input. The executable harness in `verifier_contract.py` therefore requires the
explicit `verify-fixture` adapter mode.

## 1. Verifier input contract

The production command surface is:

```text
ord proof verify PATH [--trust-anchors PATH]... [--repo PATH] [--object-root PATH]... [--witness-trust-anchors PATH] [--evaluation-time N] [--json]
```

The logical input is:

| input | required | rule |
| --- | --- | --- |
| canonical proof bytes | yes | Exact `pqvcs/change-proof/v1` or `pqvcs/change-proof/v2` envelope bytes. A JSON projection, legacy record, wrong tag, or wrong schema is `ERR_PCC_SCHEMA_UNSUPPORTED` before semantic evaluation. |
| signer trust anchors | yes (via `--trust-anchors` or `--repo`) | One or more explicit trusted signer public key files or directories (`--trust-anchors PATH`, repeatable, such as `.ord/signers`), or `--repo PATH` supplying `.ord/signers`. When neither supplies at least one trusted signer public key, `ord proof verify` fails closed with a structured refusal. |
| repository path | no | Optional read-only repository path (`--repo PATH`) used only through a read-only lock/read-only object access to resolve referenced objects and `.ord/signers` trust anchors. A self-contained bundle needs no repository checkout when `--trust-anchors` supplies the trusted signer public keys directly. |
| object roots | no | Zero or more explicitly named read-only content-addressed object roots (`--object-root PATH`, repeatable). Objects outside those roots are unavailable; missing required objects are incomplete (exit `3`), never success. |
| witness trust anchors | no | Optional path to a bounded canonical `pqvcs/witness-trust-anchors/v1` file (`--witness-trust-anchors PATH`) supplying pinned witness trust anchors for protected `pqvcs/change-proof/v2` proofs. |
| evaluation time | yes for warranted proofs | Logical unsigned 64-bit milliseconds since the Unix epoch (`--evaluation-time N`), used only for warrant time predicates. The verifier never reads a wall clock and never fabricates one. For warranted proofs, omitting `--evaluation-time` fails closed with `ERR_ACW_NOT_YET_VALID` (`warrant.notBefore`) because the default evaluation time `0` precedes the warrant's validity window. In the synthetic Wave 1 fixture adapter the flag exercises the explicit-time oracle in the fixture's self-consistent numeric time units; when it is absent the time-window oracle is not executed. That omission is part of the explicitly non-canonical adapter scope and must not be carried into canonical acceptance. |
| caller resource budget | no | May be smaller than, never larger than, the hard budgets in section 4. |

The executable Wave 1 fixture adapter input is instead one strict
`m5-proof-fixture/v1` document as defined by `proof-fixtures/README.md` and
`proof_fixture_reader.py`:

- top-level keys are exactly `schema`, `fixture`, and `bundle`;
- `bundle` contains exactly the eleven records `header`, `repository`,
  `proposal`, `policy`, `warrant`, `authorization`, `integration`,
  `durability`, `publication`, `capsule`, and `result`;
- duplicate or unknown fields, non-deterministic JSON bytes, invalid hex,
  non-canonical paths, unordered lists, and malformed capsule framing are
  structural failures before semantic evaluation;
- path strings are UTF-8 projections of byte-wise ordered repository-relative
  W3 wire paths using `/` and only ASCII alphanumeric, `.`, `_`, or `-` bytes
  inside each non-empty normal segment, never host-specific separators or
  normalization; and
- the producer `result` record is diagnostic input only and is never accepted
  as verification authority.

The adapter mode is deliberately explicit:

```text
python3 docs/m5/verifier_contract.py verify-fixture FIXTURE.json [--evaluation-time N]
```

Its output is contract-shaped so M5-0.2 fixtures can execute the ordering,
diagnostic, exit-status, offline, and zero-write rules before `ord proof verify`
exists. It does not make the synthetic fixture signatures into real
post-quantum signature verification and must not be exposed as canonical proof
verification.

## 2. Read-only and offline behavior

The verifier shall:

- use no network, server, daemon, hosted account, DNS lookup, or socket;
- use no wall clock or mutable state that can affect a verdict; process-local
  interpreter/network guards may be installed before input handling but not
  mutated during evaluation;
- write nothing to the repository, object roots, proof directory, Git refs,
  witness state, or the caller's working directory;
- create no temporary files as part of verification;
- open a supplied repository at most under the owning read-only lock contract;
- treat failure to open or read the input path, repository, or object root as
  exit 74 (`EX_IOERR`), writing an `ordinality.cli.v1` `io` error envelope on
  stderr with empty stdout in `--json` mode (or a plain diagnostic on stderr in
  human mode); treat an object verifiably
  absent from a readable root as incomplete evidence (exit 3) rather than
  silently accepting; and
- tolerate the producer process, repository checkout, private keys, and network
  being absent (requiring only explicit public signer trust anchors via
  `--trust-anchors` or `--repo`, plus `--evaluation-time` for warranted
  proofs).

`verifier_contract.py` installs a platform-independent socket guard before
verification and disables Python bytecode-cache writes before importing its
fixture reader. The guard is a fail-closed backstop, not a substitute for the
implementation simply having no network path. The Wave 1 fixture is
self-contained and requires no object root.

## 3. Verifier output JSON projection

Output is one deterministic UTF-8 JSON object followed by LF. Insignificant
whitespace is not part of the contract. Consumers compare parsed objects. Key
names inside the verifier payload use snake_case to match the frozen M5 demo
contract.

### 3.0 Default `ordinality.cli.v1` envelope and `ORD_LEGACY_PROOF_JSON=1`

By default, `ord proof verify --json` (and `ord proof create --json`) emits the
unified `ordinality.cli.v1` CLI envelope documented in
`docs/m2/README.md`:

- **Accepted proof (exit `0`):** written to **stdout** with stderr empty:
  `{"schema":"ordinality.cli.v1","command":"proof verify","ok":true,"data":{...}}`,
  where `data` carries the accepted payload fields in section 3.1 (without a
  nested `schema` key).
- **Refused or structurally invalid proof (exit `1`):** stdout is empty;
  written to **stderr** as
  `{"schema":"ordinality.cli.v1","command":"proof verify","ok":false,"error":{"kind":"proof_refused","message":"...", ...}}`,
  where `error` carries the refusal payload fields in section 3.2.
- **Incomplete proof (exit `3`):** stdout is empty; written to **stderr** as
  `{"schema":"ordinality.cli.v1","command":"proof verify","ok":false,"error":{"kind":"proof_incomplete","message":"...", ...}}`,
  where `error` carries the incomplete payload fields in section 3.3.
- **I/O error in `--json` mode (exit `74`):** stdout is empty; written to
  **stderr** as
  `{"schema":"ordinality.cli.v1","command":"proof verify","ok":false,"error":{"kind":"io","message":"..."}}`.

To maintain backward compatibility during migration from pre-v1 M5 consumers,
setting `ORD_LEGACY_PROOF_JSON=1` (or `true`, case-insensitive) restores the
legacy direct **stdout** projection schemas (`pqvcs/proof-verify-result/v1`,
`pqvcs/proof-refusal/v1`, and `pqvcs/proof-incomplete/v1`, as well as
`pqvcs/proof-create-result/v1` for `ord proof create`). Exit code `3` still
signals incomplete proofs when `ORD_LEGACY_PROOF_JSON=1` is set. The Wave 1
`verify-fixture` adapter (`verifier_contract.py`) emits these legacy top-level
schemas directly on stdout.

### 3.1 Accepted output

In default `ordinality.cli.v1` mode these fields appear under `data` on stdout.
Under `ORD_LEGACY_PROOF_JSON=1` (and in the Wave 1 fixture adapter) the object
is emitted directly on stdout with schema `pqvcs/proof-verify-result/v1` and
these required fields:

| field | rule |
| --- | --- |
| `schema` | exact `pqvcs/proof-verify-result/v1` |
| `contract` | exact `pqvcs/read-only-verifier-contract/v1` |
| `accepted` | `true` |
| `status` | exact `accepted` |
| `code` | exact `OK` |
| `proof_digest` | `sha384:` followed by 96 lowercase hexadecimal digits, independently recomputed as the canonical outer-envelope transport digest over the evidence-bearing envelope prefix defined by `change_proof.rs`; in explicit Wave 1 adapter mode it is instead recomputed over the exact deterministic fixture input bytes and qualified by `input.digest_basis` |
| `capsule_digest` | same digest string shape independently recomputed over the inner capsule transport bytes |
| `evidence` | exactly the eight categories below, each an object with `status: "verified"` |
| `verifier_status` | non-empty orthogonal M4 verifier-status projection using snake_case keys |
| `missing_dependencies` | empty list |
| `resource_budget` | effective budget object from section 4 |
| `evaluation_time` | explicit evaluation time or null |
| `input` | object naming the input `format`, whether it was `canonical`, and the digest basis; canonical v1 verification uses exactly `{"canonical":true,"digest_basis":"pqvcs/change-proof/envelope-transport-digest/v1","format":"pqvcs/change-proof/v1"}`, canonical v2 verification uses exactly `{"canonical":true,"digest_basis":"pqvcs/change-proof/envelope-digest/v2","format":"pqvcs/change-proof/v2"}`, and the Wave 1 adapter uses exactly `{"canonical":false,"digest_basis":"m5-wave0-fixture-projection","format":"m5-proof-fixture/v1"}` |

The eight evidence category keys are (this list is logical order, not JSON
member order, which is sorted and insignificant):

```text
repository, proposal, policy, warrant, authorization, integration,
durability, publication
```

The inner capsule is cross-cutting proof transport evidence and is represented
by `capsule_digest` plus `verifier_status`; it is not a ninth evidence category.

### 3.2 Refused output

In default `ordinality.cli.v1` mode these fields appear under `error` (with
`error.kind = "proof_refused"`) on stderr. Under `ORD_LEGACY_PROOF_JSON=1` (and
in the Wave 1 fixture adapter) refused output is emitted directly on stdout
with schema `pqvcs/proof-refusal/v1` and these required fields:

| field | rule |
| --- | --- |
| `schema` | exact `pqvcs/proof-refusal/v1` |
| `contract` | exact `pqvcs/read-only-verifier-contract/v1` |
| `accepted` | `false` |
| `status` | exact `refused` |
| `code` | exactly one stable `ERR_PCC_*` or `ERR_ACW_*` primary code |
| `field` | first failed dotted logical field; never empty for a proof refusal |
| `path` | first byte-wise uncovered repository-relative path for path-scope failures, otherwise null |
| `next_action` | exactly one machine token from `schema-test-plan.md` section 3.4, not prose |
| `evidence` | all eight categories, each `verified`, `refused`, or `not_checked` |
| `missing_dependencies` | empty for a hard refusal |
| `resource_budget` | effective budget object from section 4 |
| `evaluation_time` | explicit evaluation time or null |
| `input` | same input-format object as accepted output |
| `offset` | canonical byte offset for structural failures when known, otherwise null |
| `cause` | optional nested M4 wire/storage/witness/delegation/crypto classification, otherwise null |

A refusal shall not contain `proof_path`, `proof_digest`, `capsule_digest`, a
success transcript, or `accepted: true`. For `ERR_ACW_SCOPE`, `path` is the
byte-wise first uncovered path, `rule` is exactly `canonical-path-coverage`,
and `expected_scope` is the exact byte-wise ordered warrant path list. These
machine-readable details shall not replace the stable fields above. Because
the schema test plan requires exact machine tokens while the frozen demo uses
path-bearing prose, verifier output keeps `next_action` as exactly the machine
token and may carry the same single action as prose in `next_action_detail`;
the prose is never the machine token's replacement. The older demo assertion
that inspects prose in `next_action` therefore applies to the demo harness
migration, not to this verifier oracle.

### 3.3 Incomplete output

In default `ordinality.cli.v1` mode these fields appear under `error` (with
`error.kind = "proof_incomplete"`) on stderr with exit code `3`. Under
`ORD_LEGACY_PROOF_JSON=1` (and in the Wave 1 fixture adapter) incomplete output
is emitted directly on stdout with schema `pqvcs/proof-incomplete/v1` and exit
code `3`. It uses the refusal
field shape with `status: "incomplete"`, a non-empty `missing_dependencies`
list, and the most specific stable code for the first missing evidence class
(for example `ERR_PCC_MISSING_OBJECT`, `ERR_PCC_CAPSULE_INCOMPLETE`, or
`ERR_PCC_WITNESS_REQUIRED`). Missing evidence is never promoted to acceptance,
and a category that cannot be affirmed because required evidence is absent is
`not_checked`, not `verified`.

`missing_dependencies` entries are deterministic machine objects. An object
entry is `{"category":"object","field":<logical-field>,"object_id":<lowercase-hex>}`;
a capsule entry is `{"category":"capsule-section","section":<number>}`; an
evidence-class entry is `{"category":<policy-evidence|authorization-evidence|durability-evidence|publication-evidence|witness-evidence>,"field":<logical-field>}`.
Entries use the core deterministic order: object entries first (ordered by
field then object ID), capsule sections in numeric order, then policy,
authorization, durability, publication, and witness evidence entries.

### 3.4 Evidence status ordering

Evidence status is category-local:

- `verified`: every predicate needed from that category before the stop point
  passed;
- `refused`: the category owns or directly participates in the first hard
  contradiction; and
- `not_checked`: evaluation stopped before the category could be affirmed.

Because ACW path coverage consumes the validated proposal path set, an
`ERR_ACW_SCOPE` refusal reports `repository`, `proposal`, and `policy` as
`verified`, `warrant` as `refused`, and the remaining categories as
`not_checked`, matching the frozen demo contract. Capsule decode/composition is
cross-cutting and occurs after publication; an earlier refusal means it was not
checked.

## 4. Resource budgets

The verifier enforces these budgets before length-guided allocation or loop
entry. Caller-selected budgets may be smaller; error behavior is always
`ERR_PCC_RESOURCE_LIMIT`.

| key | value | meaning |
| --- | ---: | --- |
| `max_bytes` | 268435456 | inherited M4 256 MiB hard byte ceiling |
| `max_framed_items` | 65536 | inherited M4 framed-item hard ceiling |
| `max_paths` | 4096 | maximum proposal, embedded warrant, or signed-action paths; this PCC budget is intentionally smaller than the standalone ACW frame's list ceiling |
| `max_objects` | 4096 | maximum input or output object references in one list |
| `max_path_bytes` | 4096 | maximum encoded repository-relative path bytes |
| `max_path_segment_bytes` | 255 | maximum encoded normal path segment bytes |
| `max_nesting` | 32 | inherited M4 capsule/envelope nesting ceiling; in the JSON adapter it is also the container-depth ceiling |
| `max_proof_path_nodes` | 64 | inherited M4 RFC 9162 proof-path node ceiling |
| `max_proof_work` | 65536 | maximum counted decode/evaluation work units |

For this contract one proof-work unit is one decoded canonical field, one
framed list item, one capsule framed item, or one decoded strict JSON value in
the fixture adapter. Counts are checked before iterating or allocating for the
count. Length multiplication or addition that overflows the machine word is
malformed input; a declared count/length beyond budget is a resource refusal.
Exact-boundary inputs are not refused merely for hitting the boundary.

## 5. First-failure ordering

The verifier evaluates in this order and stops at the first hard contradiction:

1. outer tag, schema, bounds, canonical ordering, and transport digest;
2. repository and previous-state pins;
3. policy bytes and policy digest;
4. ACW presence and signed-action structural/binding checks, including exact
   path coverage and delegation/run/action/key pins. Warrant absence is
   interpreted against the authenticated actor class and policy: an automated
   actor under an ACW-required policy fails with `ERR_ACW_REQUIRED`, while a
   human/device-signed change explicitly permitted by policy may omit the ACW
   and still have its warrant category verified as intentional absence.
   Canonical verification performs the enabled post-quantum warrant/action
   signature and delegation verification; a synthetic byte pattern is never
   cryptographic evidence;
5. proposal inputs and deterministic integration result;
6. replayed authorization decision compared with policy/warrant evidence;
7. durable operation/object receipts and generation/fence comparisons;
8. local publication and Git mapping evidence;
9. inner capsule framing, sections, digests, and orthogonal verifier-status
   composition; and
10. final accepted/refused/incomplete result.

A structural error always precedes semantic evidence errors. The producer
`result` record is projected only after independent evaluation and can never
upgrade a refusal or incomplete proof. When one input violates multiple
dimensions, the primary code belongs to the earliest dimension in this order.

## 6. Exit codes

| exit | meaning | output |
| ---: | --- | --- |
| 0 | complete affirmative verification | `ordinality.cli.v1` (`ok: true`) on stdout; or legacy `pqvcs/proof-verify-result/v1` on stdout when `ORD_LEGACY_PROOF_JSON=1` |
| 1 | input is structurally invalid or proof evidence is refused | `ordinality.cli.v1` (`ok: false`, `error.kind` = `proof_refused`) on stderr; or legacy `pqvcs/proof-refusal/v1` on stdout when `ORD_LEGACY_PROOF_JSON=1` |
| 2 / 64 | command usage error (`64` (`EX_USAGE`) for `ord proof verify` argument-parser errors and `verifier_contract.py`; `2` for global CLI flag conflicts such as `--json` with `--quiet` and general `ord` CLI usage errors) | in `--json` mode, `ordinality.cli.v1` (`ok: false`, `error.kind` = `invalid_usage`) on stderr with stdout empty; in human mode, usage diagnostic on stderr (no verdict JSON) |
| 3 | verification is incomplete because required evidence, dependency objects, or capsule sections are absent | `ordinality.cli.v1` (`ok: false`, `error.kind` = `proof_incomplete`) on stderr; or legacy `pqvcs/proof-incomplete/v1` on stdout when `ORD_LEGACY_PROOF_JSON=1` |
| 74 | input path, repository, or object root cannot be opened/read (`EX_IOERR`) | in `--json` mode (including `ORD_LEGACY_PROOF_JSON=1`), `ordinality.cli.v1` (`ok: false`, `error.kind` = `io`) on stderr with stdout empty; in human mode, error diagnostic on stderr (no verdict JSON) |

Exit status 0 is reserved for affirmative complete proof. Malformed canonical
bytes, unknown strict fields, resource-limit violations, stale state, warrant
mismatch, failed durability, publication mismatch, and capsule mismatch are all
nonzero. A harness or CLI shall not collapse usage/input I/O errors into proof
acceptance.

## 7. Executable Wave 1 fixture oracle

`verifier_contract.py` implements the portions of this contract that the
M5-0.2 corpus can express. Because the adapter input is a JSON projection
rather than canonical outer bytes, adapter syntax including capsule frame
well-formedness is validated at the input boundary; semantic capsule digest,
manifest, section-completeness, and composition predicates remain at stage 9.
The canonical verifier must defer nested capsule semantic decode to stage 9
rather than letting it preempt repository through publication evidence errors:

- strict input shape, deterministic JSON bytes, path ordering, hex widths, and
  M4 capsule framing;
- repository/header and previous-state/Git ordinal pins;
- wave-0 policy bytes and digest pins;
- independently recomputed adapter-input and capsule digests, rather than trusting
  producer result digests;
- exact warrant repository, target, run, delegation, agent-key, action, path,
  previous, policy, proposal, one-use-key, maximum-one-use-window, and explicit
  evaluation-time bindings;
- signed-action repository/base/run/path/object/decision and strict signature-profile
  bindings;
- integration base/result/tree pins, including the capsule manifest result
  tree;
- durability append/sequence/generation/sync bindings;
- publication ordinal-head/Git-mapping/pre-head/reread bindings; and
- capsule kind, profile, transport digest, manifest hash, and non-empty twelve
  section completeness.

The Wave 1 corpus contains an automated-agent positive fixture, so the
fixture adapter requires `warrant.present: true`; it does not exercise the
human/device-signed warrant-absent acceptance path.

The corpus predates the canonical outer wire. Its action, receipt, and result
records are diagnostic projections and may carry adapter-only fields that are
not canonical envelope fields. In particular its policy digest pin is the
wave-0 plain SHA-384 projection pin, while canonical verifier implementations
use the domain-separated digest rules implemented by
`crates/pqvcs-wire-proofs/src/change_proof/digests.rs` and
`crates/pqvcs-server-proofs-change/src/change_proof.rs`. The adapter therefore marks its output
input object with `digest_basis: "m5-wave0-fixture-projection"`; that value is
not represented as canonical proof evidence. Canonical acceptance must use
`change_proof.rs`, not this Python adapter, for envelope and digest
verification. Signature and delegation byte strings in the corpus are synthetic
public test patterns; the adapter checks their presence and exact bindings but
does not claim cryptographic verification. Its `verifier_status` is likewise a
projection of the orthogonal status supplied by the fixture, used to pin the
output shape; canonical verification must compose that status independently
instead of copying the producer result.

Expected corpus outcomes are:

| fixture | exit | primary code |
| --- | ---: | --- |
| `positive-agent-change.json` | 0 | `OK` |
| `mutant-repository-id.json` | 1 | `ERR_PCC_REPOSITORY_MISMATCH` |
| `mutant-previous-state.json` | 1 | `ERR_PCC_STALE_PREVIOUS` |
| `mutant-policy-bytes.json` | 1 | `ERR_PCC_POLICY_MISMATCH` |
| `mutant-warrant-scope.json` | 1 | `ERR_ACW_SCOPE` |
| `mutant-action-type.json` | 1 | `ERR_ACW_ACTION_MISMATCH` |
| `mutant-integration-result.json` | 1 | `ERR_PCC_INTEGRATION_MISMATCH` |
| `mutant-durability-receipt.json` | 1 | `ERR_PCC_DURABILITY_MISMATCH` |
| `mutant-publication-mapping.json` | 1 | `ERR_PCC_PUBLICATION_MISMATCH` |
| `mutant-capsule-bytes.json` | 1 | `ERR_PCC_CAPSULE_MISMATCH` |

Run the fresh-process contract tests from the repository root:

```sh
python3 -m unittest docs/m5/test_verifier_contract.py
```

A strong Linux network-isolation smoke run is:

```sh
unshare --user --map-root-user --net \
  python3 docs/m5/verifier_contract.py verify-fixture \
  docs/m5/proof-fixtures/positive-agent-change.json
```

If user namespace isolation is unavailable, `unshare --net` may be used when
permitted. On Windows the same Python/stdlib harness and internal socket guard
are portable; when the end-to-end harness cannot actually remove network access
it must fail closed rather than weaken the offline predicate, as required by
the M5 demo contract.

## 8. Invariants preserved by this contract

- **Build firewall:** the fixture contract adds no dependency, crypto provider,
  capability permit, or trust-boundary bypass. Rust verification logic remains
  below the existing kernel/keystore/signing boundaries.
- **Determinism:** byte-wise path ordering, sorted JSON keys, explicit
  evaluation time, fixed exit codes, fixed digests, and no wall-clock/process
  randomness make repeated verifier output identical for identical input.
- **Fail closed:** malformed input, missing evidence, network inability, and
  resource excess never become acceptance; inability to provide strong network
  isolation in a test harness is a harness failure, not a verifier success.
- **Linux + Windows:** the executable oracle uses Python stdlib only, UTF-8
  JSON, forward-slash repository paths, and no POSIX-only filesystem or process
  behavior. Strong network isolation mechanics may differ by host, but the
  no-network verifier behavior does not.
