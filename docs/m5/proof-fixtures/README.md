# M5 proof fixture corpus (wave 0)

This directory is the M5-0.2 fixture corpus for Proof-Carrying Changes and
Agent Change Warrants. It contains one complete positive semantic proof-bundle
projection and nine one-field mutants. The corpus is deterministic, portable
UTF-8 JSON with lowercase hexadecimal byte fields and LF line endings.

The JSON representation is the strict diagnostic/test adapter projection
described by the M5 design. It is not the future canonical binary envelope,
and JSON bytes are not signed or hashed as the canonical form. The embedded
capsule bytes use the authoritative M4 kind-2 length-delimited framing and
carry all twelve sections in order. Signature and delegation byte strings are
synthetic public test patterns, not real key material.

`manifest.json` pins the fixture inventory, digest domains, record order,
resource bounds, and stable refusal-code mapping. The wave-0 names below are
the fixture-visible stable names; `ERR_PCC_STALE_PREVIOUS` and `ERR_ACW_SCOPE`
were already named explicitly by the M5 design. Later implementation tasks must
preserve these spellings or migrate the corpus and its tests atomically.

| fixture | mutated leaf | expected result |
|---|---|---|
| `positive-agent-change` | none | `OK` |
| `mutant-repository-id` | `bundle.repository.repositoryIdHex` | `ERR_PCC_REPOSITORY_MISMATCH` |
| `mutant-previous-state` | `bundle.repository.previous.revisionHex` | `ERR_PCC_STALE_PREVIOUS` |
| `mutant-policy-bytes` | `bundle.policy.bytesHex` | `ERR_PCC_POLICY_MISMATCH` |
| `mutant-warrant-scope` | `bundle.warrant.paths[1]` | `ERR_ACW_SCOPE` |
| `mutant-action-type` | `bundle.authorization.action.actionType` | `ERR_ACW_ACTION_MISMATCH` |
| `mutant-integration-result` | `bundle.integration.integratedTreeHex` | `ERR_PCC_INTEGRATION_MISMATCH` |
| `mutant-durability-receipt` | `bundle.durability.appendReceipt.operationIdHex` | `ERR_PCC_DURABILITY_MISMATCH` |
| `mutant-publication-mapping` | `bundle.publication.mappingRecordHex` | `ERR_PCC_PUBLICATION_MISMATCH` |
| `mutant-capsule-bytes` | `bundle.capsule.bytesHex` | `ERR_PCC_CAPSULE_MISMATCH` |

## Reader and smoke test

`../proof_fixture_reader.py` is the stdlib-only corpus reader. It rejects
duplicate or unknown top-level fixture fields, checks deterministic canonical
JSON bytes, validates hex widths and path ordering, decodes the M4 capsule
framing, verifies positive-only cross-record bindings and computable digests,
and requires every mutant to differ from the positive bundle at exactly one
leaf.

Run the smoke test from the repository root:

```sh
python3 -m unittest docs/m5/test_proof_fixtures.py
```

The reader is a fixture harness only. It does not implement M5 proof
verification, does not verify post-quantum signatures, and must not be used as
an acceptance oracle outside these fixtures.

## Read-only verifier contract harness

`../verifier_contract.py` executes the M5-1.5 read-only verifier contract
against these diagnostic projections in explicit `verify-fixture` mode. It
checks stable first-failure ordering, contract-shaped JSON output, exit codes,
resource-budget pins, no-network behavior, and zero writes in fresh processes:

```sh
python3 -m unittest docs/m5/test_verifier_contract.py
```

That harness is also fixture-scoped. It checks the public synthetic signature
and delegation byte bindings required by this corpus, but it is not canonical
`.ocp` verification and does not verify post-quantum signatures.

## Secret-scanning posture

No private keys, seeds, provider tokens, or realistic key files are present.
Public/test identifiers, nonces, signatures, and record bytes are deterministic
ASCII-derived patterns or ordinary SHA-384 digests. The diagnostic projection
spells the one-use hash identifier as `useKeyIdHex`: like the other
`*KeyIdHex` fields, it is an identifier rather than key material. The reader
also rejects private-key markers and key-material field names in corpus
documents.
