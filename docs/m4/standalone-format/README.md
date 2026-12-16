# M4 standalone format — private candidate

This directory is the task-6.7 private candidate publication. It pins exact bytes; it does **not** publish the format publicly, activate a profile, close DF-10, or grant implementation/deployment authorization.

## Pinned inputs

| Input | SHA-256 |
|---|---|
| `docs/m4/approved-wire-table.md` | `63776d8e2e47350adeeb4dce0c842480d3dc18dfe6dfc6e0798cc4dcbb50d811` |
| `docs/m4/approved-wire-table.json` | `eacf7f10b847d69400ae4ccaf3a3ed56906da7a4f3dd644ef5f139a5ede5ca38` |
| `docs/m4/df09-vectors/manifest.json` | `b2515721cc3bde31e12fd1f4625d2e43dffaa35d9db78982933fbd9d0bba070f` |

## Published artifacts

- `manifest.json` — task, status, logical byte-chapter pins, source pins and exact artifact pins. The manifest cannot contain its own hash; validation therefore compares it byte-for-byte with a deterministic rebuild.
- `registry.json` — closed standalone admission registry projected exactly from the approved machine table, with every source row pinned by SHA-256.
- `proof-sections.json` and `proof-sections.md` — standalone byte grammars and canonical ordering/binding rules for kind-2 proof capsule sections 1 through 12.
- `independent-fixtures.json` — case/family/coverage counts and exact pins for the independent DF-09 positive and negative fixture manifest.
- `error-mapping.json` — canonical byte error labels, exact positions, domain-error mapping and proof verifier error namespaces.

Validate or rebuild deterministically from the repository root:

```sh
python3 docs/m4/standalone_format.py --check
python3 docs/m4/standalone_format.py --write
```

The builder uses byte I/O and LF-preserving deterministic JSON. It has no network access, no clock input, no host-specific path separator in artifact content, and no production Rust parser dependency.
