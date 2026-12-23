# M4 standalone format — private candidate

This directory is the task-6.7 private candidate publication. It pins exact bytes; it does **not** publish the format publicly, activate a profile, close DF-10, or grant implementation/deployment authorization.

## Pinned inputs

| Input | SHA-256 |
|---|---|
| `docs/m4/approved-wire-table.md` | `e2238373f5d47be71d8714a61409818bfb7013a0a2ff6b3bc6b2978bc333ca04` |
| `docs/m4/approved-wire-table.json` | `800f9d243ba722cac06d7db2bbdc1d9d1f56241cb0b8acb0332f493917ab425a` |
| `docs/m4/df09-vectors/manifest.json` | `f77ab7f32b5d1213c9237ffac74ff7d0a584644ab8c29ae86deee09a65bf25d6` |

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
