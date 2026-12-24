# M4 standalone format — private candidate

This directory is the task-6.7 private candidate publication. It pins exact bytes; it does **not** publish the format publicly, activate a profile, close DF-10, or grant implementation/deployment authorization.

## Pinned inputs

| Input | SHA-256 |
|---|---|
| `docs/m4/approved-wire-table.md` | `2ccf83445f977c7612ec691dfb8dd41905dc0715acec5286d27e59c3319bc1d1` |
| `docs/m4/approved-wire-table.json` | `aceb2b0b0eb10a020a3828f8e7fe6aa8eb21228ee98ca3aa0d7a08b46c4ee8dc` |
| `docs/m4/df09-vectors/manifest.json` | `862a5d4d8e046e8a827c9a24dd4fa6ded74c2e9fa4985c01246be642fcaf4e1e` |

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
