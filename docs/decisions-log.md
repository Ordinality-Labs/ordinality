# Decisions Log

## DW-08: M4 Approved Wire Table (`EXT-APPROVED-WIRE-TABLE`)

Per decision DW-08 (`docs/m4/wire_table_data.py`), closing evidence for `EXT-APPROVED-WIRE-TABLE` is the SHA-256 digest of `docs/m4/approved-wire-table.md` as merged.

- **Artifact:** `docs/m4/approved-wire-table.md`
- **SHA-256:** `63b17fd85bf6c458676c0b9f07fea47449ef6db1f8e7084fc3bc777da13a7f83`
- **Update summary:** Synced `ERRORS` with real Rust `DomainError`, `RefusalReason`, `ConflictKind`, `ActivationRefusal`, and `SigError` variants (`StrictFailed` replacing `HssFailed`), added Section 7 cold-trust error namespaces (`ERR_BOOTSTRAP_*`, `ERR_COLD_TRUST_*`), and aligned `BOUNDS` with the 64-node inclusion limit, 65-node RFC 9162 consistency proof limit, and 1,048,568-byte `rootdigest/v2` payload limit.
