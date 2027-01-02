# Ordinality open file-format specification (DRAFT)

> **Status: DRAFT, first draft (Dec 6, 2026).** This describes the formats the
> M1 trust kernel (`pqvcs-kernel`) writes and checks. The format is **not
> frozen until M8**: any byte layout here may still change before 1.0. Do not
> ship a production reader against this draft without pinning the kernel
> version it describes.

This specification is written so that someone who has never seen the kernel
source can build an independent reader and offline verifier for everything M1
produces: objects, signed records, logs, checkpoints and certificates.

## Sources and authority

When these disagree, the higher source wins and the format spec follows it:

1. The kernel code, `crates/pqvcs-kernel/src/` (the behavior described here).
2. The golden vectors, `crates/pqvcs-kernel/vectors/` (byte-exact examples;
   the kernel's tests fail if any byte changes).

Historical requirement numbers such as "Req. 8.3" are internal milestone
labels not shipped in this repository.

## Contents

| File | Covers |
| --- | --- |
| [01-encoding.md](01-encoding.md) | Canonical encoding, decoder rules, domain tags, the golden vector file format |
| [02-objects.md](02-objects.md) | Hash algorithms, Object_IDs, blobs, chunks, file manifests, chunking, the object store layout |
| [03-keys-and-signatures.md](03-keys-and-signatures.md) | Profiles, algorithm IDs, public keys, typed public keys, Key_IDs, composite (RFC 10073) and strict signatures, strict DER |
| [04-signed-records.md](04-signed-records.md) | The signed header, Entry_IDs, the signature-bytes rule (E1), the M1 action, approval, delegation, identity and local operation records, and the M5 agent change warrant, hosted policy release and hosted policy decision records |
| [05-logs.md](05-logs.md) | Server envelopes, stored entries, the log file, Merkle trees and proofs, checkpoints, log-key certificates |
| [06-verifier.md](06-verifier.md) | Every check a verifier makes, in order: signatures, repository logs, identity logs, local operation chains, checkpoints, chunks |
| [bundle.md](bundle.md) | Offline `.ordb` bundle wire formats (`ordinality-bundle/v1` and `ordinality-bundle/v2`), outer framing, payload fields, ref/object validation, and verification rules |
| [resolution-cache-bundle.md](resolution-cache-bundle.md) | `pqvcs/resolution-cache-bundle/v1` wire layout, canonical SHA-384 `digest` vs. raw `file_sha384`, parser bounds, fail-closed import rules, and golden vectors |
| [hosted-enrollment.md](hosted-enrollment.md) | Hosted enrollment wire and local state formats (`hosted-enrollment-bundle/v1`, preview v1/v2, pin v1/v2, `hosted-transport-profile/v1`, `hosted-client-credentials/v1`), canonical signing preimage, SHA-384 digests, strict key checks, and golden vectors |

## Conventions

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT,
RECOMMENDED, MAY and OPTIONAL are to be read as described in
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and
[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174) when, and only when, they
appear in all capitals.

Notation used in byte tables and formulas:

| Notation | Meaning |
| --- | --- |
| `u32` | 4-byte unsigned integer, big-endian |
| `u64` | 8-byte unsigned integer, big-endian |
| `bytes` | a byte string: `u32` length, then that many bytes |
| `list<T>` | `u32` item count, then the items in order |
| `enc(x)` | `x` written as `bytes` (length prefix included) |
| `a \|\| b` | concatenation |
| `H(x)` | the log's or repository's hash algorithm (SHA-384 or SHA-512) applied to `x` |
| `SHA-384(x)`, `SHA-512(x)` | that specific hash, whatever the repository uses |
| `"text"` | the ASCII bytes of `text`, with no terminator |
| `0x..` | hexadecimal byte values |

All times are milliseconds since the Unix epoch, UTC, as `u64`.

Names in `CamelCase` (`DecodeError::Truncated`, `SigError::EcdsaFailed`) are
the kernel's error values. They are informative: an independent verifier
MUST reject in the same cases, but MAY name its errors differently.

## What M1 does not define yet

These are named so a reader knows they are missing, not omitted by accident.

- **Companion format specs.** Trees, changes, and the M2 local daily-driver
  formats are specified in [docs/m2/format.md](../m2/format.md), the M3
  colocated Git bridge formats in [docs/m3/format.md](../m3/format.md), and the
  signing on-ramp formats in [docs/onramp/format.md](../onramp/format.md) (all
  draft specifications). The envelope's merge record is reserved and always
  absent in M1; M4 defines it.
- **No container format yet** for a signed record outside a log (for example a
  local operation and its signature in transit), for a signed log-key
  certificate (certificate bytes plus root signature), for inclusion and
  consistency proofs, or for a recovery policy. M1 passes these as separate
  values. Each is listed as a gap in the file that uses it.
- Witness cosignatures, log-key rotation records, LMS/XMSS root signatures and
  profile switching are M4 work.

## Open points before freezing

Recorded here so that M8 resolves each one deliberately.

- A Log_Key_Certificate names no log (engineering design E17). Any log key the
  root certifies can sign a valid-looking checkpoint for any log.
- The Identity_Position in an envelope is chosen by the server, and M1 has no
  way to check it was chosen honestly (E15).
- The `fastcdc-2020` chunker is defined by reference to one crate version
  (`fastcdc` 5.0.0) and a boundary vector. The algorithm itself is not
  restated here ([2.6](02-objects.md#26-chunking-writers-only)).
