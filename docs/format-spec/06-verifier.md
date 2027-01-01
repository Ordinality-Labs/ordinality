# 6. Verifier checks (DRAFT)

> **Status: DRAFT.** Not frozen until M8. Source of truth:
> `crates/pqvcs-kernel/src/verify.rs`, `log/authorize.rs`, `identity.rs`,
> `log/checkpoint.rs`.

This chapter lists every check an offline verifier makes over M1 data, in the
order the kernel makes them. The log owner runs the same record checks when
it accepts an entry (`log/authorize.rs` is shared), so an entry a log accepts
is an entry the verifier accepts, with the same error for the same fault.

Where the order of checks only changes which error is reported, an
independent verifier MAY reorder them, but it MUST accept and reject exactly
the same inputs.

## 6.1 What a verifier trusts

A verifier is configured with one profile and one hash algorithm `H`. It
trusts only:

- the organization's **recovery policy**: a set of admin keys (as typed public
  keys, so approvals verify from the policy alone), a threshold, and a flag
  saying whether first-device enrollments also need admin approval;
- the **expected Merkle roots** of the logs, if it has them;
- for checkpoints, the **expected root public key** and its profile;
- for a local operation chain, the **device public key**.

It never accepts key state from the server: it rebuilds key state from the
identity log under the policy. Public keys for repository-log signers may come
from any source (for example the rebuilt key-state model), because a key is
used only if it hashes to the Key_ID the record names.

A recovery policy MUST be rejected (`Policy`) if its threshold is 0 or larger
than the number of distinct admin keys (Req. 11.11). An admin key listed twice
counts once.

A full audit runs:

1. the identity log check (6.4), which returns the rebuilt key-state model;
2. the repository log check (6.3), against that model;
3. checkpoint checks (6.8) and root comparisons for each log.

## 6.2 Checks common to every log entry

The verifier reads the log's stored entries in order (from a log file, check
frames first, accepting trailing pre-allocated zero bytes per
[5.3](05-logs.md#53-log-file-file-backed-storage)). For the
entry at position `i`, given the entries before it that passed, it MUST check:

1. The envelope decodes ([5.1](05-logs.md#51-server-envelope)). (`Envelope`)
2. The envelope's index is `i`. (`Index`)
3. The previous entry hash is `H` of the previous entry's encoded envelope,
   or the all-zero hash when `i` is 0. (`PrevEntryHash`)
4. The Entry_ID is `H(payload)`. (`EntryId`)
5. The signature hash is `H(signature bytes)`. (`SigHash`)
6. The merge record is absent. (`MergeRecord`) In an identity log, the
   Identity_Position is also `i`. (`IdentityPosition`)
7. No earlier entry has the same Entry_ID. (`DuplicateEntry`)
8. The payload's tag is one the log kind accepts (`UnknownRecord`), and its
   declared profile ID (H2) is the verifier's (`ProfileMismatch`).
9. The record checks for the log kind: 6.3 for a repository log, 6.4 for an
   identity log. (`Rejected`, carrying the record check's error)

The first failure ends the check. The verifier reports the failing position
and the reason (Req. 9.10); every entry before it passed.

If every entry passes and an expected root is given, the RFC 9162 root over
all the encoded envelopes ([5.4](05-logs.md#54-merkle-tree-and-proofs)) MUST
equal it. Otherwise the failure is `RootMismatch`, reported at the last
entry's index, or at 0 for an empty log (Req. 9.16).

## 6.3 Repository log

Each entry is an action or a delegation. Key state is always taken at the
**envelope's** Identity_Position, and times at the **envelope's** server time.

To **resolve** a key by Key_ID: obtain a public key for it, and require that
key's Key_ID ([3.5](03-keys-and-signatures.md#35-key_ids)) to equal the
Key_ID asked for (`KeyIdMismatch`). If no key can be obtained, fail with
`KeyState`, giving the key's state from the model (and `NotYetAdded` if the
model calls it valid).

"Valid at `p`" is defined in [6.4](#64-identity-log).

**Action record, delegation field absent:**

1. Decode the payload ([4.5](04-signed-records.md#45-action-record)).
2. Resolve the actor Key_ID.
3. Check the signed payload under that key
   ([4.4](04-signed-records.md#44-checking-a-signed-payload)).
4. The actor key is Valid at the Identity_Position (`KeyState`).

The signer, for flags, is the actor key.

**Action record, delegation field present (an agent action):**

1. Decode the payload.
2. The delegation Entry_ID is the Entry_ID of an **earlier delegation entry
   of this log** that passed (`Delegation(Missing)`). Another record type
   with that Entry_ID does not count.
3. Resolve the delegation's delegator Key_ID.
4. Check the delegation: its delegator Key_ID is the resolved key's, its
   signed payload checks under that key and the verifier's profile, and it
   lasts at most 7 days. A wrong key or failed signature is
   `Delegation(BadSignature)`; too long is `Delegation(TooLong)`.
5. The delegator key is Valid at **this action's** Identity_Position
   (`KeyState`). A delegation stops working when its delegator's key is
   revoked or expires, even though the delegation entry itself passed.
6. The actor Key_ID is the Key_ID of the delegation's agent public key
   (`Delegation(NotCovered: agent key)`).
7. Check the action's signed payload under the agent key.
8. The delegation covers the action at this envelope's server time (6.7).

The signer, for flags, is the actor (agent) key. The actor key does not need
to be in the identity log.

**Delegation record:**

1. Decode the payload ([4.6](04-signed-records.md#46-delegation-record)).
2. Resolve the delegator Key_ID.
3. Check the signed payload under that key.
4. The delegator key is Valid at the Identity_Position (`KeyState`).
5. `expiry − not_before` is at most 604,800,000 ms (7 days), computed so that
   an expiry before not-before counts as 0 (`Delegation(TooLong)`, Req. 11.8).

The signer, for flags, is the delegator key.

## 6.4 Identity log

The verifier rebuilds this state as it goes, starting empty:

- for each added key: its public key, account, the index it was added at, and
  the indexes it expired and was revoked at, with any suspected-compromise
  time;
- the set of enrolled accounts;
- the set of component Key_IDs ([3.5](03-keys-and-signatures.md#35-key_ids))
  of every added key;
- a lookup from signed header to key, starting with the policy's admin keys;
- the accepted approvals, grouped by the Entry_ID they approve.

**Key state at position `p`** (Req. 11.9), for a key K:

| Condition, checked in order | State |
| --- | --- |
| K was never added, or was added at an index `>= p` | `NotYetAdded` |
| K was revoked at an index `< p` | `Revoked` |
| K expired or was retired by a rotation at an index `< p` | `Expired` |
| otherwise | `Valid` |

A key added at index `i` is therefore valid from position `i + 1`.

**Finding the signer** (Req. 11.16). Identity and approval records do not name
their signer. The signer is the key whose signed header (profile ID,
algorithm ID and component Key_IDs, exactly as a signer would write them) is
equal to the record's header. It is chosen from the key the record carries
(if any), the keys added by earlier accepted identity records, and the
policy's admin keys. Equal headers mean equal component Key_IDs, so at most
one key can match. No match is `KeyIdMismatch`.

**Identity record at index `i`:**

1. Decode the payload ([4.7](04-signed-records.md#47-identity-record)).
2. Find the signer.
3. Check the signed payload under the signer.
4. Authorize the record (below), with the approvals of its Entry_ID that
   were accepted **before** it. Failure is `Policy` unless stated.
5. Apply it: enrollment and addition add the subject key (and its account);
   rotation adds the new key and marks the retired key expired at `i`;
   expiry marks the subject expired at `i`; revocation marks it revoked at
   `i`, with its suspected-compromise time. A carried key joins the header
   lookup, and its component Key_IDs join the component set.

Authorization uses two tests:

- **account path:** the signer is Valid at `i` and belongs to the record's
  account;
- **admin path:** at least `threshold` distinct policy admin Key_IDs have
  accepted approvals with role org admin whose approved Entry_ID is exactly
  this record's Entry_ID.

"Authorized" means the account path or the admin path holds.

A **new key** is one whose subject Key_ID was never added and none of whose
component Key_IDs is in the component set (`Policy`). The same key bytes
under the other composite binding, or a composite key's ML-DSA-87 half as a
strict key, is therefore not new (Req. 11.19, RFC 10073 section 3.1; added
after M1, Dec 6, 2026). The subject check comes first.

| Kind | Rules (Req. 11.2, 11.13, 11.14, 11.19) |
| --- | --- |
| 1 first-device enrollment | The subject key is new; the account has no keys yet; the signer is the subject key (self-signed); if the policy requires it, the admin path holds. |
| 2 device addition | The subject key is new; authorized. |
| 3 rotation | The new (subject) key is new; the retired key is Valid at `i` and belongs to the account; authorized. |
| 4 expiry | The subject is Valid at `i` and belongs to the account; authorized. |
| 5 revocation | The subject is Valid or Expired at `i` and belongs to the account; authorized. An expired key can still be revoked. |

**Approval record at index `i`:**

1. Decode the payload ([4.8](04-signed-records.md#48-approval-record)).
2. Find the signer (an approval carries no key, so only earlier keys and
   admin keys can match).
3. Check the signed payload under the signer.
4. Role org admin: the signer is a policy admin key (`Policy`). Role account
   device: the signer is Valid at `i` (`KeyState`) (Req. 11.17).
5. Record the approval under its approved Entry_ID.

In M1 an account-device approval is accepted but counts toward no rule.

The identity log check returns the key-state model built from the entries
that passed. If it stopped at a failure, the model reflects the entries
before it.

## 6.5 Compromise flags

Flags mark passing entries for review; they never fail verification
(Req. 11.10).

An entry signed by key K is flagged `SuspectedCompromise` when K was revoked
at identity-log index `r` with suspected-compromise time `t`, and the entry's
server time is **after** `t`, and its Identity_Position is **not after** `r`.

- In a repository log the signer is the one named in 6.3, and the model is the
  one the identity log check returned.
- An agent action is also flagged `UnderFlaggedDelegation` when the
  delegation entry it names was itself flagged. When both flags apply, its
  own key's flag comes first.
- In an identity log, flags are computed after the last entry with the final
  model, so a revocation also flags earlier entries its key signed.

## 6.6 Path patterns

Paths and patterns are repo-relative byte strings split on `/` (0x2F)
(Req. 11.5).

- In a delegation scope's path pattern list (field 5b), a leading `!`
  (`0x21`) marks a **deny pattern**; any pattern not starting with `!` is an
  **allow pattern**.
- For a deny pattern, matching runs on the remaining bytes after the leading
  `!`. A lone `!` (empty pattern after stripping the prefix) matches nothing
  (no non-empty repo-relative path). A `!` byte anywhere after the first byte
  is not a prefix and matches itself literally.
- A pattern segment that is exactly `**` matches zero or more whole path
  segments.
- In any other pattern segment, `*` matches any run of bytes (possibly empty)
  within one path segment. Every other byte matches itself.
- Matching is byte-wise and case-sensitive. There are no character classes
  and no escapes. Paths need not be UTF-8.
- A pattern matches a path when its segments match all of the path's
  segments.

Examples, from the `seven-day-agent-grant` delegation: `src/**` matches
`src/lib.rs`, `src/a/b.rs` and `src`; `docs/*.md` matches `docs/README.md`
but not `docs/a/b.md` or `docs/readme.MD`. In `scoped-grant-with-deny`,
`**` and `!secrets/**` allow `src/lib.rs` and `src/a!b.rs` while denying
`secrets/api.key`, `secrets/nested/token.txt`, and `secrets`.

## 6.7 Delegation coverage

A delegation covers an agent action at server time `T` when, checked in this
order (Req. 11.7, 11.8, 11.18):

1. `expiry − not_before` is at most 7 days (`TooLong`);
2. `not_before <= T <= expiry`, both ends inclusive (`OutsideWindow`);
3. the action's agent run ID equals the delegation's agent run ID, byte for
   byte (`NotCovered: agent run`);
4. the action's device or workload ID equals the delegation's workload ID,
   byte for byte (`NotCovered: workload`);
5. at least one scope has the action's repository ID (`NotCovered: repository`);
6. at least one of those scopes lists the action's type (`NotCovered: action type`);
7. at least one of those scopes covers **every** path in the action's scope,
   where a scope covers a path only when at least one allow pattern (not
   starting with `!`) matches it and **no** deny pattern (starting with `!`)
   matches it, regardless of pattern order (`NotCovered: paths`).

An action with no paths is covered by any scope that passes 5 and 6.

A delegation is for one agent run of one workload. Steps 3 and 4 stop one
delegation from covering other runs that share the agent key, and stop an
agent from naming a run or workload the delegator did not grant. (Added after
M1, Dec 6, 2026.)

## 6.8 Checkpoints

Given a signed checkpoint (payload and signature), a log-key certificate
(certificate bytes and the root's signature), and the expected root public
key and its profile, a verifier MUST check, in order (Req. 10.10):

1. The expected root key belongs to the expected root profile
   (`ProfileMismatch`).
2. The root's signature verifies under the expected root key over the root
   digest of the certificate bytes
   ([5.7](05-logs.md#57-root-digest), [3.10](03-keys-and-signatures.md#310-verifying-a-signature)).
3. The certificate decodes ([5.6](05-logs.md#56-log-key-certificate)).
4. The certificate's root Key_ID is the expected root key's Key_ID
   (`Certificate`).
5. The checkpoint payload decodes ([5.5](05-logs.md#55-checkpoint)).
6. The certificate's log Key_ID is the checkpoint's log Key_ID
   (`Certificate`).
7. `not_before <= checkpoint time <= not_after` (`Certificate`).
8. The checkpoint's signed payload checks
   ([4.4](04-signed-records.md#44-checking-a-signed-payload)) under the
   certificate's log key and the certificate's profile.

These steps do not compare the checkpoint with a tree. The verifier holding
the log MUST also check that the root hash equals the RFC 9162 root over the
first `tree size` envelopes, and SHOULD check that the log ID is the log it
expects and the profile is the log's profile; the M1 kernel leaves these to
the caller. Between two checkpoints of the same log, a consistency proof
([5.4](05-logs.md#54-merkle-tree-and-proofs)) shows the later tree extends the
earlier one.

## 6.9 Local operation chains

Given a device's local operation records in order and the device public key,
for each record at position `k` a verifier MUST (Req. 12.2 to 12.6):

1. Decode the payload ([4.9](04-signed-records.md#49-local-operation-record)).
2. Require its previous operation hash to be `H(payload of record k − 1)`,
   or the all-zero hash for `k = 0` (`BrokenChain`, naming `k`).
3. Require its signer Key_ID to be the device key's Key_ID
   (`KeyIdMismatch`).
4. Check the signed payload under the device key and the verifier's profile.

Because the chain links payloads only, a record whose signature is replaced
by another valid signature still fits.

M1 checks a chain against one key. It does not check the delegation and agent
run fields of local operations, or key state; local operations are checked
against key state when they land, which M2 and M4 define.

For compacted `.ord/oplog` files starting with an `op_type::CHECKPOINT` (25)
record, position-0 exclusivity, `OpCheckpointState` decoding, `boundary_op_id`
matching, and per-signer chain anchoring (`LocalOpChainAnchor`) are defined in
[docs/m2/format.md](../m2/format.md#compacted-operation_log-verification).

## 6.10 Files and chunks

Reading a file and checking one chunk of a manifest are in
[2.7](02-objects.md#27-reading-a-file). Every object read MUST be re-hashed
against its Object_ID.

## 6.11 Reopening a log (informative)

When the kernel reopens its own log it replays every stored entry: it checks
the index, previous entry hash, Entry_ID, signature hash, duplicates, record
type, profile and, for identity logs, the authorization rules, but it does
not re-verify signatures and does not check the merge-record and
Identity_Position rules. The verifier above is deliberately the stricter of
the two. An independent verifier MUST make every check in 6.2 to 6.4.
