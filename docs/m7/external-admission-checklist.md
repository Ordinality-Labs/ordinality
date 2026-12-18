# External G1 admission checklist

Use this template for one exact external tenant and one exact terms revision. A
completed checklist is evidence for the signed approval packet; it does not
create approval by itself.

## Terms revision

- Tenant ID:
- Environment: production
- Cohort:
- Hosted scope (team, repository identity, authority journal, target):
- Revision:
- Predecessor terms digest:
- Effective interval:
- Terms digest:

## Required terms

- [ ] Tenant data classes are named.
- [ ] Excluded data is named.
- [ ] Production custody and backup responsibilities are named.
- [ ] Operator independence and failure-domain evidence is attached.
- [ ] Key lifecycle and backup custody are specified.
- [ ] Retention, deletion, purge, cancellation and export windows are specified.
- [ ] Service limits and abuse handling are specified.
- [ ] Accountable incident owner, contact path and escalation authority are named.
- [ ] Permitted product and marketing claims are listed.
- [ ] Legal or compliance review is attached.
- [ ] Continue, revise and stop criteria are explicit.

## Independent approvals

- Founder signer, key identity and exact-scope signature:
- Operations signer, key identity and exact-scope signature:
- Legal signer, key identity and exact-scope signature:
- [ ] Each signer is a verified human.
- [ ] Signatures cover the same terms digest, tenant, scope and revision.
- [ ] Signer identities and custody are independent.
- [ ] Revocation was checked at admission time.

## Tenant and rollout decisions

- Tenant acknowledgement signature and accepted-at time:
- [ ] Tenant accepted the exact revision and scope.
- G2 disposition: Continue / Revise / Stop / Pending
- Named cohort rollout authority:
- Build or source digest:
- [ ] Rollout authority covers the exact cohort and build.

## Admission record

- Approval issued-at time:
- Approval expiry:
- Revocation record, if any:
- Admission result and stable error code, if refused:
- Operator who recorded the decision:

Missing, placeholder, synthetic, stale, altered, expired, revoked or wrong-scope
facts keep external admission closed. No payload may be read before the core
admission result is successful.

## Approval packet schema

The canonical packet uses `pqvcs/hosted-approval/v1` and schema identifier
`pqvcs-hosted-approval/v1`. It binds the tenant, terms revision and SHA-384
terms digest to separate founder, operations and legal signature facts, tenant
consent, G2 disposition, named-cohort rollout authority, issue/expiry times and
an optional revocation time. Every signer fact must refer to the same digest;
signer identities and key IDs must be distinct. The canonical record is bounded
and rejects invalid flags, oversized values, unknown enum values and trailing
bytes. Signature verification, human identity checks, authorized-key pinning
and custody evidence are performed by the trusted adapter that supplies these
facts; the core reducer does not treat a record's presence as proof of those
checks.

## Admission decision matrix

| Terms and approval facts | Decision | Payload loader |
| --- | --- | --- |
| Complete synthetic control, distinct signers, accepted exact terms, G2 Continue, authorized cohort/build, active interval | Admit for test control only | Runs after admission |
| Missing signer, placeholder/synthetic signer identity, invalid signature fact, or duplicate signer identity/key | Deny: `ERR_EXTERNAL_SIGNER_MISSING` or `ERR_EXTERNAL_APPROVAL_INVALID` | Not called |
| Missing tenant consent, wrong tenant/revision/digest, or consent outside admitted time | Deny: `ERR_EXTERNAL_TENANT_CONSENT`, `ERR_EXTERNAL_TERMS_DIGEST` or `ERR_EXTERNAL_SCOPE` | Not called |
| Wrong terms pin or hosted scope | Deny: `ERR_EXTERNAL_SCOPE` | Not called |
| G2 Pending, Revise or Stop | Deny: `ERR_EXTERNAL_G2` | Not called |
| Missing or mismatched cohort/build rollout authority | Deny: `ERR_EXTERNAL_ROLLOUT` | Not called |
| Expired/not-yet-effective terms or approval | Deny: `ERR_EXTERNAL_APPROVAL_EXPIRED` | Not called |
| Revoked approval or signer key | Deny: `ERR_EXTERNAL_APPROVAL_REVOKED` or `ERR_EXTERNAL_SIGNER_REVOKED` | Not called |
| Empty/placeholder terms, unsupported environment, invalid interval or invalid class set | Deny: `ERR_EXTERNAL_TERMS_INVALID` | Not called |

The synthetic control exercises the positive reducer path only. It is not an
external approval, and tests do not create production approvals or admit
external payloads. A caller must pin the exact tenant, scope, revision, terms
digest and build digest and provide a trusted service-time interval plus the
current signer revocation set on every admission evaluation. The whole trusted
interval must fit inside the terms and approval validity windows; a
boundary-straddling interval is refused rather than rounded.
