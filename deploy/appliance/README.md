# Self-Hosted Single-Tenant Ordinality Governance Appliance

> **Early developer preview.** This self-hosted governance appliance is early
> developer preview software under active development—not a production release,
> a production-readiness claim, or a compatibility promise. File formats are
> drafts and not frozen, neither the default composite profile nor the strict
> ML-DSA-87 profile is represented as CNSA 2.0 compliant, and no FIPS-validated build
> or cryptographic certification is offered. Default `ord` builds keep
> `ord hosted` strictly offline; building `ord` with `--features hosted-client`
> opts into TLS appliance sync and HTTPS `--from-bundle` fetches.

This directory packages the self-hosted single-tenant Ordinality governance
appliance with PostgreSQL 16, mutual-TLS 1.3 transport, witness operators,
backup custody, redacted telemetry, and the `pqvcs-appliance` bootstrap and
operations CLI.

## Security Guarantees

- **Zero-network offline `ord` by default**: Default `ord` builds do not link
  any networking crate for `ord hosted`. Online sync commands (`policy-pull`,
  `proof-push`, `sync-status`) and HTTPS `--from-bundle` fetches are strictly
  opt-in via `--features hosted-client`.
- **Production service & daemon subcommands**: The container image builds
  `pqvcs-m8-production-service`, `pqvcs-hosted-service` (invoked solely via
  `daemon witness-operator`, `daemon backup-custody`, and
  `daemon telemetry-server` subcommands), and `pqvcs-appliance` with
  `--features postgres`. The `hosted-service` entrypoint runs
  `pqvcs-m8-production-service`, never `--echo` mode.
- **Mutual TLS 1.3 + Pinned Digests**: Every service-to-service and
  client-to-service connection enforces TLS 1.3 mutual authentication,
  certificate leaf SHA-384 pinning, and scoped peer credentials.
- **Local Sync Gate**: Running `ord hosted disable-sync` blocks every online
  command locally with `SyncDisabled` before any socket is opened.
- **Portable Offline Exit**: All `.ocp` proofs remain independently verifiable
  offline via `ord proof verify`, even after the appliance is stopped or
  decommissioned.
- **Offline ML-DSA-87 Commercial Licensing**: Enterprise appliance daemons
  (`witness-operator`, `backup-custody`, `telemetry-server`) and enterprise
  write admission verify canonical ML-DSA-87 signed license files locally using
  `pqvcs-kernel` and `aws-lc-rs` with zero outbound network traffic and zero
  phone-home telemetry.

## Community vs. Enterprise Licensing

| Component | Tier | Behavior Without Active License |
| --- | --- | --- |
| `ord`, `pqvcs-sign`, `pqvcs-kernel`, `ord proof verify` | Community (Apache-2.0) | Always free and zero-network |
| Read-only audit inspection & `pqvcs-appliance export` | Permanently unlocked | Always unlocked, including after license expiration |
| `witness-operator`, `backup-custody`, `telemetry-server` daemons | Enterprise (Commercial) | Fail closed on startup if license is missing, tampered, or expired past grace |
| Enterprise governance writes (`policy-publish`, `witness-submit`, `archive`, retention mutations) | Enterprise (Commercial) | Fail closed at `ScopedServiceAdmission` with actionable `ERR_LICENSE_*` error |

### Activating and Inspecting an Offline License

`pqvcs-appliance bootstrap` provisions a 30-day self-hosted evaluation pilot
license (`license.txt` + `keys/license-issuer.pub`) by default, or you can
install a commercial license issued through the private enterprise pilot channel
in [SUPPORT.md](../../SUPPORT.md):

```sh
# Bootstrap using a pre-issued offline ML-DSA-87 license and pinned issuer key:
pqvcs-appliance bootstrap \
  --output-dir /var/lib/ordinality \
  --license-file /path/to/license.txt \
  --license-issuer-key /path/to/license-issuer.pub \
  --postgres-url "$PQVCS_POSTGRES_URL"
```

Inspect license status, expiry date, grace window, active entitlements, and
renewal instructions completely offline at any time:

```sh
docker compose -f deploy/appliance/docker-compose.yml exec hosted-service \
  pqvcs-appliance license-status \
    --license /var/lib/ordinality/license.txt \
    --issuer-key /var/lib/ordinality/keys/license-issuer.pub
```

Add `--json` for machine-readable output. To renew an expiring license, obtain a
freshly signed `license.txt` via `enterprise@ordinality-labs.org` (see
[SUPPORT.md](../../SUPPORT.md)), replace `/var/lib/ordinality/license.txt`, and
restart the appliance services.

### Expiration and Portable Evidence Retention

- **Grace period**: After `expires_at_ms`, the appliance continues operating
  through `grace_window_ms` while `pqvcs-appliance license-status` reports
  `grace-period` with renewal instructions.
- **Post-grace fail-closed writes**: Once the grace period ends, enterprise
  write operations and enterprise daemons fail closed with `ERR_LICENSE_EXPIRED`.
- **Permanent offline exit**: Even after license expiration or appliance
  shutdown, `pqvcs-appliance export` and read-only audit inspection remain
  permanently unlocked, and developers can verify exported `.ocp` proofs
  offline forever with `ord proof verify`.

## Quick Start

1. Copy `.env.example` to `.env` and set a strong `POSTGRES_PASSWORD`:

   ```sh
   cp deploy/appliance/.env.example deploy/appliance/.env
   ```

2. Build and start the appliance stack:

   ```sh
   docker compose -f deploy/appliance/docker-compose.yml up -d --build
   ```

   On first boot, `appliance-bootstrap` initializes PostgreSQL, mints the
   appliance CA and mTLS certificates, generates post-quantum ML-DSA-87 keys
   for policy publishing and witnesses, signs admission inputs, and writes:
   - `/var/lib/ordinality/enrollment-bundle.txt` (signed enrollment bundle)
   - `/var/lib/ordinality/keys/publisher.pub` (trusted publisher public key)
   - `/var/lib/ordinality/client-credentials.conf` (mTLS client credentials)

3. Extract the signed enrollment bundle and client credentials for developers:

   ```sh
   docker compose -f deploy/appliance/docker-compose.yml cp \
     hosted-service:/var/lib/ordinality/enrollment-bundle.txt ./enrollment-bundle.txt
   docker compose -f deploy/appliance/docker-compose.yml cp \
     hosted-service:/var/lib/ordinality/client-credentials.conf ./client-credentials.conf
   ```

4. Build `ord` with opt-in online sync (`hosted-client`) and enroll a repo:

   ```sh
   cargo build --release -p pqvcs-cli --features hosted-client

   # Inspect the signed bundle locally (no network I/O for local files):
   ord hosted preview --from-bundle ./enrollment-bundle.txt

   # Enroll with explicit approval of the preview digest:
   ord hosted enroll \
     --from-bundle ./enrollment-bundle.txt \
     --client-credentials ./client-credentials.conf \
     --approve-digest <48-BYTE-PREVIEW-DIGEST-HEX>
   ```

5. Publish a policy release from the appliance and pull it from a developer repo:

   ```sh
   docker compose -f deploy/appliance/docker-compose.yml exec hosted-service \
     pqvcs-appliance policy-publish \
       --bundle /var/lib/ordinality/enrollment-bundle.txt \
       --credentials /var/lib/ordinality/operator-credentials.conf \
       --publisher-key /var/lib/ordinality/keys/publisher.key \
       --policy-file /path/to/policy.json \
       --endpoint 127.0.0.1:8443

   ord hosted policy-pull
   ord hosted sync-status
   ord hosted proof-push ./change.ocp
   ```

6. Export all archived `.ocp` proofs and audit manifests before decommissioning:

   ```sh
   docker compose -f deploy/appliance/docker-compose.yml exec hosted-service \
     pqvcs-appliance export \
       --bundle /var/lib/ordinality/enrollment-bundle.txt \
       --credentials /var/lib/ordinality/operator-credentials.conf \
       --proof-id <48-BYTE-PROOF-ID-HEX> \
       --out-dir /var/lib/ordinality/export \
       --endpoint 127.0.0.1:8443
   ```

   After stopping the appliance (`docker compose down`), every exported `.ocp`
   proof continues to verify offline using `ord proof verify`.
