# Ordinality Self-Hosted Appliance Helm Chart

This Helm chart deploys the single-tenant self-hosted Ordinality governance
appliance on Kubernetes:

- **`hosted-service`**: `pqvcs-m8-production-service` (mTLS 1.3 on port `8443`)
  paired with the `oidc-exchange` TLS 1.3 sidecar (`pqvcs-appliance oidc-serve`
  on port `8448`) for per-user `ord hosted login`.
- **`postgres`**: PostgreSQL 16 StatefulSet with `pg_isready` readiness and
  liveness probes.
- **`witness-operator`**: Two independent `pqvcs-hosted-service daemon witness-operator`
  deployments (`witness-operator-1` on `8444`, `witness-operator-2` on `8445`).
- **`backup-custody`**: `pqvcs-hosted-service daemon backup-custody` on `8446`.
- **`telemetry-server`**: `pqvcs-hosted-service daemon telemetry-server` on `8447`.
- **`bootstrap`**: Idempotent Kubernetes Job running `pqvcs-appliance bootstrap`
  and `pqvcs-appliance oidc-configure`.

## Install

Unconfigured installs fail fast at render time (and fail closed during bootstrap
with `ERR_LICENSE_MISSING`). Choose one of the following license modes (setting
`license.localEvaluationPilot=true` together with `license.existingSecret` or
`license.inlineText` is rejected at render time):

### Production (vendor-signed offline license in a Kubernetes Secret)

Create a Kubernetes Secret containing your vendor-signed `license.txt` (or pass
`--set-file license.inlineText=./license.txt`) and install the chart in
`self-hosted-single-tenant` mode:

```sh
kubectl create namespace ordinality-system --dry-run=client -o yaml | kubectl apply -f -
kubectl -n ordinality-system create secret generic ordinality-license \
  --from-file=license.txt=./license.txt

helm upgrade --install ordinality deploy/helm/ordinality-appliance \
  --namespace ordinality-system \
  --set postgres.password="$(openssl rand -hex 24)" \
  --set license.existingSecret="ordinality-license" \
  --set service.endpoint="appliance.internal.example.com:8443" \
  --set service.identity="appliance.internal.example.com" \
  --set oidc.issuer="https://idp.example.com" \
  --set oidc.audience="ordinality-appliance" \
  --set-file oidc.jwksJson=./jwks.json
```

### Non-production local evaluation pilot

For local evaluation clusters without a vendor-signed license, opt in explicitly
with `--set license.localEvaluationPilot=true` (defaults to `false` so
production installs never enable unpinned `self-hosted-local-evaluation` mode
by accident):

```sh
helm upgrade --install ordinality deploy/helm/ordinality-appliance \
  --namespace ordinality-system --create-namespace \
  --set postgres.password="$(openssl rand -hex 24)" \
  --set license.localEvaluationPilot=true \
  --set service.endpoint="appliance.internal.example.com:8443" \
  --set service.identity="appliance.internal.example.com" \
  --set oidc.issuer="https://idp.example.com" \
  --set oidc.audience="ordinality-appliance" \
  --set-file oidc.jwksJson=./jwks.json
```

## Remote Admin API, SCIM 2.0 & SIEM Push

The `oidc-exchange` TLS 1.3 HTTPS sidecar (port `8448`) exposes authenticated
remote management routes alongside `/v1/oidc/exchange`:

- **Admin API (`/v1/admin/*`)**: Requires an operator mTLS client certificate
  (`operator-credentials.conf`) or a scoped admin bearer token
  (`PQVCS_ADMIN_TOKEN`).
- **SCIM 2.0 (`/scim/v2/Users`, `/scim/v2/Users/{id}`)**: Accepts a scoped SCIM
  bearer token (`PQVCS_SCIM_TOKEN`) or operator mTLS certificate for automated
  IdP offboarding (`PATCH` with `active: false` or `DELETE` immediately revokes
  active mTLS leaf digests and appends a chained `grant-revoke` event).
- **SIEM Push Forwarder**: Configure `audit.siemPush.webhookUrl`, optional
  `audit.siemPush.format` (`raw`, `splunk_hec`, or `datadog`; auto-selects
  `splunk_hec` when the webhook path ends with `/services/collector/event`), and
  optional `audit.siemPush.existingAuthSecret` so newly appended SHA-384 chained
  audit records are pushed automatically over persistent TLS 1.3 keep-alive
  connections with durable offset tracking, exponential backoff retry, and local
  dead-letter isolation for non-retryable 4xx rejections.
- **Metrics & Deep Readiness (`/metrics`, `/readyz`, `/healthz`)**: Exposes
  Prometheus text metrics (`text/plain; version=0.0.4`) on `GET /metrics`
  (annotated for scraping via `metrics.prometheusScrape`), fast liveness on
  `GET /healthz`, and cached dependency readiness checks (offline license,
  PostgreSQL reachability, and SIEM forwarder health/lag) on `GET /readyz`.

```sh
# 1. Register an additional repository remotely (no kubectl exec required)
pqvcs-appliance repo-add \
  --admin-endpoint https://appliance.internal.example.com:8448 \
  --credentials ./operator-credentials.conf \
  --ca-cert ./ca.der \
  --target refs/heads/main

# 2. Update OIDC configuration remotely
pqvcs-appliance oidc-configure \
  --admin-endpoint https://appliance.internal.example.com:8448 \
  --credentials ./operator-credentials.conf \
  --ca-cert ./ca.der \
  --issuer https://idp.example.com \
  --audience ordinality-appliance \
  --jwks-uri https://idp.example.com/.well-known/jwks.json \
  --group-binding "engineering=enrolled-reader,evidence-writer"

# 3. Revoke an individual developer's mTLS credentials remotely
pqvcs-appliance user-revoke \
  --admin-endpoint https://appliance.internal.example.com:8448 \
  --credentials ./operator-credentials.conf \
  --ca-cert ./ca.der \
  --subject alice@example.com

# 4. Query/export structured SIEM JSONL audit logs remotely
pqvcs-appliance audit-export \
  --admin-endpoint https://appliance.internal.example.com:8448 \
  --credentials ./operator-credentials.conf \
  --ca-cert ./ca.der \
  --output ./siem-events.jsonl

# 5. Enable real-time SIEM webhook push and SCIM 2.0 offboarding via Helm values
helm upgrade --install ordinality deploy/helm/ordinality-appliance \
  --namespace ordinality-system \
  --set admin.existingTokenSecret="ordinality-admin-tokens" \
  --set audit.siemPush.webhookUrl="https://siem.example.com/services/collector/event" \
  --set audit.siemPush.format="splunk_hec" \
  --set audit.siemPush.existingAuthSecret="ordinality-siem-auth"
```

> **Local recovery:** `--appliance-dir /var/lib/ordinality` remains supported
> for emergency offline recovery when the HTTPS endpoint is unavailable.

## Security Posture

- Single-tenant self-hosted deployment only (`deploymentMode = self-hosted-single-tenant`).
- Runs as non-root UID/GID `1001` with `allowPrivilegeEscalation: false` and all
  Linux capabilities dropped.
- All `.ocp` change proofs remain independently verifiable offline with
  `ord proof verify` even if the cluster is offline or decommissioned.
