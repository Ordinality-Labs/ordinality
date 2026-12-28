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

## Multi-Repository Registration, Revocation & SIEM Export

```sh
# Add a second repository under the same single-tenant appliance
kubectl -n ordinality-system exec deploy/ordinality-ordinality-appliance-hosted-service -c hosted-service -- \
  pqvcs-appliance repo-add --appliance-dir /var/lib/ordinality --target refs/heads/main

# Revoke an individual developer's mTLS credentials
kubectl -n ordinality-system exec deploy/ordinality-ordinality-appliance-hosted-service -c hosted-service -- \
  pqvcs-appliance user-revoke --appliance-dir /var/lib/ordinality --subject alice@example.com

# Stream structured SIEM JSONL audit logs
kubectl -n ordinality-system exec deploy/ordinality-ordinality-appliance-hosted-service -c hosted-service -- \
  pqvcs-appliance audit-export --appliance-dir /var/lib/ordinality
```

## Security Posture

- Single-tenant self-hosted deployment only (`deploymentMode = self-hosted-single-tenant`).
- Runs as non-root UID/GID `1001` with `allowPrivilegeEscalation: false` and all
  Linux capabilities dropped.
- All `.ocp` change proofs remain independently verifiable offline with
  `ord proof verify` even if the cluster is offline or decommissioned.
