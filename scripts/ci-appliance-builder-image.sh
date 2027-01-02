#!/usr/bin/env bash
set -euo pipefail

# Pull the Bookworm builder-base image from GHCR keyed by deploy/appliance/Dockerfile
# SHA-256, falling back to a local `docker build --target builder-base`.
# Publishes back to GHCR only when PUSH_BUILDER_BASE=true (refs/heads/main pushes).

dockerfile_sha256="$(sha256sum deploy/appliance/Dockerfile | awk '{print $1}')"
arch="$(uname -m)"
owner="$(printf '%s' "${GITHUB_REPOSITORY_OWNER}" | tr '[:upper:]' '[:lower:]')"
ghcr_ref="ghcr.io/${owner}/ordinality-appliance-builder:linux-${arch}-${dockerfile_sha256}"

logged_in=false
if [[ -n "${GHCR_TOKEN:-}" && -n "${GHCR_ACTOR:-}" ]]; then
  if printf '%s\n' "$GHCR_TOKEN" | docker login ghcr.io -u "$GHCR_ACTOR" --password-stdin >/dev/null 2>&1; then
    logged_in=true
  else
    echo "::warning::GHCR docker login failed; attempting unauthenticated pull or local fallback"
  fi
fi

pulled=false
if docker pull "$ghcr_ref"; then
  docker tag "$ghcr_ref" ordinality-appliance-builder:ci
  pulled=true
else
  echo "Bookworm builder-base image ${ghcr_ref} not available in GHCR; building locally from deploy/appliance/Dockerfile"
fi

if [[ "$pulled" != "true" ]]; then
  docker build \
    -f deploy/appliance/Dockerfile \
    --target builder-base \
    --label "org.opencontainers.image.source=https://github.com/${GITHUB_REPOSITORY}" \
    -t ordinality-appliance-builder:ci \
    -t "$ghcr_ref" \
    .
  if [[ "${PUSH_BUILDER_BASE:-false}" == "true" ]]; then
    if [[ "$logged_in" == "true" ]]; then
      echo "Publishing Bookworm builder-base image to ${ghcr_ref}"
      if ! docker push "$ghcr_ref"; then
        echo "::warning::Failed to push ${ghcr_ref} to GHCR; continuing with local builder-base image"
      fi
    else
      echo "::warning::Skipping GHCR push of ${ghcr_ref} because docker login did not succeed"
    fi
  fi
fi
