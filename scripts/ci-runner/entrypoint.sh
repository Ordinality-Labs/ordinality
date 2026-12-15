#!/usr/bin/env bash
# Inside the container: register one ephemeral runner, take one job.
set -euo pipefail
: "${RUNNER_URL:?}" "${RUNNER_TOKEN:?}" "${RUNNER_NAME:?}" "${RUNNER_LABELS:?}"
# --no-default-labels: a job asking for `self-hosted` or `linux` gets no runner here; only
# the role's own label (ord-local) matches.
./config.sh --unattended --ephemeral --disableupdate --replace --no-default-labels \
  --url "$RUNNER_URL" --token "$RUNNER_TOKEN" --name "$RUNNER_NAME" \
  --labels "$RUNNER_LABELS" --work /home/runner/work
unset RUNNER_TOKEN
exec ./run.sh
