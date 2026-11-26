#!/usr/bin/env bash
# Applies configuration changes without restarting the containers.
set -euo pipefail

cd "$(dirname "$0")"

docker compose exec nginx /usr/local/bin/entrypoint.sh reload
docker compose exec tor /usr/local/bin/entrypoint.sh reload
