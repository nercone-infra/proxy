#!/usr/bin/env bash
# ECH (RFC 9849) keys of nginx, managed by the ech service (ech/ech.py),
# which rotates them and updates the DNS HTTPS records by itself.
#
#   ./ech.sh print    prints the HTTPS records of the newest key
#   ./ech.sh check    rotates or publishes now if due (as the service does every hour)
#   ./ech.sh rotate   generates a new key now (published by the next check)
set -euo pipefail

cd "$(dirname "$0")"

case "${1:-print}" in
    print|check|rotate)
        docker compose exec -T ech python3 /usr/local/lib/ech/ech.py "$1"
        ;;
    *)
        echo "Usage: $0 [print|check|rotate]" >&2
        exit 2
        ;;
esac
