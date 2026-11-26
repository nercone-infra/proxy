#!/usr/bin/env bash
# ECH (RFC 9849) keys of nginx.
#
#   ./ech.sh print    prints the HTTPS records for the newest key
#   ./ech.sh rotate   adds a new key (the previous one stays valid) and prints the records
#
# Publish the records, and keep the previous key until the old records have
# expired from caches (their TTL) before rotating again.
set -euo pipefail

cd "$(dirname "$0")"

print() {
    ECHCONFIG=$(docker compose exec -T nginx /usr/local/bin/entrypoint.sh ech-print)
    # Every HTTPS host name needs its own record (add subdomains in use).
    for DOMAIN in nercone.dev. nerc1.dev. diamondgotcat.net. d-g-c.net. pds.nercone.dev. api.nercone.dev. assets.nercone.dev. mta-sts.nercone.dev.; do
        printf '%-24s HTTPS 1 . alpn="h3,h2" ech=%s\n' "${DOMAIN}" "${ECHCONFIG}"
    done
}

case "${1:-print}" in
    print)
        print
        ;;
    rotate)
        docker compose exec -T nginx /usr/local/bin/entrypoint.sh ech-rotate
        print
        ;;
    *)
        echo "Usage: $0 [print|rotate]" >&2
        exit 2
        ;;
esac
