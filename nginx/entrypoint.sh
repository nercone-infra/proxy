#!/bin/sh
# Runs nginx and reloads it when a certificate or an ECH key changes.
set -u

ECH=/var/lib/ech
ECH_PUBLIC_NAME="${ECH_PUBLIC_NAME:-ech.nerc1.dev}"
ECH_MAX_NAME_LENGTH="${ECH_MAX_NAME_LENGTH:-40}"
OPENSSL=/opt/openssl/bin/openssl

openssl() {
    LD_LIBRARY_PATH=/opt/openssl/lib "${OPENSSL}" "$@"
}

# Writes /run/nginx/ech.conf with the ECH keys in /var/lib/ech, newest first.
ech_conf() {
    mkdir -p /run/nginx
    ls -1 "${ECH}" 2> /dev/null | grep -E '^ech-[0-9]{14}\.pem$' | sort -r | head -n 2 \
        | sed -e "s#^#ssl_ech_file ${ECH}/#" -e 's#$#;#' > /run/nginx/ech.conf.tmp
    mv /run/nginx/ech.conf.tmp /run/nginx/ech.conf
}

# Creates an ECH key on the first start (DNS: see ech.sh print).
ech_ensure() {
    if ls -1 "${ECH}" 2> /dev/null | grep -qE '^ech-[0-9]{14}\.pem$'; then
        return 0
    fi
    ech_generate
}

ech_generate() {
    FILE="${ECH}/ech-$(date -u +%Y%m%d%H%M%S).pem"
    (umask 077 && openssl ech -public_name "${ECH_PUBLIC_NAME}" -max_name_len "${ECH_MAX_NAME_LENGTH}" -out "${FILE}.tmp") || return 1
    mv "${FILE}.tmp" "${FILE}"
    echo "nginx: generated the ECH key ${FILE} for ${ECH_PUBLIC_NAME}; publish it with ./ech.sh print" >&2
}

state() {
    cat /etc/certs/letsencrypt/fullchain.pem /etc/certs/letsencrypt/privkey.pem /run/nginx/ech.conf 2> /dev/null | sha256sum
}

running() {
    [ -s /run/nginx/nginx.pid ] && kill -0 "$(cat /run/nginx/nginx.pid)" 2> /dev/null
}

main() {
    ech_ensure || echo "nginx: failed to generate an ECH key" >&2
    ech_conf
    until [ -s /etc/certs/letsencrypt/fullchain.pem ] && [ -s /etc/certs/letsencrypt/privkey.pem ]; do
        echo "nginx: waiting for the Let's Encrypt certificate (cert-agent)" >&2
        sleep 10
    done
    until nginx -t -q 2> /run/nginx/test; do
        echo "nginx: waiting for a valid configuration: $(head -n 1 /run/nginx/test)" >&2
        sleep 10
        ech_conf
    done
    (
        CURRENT=$(state)
        while sleep 60; do
            ech_conf
            NEXT=$(state)
            if [ "${NEXT}" != "${CURRENT}" ] && nginx -t -q; then
                nginx -s reload
                CURRENT="${NEXT}"
            fi
        done
    ) &
    exec nginx -g 'daemon off;'
}

reload() {
    ech_conf
    if ! running; then
        echo "nginx: not running yet, the configuration is loaded on start" >&2
        return 0
    fi
    nginx -t && nginx -s reload
}

# Prints the ECHConfigList of the newest key for the DNS HTTPS records.
ech_print() {
    FILE=$(ls -1 "${ECH}" | grep -E '^ech-[0-9]{14}\.pem$' | sort -r | head -n 1)
    [ -n "${FILE}" ] || { echo "no ECH key" >&2; return 1; }
    awk '/-----BEGIN ECHCONFIG-----/{found=1; next} /-----END ECHCONFIG-----/{found=0} found' "${ECH}/${FILE}" | tr -d '\n'
    echo
}

# Adds a new ECH key, keeps the previous one for clients with cached DNS
# records and removes older keys.
ech_rotate() {
    ech_generate || return 1
    ls -1 "${ECH}" | grep -E '^ech-[0-9]{14}\.pem$' | sort -r | tail -n +3 | while read -r OLD; do
        rm -f "${ECH}/${OLD}"
    done
    reload
}

case "${1:-main}" in
    main)       main ;;
    reload)     reload ;;
    ech-print)  ech_print ;;
    ech-rotate) ech_rotate ;;
    *)          echo "Usage: $0 [main|reload|ech-print|ech-rotate]" >&2; exit 2 ;;
esac
