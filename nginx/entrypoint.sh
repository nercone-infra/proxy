#!/bin/sh
# Runs nginx and reloads it when a certificate or an ECH key changes.
set -u

# The ECH keys are created and rotated by the ech service (ech/ech.py).
ECH=/var/lib/ech

# Writes /run/nginx/ech.conf with the ECH keys in /var/lib/ech, newest first.
ech_conf() {
    mkdir -p /run/nginx
    ls -1 "${ECH}" 2> /dev/null | grep -E '^ech-[0-9]{14}\.pem$' | sort -r | head -n 2 \
        | sed -e "s#^#ssl_ech_file ${ECH}/#" -e 's#$#;#' > /run/nginx/ech.conf.tmp
    mv /run/nginx/ech.conf.tmp /run/nginx/ech.conf
}

state() {
    cat /etc/certs/letsencrypt/fullchain.pem /etc/certs/letsencrypt/privkey.pem /run/nginx/ech.conf 2> /dev/null | sha256sum
}

running() {
    [ -s /run/nginx/nginx.pid ] && kill -0 "$(cat /run/nginx/nginx.pid)" 2> /dev/null
}

main() {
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

case "${1:-main}" in
    main)       main ;;
    reload)     reload ;;
    *)          echo "Usage: $0 [main|reload]" >&2; exit 2 ;;
esac
