#!/usr/bin/env bash
# Pulls this repository, resolves the newest nginx, OpenSSL and Debian
# package versions, stores them in .env, rebuilds and restarts.
set -euo pipefail

cd "$(dirname "$0")"

echo "> Pull"
git pull --ff-only

echo
echo "> Version Check"

NGINX_VERSION=$(curl -fsSL "https://nginx.org/en/download.html" \
    | grep -oE 'nginx-[0-9]+\.[0-9]+\.[0-9]+\.tar\.gz' \
    | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' \
    | sort -uV \
    | tail -1)
echo "nginx ${NGINX_VERSION}"

# The newest release with ECH (OpenSSL 4.0 or later).
OPENSSL_VERSION=$(curl -fsSL "https://api.github.com/repos/nercone-infra/openssl/releases?per_page=100" \
    | grep -o '"tag_name": *"openssl-[^"]*"' \
    | sed 's/.*openssl-\([^"]*\)".*/\1/' \
    | grep -E '^([4-9]|[1-9][0-9]+)\.[0-9]+\.[0-9]+$' \
    | sort -V \
    | tail -1)
echo "OpenSSL ${OPENSSL_VERSION}"

MAIN_HASH=$(curl -fsSL "http://deb.debian.org/debian/dists/trixie/Release" \
    | awk '/^SHA256:/{in_sha=1; next} in_sha && !found && / main\/binary-amd64\/Packages$/{print $1; found=1}')
SECURITY_HASH=$(curl -fsSL "https://security.debian.org/debian-security/dists/trixie-security/Release" \
    | awk '/^SHA256:/{in_sha=1; next} in_sha && !found && / main\/binary-amd64\/Packages$/{print $1; found=1}')
TRIXIE_PACKAGES_VERSION="${MAIN_HASH:0:16}-${SECURITY_HASH:0:16}"
echo "Packages (trixie) ${TRIXIE_PACKAGES_VERSION}"

for VALUE in "${NGINX_VERSION}" "${OPENSSL_VERSION}" "${MAIN_HASH}" "${SECURITY_HASH}"; do
    if [ -z "${VALUE}" ]; then
        echo "Failed to determine versions" >&2
        exit 1
    fi
done

set_env() {
    if grep -q "^$1=" .env; then
        sed -i.bak "s|^$1=.*|$1=$2|" .env && rm -f .env.bak
    else
        printf '%s=%s\n' "$1" "$2" >> .env
    fi
}
set_env NGINX_VERSION "${NGINX_VERSION}"
set_env OPENSSL_VERSION "${OPENSSL_VERSION}"
set_env TRIXIE_PACKAGES_VERSION "${TRIXIE_PACKAGES_VERSION}"

echo
echo "> Build"
docker compose pull --ignore-buildable
docker compose build --pull

echo
echo "> Start"
docker compose up -d

echo
echo "> Reload"
./reload.sh
