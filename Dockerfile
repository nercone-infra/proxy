# syntax=docker/dockerfile:1

# nginx is built against the newest OpenSSL release of nercone-infra/openssl
# (4.0 or later), the first OpenSSL versions with ECH (RFC 9849). Everything
# else uses the packages of Debian trixie (OpenSSL 3.5).

FROM debian:trixie-slim AS nginx-builder

ARG TRIXIE_PACKAGES_VERSION

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates clang make libpcre2-dev zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

ARG TARGETARCH
ARG OPENSSL_VERSION

RUN set -eu; \
    : "${OPENSSL_VERSION:?OPENSSL_VERSION is required (see update.sh)}"; \
    case "${TARGETARCH}" in \
        amd64) ARCH=x86_64 ;; \
        arm64) ARCH=aarch64 ;; \
        *) echo "Unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    NAME="openssl-${OPENSSL_VERSION}-linux-${ARCH}"; \
    URL="https://github.com/nercone-infra/openssl/releases/download/openssl-${OPENSSL_VERSION}"; \
    cd /tmp; \
    curl -fsSL -o "${NAME}.tar.gz" "${URL}/${NAME}.tar.gz"; \
    curl -fsSL "${URL}/SHA256SUMS" | grep "  ${NAME}.tar.gz\$" | sha256sum -c -; \
    mkdir -p /opt/openssl; \
    tar xzf "${NAME}.tar.gz" -C /opt/openssl --strip-components=1; \
    if [ -d /opt/openssl/lib64 ]; then mv /opt/openssl/lib64 /opt/openssl/lib; fi; \
    rm -f "${NAME}.tar.gz"

ARG NGINX_VERSION

RUN set -eu; \
    : "${NGINX_VERSION:?NGINX_VERSION is required (see update.sh)}"; \
    cd /tmp; \
    curl -fsSL "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" | tar xz; \
    cd "nginx-${NGINX_VERSION}"; \
    ./configure \
        --with-cc=clang \
        --prefix=/etc/nginx \
        --sbin-path=/usr/sbin/nginx \
        --conf-path=/etc/nginx/nginx.conf \
        --http-log-path=/dev/stdout \
        --error-log-path=stderr \
        --pid-path=/run/nginx/nginx.pid \
        --lock-path=/run/nginx/nginx.lock \
        --http-client-body-temp-path=/var/cache/nginx/client_body \
        --http-proxy-temp-path=/var/cache/nginx/proxy \
        --user=nginx \
        --group=nginx \
        --with-cc-opt="-I/opt/openssl/include -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2" \
        --with-ld-opt="-L/opt/openssl/lib -Wl,-rpath,/opt/openssl/lib -Wl,-z,relro -Wl,-z,now" \
        --with-http_ssl_module \
        --with-http_v2_module \
        --with-http_v3_module \
        --with-http_realip_module \
        --with-mail \
        --with-mail_ssl_module \
        --with-pcre-jit \
        --without-http_ssi_module \
        --without-http_userid_module \
        --without-http_autoindex_module \
        --without-http_fastcgi_module \
        --without-http_uwsgi_module \
        --without-http_scgi_module \
        --without-http_grpc_module \
        --without-http_memcached_module \
        --without-http_empty_gif_module \
        --without-http_browser_module; \
    make -j"$(nproc)"; \
    make install; \
    rm -rf "/tmp/nginx-${NGINX_VERSION}"

FROM debian:trixie-slim AS nginx

ARG TRIXIE_PACKAGES_VERSION

RUN apt-get update && apt-get install -y --no-install-recommends libpcre2-8-0 zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r nginx && useradd -r -g nginx -s /usr/sbin/nologin -d /nonexistent nginx

# The OpenSSL libraries are only used by nginx (rpath), never by other programs.
COPY --from=nginx-builder /opt/openssl/lib/libssl.so* /opt/openssl/lib/libcrypto.so* /opt/openssl/lib/
COPY --from=nginx-builder /opt/openssl/bin/openssl /opt/openssl/bin/openssl
COPY --from=nginx-builder /usr/sbin/nginx /usr/sbin/nginx
COPY --from=nginx-builder /etc/nginx/mime.types /usr/local/share/nginx/mime.types

RUN mkdir -p /etc/nginx /etc/certs /var/cache/nginx /run/nginx /var/lib/ech \
    && chown nginx:nginx /var/cache/nginx \
    && LD_LIBRARY_PATH=/opt/openssl/lib /opt/openssl/bin/openssl version \
    && nginx -V

COPY nginx/entrypoint.sh /usr/local/bin/entrypoint.sh

STOPSIGNAL SIGQUIT

CMD ["/usr/local/bin/entrypoint.sh"]

# Rotates the ECH keys and publishes them in DNS (ech/ech.py). It uses the
# OpenSSL of the nginx image to generate the keys.
FROM nginx AS ech

ARG TRIXIE_PACKAGES_VERSION

RUN apt-get update && apt-get install -y --no-install-recommends python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY ech/ech.py ech/cloudflare.py /usr/local/lib/ech/

ENV PYTHONDONTWRITEBYTECODE=1 \
    ECH_OPENSSL="env LD_LIBRARY_PATH=/opt/openssl/lib /opt/openssl/bin/openssl"

STOPSIGNAL SIGTERM

CMD ["python3", "/usr/local/lib/ech/ech.py", "run"]

FROM debian:trixie-slim AS tor

ARG TRIXIE_PACKAGES_VERSION

RUN apt-get update && apt-get install -y --no-install-recommends tor \
    && rm -rf /var/lib/apt/lists/*

COPY tor/entrypoint.sh /usr/local/bin/entrypoint.sh

STOPSIGNAL SIGTERM

CMD ["/usr/local/bin/entrypoint.sh"]

FROM debian:trixie-slim AS auth

ARG TRIXIE_PACKAGES_VERSION

RUN apt-get update && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*

COPY auth/auth.py /usr/local/lib/conet-mail-auth/auth.py

ENV PYTHONDONTWRITEBYTECODE=1

USER nobody

STOPSIGNAL SIGTERM

CMD ["python3", "/usr/local/lib/conet-mail-auth/auth.py"]
