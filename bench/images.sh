#!/bin/sh
# Unpacks the official images of the other servers, so that bench/proxy.py can run them. It needs Docker.
#
# usage: bench/images.sh FOLDER, then IMAGES=FOLDER bench/proxy.py SERVER
set -eu
mkdir -p "$1"
while read -r name image; do
    [ -d "$1/$name" ] && continue
    docker pull --quiet "$image" >/dev/null
    container=$(docker create "$image" none)
    mkdir "$1/$name"
    docker export "$container" | tar -x -C "$1/$name" --exclude='dev/*'
    docker rm "$container" >/dev/null
    echo "$name: $(docker inspect --format '{{index .RepoDigests 0}}' "$image")"
done <<LIST
nginx nginx:mainline
openresty openresty/openresty:bookworm
haproxy haproxy:3.4
envoy envoyproxy/envoy:distroless-v1.36-latest
caddy caddy:2
traefik traefik:v3
httpd httpd:2.4
openlitespeed litespeedtech/openlitespeed:latest
varnish varnish:latest
LIST

# Zentinel, which is built on Pingora, comes as a program. It needs a newer C library than Debian 12 has.
if [ ! -d "$1/zentinel" ]; then
    release=26.12_24
    archive=zentinel-$release-linux-amd64.tar.gz
    container=$(docker create debian:13-slim none)
    mkdir "$1/zentinel"
    docker export "$container" | tar -x -C "$1/zentinel" --exclude='dev/*'
    docker rm "$container" >/dev/null
    curl -sfL -o "$1/zentinel/tmp/$archive" "https://github.com/zentinelproxy/zentinel/releases/download/$release/$archive"
    echo "fb15c9763029b02f3dc33a5c69e9ef9acc265cf6ec50b11b882036ff6481185c  $1/zentinel/tmp/$archive" | sha256sum --check --quiet
    tar -xf "$1/zentinel/tmp/$archive" -C "$1/zentinel/usr/local/bin" ./zentinel
fi

# Angie's own image is built on Alpine Linux, where its firewall is much slower. This is its package for Debian, with ModSecurity, Brotli
# and Zstandard.
if [ ! -d "$1/angie" ]; then
    container=$(docker create debian:12-slim sh -ec '
        apt-get -qq update
        apt-get -qq install -y --no-install-recommends ca-certificates curl
        curl -sfo /etc/apt/trusted.gpg.d/angie-signing.gpg https://angie.software/keys/angie-signing.gpg
        echo "deb https://download.angie.software/angie/debian/12 bookworm main" >/etc/apt/sources.list.d/angie.list
        apt-get -qq update
        apt-get -qq install -y --no-install-recommends angie angie-module-modsecurity angie-module-brotli angie-module-zstd')
    docker start -a "$container" >/dev/null 2>&1
    mkdir "$1/angie"
    docker export "$container" | tar -x -C "$1/angie" --exclude='dev/*'
    docker rm "$container" >/dev/null
    chroot "$1/angie" angie -v
fi
