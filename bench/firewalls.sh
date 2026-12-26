#!/bin/bash
# Gets the firewall of every server that has one for the OWASP rules, and the rules, so that bench/firewall.py can run them.
# Needs Docker, curl, unzip, gcc, make, and the headers of pcre2, zlib and OpenSSL. Run bench/images.sh first.
#
# usage: bench/firewalls.sh FOLDER, then IMAGES=FOLDER bench/firewall.py SERVER
set -euo pipefail
folder=$(realpath "$1")
crs=4.32.0 modsecurity=3.0.19 connector=1.0.6 openresty=1.31.9.1 envoy=4.0.0 traefik=0.3.0 zentinel=0.12.0 libinjection=4.0.0
github=https://github.com
raw=https://raw.githubusercontent.com
parts="$folder/parts" libraries=usr/lib/x86_64-linux-gnu
mkdir -p "$parts"

fetch() { [ -s "$parts/$1" ] || curl -sfL -o "$parts/$1" "$2"; }

# The images of the OWASP project with ModSecurity, Coraza's agent for HAProxy, and the Envoy that can load a filter written in
# Go. Angie from images.sh and OpenLiteSpeed have their firewall already.
while read -r name image; do
    [ -d "$folder/$name" ] && continue
    docker pull --quiet "$image" >/dev/null
    container=$(docker create "$image" none)
    mkdir "$folder/$name"
    docker export "$container" | tar -x -C "$folder/$name" --exclude='dev/*'
    docker rm "$container" >/dev/null
    echo "$name: $(docker inspect --format '{{index .RepoDigests 0}}' "$image")"
done <<LIST
nginx-crs owasp/modsecurity-crs:$crs-nginx-202612220412
httpd-crs owasp/modsecurity-crs:$crs-apache-202612220412
envoy-contrib envoyproxy/envoy:contrib-v1.36-latest
coraza-spoa ghcr.io/corazawaf/coraza-spoa:0.9.2
LIST

# The rules, and the settings that the makers of each firewall recommend.
mkdir -p "$folder/rules/crs"
fetch crs.tar.gz "$github/coreruleset/coreruleset/archive/refs/tags/v$crs.tar.gz"
tar -xf "$parts/crs.tar.gz" -C "$folder/rules/crs" --strip-components=1
fetch modsecurity.tar.gz "$github/owasp-modsecurity/ModSecurity/releases/download/v$modsecurity/modsecurity-v$modsecurity.tar.gz"
mkdir -p "$parts/modsecurity"
tar -xf "$parts/modsecurity.tar.gz" -C "$parts/modsecurity" --strip-components=1
cp "$parts/modsecurity/modsecurity.conf-recommended" "$folder/rules/modsecurity.conf"
cp "$parts/modsecurity/unicode.mapping" "$folder/rules/"
curl -sfL -o "$folder/rules/coraza.conf" "$raw/corazawaf/coraza/v3.8.1/coraza.conf-recommended"
curl -sfL -o "$folder/rules/coraza-old.conf" "$raw/corazawaf/coraza/v3.3.3/coraza.conf-recommended"

# Caddy, built with Coraza by its own download page.
mkdir -p "$folder/caddy-coraza/usr/bin" "$folder/caddy-coraza/tmp"
fetch caddy "https://caddyserver.com/api/download?os=linux&arch=amd64&p=github.com%2Fcorazawaf%2Fcoraza-caddy%2Fv2"
install "$parts/caddy" "$folder/caddy-coraza/usr/bin/caddy"

# Zentinel's agent.
agent=zentinel-zentinelsec-agent-$zentinel-linux-x86_64.tar.gz
fetch "$agent" "$github/zentinelproxy/zentinel-agent-zentinelsec/releases/download/v$zentinel/$agent"
echo "b744fdae8eb60a9da37395f52c0cc0ec18eff8c5eb17e8ce969ce5f24294ce58  $parts/$agent" | sha256sum --check --quiet
tar -xf "$parts/$agent" -C "$folder/zentinel/usr/local/bin"

# Traefik's plugin.
plugin="$folder/traefik/plugins-local/src/github.com/jcchavezs/coraza-http-wasm-traefik"
fetch traefik.zip "$github/jcchavezs/coraza-http-wasm-traefik/releases/download/v$traefik/coraza-http-wasm-v$traefik.zip"
mkdir -p "$plugin"
unzip -qo "$parts/traefik.zip" -d "$plugin"

# Envoy's filter, in its faster build, and the two libraries that build needs.
fetch envoy.so "$github/united-security-providers/coraza-envoy-go-filter/releases/download/v$envoy/coraza-waf-perf-amd64.so"
cp "$parts/envoy.so" "$folder/envoy-contrib/coraza.so"
fetch libinjection.tar.gz "$github/libinjection/libinjection/archive/refs/tags/v$libinjection.tar.gz"
mkdir -p "$parts/libinjection" "$parts/re2"
tar -xf "$parts/libinjection.tar.gz" -C "$parts/libinjection" --strip-components=1
gcc -O2 -shared -fPIC -Wl,-soname,libinjection.so.4 "-DLIBINJECTION_VERSION=\"$libinjection\"" \
    -o "$folder/envoy-contrib/$libraries/libinjection.so.4" "$parts"/libinjection/src/libinjection_{sqli,html5,xss}.c
fetch re2.deb "http://deb.debian.org/debian/pool/main/r/re2/libre2-9_20220601+dfsg-1+b1_amd64.deb"
dpkg-deb -x "$parts/re2.deb" "$parts/re2"
cp -L "$parts/re2/$libraries/libre2.so.9" "$folder/envoy-contrib/$libraries/"

# OpenResty: the module for nginx, built against OpenResty's own nginx. It runs in the nginx image, which has the library.
if [ ! -d "$folder/openresty-crs" ]; then
    fetch openresty.tar.gz "https://openresty.org/download/openresty-$openresty.tar.gz"
    fetch connector.tar.gz "$github/owasp-modsecurity/ModSecurity-nginx/releases/download/v$connector/ModSecurity-nginx-v$connector.tar.gz"
    mkdir -p "$parts/openresty" "$parts/connector" "$parts/stand-in"
    tar -xf "$parts/openresty.tar.gz" -C "$parts/openresty" --strip-components=1
    tar -xf "$parts/connector.tar.gz" -C "$parts/connector" --strip-components=1
    # The library in the image may need a newer C library than this machine has, so the build uses a stand-in.
    echo 'void *msc_init(void) { return 0; }' |
        gcc -shared -fPIC -Wl,-soname,libmodsecurity.so.3 -o "$parts/stand-in/libmodsecurity.so" -x c -
    (
        cd "$parts"/openresty/bundle/nginx-*/
        export MODSECURITY_INC="$parts/modsecurity/headers" MODSECURITY_LIB="$parts/stand-in"
        ./configure --with-compat --with-http_realip_module --with-http_dav_module \
            --with-ld-opt=-Wl,--unresolved-symbols=ignore-all --add-dynamic-module="$parts/connector" >/dev/null
        make modules >/dev/null
    )
    cp -a "$folder/nginx-crs" "$folder/openresty-crs"
    cp -a "$folder/openresty/usr/local/openresty" "$folder/openresty-crs/usr/local/"
    cp "$parts"/openresty/bundle/nginx-*/objs/ngx_http_modsecurity_module.so "$folder/openresty-crs/modsecurity.so"
    cp -P "$folder"/nginx-crs/usr/local/modsecurity/lib/libmodsecurity.so* "$folder/openresty-crs/$libraries/"
fi
