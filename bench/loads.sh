#!/bin/sh
# Builds the three programs that make the load: wrk for HTTP/1.1, h2load for HTTP/2 and HTTP/3, and wrk2 for a steady number of requests.
# Needs git, cmake, unzip, g++ 14, and the headers of libev, c-ares, OpenSSL and zlib.
#
# usage: bench/loads.sh FOLDER, then PATH=FOLDER/bin:$PATH
set -eu
folder=$(realpath "$1")
here=$(dirname "$(realpath "$0")")
mkdir -p "$folder/bin" "$folder/parts"
export PKG_CONFIG_PATH="$folder/built/loads/lib/pkgconfig" CMAKE_BUILD_PARALLEL_LEVEL="${JOBS:-8}"

# usage: build NAME REPOSITORY VERSION OPTION...
build() {
    name=$1 repository=$2 version=$3
    shift 3
    [ -d "$folder/parts/$name/build" ] && return
    git -c advice.detachedHead=false clone -q --depth 1 --branch "$version" --recurse-submodules --shallow-submodules "$repository" "$folder/parts/$name"
    cmake -S "$folder/parts/$name" -B "$folder/parts/$name/build" -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_LIBDIR=lib -DBUILD_SHARED_LIBS=OFF \
        -DCMAKE_PREFIX_PATH="$folder/built/loads" -DCMAKE_INSTALL_PREFIX="$folder/built/loads" "$@"
    cmake --build "$folder/parts/$name/build"
    cmake --install "$folder/parts/$name/build"
}

build aws-lc https://github.com/aws/aws-lc.git v5.19.0 -DBUILD_TESTING=OFF -DDISABLE_GO=ON -DDISABLE_PERL=ON
build nghttp3 https://github.com/ngtcp2/nghttp3.git v1.20.0 -DENABLE_LIB_ONLY=ON -DENABLE_STATIC_LIB=ON -DENABLE_SHARED_LIB=OFF
build ngtcp2 https://github.com/ngtcp2/ngtcp2.git v1.27.1 -DENABLE_LIB_ONLY=ON -DENABLE_STATIC_LIB=ON -DENABLE_SHARED_LIB=OFF \
    -DENABLE_OPENSSL=OFF -DENABLE_BORINGSSL=ON -DBORINGSSL_INCLUDE_DIR="$folder/built/loads/include" \
    -DBORINGSSL_LIBRARIES="$folder/built/loads/lib/libssl.a;$folder/built/loads/lib/libcrypto.a;stdc++;pthread"
# With cmake it does not take this TLS library, with its own configure it does.
if [ ! -x "$folder/built/loads/bin/h2load" ]; then
    curl -sfL https://github.com/nghttp2/nghttp2/releases/download/v1.72.0/nghttp2-1.72.0.tar.gz | tar -xz -C "$folder/parts"
    # h2load writes the time of every request to its log at once, and all its threads wait for each other there. The faster a server is, the
    # more that holds it back. With this change each thread keeps its lines and writes them a megabyte at a time.
    git init -q "$folder/parts/nghttp2-1.72.0"
    git -C "$folder/parts/nghttp2-1.72.0" apply "$here/h2load.patch"
    (cd "$folder/parts/nghttp2-1.72.0" && ./configure --quiet --prefix="$folder/built/loads" --enable-app --enable-http3 --disable-shared --disable-examples \
        --without-libxml2 --without-jemalloc --with-libngtcp2 --with-libnghttp3 CXX="${CXX:-g++-14}" CXXFLAGS="-O2 -std=c++23" LIBS="-lstdc++ -lpthread" && make -s -j "${JOBS:-8}" && make -s install)
fi
ln -sf "$folder/built/loads/bin/h2load" "$folder/bin/h2load"

if [ ! -x "$folder/bin/wrk" ]; then
    git -c advice.detachedHead=false clone -q --depth 1 --branch 4.2.0 https://github.com/wg/wrk.git "$folder/parts/wrk"
    # The wrk of Debian and Ubuntu uses OpenSSL 3.0, whose threads wait for each other's locks: with 32 of them a TLS handshake takes
    # milliseconds in wrk itself, and that counts as time the server took. With AWS-LC they do not wait. The change keeps what the servers
    # get to do as it was: the same key exchange and ciphers, and a connection that opens again brings its ticket along.
    git -C "$folder/parts/wrk" apply "$here/wrk.patch"
    make -C "$folder/parts/wrk" -j "${JOBS:-8}" WITH_OPENSSL="$folder/built/loads" VER=4.2.0
    install "$folder/parts/wrk/wrk" "$folder/bin/wrk"
fi

if [ ! -x "$folder/bin/wrk2" ]; then
    git init -q "$folder/parts/wrk2"
    git -C "$folder/parts/wrk2" fetch -q --depth 1 https://github.com/giltene/wrk2.git 44a94c17d8e6a0bac8559b53da76848e430cb7a7
    git -C "$folder/parts/wrk2" checkout -q FETCH_HEAD
    # wrk2 rounds its pauses up to whole milliseconds. A request leaves up to two of them late because of that, which counts as time the server
    # took, and a faster server gets more such pauses than a slower one. At the turn of a second it can sleep for a whole one. With this
    # change it is exact to the microsecond, for every server, and still counts all the time a server stands still. Each connection also has
    # a moment of its own in the pace, at random but the same in every run, and no longer the moment at which it was opened.
    git -C "$folder/parts/wrk2" apply "$here/wrk2.patch"
    make -C "$folder/parts/wrk2" -j "${JOBS:-8}"
    install "$folder/parts/wrk2/wrk" "$folder/bin/wrk2"
fi
"$folder/bin/h2load" --version
