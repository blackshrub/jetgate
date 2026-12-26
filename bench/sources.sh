#!/bin/sh
# Builds the servers that have no official image, so that bench/proxy.py can run them: H2O, lighttpd, and the smallest proxy that
# Pingora allows. Needs git, cmake, a C compiler, Cargo, and the headers of OpenSSL, zlib and PCRE2.
#
# usage: bench/sources.sh FOLDER, then PATH=FOLDER/bin:$PATH IMAGES=FOLDER bench/proxy.py SERVER
set -eu
folder=$(realpath "$1")
here=$(dirname "$(realpath "$0")")
mkdir -p "$folder/bin" "$folder/parts"

# usage: build NAME REPOSITORY VERSION OPTION...
build() {
    name=$1 repository=$2 version=$3
    shift 3
    [ -x "$folder/bin/$name" ] && return
    git init -q "$folder/parts/$name"
    git -C "$folder/parts/$name" fetch -q --depth 1 "$repository" "$version"
    git -C "$folder/parts/$name" checkout -q FETCH_HEAD
    cmake -S "$folder/parts/$name" -B "$folder/parts/$name/build" -DCMAKE_INSTALL_PREFIX="$folder/built/$name" "$@"
    cmake --build "$folder/parts/$name/build" --parallel 8
    cmake --install "$folder/parts/$name/build"
    ln -s "$(find "$folder/built/$name" -type f -name "$name" -perm -u+x | head -1)" "$folder/bin/$name"
}

build h2o https://github.com/h2o/h2o.git 2fd73eaf1a30d4a6d2ed8089f9313e46a08c8f1e -DWITH_MRUBY=off
build lighttpd https://github.com/lighttpd/lighttpd1.4.git lighttpd-1.4.85 -DCMAKE_BUILD_TYPE=Release -DWITH_OPENSSL=ON -DWITH_PCRE2=ON
CARGO_TARGET_DIR="$folder/parts/pingora" cargo build --quiet --release --manifest-path "$here/pingora/Cargo.toml"
install "$folder/parts/pingora/release/pingora" "$folder/bin/pingora"
