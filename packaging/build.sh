#!/bin/sh
# Builds what people install: the programs for x86_64 and aarch64, and the packages made of them.
#   packaging/build.sh programs [NAME...]   the programs, all four or the ones that are named
#   packaging/build.sh packages             deb, rpm, apk, pacman and tar.gz of the programs that are there
# Needs cargo-zigbuild with zig, and nfpm. OUT is the folder for the results. KEYS is the folder of packaging/key.sh: with it the packages
# are signed.
# With PROFILE=FILE the compiler uses what a run of the server has taught it: bench/learn.py leaves the file counts.profdata.
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
out=${OUT:-$root/target/packages}
target=${CARGO_TARGET_DIR:-$root/target}
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)

# NAME, what the compiler calls it, and the oldest C library that it runs with. 2.28 is that of Debian 10 and Red Hat 8.
# The ones for musl bring the library along, so they run on every Linux.
programs() {
  cat <<'LIST'
x86_64-gnu x86_64-unknown-linux-gnu .2.28
aarch64-gnu aarch64-unknown-linux-gnu .2.28
x86_64-musl x86_64-unknown-linux-musl
aarch64-musl aarch64-unknown-linux-musl
LIST
}

build() {
  name=$1 kind=$2 oldest=${3:-}
  flags=${RUSTFLAGS:-}
  [ -z "${PROFILE:-}" ] || flags="$flags -Cprofile-use=$PROFILE -Cllvm-args=-use-iterative-bfi-inference=true -Cllvm-args=-pgso=false"
  # What was never needed goes to a place of its own. Only the compiler for x86_64 can do that.
  case ${PROFILE:-}$kind in ?*x86_64-*) [ -z "${PROFILE:-}" ] || flags="$flags -Cllvm-args=-enable-split-machine-functions -Cllvm-args=-mfs-psi-cutoff=0" ;; esac
  RUSTFLAGS=$flags CARGO_TARGET_DIR="$target/$name" cargo zigbuild --release --locked -p jetgate --target "$kind$oldest"
  mkdir -p "$out/programs/$name"
  cp "$target/$name/$kind/release/jetgate" "$out/programs/$name/jetgate"
  echo "$out/programs/$name/jetgate: $(wc -c <"$out/programs/$name/jetgate") bytes"
}

case ${1:-} in
  programs)
    shift
    programs | while read -r name kind oldest; do
      [ $# = 0 ] || case " $* " in *" $name "*) ;; *) continue ;; esac
      build "$name" "$kind" "$oldest"
    done
    ;;
  packages)
    rm -rf "${out:?}/files" && mkdir -p "$out/files"
    export KEY_RPM="${KEYS:+$KEYS/openpgp.key}" KEY_APK="${KEYS:+$KEYS/jetgate.rsa}"
    for kind in x86_64:amd64 aarch64:arm64; do
      cpu=${kind%:*}
      export ARCH="${kind#*:}" VERSION="${VERSION:-$version}" RELEASE="${RELEASE:-1}"
      # Alpine has another C library than the others, so it gets the program that brings its own.
      for one in deb:gnu rpm:gnu archlinux:gnu apk:musl; do
        export PROGRAM="$out/programs/$cpu-${one#*:}/jetgate"
        [ -f "$PROGRAM" ] || { echo "Left out, because $PROGRAM is not there: ${one%:*} for $cpu" >&2; continue; }
        nfpm package --config packaging/nfpm.yaml --packager "${one%:*}" --target "$out/files/"
      done
      for one in gnu:linux musl:linux-static; do
        name="jetgate-$VERSION-${one#*:}-$cpu"
        [ -f "$out/programs/$cpu-${one%:*}/jetgate" ] || continue
        rm -rf "${out:?}/$name" && mkdir "$out/$name"
        cp "$out/programs/$cpu-${one%:*}/jetgate" LICENSE licenses/GPL-3.0.txt README.md CHANGELOG.md packaging/files/jetgate.service "$out/$name/"
        cp crates/firewall/src/injection/LICENSE "$out/$name/LICENSE.libinjection"
        cp crates/firewall/crs/LICENSE "$out/$name/LICENSE.coreruleset"
        cp packaging/files/LICENSE.dependencies "$out/$name/"
        tar -C "$out" --owner=0 --group=0 --sort=name --mtime="@$(git log -1 --format=%ct)" -czf "$out/files/$name.tar.gz" "$name"
        rm -rf "${out:?}/$name"
      done
    done
    ls -l "$out/files"
    ;;
  *) sed -n '2,/^set/p' "$0" | sed 's/^# \{0,1\}//; /^set/d' >&2; exit 2 ;;
esac
