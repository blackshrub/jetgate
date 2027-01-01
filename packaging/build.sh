#!/bin/sh
# Builds what people install: the programs for x86_64 and aarch64, and the packages made of them.
#   packaging/build.sh programs [NAME...]   the programs, all four or the ones that are named
#   packaging/build.sh packages             deb, rpm, apk, pacman and tar.gz of the programs that are there
# Needs cargo-zigbuild with zig, and nfpm. OUT is the folder for the results. KEYS is the folder of packaging/key.sh: with it the packages
# are signed.
# With PROFILE=FILE the compiler uses what a run of the server has taught it: bench/learn.py leaves the file counts.profdata.
# With LEARNED=FOLDER, the folder that bench/learn.py left, the programs are the fastest ones. Those for x86_64 are the very program that
# it built, and those for aarch64 are built from the same counts, with the functions in the same order. Each brings the C library along and
# runs on every Linux, so gnu and musl are the same program. For that bench/learn.py has to run with
# CARGO_BUILD_TARGET=x86_64-unknown-linux-gnu RUSTFLAGS=-Ctarget-feature=+crt-static.
# Then no zig is needed, but python3, the compiler aarch64-linux-gnu-gcc with its C library (on Debian: gcc-aarch64-linux-gnu and
# libc6-dev-arm64-cross), rustup target add aarch64-unknown-linux-gnu and rustup component add llvm-tools.
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
out=${OUT:-$root/target/packages}
target=${CARGO_TARGET_DIR:-$root/target}
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
[ -z "${LEARNED:-}" ] || LEARNED=$(cd "$LEARNED" && pwd)
export RUSTC_WRAPPER="$root/bench/same-names.sh"
stop() { echo "$*" >&2; exit 1; }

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
  keep "$name" "$target/$name/$kind/release/jetgate"
}

# The program NAME, made of what bench/learn.py left.
learned() {
  name=$1
  case $name in
    x86_64-*)
      program=$LEARNED/jetgate
      said=$("$program" --version) || stop "$program does not run here."
      [ "${said##* }" = "$version" ] || stop "$program is \"$said\", and Cargo.toml says $version. Run bench/learn.py again."
      ! readelf -lW "$program" | grep -q INTERP || stop "$program needs the C library of the system. See the top of packaging/build.sh."
      ;;
    aarch64-*)
      kind=aarch64-unknown-linux-gnu
      # gnu and musl may be asked for at the same time. The second one waits, and then finds everything ready.
      mkdir -p "$target/aarch64"
      exec 9>"$target/aarch64/lock" && flock 9
      # Cargo only looks at the names of these files, not at what is in them. So other counts get another folder.
      fitting=$target/aarch64/$(cat "$LEARNED/counts.profdata" "$LEARNED/order.txt" bench/names.py | sha256sum | cut -c 1-12)
      [ -f "$fitting/order.txt" ] || python3 bench/names.py "$LEARNED" "$kind" "$fitting"
      # Only LLD can put functions in an order, and Rust brings it along. constants.ld stays out: it names constants by their place in the
      # files of the build for x86_64, and none of them is there.
      lld=$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/gcc-ld
      # For this processor Rust puts a program with its C library inside always at the same address. An attacker could count on that.
      cat >"$target/aarch64/linker" <<'LINKER'
#!/bin/sh
for one in "$@"; do
  shift
  case $one in -no-pie) continue ;; -static) one=-static-pie ;; esac
  set -- "$@" "$one"
done
exec aarch64-linux-gnu-gcc "$@"
LINKER
      chmod +x "$target/aarch64/linker"
      flags="${RUSTFLAGS:-} -Ctarget-feature=+crt-static -Cprofile-use=$fitting/counts.profdata"
      flags="$flags -Cllvm-args=-use-iterative-bfi-inference=true -Cllvm-args=-pgso=false -Clink-arg=-B$lld -Clink-arg=-fuse-ld=lld"
      flags="$flags -Clink-arg=-Wl,--symbol-ordering-file=$fitting/order.txt -Clink-arg=-Wl,--no-warn-symbol-ordering"
      RUSTFLAGS=$flags CARGO_TARGET_DIR="$target/aarch64" CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$target/aarch64/linker" \
        CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc cargo build --release --locked -p jetgate --target "$kind"
      program=$target/aarch64/$kind/release/jetgate
      readelf -hW "$program" | grep -q 'Type:.*DYN' || stop "$program would always lie at the same address."
      ;;
  esac
  keep "$name" "$program"
}

keep() {
  name=$1
  mkdir -p "$out/programs/$name"
  cp "$2" "$out/programs/$name/jetgate"
  echo "$out/programs/$name/jetgate: $(wc -c <"$out/programs/$name/jetgate") bytes"
}

case ${1:-} in
  programs)
    shift
    for requested do
      while read -r name _; do
        [ "$name" != "$requested" ] || continue 2
      done <<LIST
$(programs)
LIST
      stop "Unknown program '$requested'. For example, run packaging/build.sh programs x86_64-musl."
    done
    programs | while read -r name kind oldest; do
      [ $# = 0 ] || case " $* " in *" $name "*) ;; *) continue ;; esac
      if [ -n "${LEARNED:-}" ]; then learned "$name" </dev/null; else build "$name" "$kind" "$oldest"; fi
    done
    ;;
  packages)
    # source.sh sets every file in the source archive to the commit time.
    if [ -e .git ]; then stamp=$(git log -1 --format=%ct); else stamp=$(stat -c %Y Cargo.toml); fi
    rm -rf "${out:?}/files" && mkdir -p "$out/files"
    # The scripts for the Tab key are the same for every processor. A program for the one of this machine prints them.
    export COMPLETION="$out/completion"
    rm -rf "$COMPLETION" && mkdir -p "$COMPLETION"
    for one in "$out/programs/$(uname -m)"-*/jetgate; do
      [ -f "$one" ] || stop "The packages need a program that runs here: packaging/build.sh programs $(uname -m)-musl"
      for shell in bash zsh fish; do "$one" completion "$shell" >"$COMPLETION/$shell"; done
      break
    done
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
        cp licenses/firewall-model.txt "$out/$name/LICENSE.model"
        cp packaging/files/LICENSE.dependencies "$out/$name/"
        tar -C "$out" --owner=0 --group=0 --sort=name --mtime="@$stamp" -czf "$out/files/$name.tar.gz" "$name"
        rm -rf "${out:?}/$name"
      done
    done
    ls -l "$out/files"
    ;;
  *) sed -n '2,/^set/p' "$0" | sed 's/^# \{0,1\}//; /^set/d' >&2; exit 2 ;;
esac
