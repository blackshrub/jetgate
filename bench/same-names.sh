#!/bin/sh
# Stands in front of the compiler (RUSTC_WRAPPER), so that a function has the same name in every build.
# The name of a function holds a number for its crate. Cargo makes this number, and takes another one for each kind of system. What a run
# has taught about a function would then never reach the packages: no name fits, and nobody says so. Here the number depends only on
# the crate, its version and its features.
compiler=$1
shift
same="${CARGO_CRATE_NAME:-} ${CARGO_PKG_NAME:-} ${CARGO_PKG_VERSION:-}"
for one in "$@"; do
  case $one in feature=*) same="$same $one" ;; esac
done
for one in "$@"; do
  shift
  case $one in metadata=*) one="metadata=$same" ;; esac
  set -- "$@" "$one"
done
exec "$compiler" "$@"
