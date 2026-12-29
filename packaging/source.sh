#!/bin/sh
# Publish the exact source and the locked dependencies alongside the programs.
set -eu
cd "$(dirname "$0")/.."
out=${OUT:-$PWD/target/packages}
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
name=jetgate-$version-source
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git archive --prefix="$name/" -o "$work/source.tar" HEAD
tar -xf "$work/source.tar" -C "$work"
(
  cd "$work/$name"
  mkdir -p .cargo
  # Keep the build settings from the source tree, including the bundled regular expression library.
  cargo vendor --locked --versioned-dirs vendor >> .cargo/config.toml
  CARGO_HOME="$work/check" cargo metadata --frozen --format-version 1 >/dev/null
)
mkdir -p "$out/files"
tar -C "$work" --owner=0 --group=0 --sort=name --mtime="@$(git log -1 --format=%ct)" \
  --zstd -cf "$out/files/$name.tar.zst" "$name"
