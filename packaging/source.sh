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
  # The client that trains the release has its own lockfile.
  cargo vendor --locked --sync bench/compare/Cargo.toml --versioned-dirs vendor >> .cargo/config.toml
  for manifest in Cargo.toml bench/compare/Cargo.toml; do
    CARGO_HOME="$work/check" cargo metadata --frozen --manifest-path "$manifest" --format-version 1 >/dev/null
  done
)
mkdir -p "$out/files"
tar -C "$work" --owner=0 --group=0 --sort=name --mtime="@$(git log -1 --format=%ct)" \
  --zstd -cf "$out/files/$name.tar.zst" "$name"
