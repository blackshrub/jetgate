#!/bin/sh
# Builds the container image from the static programs that packaging/build.sh has left in OUT. Needs Docker with buildx.
#   packaging/container/build.sh            the image as a file in OUT, for amd64 and arm64, or for the one whose program is there
#   packaging/container/build.sh load NAME  the image for this machine, which Docker then has under this name
#   packaging/container/build.sh publish    the image for both, sent to ghcr.io. For a release only, after docker login ghcr.io
set -eu
cd "$(dirname "$0")/../.."
out=${OUT:-$(pwd)/target/packages}
image=ghcr.io/blackshrub/jetgate
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
license=$(sed -n 's/^license: //p' packaging/nfpm.yaml)
[ -n "$license" ] || { echo "Set the package license in packaging/nfpm.yaml before building the image." >&2; exit 1; }

# Docker has names of its own for the processors.
platforms=
for one in amd64:x86_64 arm64:aarch64; do
  [ ! -f "$out/programs/${one#*:}-musl/jetgate" ] || platforms=${platforms:+$platforms,}linux/${one%:*}
done

build() {
  # Registries would show a statement about the build as an image for an unknown processor.
  docker buildx build --quiet --provenance=false --file packaging/container/Dockerfile --build-context "programs=$out/programs" \
    --build-arg "VERSION=$version" --build-arg "LICENSE=$license" "$@" .
}

# 1.4.2 is also 1.4, 1 and latest.
release() {
  build --platform "$platforms" --tag "$image:$version" --tag "$image:${version%.*}" --tag "$image:${version%%.*}" --tag "$image:latest" "$@"
}

case ${1:-save} in
  save)
    [ -n "$platforms" ] || { echo "Build the programs first: packaging/build.sh programs x86_64-musl aarch64-musl" >&2; exit 1; }
    file=$out/jetgate-$version-image.tar
    release --output "type=oci,dest=$file"
    echo "$file: $platforms, $(wc -c <"$file") bytes"
    ;;
  load) build --load --tag "${2:?The name for the image is missing}" ;;
  publish)
    [ "$platforms" = linux/amd64,linux/arm64 ] || { echo "Only an image for both processors is published." >&2; exit 1; }
    release --push
    ;;
  *) sed -n '2,/^set/p' "$0" | sed 's/^# \{0,1\}//; /^set/d' >&2; exit 2 ;;
esac
