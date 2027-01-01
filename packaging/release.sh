#!/bin/sh
# Makes a release of the commit that you are on: the programs, the packages, the container image and the folder that package managers install
# from.
#   packaging/release.sh            builds everything and tries it, publishes nothing
#   packaging/release.sh publish    then puts it online and tries it again from there
# Needs what packaging/build.sh needs, and Docker, gpg, zstd and trivy. For publishing also gh and rsync.
#   KEYS     the folder of packaging/key.sh
# The programs are the fastest ones: the compiler learns from a run of this version (bench/learn.py), as for the published benchmark.
#   LEARNED  the folder that bench/learn.py left, if it has run already. packaging/build.sh says what that needs.
#   PROGRAMS the folder with the four programs, if packaging/build.sh has made them on another machine from LEARNED
#   PROFILE  only counts.profdata of it, if the programs are to use the C library of the system
#   OUT      the folder for the results
#   WEB      the folder behind https://jetgate.io/packages/. The versions in it stay.
#   READY    for publishing: the program that gets version and commit, and fails if a proof for this release is missing
#   BRANCH   the branch that the release belongs to. Without it, it is main.
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
export OUT="${OUT:-$root/target/packages}" KEYS="${KEYS:?The folder of packaging/key.sh}"
image=ghcr.io/blackshrub/jetgate branch=${BRANCH:-main}
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
stop() { echo "$*" >&2; exit 1; }
say() { echo "==> $*"; }
# Runs several commands at the same time and fails if one of them does. Each command is one argument.
together() {
  waiting=
  for one in "$@"; do sh -c "$one" & waiting="$waiting $!"; done
  failed=0
  for one in $waiting; do wait "$one" || failed=1; done
  return $failed
}

# What takes a second comes first.
notes=$(awk -v version="## $version" '$0 == version { found = 1; next } /^## / { found = 0 } found' CHANGELOG.md)
[ -n "$notes" ] || stop "CHANGELOG.md has no part \"## $version\"."
if [ "${1:-}" = publish ]; then
  [ -z "$(git status --porcelain)" ] || stop "Commit first. A release is made of a commit."
  [ -d "${WEB:?The folder behind https://jetgate.io/packages/}" ] || stop "$WEB is not there."
  # A release without all of its proofs does not start, whoever asks for it.
  "${READY:?The program that checks the proofs of a release}" "$version" "$(git rev-parse HEAD)" || stop "Proofs are missing."
  ! gh release view "v$version" --repo blackshrub/jetgate >/dev/null 2>&1 || stop "The release v$version is there already."
fi
find "$OUT/files" -type f -delete 2>/dev/null || true

if [ -z "${LEARNED:-}${PROFILE:-}${PROGRAMS:-}" ]; then
  say "A run of the server, from which the compiler learns"
  export LEARNED="$root/target/learned"
  CARGO_BUILD_TARGET=x86_64-unknown-linux-gnu RUSTFLAGS=-Ctarget-feature=+crt-static python3 bench/learn.py "$LEARNED"
fi

if [ -n "${PROGRAMS:-}" ]; then
  for one in x86_64-gnu aarch64-gnu x86_64-musl aarch64-musl; do
    [ -x "$PROGRAMS/$one/jetgate" ] || stop "$PROGRAMS/$one/jetgate is not there."
    grep -aqF "$version" "$PROGRAMS/$one/jetgate" || stop "$PROGRAMS/$one/jetgate is not of version $version."
  done
  said=$("$PROGRAMS/x86_64-gnu/jetgate" --version)
  [ "${said##* }" = "$version" ] || stop "$PROGRAMS/x86_64-gnu/jetgate is \"$said\", and Cargo.toml says $version."
  mkdir -p "$OUT/programs"
  [ "$PROGRAMS" -ef "$OUT/programs" ] || cp -a "$PROGRAMS/." "$OUT/programs/"
else
  say "The programs of $version, all four at the same time"
  together "packaging/build.sh programs x86_64-gnu" "packaging/build.sh programs aarch64-gnu" \
    "packaging/build.sh programs x86_64-musl" "packaging/build.sh programs aarch64-musl"
fi

# The program says itself what it is made of. Another commit, or a change that nobody has committed, ends here.
commit=$(git rev-parse HEAD)
for one in x86_64-gnu x86_64-musl; do
  "$OUT/programs/$one/jetgate" -V 2>&1 | grep -qxF "Source: commit $commit" || stop "$OUT/programs/$one/jetgate is not made of commit $commit."
done
for one in aarch64-gnu aarch64-musl; do
  ! grep -aqF "$commit with changes" "$OUT/programs/$one/jetgate" && grep -aqF "$commit" "$OUT/programs/$one/jetgate" ||
    stop "$OUT/programs/$one/jetgate is not made of commit $commit."
done

say "The packages, and what is in them"
packaging/build.sh packages
packaging/source.sh
trivy fs --quiet --format cyclonedx --output "$OUT/files/jetgate-$version-parts.json" Cargo.lock
(cd "$OUT/files" && sha256sum -- * >SHA256SUMS && cat SHA256SUMS)
GNUPGHOME="$KEYS/openpgp" gpg --batch --yes --quiet --digest-algo SHA256 --local-user 'jetgate packages' --armor --detach-sign "$OUT/files/SHA256SUMS"

# The older versions stay in the folder, so the new lists name them too.
folder=$OUT/repository
# Nothing of an earlier try: packaging/repository.sh refuses to replace what is there.
rm -rf "${folder:?}"
mkdir -p "$folder"
[ -z "${WEB:-}" ] || cp -a "$WEB/." "$folder/"
packaging/repository.sh "$folder"
mkdir -p "$folder/source"
cp "$OUT/files/jetgate-$version-source.tar.zst" "$folder/source/"
cp packaging/install.sh "$folder/install.sh"

say "Every distribution, and the image"
together packaging/try.sh "packaging/try-repository.sh '$folder'" packaging/container/try.sh
[ "${1:-}" = publish ] || { say "Everything of $version works. Nothing has been published."; exit 0; }

say "The packages go online, and the lists that name them after them"
rsync -a --exclude '/apt/dists' --exclude 'repodata' --exclude 'APKINDEX*' --exclude 'jetgate.db*' --exclude 'jetgate.files*' --exclude '/SHA256SUMS*' \
  "$folder/" "$WEB/"
rsync -a "$folder/" "$WEB/"

say "The image"
gh auth token | docker login ghcr.io --username blackshrub --password-stdin >/dev/null
packaging/container/build.sh publish
docker logout ghcr.io >/dev/null

say "The commit and the release on GitHub"
git tag -s -m "jetgate $version" "v$version"
git push origin "HEAD:$branch" "v$version"
# On the page of the release, a link has to be whole.
echo "$notes" | sed "s#](docs/#](https://github.com/blackshrub/jetgate/blob/v$version/docs/#g" >"$OUT/notes.md"
gh release create "v$version" "$OUT"/files/* --repo blackshrub/jetgate --verify-tag --title "jetgate $version" --notes-file "$OUT/notes.md"

say "Again, as somebody who has nothing but the instructions"
packaging/try-repository.sh https://jetgate.io/packages
work=$(mktemp -d)
(cd "$work" && for file in SHA256SUMS "jetgate-$version-linux-static-x86_64.tar.gz"; do
  curl -fsSLO "https://github.com/blackshrub/jetgate/releases/latest/download/$file"
done && sha256sum --check --quiet --ignore-missing SHA256SUMS && tar -xzf ./*.tar.gz && "./jetgate-$version-linux-static-x86_64/jetgate" version)
DOCKER_CONFIG=$work docker pull --quiet "$image:$version" ||
  stop "Strangers cannot fetch the image. Make the package public: https://github.com/users/blackshrub/packages/container/jetgate/settings"
say "jetgate $version is out."
