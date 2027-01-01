#!/bin/sh
# Makes the folder that apt, dnf, zypper, apk and pacman install from, out of the packages that packaging/build.sh has signed.
#   packaging/repository.sh FOLDER
# What is in the folder already stays, so an older version can still be installed. OUT has the packages, KEYS the keys, and Docker makes
# the lists with the tools of each distribution. None of these containers gets a key or the network after its tools are there.
# SHA256SUMS in the folder names every package and is signed. Nothing is signed again unless each older package is still the one that this
# list names, and unless the containers have left all packages as they were.
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
out=${OUT:-$root/target/packages}
keys=${KEYS:?The folder with the keys of packaging/key.sh}
to=${1:?The folder for the packages}
export GNUPGHOME="$keys/openpgp"
sign() { gpg --batch --yes --quiet --digest-algo SHA256 --local-user 'jetgate packages' "$@"; }
stop() { echo "$*" >&2; exit 1; }
# The packages in the folder with their hashes, always in the same order.
packages() {
  (cd "$to" && find . -type f \( -name '*.deb' -o -name '*.rpm' -o -name '*.apk' -o -name '*.pkg.tar.zst' \) -print0 | LC_ALL=C sort -z |
    xargs -0r sha256sum)
}

mkdir -p "$to/apt/pool" "$to/apt/dists/stable/main/binary-amd64" "$to/apt/dists/stable/main/binary-arm64"
to=$(cd "$to" && pwd)
older=$(packages)
if [ -n "$older" ]; then
  [ -f "$to/SHA256SUMS" ] || stop "$to has packages, but no SHA256SUMS. Compare them with the releases on GitHub, then write and sign the list."
  gpg --batch --quiet --verify "$to/SHA256SUMS.asc" "$to/SHA256SUMS" 2>/dev/null || stop "The signature of $to/SHA256SUMS is wrong."
  [ "$older" = "$(cat "$to/SHA256SUMS")" ] || stop "The packages in $to are not the ones that $to/SHA256SUMS names. Find out who changed them."
fi

# Check the whole batch before adding anything. A late conflict must leave the previous list usable.
package() {
  if [ "$pass" = copy ]; then
    cp "$1" "$2"
  elif [ -f "$2" ]; then
    cmp -s "$1" "$2" || stop "This would replace a package that is published: ./${2#"$to"/}. Give the new build a new version."
  fi
}

for pass in check copy; do
  for file in "$out"/files/*.deb; do
    [ -f "$file" ] || stop "No Debian packages in $out/files. Build them with packaging/build.sh first."
    package "$file" "$to/apt/pool/${file##*/}"
  done
  for cpu in x86_64 aarch64; do
    mkdir -p "$to/rpm/$cpu" "$to/apk/$cpu" "$to/pacman/$cpu"
    for file in "$out"/files/*."$cpu".rpm; do
      [ ! -f "$file" ] || package "$file" "$to/rpm/$cpu/${file##*/}"
    done
    for file in "$out"/files/*_"$cpu".apk; do
      # apk looks for a package under the name that its list gives it.
      [ ! -f "$file" ] || package "$file" "$to/apk/$cpu/$(basename "$file" | sed "s/^jetgate_\(.*\)_$cpu\.apk$/jetgate-\1.apk/")"
    done
    for file in "$out"/files/*-"$cpu".pkg.tar.zst; do
      [ -f "$file" ] || continue
      package "$file" "$to/pacman/$cpu/${file##*/}"
      [ "$pass" = check ] || sign --detach-sign --output "$to/pacman/$cpu/$(basename "$file").sig" "$file"
    done
  done
done

all=$(packages)
# A version that is out stays as it is.
echo "$older" | while read -r line; do
  [ -z "$line" ] || echo "$all" | grep -qxF -- "$line" || stop "This would replace a package that is published: ${line#*  }"
done

# The tools, once.
docker build --quiet --tag jetgate-lists:apt - >/dev/null <<'IMAGE'
FROM debian:12
RUN apt-get update -qq && apt-get install -qq -y --no-install-recommends apt-utils >/dev/null
IMAGE
docker build --quiet --tag jetgate-lists:rpm - >/dev/null <<'IMAGE'
FROM rockylinux:9
RUN dnf install -q -y createrepo_c >/dev/null
IMAGE
list() {
  docker run --rm --network none --user "$(id -u):$(id -g)" --volume "$to:/to" --workdir "/to/$2" "$1" sh -ec "$3"
  [ "$(packages)" = "$all" ] || stop "$1 has changed a package while it made the list."
}

# shellcheck disable=SC2016
list jetgate-lists:apt apt '
  for cpu in amd64 arm64; do
    apt-ftparchive --arch "$cpu" packages pool >"dists/stable/main/binary-$cpu/Packages"
    gzip -9nkf "dists/stable/main/binary-$cpu/Packages"
  done
  rm -f dists/stable/InRelease dists/stable/Release.gpg
  apt-ftparchive -o APT::FTPArchive::Release::Origin=jetgate -o APT::FTPArchive::Release::Label=jetgate \
    -o APT::FTPArchive::Release::Suite=stable -o APT::FTPArchive::Release::Codename=stable \
    -o APT::FTPArchive::Release::Architectures="amd64 arm64" -o APT::FTPArchive::Release::Components=main release dists/stable >/tmp/Release
  mv /tmp/Release dists/stable/Release'
sign --clearsign --output "$to/apt/dists/stable/InRelease" "$to/apt/dists/stable/Release"
sign --armor --detach-sign --output "$to/apt/dists/stable/Release.gpg" "$to/apt/dists/stable/Release"

for cpu in x86_64 aarch64; do
  list jetgate-lists:rpm "rpm/$cpu" 'createrepo_c --quiet --update .'
  sign --armor --detach-sign --output "$to/rpm/$cpu/repodata/repomd.xml.asc" "$to/rpm/$cpu/repodata/repomd.xml"

  if ls "$to/apk/$cpu"/*.apk >/dev/null 2>&1; then
    list alpine:3.22 "apk/$cpu" "apk index --quiet --allow-untrusted --rewrite-arch $cpu --output /tmp/index *.apk && cat /tmp/index >APKINDEX.new"
    # The signature is an archive of its own in front of the list, without the zeros that end an archive.
    work=$(mktemp -d)
    openssl dgst -sha1 -sign "$keys/jetgate.rsa" -out "$work/.SIGN.RSA.jetgate.rsa.pub" "$to/apk/$cpu/APKINDEX.new"
    tar -C "$work" --format=ustar --owner=0 --group=0 --mtime=@0 -cf - .SIGN.RSA.jetgate.rsa.pub | head -c 1536 | gzip -9n >"$work/signature"
    cat "$work/signature" "$to/apk/$cpu/APKINDEX.new" >"$to/apk/$cpu/APKINDEX.tar.gz"
    rm -r "$work" "$to/apk/$cpu/APKINDEX.new"
  fi

  if ls "$to/pacman/$cpu"/*.pkg.tar.zst >/dev/null 2>&1; then
    # shellcheck disable=SC2016
    list archlinux:latest "pacman/$cpu" 'repo-add --quiet jetgate.db.tar.gz ./*.pkg.tar.zst >/dev/null && rm -f ./*.old
      for list in db files; do rm -f "jetgate.$list" && cp "jetgate.$list.tar.gz" "jetgate.$list"; done'
    sign --detach-sign --output "$to/pacman/$cpu/jetgate.db.sig" "$to/pacman/$cpu/jetgate.db"
  fi
done

echo "$all" >"$to/SHA256SUMS"
sign --armor --detach-sign --output "$to/SHA256SUMS.asc" "$to/SHA256SUMS"
gpg --batch --yes --armor --output "$to/jetgate.asc" --export 'jetgate packages'
gpg --batch --yes --output "$to/jetgate.gpg" --export 'jetgate packages'
cp "$keys/jetgate.rsa.pub" "$to/jetgate.rsa.pub"
find "$to" -type d -exec chmod 755 {} + -o -type f -exec chmod 644 {} +
du -sh "$to"
