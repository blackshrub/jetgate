#!/bin/sh
# Installs jetgate with packaging/install.sh in a fresh container of each distribution.
#   packaging/try-repository.sh FOLDER [IMAGE...]            from a folder of packaging/repository.sh, which a jetgate out of it serves
#   packaging/try-repository.sh https://ADDRESS [IMAGE...]   from what is online
# Needs Docker. The containers and their network are gone at the end.
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
[ -n "${1:-}" ] || { echo "Give the folder or URL of the package repository." >&2; exit 2; }
from=$1
shift
images='debian:12 apt-get update -qq && apt-get install -qq -y curl ca-certificates
debian:13 apt-get update -qq && apt-get install -qq -y curl ca-certificates
ubuntu:24.04 apt-get update -qq && apt-get install -qq -y curl ca-certificates
ubuntu:26.04 apt-get update -qq && apt-get install -qq -y curl ca-certificates
rockylinux:9 true
rockylinux/rockylinux:10 true
fedora:44 true
opensuse/leap:15.6 true
opensuse/leap:16.0 true
archlinux:latest true
alpine:3.22 true
alpine:3.24 true'
for requested do
  while read -r image _; do
    [ "$requested" != "$image" ] || continue 2
  done <<LIST
$images
LIST
  echo "Unknown image '$requested'. Choose an image from packaging/try-repository.sh, for example debian:12." >&2
  exit 1
done
net="jetgate-try-$$"
work=$(mktemp -d)
chmod 755 "$work"
trap 'docker rm --force "$net" >/dev/null 2>&1; docker network rm "$net" >/dev/null 2>&1; rm -rf "$work"' EXIT
trap 'exit 1' INT TERM
docker network create "$net" >/dev/null
case $from in
  http*) ;;
  *)
    folder=$(cd "$from" && pwd) from="http://$net"
    dpkg-deb --fsys-tarfile "$(find "$folder/apt/pool" -name '*_amd64.deb' | sort -V | tail -n 1)" | tar -xO ./usr/bin/jetgate >"$work/jetgate"
    chmod 755 "$work/jetgate"
    # The OWASP rules refuse files that end with .db, and the list of pacman does.
    printf ':80 {\n  files /packages\n  rules off\n}\n' >"$work/jetgate.conf"
    docker run --detach --rm --name "$net" --network "$net" --volume "$folder:/packages:ro" --volume "$work:/own:ro" debian:12 \
      /own/jetgate /own/jetgate.conf >/dev/null
    until docker exec "$net" /own/jetgate status /own/jetgate.conf >/dev/null 2>&1; do sleep 0.2; done
    ;;
esac

try() {
  image=$1 before=$2 number=$3
  # shellcheck disable=SC2016
  if docker run --rm --network "$net" --volume "$root/packaging/install.sh:/install.sh:ro" --env JETGATE_PACKAGES="$from" "$image" sh -ec "
    $before
    sh /install.sh
    sh /install.sh >/dev/null
    jetgate check /etc/jetgate
    jetgate /etc/jetgate &
    for turn in 1 2 3 4 5 6 7 8 9 10; do jetgate status /etc/jetgate >/dev/null 2>&1 && break; sleep 1; done
    jetgate status /etc/jetgate" >"$work/said-$number" 2>&1; then
    echo "$image: installed from the repository, twice, and running."
  else
    echo "FAILED on $image" >&2
    tail -n 40 "$work/said-$number" >&2
    return 1
  fi
}

# All at the same time.
waiting='' number=0
while read -r image before; do
  [ $# = 0 ] || case " $* " in *" $image "*) ;; *) continue ;; esac
  number=$((number + 1))
  try "$image" "$before" "$number" </dev/null &
  waiting="$waiting $!"
done <<LIST
$images
LIST
failed=0
for one in $waiting; do wait "$one" || failed=1; done
exit $failed
