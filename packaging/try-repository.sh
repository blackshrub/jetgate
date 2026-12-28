#!/bin/sh
# Installs jetgate with packaging/install.sh from a folder of packaging/repository.sh, in a fresh container of each distribution.
#   packaging/try-repository.sh FOLDER [IMAGE...]
# Needs Docker. The folder is served by the program that is in it. The containers and their network are gone at the end.
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
folder=$(cd "$1" && pwd)
shift
net="jetgate-try-$$"
work=$(mktemp -d)
chmod 755 "$work"
trap 'docker rm --force "$net" >/dev/null 2>&1; docker network rm "$net" >/dev/null 2>&1; rm -rf "$work"' EXIT
trap 'exit 1' INT TERM
dpkg-deb --fsys-tarfile "$(find "$folder/apt/pool" -name '*_amd64.deb' | sort -V | tail -n 1)" | tar -xO ./usr/bin/jetgate >"$work/jetgate"
chmod 755 "$work/jetgate"
# The OWASP rules refuse files that end with .db, and the list of pacman does.
printf ':80 {\n  files /packages\n  rules off\n}\n' >"$work/jetgate.conf"
docker network create "$net" >/dev/null
docker run --detach --rm --name "$net" --network "$net" --volume "$folder:/packages:ro" --volume "$work:/own:ro" debian:12 /own/jetgate /own/jetgate.conf >/dev/null
until docker exec "$net" /own/jetgate status /own/jetgate.conf >/dev/null 2>&1; do sleep 0.2; done

try() {
  image=$1 before=$2
  # shellcheck disable=SC2016
  if docker run --rm --network "$net" --volume "$root/packaging/install.sh:/install.sh:ro" --env JETGATE_PACKAGES="http://$net" "$image" sh -ec "
    $before
    sh /install.sh
    sh /install.sh >/dev/null
    jetgate check /etc/jetgate
    jetgate /etc/jetgate &
    for turn in 1 2 3 4 5 6 7 8 9 10; do jetgate status /etc/jetgate >/dev/null 2>&1 && break; sleep 1; done
    jetgate status /etc/jetgate" >"$work/said" 2>&1; then
    echo "$image: installed from the repository, twice, and running."
  else
    echo "FAILED on $image" >&2
    tail -n 40 "$work/said" >&2
    return 1
  fi
}

failed=0
while read -r image before; do
  [ $# = 0 ] || case " $* " in *" $image "*) ;; *) continue ;; esac
  try "$image" "$before" </dev/null || failed=1
done <<'LIST'
debian:12 apt-get update -qq && apt-get install -qq -y curl ca-certificates
ubuntu:24.04 apt-get update -qq && apt-get install -qq -y curl ca-certificates
rockylinux:9 true
opensuse/leap:15.6 true
archlinux:latest true
alpine:3.22 true
LIST
exit $failed
