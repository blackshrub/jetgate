#!/bin/sh
# Installs the packages in fresh containers, starts the server, updates it while requests run, and removes it.
#   packaging/try.sh             every distribution of the list
#   packaging/try.sh debian:12   only this one
# OUT is the folder of packaging/build.sh. Needs Docker and curl. The containers are gone at the end.
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
out=${OUT:-$root/target/packages}
case $out in /*) ;; *) out=$root/$out ;; esac
stop() { echo "$*" >&2; exit 1; }
fail() { echo "FAILED on $image: $*" >&2; docker logs "$box" 2>&1 | tail -n 20 >&2; exit 1; }
within() { docker exec "$box" sh -c "$1" >"$work/said" 2>&1 || { cat "$work/said" >&2; fail "$1"; }; }
processes() { docker top "$box" -eo pid,comm | sed -n 's/ *jetgate$//p'; }
status() { curl -s -o "$work/page" -w '%{http_code}' --max-time 5 "http://$address$1" || true; }

has_package() {
  [ "$#" = 1 ] || stop "Several packages match $image. Keep one file matching $pattern in ${1%/*}."
  [ -f "$1" ]
}

try() {
  image=$1 install=$2 remove=$3
  # --init: somebody has to clear away the processes that have ended, as on every real system. OpenRC waits for that.
  box=$(docker run --detach --rm --init --volume "$out/files:/first:ro" --volume "$next/files:/next:ro" "$image" sleep 900)
  address=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$box")
  within "$install /first/$4"
  within 'jetgate check /etc/jetgate'
  within 'getent passwd jetgate'
  case "$image" in
    alpine:*)
      within 'apk add --no-cache openrc && mkdir -p /run/openrc && touch /run/openrc/softlevel'
      within 'rc-update add jetgate default && rc-service --nodeps jetgate start'
      ;;
    *) docker exec --detach "$box" sh -c 'exec jetgate /etc/jetgate >/tmp/log 2>&1' ;;
  esac
  for _ in 1 2 3 4 5 6 7 8 9 10; do [ "$(status /)" = 200 ] && break; sleep 0.5; done
  [ "$(status /)" = 200 ] || { docker exec "$box" sh -c 'cat /tmp/log || cat /var/log/jetgate/messages.log' >&2; fail "no answer"; }
  grep -q '<h1>jetgate is running</h1>' "$work/page" || fail "another page than the first one"
  [ "$(status '/?file=../../etc/passwd')" = 403 ] || fail "the firewall does not work"
  before=$(processes)

  # The update, while somebody asks for a page of their own, one time after the other. Some systems take the files of a package
  # away before they write the new ones, so the first page is not there for a moment.
  within 'mkdir -p /var/www/own && echo own >/var/www/own/index.html && printf ":8080 {\n files /var/www/own\n}\n" >/etc/jetgate/sites/own.conf && jetgate reload /etc/jetgate'
  : >"$work/go"
  ( while [ -f "$work/go" ]; do status ":8080/"; echo; done >"$work/answers" ) &
  asking=$!
  sleep 1
  within "$install /next/$4"
  sleep 1
  rm "$work/go" && wait $asking
  count=$(wc -l <"$work/answers") lost=$(grep -vc '^200$' "$work/answers" || true)
  [ "$lost" = 0 ] || { sort "$work/answers" | uniq -c >&2; fail "$lost of $count requests were lost during the update"; }
  after=$(processes)
  [ "$before" != "$after" ] || fail "the update has not started the new version"
  within 'jetgate status /etc/jetgate'

  within "echo '# mine' >>/etc/jetgate/jetgate.conf"
  case "$image" in
    alpine:*)
      within 'rc-service jetgate status'
      within "$remove"
      if grep -q '^ERROR:' "$work/said"; then cat "$work/said" >&2; fail "the removal script failed"; fi
      within 'test ! -L /etc/runlevels/default/jetgate && grep -q "^# mine" /etc/jetgate/jetgate.conf && test -f /etc/jetgate/sites/own.conf'
      [ "$(status /)" = 000 ] || fail "jetgate still answers after removal"
      ;;
    *) within "jetgate stop /etc/jetgate; $remove" ;;
  esac
  within '! command -v jetgate'
  echo "$image: installed, updated without losing one of $count requests, removed."
  docker rm --force "$box" >/dev/null && box=''
}

# Check every selection before building upgrades or starting any container.
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
trap 'exit 1' INT TERM
cpu=$(uname -m)
[ "$cpu" != arm64 ] || cpu=aarch64
while read -r image pattern install remove; do
  [ $# = 0 ] || case " $* " in *" $image "*) ;; *) continue ;; esac
  # The list names the packages for x86_64. A machine with aarch64 tries its own, and Arch Linux has no container for it.
  if [ "$cpu" = aarch64 ]; then
    if [ "$image" = archlinux:latest ]; then
      [ $# = 0 ] && continue
      stop "Run $image on x86_64. There is no ARM image."
    fi
    pattern=$(echo "$pattern" | sed 's/amd64/arm64/; s/x86_64/aarch64/')
  fi
  # shellcheck disable=SC2086
  if ! has_package "$out/files"/$pattern; then
    [ $# = 0 ] || stop "No package for $image. Put a file matching $pattern in $out/files."
    echo "$image: left out, there is no package" >&2
    continue
  fi
  echo "$image $pattern $install $remove"
done >"$temp/jobs" <<'LIST'
debian:12 *_amd64.deb dpkg+-i dpkg+-r+jetgate
debian:13 *_amd64.deb dpkg+-i dpkg+-P+jetgate
ubuntu:24.04 *_amd64.deb dpkg+-i dpkg+-P+jetgate
ubuntu:26.04 *_amd64.deb dpkg+-i dpkg+-r+jetgate
rockylinux:9 *.x86_64.rpm rpm+-U rpm+-e+jetgate
rockylinux/rockylinux:10 *.x86_64.rpm rpm+-U rpm+-e+jetgate
fedora:44 *.x86_64.rpm rpm+-U rpm+-e+jetgate
opensuse/leap:15.6 *.x86_64.rpm rpm+-U rpm+-e+jetgate
opensuse/leap:16.0 *.x86_64.rpm rpm+-U rpm+-e+jetgate
archlinux:latest *-x86_64.pkg.tar.zst pacman+-U+--noconfirm pacman+-R+--noconfirm+jetgate
alpine:3.22 *_x86_64.apk apk+add+--allow-untrusted apk+del+jetgate
alpine:3.24 *_x86_64.apk apk+add+--allow-untrusted apk+del+jetgate
LIST
for requested do
  while read -r image _; do
    [ "$requested" != "$image" ] || continue 2
  done <"$temp/jobs"
  stop "Unknown image '$requested'. Try packaging/try.sh debian:12."
done
[ -s "$temp/jobs" ] || stop "No packages to test on $cpu. Check $out/files."

# Build fresh upgrades when we have the programs. Other machines can use prebuilt pairs.
next=$out/next
for program in "$out/programs/$cpu"-*/jetgate; do
  [ -f "$program" ] || continue
  next=$temp
  ln -s "$out/programs" "$next/programs"
  RELEASE=2 OUT=$next packaging/build.sh packages >/dev/null
  break
done
while read -r image pattern _; do
  # shellcheck disable=SC2086
  has_package "$next/files"/$pattern || stop "No upgrade for $image. Build a RELEASE=2 package matching $pattern."
done <"$temp/jobs"

# All at the same time, each with a folder and a container of its own.
waiting=''
while read -r image pattern install remove; do
  (
    work=$(mktemp -d) box=''
    trap '[ -z "$box" ] || docker rm --force "$box" >/dev/null 2>&1; rm -rf "$work"' EXIT
    trap 'exit 1' INT TERM
    try "$image" "$(echo "$install" | tr '+' ' ')" "$(echo "$remove" | tr '+' ' ')" "$pattern"
  ) </dev/null &
  waiting="$waiting $!"
done <"$temp/jobs"
failed=0
for one in $waiting; do wait "$one" || failed=1; done
exit $failed
