#!/bin/sh
# Tries the container image on this machine: the start page, the requests in docker logs, jetgate in front of two applications, the users of
# its threads, a reload, the state after the container is replaced, and the time that docker stop takes. Needs Docker with compose, and the
# programs in OUT as for build.sh. Every name begins with jetgate-try, and all of it is gone at the end, also after a mistake.
#   packaging/container/try.sh
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
server=jetgate-try-jetgate-1

compose() { docker compose --progress quiet --project-name jetgate-try --file "$work/compose.yaml" "$@"; }

clean() {
  [ $? = 0 ] || { compose logs --tail 20 || true; echo "FAILED: ${failure:-see above}"; } >&2
  compose down --volumes --timeout 1 || true
  docker image rm jetgate-try >/dev/null || true
  rm -rf "$work"
}
trap clean EXIT
trap 'exit 1' HUP INT TERM

fail() { failure=$*; exit 1; }

# Docker chooses the port, and another one after the container is replaced.
ask() { curl --silent --show-error --fail --max-time 5 "http://$(compose port jetgate 80)$1"; }

soon() {
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    "$@" && return
    sleep 0.5
  done
  return 1
}

# With $1 as one more line for the site.
configure() {
  cat >"$work/jetgate/jetgate.conf" <<END
log /dev/stdout

group shop {
  one:80
  two:80
  sticky visitor 1h
}

:80 {
  app shop
  ${1:-}
}
END
}

mkdir "$work/jetgate"
configure
cat >"$work/compose.yaml" <<'END'
services:
  # The applications are the image as it is, with its start page.
  one: &start
    image: jetgate-try
    pull_policy: never
    restart: "no"
    tmpfs: /var/lib/jetgate
  two: *start
  jetgate:
    image: jetgate-try
    pull_policy: never
    restart: "no"
    depends_on: [one, two]
    ports: ["127.0.0.1:28600-28699:80"]
    volumes: ["./jetgate:/etc/jetgate:ro", "state:/var/lib/jetgate"]
volumes:
  state:
END

./build.sh load jetgate-try >/dev/null
# This waits for the health check of all three.
compose up --detach --wait

ask / | cmp - ../welcome/index.html || fail "the start page did not come through"
logged() { compose logs --no-log-prefix "$@" | grep -q '"GET / HTTP/'; }
soon logged one two || fail "docker logs does not show the request with the configuration of the image"

docker top "$server" -eLo pid,uid,comm >"$work/threads"
awk '$3 == "worker" { n++; if ($2 != 10001) wrong = 1 } END { exit (!n || wrong) }' "$work/threads" ||
  fail "the workers do not all belong to jetgate (10001): $(sort "$work/threads" | uniq -c)"

configure '/new respond 200 "The change is here"'
compose exec -T jetgate jetgate reload
[ "$(ask /new)" = "The change is here" ] || fail "the reload did not take over the changed configuration"

docker cp --quiet "$server:/var/lib/jetgate/sticky.key" "$work/key"
compose up --detach --wait --force-recreate --no-deps jetgate
ask / >/dev/null
docker cp --quiet "$server:/var/lib/jetgate/sticky.key" "$work/key-after"
cmp "$work/key" "$work/key-after" || fail "the new container does not have the state of the old one"

begin=$(date +%s%3N)
docker stop "$server" >/dev/null
took=$(($(date +%s%3N) - begin))
code=$(docker inspect --format '{{.State.ExitCode}}' "$server")
[ "$took" -lt 5000 ] && [ "$code" = 0 ] || fail "docker stop took $took ms, and jetgate ended with $code"

echo "The image works, and docker stop took $took ms."
