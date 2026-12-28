#!/bin/sh
# Runs the scripts of the packages in fresh containers, with stand-ins for jetgate: whether an update reaches every server that runs, and
# whether Debian starts the service when it should. Needs Docker, but no package. The containers are gone at the end.
#   packaging/try-update.sh             every system of the list
#   packaging/try-update.sh debian:12   only this one
set -eu
if [ "${1:-}" != within ]; then
  cd "$(dirname "$0")"
  [ $# -gt 0 ] || set -- debian:12 rockylinux:9 alpine:3.22
  for image in "$@"; do
    # It may make namespaces. As in most containers, root cannot look into the processes of other users.
    docker run --rm --network none --cap-add SYS_ADMIN --volume "$PWD:/packaging:ro" "$image" \
      sh -c 'exec "$(command -v bash || echo /bin/sh)" /packaging/try-update.sh within' || { echo "FAILED on $image" >&2; exit 1; }
    echo "$image: an update reaches every server that it should, and no other process."
  done
  exit 0
fi

fail() { echo "$*" >&2; cat /tmp/said >&2; exit 1; }
scripts=/packaging/scripts shell=$(command -v bash || echo /bin/sh)
run="sh $scripts/take-over.sh"
! command -v rpm >/dev/null || run="sh $scripts/rpm-installed.sh 2"
! command -v dpkg >/dev/null || run="sh $scripts/deb-installed.sh configure 1.0.0"
mkdir -p /tmp/servers /etc/jetgate /etc/nginx /usr/share/jetgate /usr/local/bin
cp $scripts/take-over.sh /usr/share/jetgate/
for file in /etc/jetgate/jetgate.conf /etc/nginx/nginx.conf; do echo 'while :; do sleep 600; done' >$file; done

# The version before is a shell with the name jetgate, and a configuration is a script for it. The version after knows from /tmp/servers
# which processes are servers, and what each of them does when it is asked.
before() { rm -f "$1" && cp "$(readlink -f /bin/sh)" "$1"; }
cat >/tmp/after <<'AFTER'
#!/bin/sh
[ -f "/tmp/servers/$2" ] || exit 1
its=$(readlink "/proc/$2/ns/net") && [ "$its" != "$(readlink /proc/self/ns/net)" ] && exit 1
[ "$1" = status ] || echo "$2" >>/tmp/asked
. "/tmp/servers/$2"
AFTER
chmod 755 /tmp/after

# start CONFIGURATION ANSWER [COMMAND]: a server, started by this command if there is one. Its process is in $number then.
start() {
  line="exec -a sh ${program:-/usr/bin/jetgate} $1" answer=$2
  shift 2
  if [ -n "${user:-}" ]; then su -s "$shell" -c "$line" "$user" & else "$@" "$shell" -c "$line" & fi
  sleep 1
  number=$(grep -lx jetgate /proc/[0-9]*/comm 2>/dev/null | tr -cd '0-9\n' | sort -n | tail -n 1)
  [ -z "$answer" ] || echo "$answer" >"/tmp/servers/$number"
}
# update [PROCESS...]: puts the version after in its place, and these have to be restarted, each of them once.
update() {
  cp /tmp/after /usr/bin/jetgate.new && mv /usr/bin/jetgate.new /usr/bin/jetgate
  : >/tmp/asked
  $run >/tmp/said 2>&1 || fail "the update has failed"
  asked=$(sort -n /tmp/asked | tr '\n' ' ') wanted=$(for one in "$@"; do echo "$one"; done | sort -n | tr '\n' ' ')
  [ "$asked" = "$wanted" ] || fail "$what: restarted were \"$asked\" instead of \"$wanted\""
  before /usr/bin/jetgate
}
quiet() { [ ! -s /tmp/said ] || fail "$what: something is said"; }
named() { grep -q "run: jetgate restart $number\$" /tmp/said || fail "$what: it is not named"; }

before /usr/bin/jetgate
what="no server"; update; quiet
what="its own configuration"; start /etc/jetgate/jetgate.conf true; all=$number; update $all; quiet
what="the file of nginx, and two servers"; start /etc/nginx/nginx.conf true; all="$all $number"; update $all; quiet
what="a server whose program cannot be seen"; user=nobody; start /etc/nginx/nginx.conf true; user=''
! readlink "/proc/$number/exe" >/dev/null || fail "$what: it can be seen"
all="$all $number"; update $all; quiet
what="a process that is no server"; start /etc/nginx/nginx.conf ''; update $all; quiet
what="a program in another place"; before /usr/local/bin/jetgate
program=/usr/local/bin/jetgate; start /etc/jetgate/jetgate.conf true; program=''; update $all; quiet
what="a container"; start /etc/jetgate/jetgate.conf true unshare --pid --fork; update $all; quiet
what="a network of its own"; start /etc/nginx/nginx.conf true unshare --net; all="$all $number"; update $all; quiet
what="one that refuses"; start /etc/nginx/nginx.conf '[ "$1" = status ]'; all="$all $number"; update $all; named
what="one that hangs"; start /etc/nginx/nginx.conf 'sleep 60'; update $all; named
command -v dpkg-deb >/dev/null || exit 0

# Debian: the same scripts in a package, so that dpkg itself calls them.
rm /tmp/servers/*
mkdir -p /run/systemd/system /tmp/deb/DEBIAN /tmp/deb/usr/bin /tmp/deb/usr/share/jetgate
for name in systemctl deb-systemd-invoke deb-systemd-helper; do
  printf '#!/bin/sh\necho "%s $*" >>/tmp/orders\n' $name >/usr/local/sbin/$name && chmod 755 /usr/local/sbin/$name
done
cp /tmp/after /tmp/deb/usr/bin/jetgate && cp $scripts/take-over.sh /tmp/deb/usr/share/jetgate/
for pair in preinst:user postinst:deb-installed prerm:deb-before-removal postrm:deb-removed; do
  cp "$scripts/${pair#*:}.sh" "/tmp/deb/DEBIAN/${pair%:*}" && chmod 755 "/tmp/deb/DEBIAN/${pair%:*}"
done
for version in 1 2; do
  printf 'Package: jetgate\nVersion: %s\nArchitecture: all\nMaintainer: nobody\nDescription: a stand-in\n' $version >/tmp/deb/DEBIAN/control
  dpkg-deb --build /tmp/deb /tmp/$version.deb >/dev/null
done
starts() { : >/tmp/orders; dpkg --install "/tmp/$1.deb" >/tmp/said 2>&1 || fail "dpkg has failed"; grep -q 'invoke start' /tmp/orders; }
is_member() { id -nG jetgate | grep -qw www-data; }
starts 1 || fail "the first installation does not start the service"
is_member || fail "the user is not in the group www-data"
gpasswd --delete jetgate www-data >/dev/null
! starts 2 || fail "an update starts a service that was stopped"
dpkg --remove jetgate >/dev/null 2>&1
starts 2 || fail "after a removal, the installation does not start the service"
! starts 1 || fail "the next update starts a service that was stopped"
! is_member || fail "the user is in the group www-data again"
dpkg --purge jetgate >/dev/null 2>&1
starts 1 || fail "after a purge, the installation does not start the service"
