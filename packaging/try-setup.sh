#!/bin/sh
# Tries "jetgate setup" the way people use it, in containers with systemd, nginx, Apache, PHP and a firewall.
#   packaging/try-setup.sh PROGRAM           every case, side by side
#   packaging/try-setup.sh PROGRAM nginx     only this one
# Needs Docker. The containers are gone at the end. They get no rights over this machine: only a part of the control groups of their own.
set -eu
cd "$(dirname "$0")/.."
program=$(realpath "$1")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

docker build --quiet --tag jetgate-try-setup - >/dev/null <<'BOX'
FROM debian:13
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      systemd systemd-sysv nginx apache2 php-fpm ufw iptables curl python3 procps >/dev/null \
  && systemctl disable nginx apache2 && rm -f /etc/nginx/sites-enabled/default && mkdir -p /etc/jetgate/sites /usr/share/jetgate/welcome \
  && systemctl mask systemd-udevd systemd-resolved systemd-networkd systemd-timesyncd getty.target console-getty
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
BOX

cat >"$work/common" <<'COMMON'
set -eu
fail() { echo "FAILED: $*"; journalctl -u jetgate -n 15 --no-pager; exit 1; }
# has FILE TEXT...: the file has each of these texts.
has() { file=$1; shift; for text in "$@"; do grep -qF -- "$text" "$file" || { cat "$file"; fail "\"$text\" is not in $file"; }; done; }
page() { curl -s --max-time 5 -H "Host: $1" "http://127.0.0.1${2:-/}"; }
is() { [ "$1" = "$2" ] || fail "\"$1\" instead of \"$2\""; }
ask() { python3 /terminal.py "$@"; }
untouched() { is "$(ls -A /etc/jetgate/sites)" ""; cmp /first.conf /etc/jetgate/jetgate.conf; }
# Its own first page has gone to make room for the sites.
untouched_but_start_page() { is "$(ls -A /etc/jetgate/sites)" ""; }
wait_for() { n=0; until [ "$(page "$1")" = "$2" ]; do n=$((n + 1)); [ $n -lt 50 ] || fail "$1 does not answer $2"; sleep 0.1; done; }
app() { mkdir -p /opt/app && echo app >/opt/app/index.html && systemd-run -q python3 -m http.server "$1" --directory /opt/app; until curl -s "http://127.0.0.1:$1" >/dev/null; do sleep 0.1; done; }
nginx_site() {
  printf 'server { listen 80; server_name one.example.com; location / { return 200 one; } }\n' >/etc/nginx/conf.d/sites.conf
  systemctl enable -q --now nginx
}
COMMON

cat >"$work/ask" <<'CASE'
app 3000
ask 'domain=>https://Shop.example.com/\r' 'show?=>\r' 'ahead=>\r' -- jetgate setup >/said
has /said 'Port 3000' 'app 127.0.0.1:3000' 'add an A record' 'https://shop.example.com is ready as soon as'
is "$(page shop.example.com)" app
is "$(systemctl is-active jetgate) $(systemctl is-enabled jetgate)" 'active enabled'
ask 'domain=>shop\r' 'is no domain=>blog.example.com\r' 'show?=>\x1b[B\r' 'files=>\r' 'ahead=>\r' -- jetgate setup >/said
has /var/www/blog.example.com/index.html '<h1>blog.example.com</h1>'
page blog.example.com | grep -q '<h1>blog.example.com</h1>' || fail 'no first page'
is "$(page shop.example.com)" app
CASE

cat >"$work/address" <<'CASE'
app 3000
systemctl start jetgate
page localhost | grep -q 'jetgate is running' || fail 'no start page'
ask 'domain=>\r' 'show?=>\r' 'ahead=>\r' -- jetgate setup >/said
has /said 'http://'
is "$(page anything)" app
is "$(curl -s -o /dev/null -w '%{http_code}' 'http://127.0.0.1/?file=../../etc/passwd')" 403
CASE

cat >"$work/leave" <<'CASE'
code=0; ask 'domain=>shop.example.com\r' 'show?=>\x03' -- jetgate setup >/said || code=$?
is $code 130
has /said 'Nothing was changed'
code=0; ask 'domain=>shop.example.com\r' 'show?=>\r' 'files=>\r' 'ahead=>\x1b[B\r' -- jetgate setup >/said || code=$?
is $code 1
has /said 'Nothing was changed.'
untouched
[ ! -e /var/www/shop.example.com ] || fail 'the folder is there'
is "$(systemctl is-active jetgate)" inactive
CASE

cat >"$work/line" <<'CASE'
refuses() { want=$1; shift; ! "$@" >/said 2>&1 </dev/null || fail "$* was done"; has /said "$want"; }
refuses 'jetgate setup shop.example.com 3000' jetgate setup
refuses 'is no port, address or folder' jetgate setup shop.example.com nonsense
refuses 'Everybody could read /etc' jetgate setup shop.example.com /etc
refuses 'is no domain' jetgate setup shop 3000
refuses 'sudo jetgate setup' setpriv --reuid 65534 jetgate setup shop.example.com 3000
untouched
jetgate setup shop.example.com 3000 </dev/null >/said
has /said 'Nothing answers at 127.0.0.1:3000 yet'
app 3000
is "$(page shop.example.com)" app
refuses 'This site is there already' jetgate setup shop.example.com 4000
has /etc/jetgate/sites/shop.example.com.conf 3000
# A mistake in another file: the running server and the folder stay as they are.
echo nonsense >/etc/jetgate/sites/other.conf
refuses nonsense jetgate setup new.example.com /var/www/new
is "$(ls /etc/jetgate/sites | tr '\n' ' ')" 'other.conf shop.example.com.conf '
[ ! -e /var/www/new ] || fail 'the folder is there'
is "$(page shop.example.com)" app
CASE

cat >"$work/php" <<'CASE'
mkdir -p /var/www/shop/public && echo '<?php echo 6 * 7;' >/var/www/shop/public/index.php
fpm=$(systemctl list-unit-files 'php*-fpm.service' --no-legend | cut -d' ' -f1)
systemctl stop "$fpm"
! jetgate setup shop.example.com /var/www/shop </dev/null >/said 2>&1 || fail 'it would have shown the source'
has /said 'PHP-FPM does not run'
untouched
systemctl start "$fpm"
# Without the group that the package gives to the user, setup says what is missing.
jetgate setup shop.example.com /var/www/shop </dev/null >/said 2>&1
has /said 'usermod --append --groups www-data jetgate'
rm /etc/jetgate/sites/* && usermod --append --groups www-data jetgate && systemctl restart jetgate
jetgate setup shop.example.com /var/www/shop </dev/null >/said 2>&1
! grep -q usermod /said || fail 'it asks for a group that the user has'
is "$(page shop.example.com)" 42
is "$(page shop.example.com /some/page)" 42
CASE

cat >"$work/nginx" <<'CASE'
nginx_site
! jetgate setup shop.example.com 3000 </dev/null >/said 2>&1 || fail 'two servers on one port'
has /said 'nginx answers on port 80' 'jetgate switch'
! jetgate switch </dev/null >/said 2>&1 || fail 'nobody has chosen'
has /said 'one.example.com' '--all --yes'
! jetgate switch --all </dev/null >/said 2>&1 || fail 'nobody has agreed'
has /said '--yes'
untouched
ask 'happen?=>\r' 'take over?=>\r' 'ahead?=>\r' -- jetgate setup >/said
is "$(page one.example.com)" one
is "$(systemctl is-active nginx jetgate | tr '\n' ' ')" 'inactive active '
is "$(systemctl is-enabled nginx jetgate | tr '\n' ' ')" 'disabled enabled '
systemctl restart jetgate
is "$(page one.example.com)" one
ask 'back?=>\r' -- jetgate switch back >/said
is "$(page one.example.com)" one
is "$(systemctl is-active nginx jetgate | tr '\n' ' ')" 'active inactive '
untouched_but_start_page
CASE

cat >"$work/return" <<'CASE'
nginx_site
mkdir -p /etc/systemd/system/jetgate.service.d
printf '[Service]\nExecStart=\nExecStart=/bin/sh -c "echo a reason; exit 1"\nRestart=no\n' >/etc/systemd/system/jetgate.service.d/broken.conf
systemctl daemon-reload
! jetgate switch --all --yes </dev/null >/said 2>&1 || fail 'it says that all is well'
has /said 'a reason' 'nginx answers again'
is "$(page one.example.com)" one
is "$(systemctl is-active nginx) $(systemctl is-enabled nginx) $(systemctl is-enabled jetgate || true)" 'active enabled disabled'
untouched
# A site with a line that jetgate does not know stays, and the others can move.
rm /etc/systemd/system/jetgate.service.d/broken.conf && systemctl daemon-reload
echo 'server { listen 80; server_name two.example.com; no_such_line on; }' >/etc/nginx/conf.d/two.conf
! jetgate switch </dev/null >/said 2>&1 || fail 'nobody has chosen'
has /said 'two.example.com' 'cannot move' 'no_such_line' 'two.conf:1'
CASE

# Whoever stops a move, or loses the terminal in it, still has a web server.
cat >"$work/stopped" <<'CASE'
nginx_site
mkdir -p /etc/systemd/system/jetgate.service.d
printf '[Service]\nExecStartPre=/bin/sleep 3\n' >/etc/systemd/system/jetgate.service.d/slow.conf
systemctl daemon-reload
begins() { until [ "$(systemctl is-active jetgate)" = activating ]; do sleep 0.1; done; }
ends() { while pgrep -f '^jetgate switch' >/dev/null; do sleep 0.1; done; }
taken_back() {
  has /said 'The move is taken back' 'nginx answers again'
  is "$(page one.example.com)" one
  is "$(systemctl is-active nginx jetgate | tr '\n' ' ')$(systemctl is-enabled nginx jetgate | tr '\n' ' ')" 'active inactive enabled disabled '
  untouched_but_start_page
  [ ! -e /var/lib/jetgate-switch ] || fail 'the list of a move that was taken back is there'
}
moved() {
  is "$(page one.example.com)" one
  is "$(systemctl is-active nginx jetgate | tr '\n' ' ')$(systemctl is-enabled nginx jetgate | tr '\n' ' ')" 'inactive active disabled enabled '
  is "$(stat -c '%U %a' /var/lib/jetgate-switch)" 'root 700'
}
code=0; ask 'take over?=>\r' 'ahead?=>\r' 'Written=>\x03' 'taken back=>\x03' -- jetgate switch >/said || code=$?
is $code 1
taken_back
jetgate switch --all --yes </dev/null >/said 2>&1 & begins; pkill -TERM -f '^jetgate switch'; ends
taken_back
# The window is closed, or the connection is lost.
ask 'take over?=>\r' 'ahead?=>\r' 'never=>' -- jetgate switch >/dev/null & begins; pkill -KILL -f '^python3 /terminal'; ends
moved
# nginx takes its time to come back.
mkdir -p /etc/systemd/system/nginx.service.d
printf '[Service]\nExecStartPre=/bin/sleep 3\n' >/etc/systemd/system/nginx.service.d/slow.conf
systemctl daemon-reload
ask 'back?=>\r' 'again? no=>' -- jetgate switch back >/dev/null & until [ "$(systemctl is-active nginx)" = activating ]; do sleep 0.1; done
pkill -TERM -f '^jetgate switch'; sleep 0.3; pkill -HUP -f '^jetgate switch'; ends
is "$(page one.example.com)" one
is "$(systemctl is-active nginx jetgate | tr '\n' ' ')$(systemctl is-enabled nginx jetgate | tr '\n' ' ')" 'active inactive enabled disabled '
untouched_but_start_page
[ ! -e /var/lib/jetgate-switch/moved ] || fail 'the list is still there'
CASE

cat >"$work/apache" <<'CASE'
echo '<h1>of apache</h1>' >/var/www/html/index.html
systemctl enable -q --now apache2
jetgate setup /etc/apache2/apache2.conf --yes </dev/null >/said 2>&1 || { cat /said; fail 'not moved'; }
is "$(page localhost)" '<h1>of apache</h1>'
is "$(systemctl is-active apache2) $(systemctl is-enabled apache2)" 'inactive disabled'
jetgate switch back --yes </dev/null >/said 2>&1
is "$(systemctl is-active apache2) $(systemctl is-enabled apache2)" 'active enabled'
CASE

# Some sites move, the others stay with nginx, which has other ports from then on.
cat >"$work/some" <<'CASE'
nginx_site
printf 'server { listen 80; server_name two.example.com; return 200 "two $remote_addr $server_port"; }\n' >/etc/nginx/conf.d/two.conf
systemctl reload nginx
sum=$(cat /etc/nginx/nginx.conf /etc/nginx/conf.d/* | sha256sum)
jetgate switch one.example.com --yes </dev/null >/said 2>&1 || { cat /said; fail 'not moved'; }
is "$(cat /etc/nginx/nginx.conf /etc/nginx/conf.d/* | sha256sum)" "$sum"
is "$(systemctl is-active nginx jetgate | tr '\n' ' ')" 'active active '
is "$(page one.example.com)" one
is "$(page two.example.com)" 'two 127.0.0.1 80'
# A new site in the files of nginx is there by itself. A mistake changes nothing.
echo 'server { listen 80; server_name new.example.com; location / { return 200 new; } }' >/etc/nginx/conf.d/new.conf
wait_for new.example.com new
echo 'nonsense' >/etc/nginx/conf.d/wrong.conf; sleep 1
is "$(page new.example.com)" new
rm /etc/nginx/conf.d/wrong.conf
jetgate switch --all --yes </dev/null >/said 2>&1 || { cat /said; fail 'the rest has not moved'; }
is "$(systemctl is-active nginx jetgate | tr '\n' ' ')" 'inactive active '
is "$(page one.example.com) $(page two.example.com) $(page new.example.com)" 'one two 127.0.0.1 80 new'
jetgate switch back --yes </dev/null >/said 2>&1
is "$(page one.example.com) $(page two.example.com)" 'one two 127.0.0.1 80'
is "$(systemctl is-active nginx jetgate | tr '\n' ' ')" 'active inactive '
[ ! -e /etc/nginx/nginx.conf.jetgate ] && ! systemctl cat nginx | grep -q jetgate || fail 'something is left behind'
CASE

cat >"$work/firewall" <<'CASE'
ufw --force enable >/dev/null
app 3000
jetgate setup one.example.com 3000 </dev/null >/said
has /said 'ufw lets nobody in' 'ufw allow 80/tcp'
! ufw status | grep -q 443 || fail 'opened without a word'
ask 'domain=>two.example.com\r' 'show?=>\r' 'ahead=>\r' -- jetgate setup >/said
has /said 'Open ports 80 and 443 in ufw'
ufw status >/said
has /said '80/tcp' '443 '
CASE

try() {
  box=$(docker run --detach --rm --cgroupns private --security-opt writable-cgroups=true --cap-add NET_ADMIN --tmpfs /run --tmpfs /run/lock \
    --memory 1g --cpus 4 --volume "$program:/usr/bin/jetgate:ro" --volume "$work:/cases:ro" \
    --volume "$PWD/packaging/files/jetgate.conf:/first.conf:ro" --volume "$PWD/packaging/files/jetgate.service:/lib/systemd/system/jetgate.service:ro" \
    --volume "$PWD/packaging/welcome/index.html:/usr/share/jetgate/welcome/index.html:ro" --volume "$PWD/packaging/scripts/user.sh:/user.sh:ro" \
    --volume "$PWD/packaging/terminal.py:/terminal.py:ro" jetgate-try-setup)
  code=0
  docker exec "$box" sh -c 'until systemctl is-system-running 2>/dev/null | grep -Eq "running|degraded"; do sleep 0.1; done
    sh /user.sh configure && cp /first.conf /etc/jetgate/jetgate.conf && cat /cases/common "/cases/$0" >/case && sh /case' "$1" >"$work/said-$1" 2>&1 || code=$?
  docker rm --force "$box" >/dev/null
  [ $code = 0 ] || { echo "$1: FAILED"; tail -n 60 "$work/said-$1"; return 1; }
  echo "$1: good"
}

failed=0 waiting=''
for case in ${2:-ask address leave line php nginx some return stopped apache firewall}; do try "$case" & waiting="$waiting $!"; done
for one in $waiting; do wait "$one" || failed=1; done
exit $failed
