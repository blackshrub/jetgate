#!/bin/sh
# The user that everything runs as that has to do with visitors. It has no password and no shell.
set -e
# Debian says only here that the package was removed and comes back. deb-installed.sh starts the service then.
if [ "$1" = install ] && [ -n "$2" ]; then : >/run/jetgate.returns; fi
getent passwd jetgate >/dev/null 2>&1 && exit 0
if command -v useradd >/dev/null 2>&1; then
  shell=/usr/sbin/nologin
  [ -x "$shell" ] || shell=/sbin/nologin
  useradd --system --user-group --home-dir /var/lib/jetgate --no-create-home --shell "$shell" jetgate
else
  addgroup -S jetgate 2>/dev/null || true
  adduser -S -D -H -h /var/lib/jetgate -s /sbin/nologin -G jetgate jetgate
fi
