#!/bin/sh
# Called with "configure" and the version before, which is empty at the first installation.
set -e
[ "$1" = configure ] || exit 0
if [ -n "$2" ]; then
  if /usr/bin/jetgate status /etc/jetgate >/dev/null 2>&1; then
    [ ! -d /run/systemd/system ] || systemctl daemon-reload || true
    # The new version takes over from the running one, and no request is lost. If it does not start, the running one goes on.
    /usr/bin/jetgate restart /etc/jetgate || echo "The version before is still running. Correct what is named above, then run: jetgate restart" >&2
    exit 0
  fi
fi
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  if [ -z "$2" ]; then
    deb-systemd-helper enable jetgate.service >/dev/null || true
    deb-systemd-invoke start jetgate.service || echo "jetgate has not started, for example because another server uses port 80: journalctl -u jetgate" >&2
  fi
fi
exit 0
