#!/bin/sh
# Stop only the service that OpenRC started. Alpine containers can run without OpenRC.
set -e
if [ -e /run/openrc/softlevel ] && command -v rc-service >/dev/null 2>&1; then
  rc-service --ifstarted --nodeps jetgate stop
fi
if command -v rc-update >/dev/null 2>&1; then
  for level in /etc/runlevels/*; do
    [ -L "$level/jetgate" ] || continue
    rc-update del jetgate "${level##*/}"
  done
fi
