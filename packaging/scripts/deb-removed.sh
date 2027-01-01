#!/bin/sh
# "remove" keeps certificates, logs and the configuration. "purge" takes them away.
set -e
if [ "$1" = purge ]; then
  deb-systemd-helper purge jetgate.service >/dev/null 2>&1 || true
  rm -rf /var/lib/jetgate /var/lib/jetgate-switch /var/log/jetgate
fi
if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
exit 0
