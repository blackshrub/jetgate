#!/bin/sh
# After the first installation, where a package does not start a service by itself.
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  echo "Start jetgate now and at every boot: systemctl enable --now jetgate"
elif command -v rc-update >/dev/null 2>&1; then
  echo "Start jetgate now and at every boot: rc-update add jetgate && rc-service jetgate start"
fi
echo "Your sites belong in /etc/jetgate/sites. Documentation: https://jetgate.io/docs/"
exit 0
