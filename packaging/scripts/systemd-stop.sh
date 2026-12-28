#!/bin/sh
if [ -d /run/systemd/system ]; then systemctl disable --now jetgate || true; fi
exit 0
