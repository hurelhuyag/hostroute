#!/bin/sh
# Deliberately not enabled or started on install: the service takes ports 80 and 443, which another web server
# on the host may hold. On upgrade a running instance is restarted onto the new binary.
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload > /dev/null 2>&1 || true
    systemctl try-restart hostroute.service > /dev/null 2>&1 || true
fi
if ! systemctl is-enabled --quiet hostroute.service 2> /dev/null; then
    echo "hostroute: add mappings to /etc/hostroute/mappings, then: systemctl enable --now hostroute"
fi
exit 0
