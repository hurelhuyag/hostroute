#!/bin/sh
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload > /dev/null 2>&1 || true
fi
# deb purge: the CLI's lock file would otherwise keep /etc/hostroute from being removed.
if [ "${1:-}" = purge ]; then
    rm -f /etc/hostroute/.mappings.lock
    rmdir /etc/hostroute 2> /dev/null || true
fi
exit 0
