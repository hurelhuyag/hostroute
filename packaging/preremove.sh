#!/bin/sh
# Stop on removal, not on upgrade (deb passes "remove"/"purge", rpm passes 0; upgrades pass "upgrade" / 1).
case "${1:-}" in
    remove | purge | 0)
        if [ -d /run/systemd/system ]; then
            systemctl disable --now hostroute.service > /dev/null 2>&1 || true
        fi
        ;;
esac
exit 0
