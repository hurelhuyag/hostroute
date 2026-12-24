#!/bin/sh
# Host routing for hostroute's transparent mode. Run as root: `up` before the proxy starts, `down` after it stops.
#
# Backends see the client's IP, so their replies are addressed to the client. Those replies arrive here (the
# backends' gateway) and must be delivered to the proxy's sockets instead of being forwarded: mark packets that
# belong to a transparent socket and route marked packets to the local stack.
set -eu

MARK=0x4852
TABLE=18514

rules_down() {
    while ip -4 rule del fwmark "$MARK" lookup "$TABLE" 2>/dev/null; do :; done
    while ip -6 rule del fwmark "$MARK" lookup "$TABLE" 2>/dev/null; do :; done
    ip -4 route flush table "$TABLE" 2>/dev/null || true
    ip -6 route flush table "$TABLE" 2>/dev/null || true
}

case "${1:-}" in
up)
    nft -f - <<EOF
table inet hostroute
delete table inet hostroute
table inet hostroute {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        meta l4proto { tcp, udp } socket transparent 1 meta mark set $MARK
    }
}
EOF
    rules_down
    ip -4 rule add fwmark "$MARK" lookup "$TABLE"
    ip -4 route add local 0.0.0.0/0 dev lo table "$TABLE"
    if [ -e /proc/sys/net/ipv6 ]; then
        ip -6 rule add fwmark "$MARK" lookup "$TABLE"
        ip -6 route add local ::/0 dev lo table "$TABLE"
    fi
    # Hand connections still queued on a closing listener to the remaining ones (kernel 5.14+), so a restart
    # with an overlapping new process drops nothing.
    sysctl -qw net.ipv4.tcp_migrate_req=1 || true
    # Connections to backends take a source port of this host per client IP. One whose client closed first keeps its
    # port in TIME_WAIT for a minute; let new connections use it again after a second, or a busy client address runs
    # out of ports and is refused.
    sysctl -qw net.ipv4.tcp_tw_reuse=1 || true
    ;;
down)
    nft delete table inet hostroute 2>/dev/null || true
    rules_down
    ;;
*)
    echo "usage: $0 up|down" >&2
    exit 2
    ;;
esac
