#!/bin/bash
# Shared by inside.sh and torture.sh; sourced inside the privileged test container (see run.sh).
# The container's own network namespace plays the proxy host (an LXD host); "client" and "backend" namespaces
# hang off it on veth links, and the backend's default route points at the proxy host, as an LXD container's does.
# Set MAPPINGS before sourcing. On return the proxy runs as $PROXY and the backends are up.
# With NETWORK_ONLY=1 only the namespaces and routing are set up.
set -u
BIN=${BIN:-/work/target/release/hostroute}
MAP=/tmp/sni/mappings
CONF=/tmp/sni/hostroute.conf
FAILED=0

pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; FAILED=1; }
check() { # name expected command...
    local name=$1 expected=$2 got
    shift 2
    got=$("$@" 2>&1)
    if [ "$got" = "$expected" ]; then pass "$name"; else fail "$name: expected [$expected] got [$got]"; fi
}
in_client() { ip netns exec client "$@"; }
pattern_sha() {
    python3 -c "import hashlib;n=$1;p=bytes(range(256))*4096;d=(p*(n//len(p)+1))[:n];print(n, hashlib.sha256(d).hexdigest())"
}

set -e
ip netns add client
ip netns add backend
ip link add c1 type veth peer name c0 netns client
ip link add b1 type veth peer name b0 netns backend
ip addr add 198.51.100.1/24 dev c1
ip -6 addr add 2001:db8:1::1/64 dev c1 nodad
ip addr add 10.10.0.1/24 dev b1
ip -6 addr add 2001:db8:2::1/64 dev b1 nodad
ip link set c1 up
ip link set b1 up
ip -n client addr add 198.51.100.2/24 dev c0
ip -n client -6 addr add 2001:db8:1::2/64 dev c0 nodad
ip -n client link set lo up
ip -n client link set c0 up
ip -n client route add default via 198.51.100.1
ip -n client -6 route add default via 2001:db8:1::1
for a in 10.10.0.5 10.10.0.6 10.10.0.7; do ip -n backend addr add $a/24 dev b0; done
ip -n backend -6 addr add 2001:db8:2::5/64 dev b0 nodad
ip -n backend link set lo up
ip -n backend link set b0 up
ip -n backend route add default via 10.10.0.1
ip -n backend -6 route add default via 2001:db8:2::1
# Forwarding on, like any LXD/Docker host: without the routing script, replies would be forwarded, not delivered.
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
sh /work/contrib/hostroute-routing.sh up
# Spoofed attack sources come from 198.18.0.0/15: let them in, and route everything sent back to them into a dummy
# interface, which discards it. (A blackhole route would make the proxy's connect() to them fail outright.)
ip link add spoof0 type dummy
ip link set spoof0 up
ip route add 198.18.0.0/15 dev spoof0
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.c1.rp_filter=0

mkdir -p /tmp/sni
if [ -n "${NETWORK_ONLY:-}" ]; then
    set +e
    return 0
fi
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=test -days 1 \
    -addext 'subjectAltName=DNS:example.test,DNS:*.example.test' \
    -keyout /tmp/sni/key.pem -out /tmp/sni/cert.pem 2>/dev/null
ip netns exec backend python3 /work/tests/e2e/backend.py /tmp/sni/cert.pem /tmp/sni/key.pem > /tmp/sni/backend.log 2>&1 &
BACKEND=$!
printf '%s\n' "$MAPPINGS" > "$MAP"
# The status socket's directory belongs to the proxy's user, owner-only, as systemd's RuntimeDirectory would.
install -d -o 65534 -g 65534 -m 0700 /tmp/sni/run
printf 'mappings = %s\nstatus-socket = /tmp/sni/run/status.sock\n' "$MAP" > "$CONF"
# Run the proxy the way the systemd unit does: unprivileged, with only CAP_NET_ADMIN and CAP_NET_BIND_SERVICE.
CAPS=-all,+net_admin,+net_bind_service
setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=$CAPS --ambient-caps=$CAPS --bounding-set=$CAPS \
    $BIN run -c "$CONF" > /tmp/sni/proxy.log 2>&1 &
PROXY=$!
for _ in $(seq 300); do grep -q ready /tmp/sni/backend.log && grep -q listening /tmp/sni/proxy.log && break; sleep 0.1; done
grep -q ready /tmp/sni/backend.log || { echo "backends did not start"; cat /tmp/sni/backend.log; exit 1; }
grep -q listening /tmp/sni/proxy.log || { echo "proxy did not start"; cat /tmp/sni/proxy.log; exit 1; }
# Effective capabilities must be exactly CAP_NET_BIND_SERVICE (bit 10) and CAP_NET_ADMIN (bit 12), uid nobody.
read -r _ uid _ < <(grep '^Uid:' /proc/$PROXY/status)
capeff=$(awk '/^CapEff:/{print $2}' /proc/$PROXY/status)
[ "$uid" = 65534 ] && [ "$capeff" = 0000000000001400 ] \
    || { echo "proxy runs with uid $uid capabilities $capeff, expected 65534 / 0000000000001400"; exit 1; }
set +e
