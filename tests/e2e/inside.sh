#!/bin/bash
# Functional end-to-end tests, inside the privileged test container (see run.sh and setup.sh).
MAPPINGS="# test mappings
example.test, www.example.test   10.10.0.5
api.example.test                 10.10.0.6 8080 8443
*.wild.example.test   10.10.0.5
quic.example.test     10.10.0.5
v6.example.test       2001:db8:2::5
halfclose.example.test 10.10.0.7 7080 7443"
. /work/tests/e2e/setup.sh
ip netns exec backend python3 /work/tests/e2e/halfclose.py server /tmp/sni/halfclose.log > /tmp/sni/halfclose.out 2>&1 &
for _ in $(seq 50); do grep -q ready /tmp/sni/halfclose.out && break; sleep 0.1; done
HC="python3 /work/tests/e2e/halfclose.py client"

H="--resolve www.example.test:80:198.51.100.1 --resolve www.example.test:443:198.51.100.1"
H="$H --resolve api.example.test:80:198.51.100.1 --resolve api.example.test:443:198.51.100.1"
H="$H --resolve a.b.wild.example.test:443:198.51.100.1 --resolve nope.example.test:443:198.51.100.1"
H="$H --resolve nope.example.test:80:198.51.100.1 --resolve example.test:443:198.51.100.1"
CURL="curl -sk --max-time 20 $H"

check "http routed by Host, backend sees client IP" "peer=198.51.100.2 backend=10.10.0.5:80" \
    in_client $CURL http://www.example.test/
check "tls routed by SNI, backend sees client IP" "peer=198.51.100.2 backend=10.10.0.5:443" \
    in_client $CURL https://www.example.test/
check "second domain on the same line" "peer=198.51.100.2 backend=10.10.0.5:443" in_client $CURL https://example.test/
check "custom http port" "peer=198.51.100.2 backend=10.10.0.6:8080" in_client $CURL http://api.example.test/
check "custom tls port" "peer=198.51.100.2 backend=10.10.0.6:8443" in_client $CURL https://api.example.test/
check "wildcard" "peer=198.51.100.2 backend=10.10.0.5:443" in_client $CURL https://a.b.wild.example.test/
in_client $CURL https://nope.example.test/ > /dev/null && fail "unknown SNI is refused" || pass "unknown SNI is refused"
in_client $CURL http://nope.example.test/ > /dev/null && fail "unknown Host is refused" || pass "unknown Host is refused"
check "ipv6 transparent" "peer=2001:db8:1::2 backend=2001:db8:2::5:80" \
    in_client curl -sg --max-time 10 --resolve 'v6.example.test:80:[2001:db8:1::1]' http://v6.example.test/

# Certificate check: every test backend presents one certificate for *.example.test, i.e. one certificate shared
# by backends 10.10.0.5, 10.10.0.6 and 2001:db8:2::5.
start=$(date +%s%N)
out=$($BIN check -f "$MAP" 2>&1)
rc=$?
ms=$((($(date +%s%N) - start) / 1000000))
echo "$out" | grep -q "unsupported config: same TLS certificate (sha256 [0-9A-F:]*…, for \*.example.test, example.test) on different backends: .*www.example.test → 10.10.0.5:443; api.example.test → 10.10.0.6:8443; v6.example.test → \[2001:db8:2::5\]:443\." \
    && [ $rc = 1 ] && pass "check reports a certificate shared across backends (7 names in ${ms} ms)" \
    || { fail "check reports a certificate shared across backends (exit $rc)"; echo "$out"; }
echo "$out" | grep -q "cannot check halfclose.example.test at 10.10.0.7:7443" \
    && pass "check names a backend it could not read" || fail "check names a backend it could not read"
# plain.other.test: a name the test certificate does not cover, on a port with no TLS server (refused).
printf 'www.example.test,api2.example.test 10.10.0.5\nplain.other.test 10.10.0.5 80 9443\n' > /tmp/sni/one-backend
"$BIN" check -f /tmp/sni/one-backend > /tmp/sni/check.out 2>&1
check "a certificate on one backend only passes; a backend without TLS is no failure" \
    "0 checked 3 names on 2 backends (1 without TLS): no certificate covers names of more than one backend" \
    echo $? "$(tail -1 /tmp/sni/check.out | sed 's/^hostroute: //')"
printf 'halfclose.example.test 10.10.0.7 7080 7443\n' > /tmp/sni/unreadable
"$BIN" check -f /tmp/sni/unreadable > /dev/null 2>&1
check "a backend that cannot be read makes the check incomplete (status 2)" "2" echo $?

# Half-close: each direction ends on its own, and a FIN never overtakes data still in flight.
check "half-close: client FIN with its first bytes, reply after EOF" "ok" in_client $HC A 1000
check "half-close: 50 MB then FIN, backend gets every byte before EOF" "ok" in_client $HC A 50000000
got=$(in_client $HC B 20000000)
sleep 0.5
check "half-close: backend FIN first, client keeps sending" "${got#sent }" sh -c "tail -1 /tmp/sni/halfclose.log | cut -d' ' -f2-"
check "backend reset reaches the client as a reset" "reset" in_client $HC R

# Refused connections are reset, so they leave no TIME_WAIT socket on the proxy.
tw() { ss -Htan state time-wait '( sport = :443 or sport = :80 )' | wc -l; }
TW0=$(tw)
in_client python3 -c "
import socket, sys
sys.path.insert(0, '/work/tests/e2e')
from attack import client_hello, tls_records
hello = tls_records(client_hello('nope.example.test'))
for _ in range(200):
    s = socket.create_connection(('198.51.100.1', 443))
    s.sendall(hello)
    try:
        s.recv(1)
    except OSError:
        pass
    s.close()
"
check "200 refused connections leave no TIME_WAIT on the proxy" "0" sh -c "echo \$((\$(ss -Htan state time-wait '( sport = :443 or sport = :80 )' | wc -l) - $TW0))"

# A client that closes first leaves the proxy's connection to the backend in TIME_WAIT, holding one of the host's
# source ports for that client and backend for a minute. Those ports must be usable again long before that, or a busy
# client address (CGNAT, a load test) runs out of them and is refused. 500 ports here, all used twice.
PORTS=$(sysctl -n net.ipv4.ip_local_port_range)
sysctl -qw net.ipv4.ip_local_port_range="40000 40499"
check "source ports of finished connections are used again (1000 connections, 500 ports)" "1000 answered" \
    in_client python3 -c '
import http.client, time
answered = 0
for i in range(1000):
    if i == 500:
        time.sleep(2)  # the kernel reuses a TIME_WAIT port once it is a second old
    c = http.client.HTTPConnection("198.51.100.1", 80, timeout=5)
    try:
        c.request("GET", "/", headers={"Host": "www.example.test"})
        answered += c.getresponse().read().startswith(b"peer=")
    except (OSError, http.client.HTTPException):
        pass
    c.close()
print(answered, "answered")'
sysctl -qw net.ipv4.ip_local_port_range="$PORTS"

N=300000000
check "300 MB download over tls (splice path)" "$(pattern_sha $N)" bash -c \
    "ip netns exec client $CURL https://www.example.test/big?n=$N | python3 -c 'import sys,hashlib;d=sys.stdin.buffer.read();print(len(d),hashlib.sha256(d).hexdigest())'"
head -c 200000000 /dev/urandom > /tmp/sni/upload
check "200 MB upload over tls" "$(sha256sum < /tmp/sni/upload | cut -d' ' -f1)" \
    in_client $CURL --data-binary @/tmp/sni/upload https://www.example.test/sha256
# An upload cut short: the backend must notice the end, not keep the tests' CPU busy (which would slow every later
# test). CPU time it uses over 2 s, in clock ticks (100 a second): a spinning thread takes ~200.
in_client python3 -c '
import socket
s = socket.create_connection(("198.51.100.1", 80))
s.sendall(b"POST /sha256 HTTP/1.1\r\nHost: www.example.test\r\nContent-Length: 1000000\r\n\r\nonly this")
s.close()'
sleep 0.5
cpu() { awk '{print $14 + $15}' /proc/$BACKEND/stat; }
before=$(cpu); sleep 2; used=$(( $(cpu) - before ))
[ $used -lt 50 ] && pass "backend idles after a truncated upload" \
    || fail "backend idles after a truncated upload: it used $used ticks of CPU in 2 s"

ok=$(seq 400 | xargs -P 100 -I{} ip netns exec client $CURL https://www.example.test/ 2>/dev/null | grep -c "peer=198.51.100.2")
[ "$ok" = 400 ] && pass "400 requests, 100 concurrent" || fail "400 requests, 100 concurrent: $ok succeeded"

check "quic routed by SNI, backend sees client IP" "peer=198.51.100.2 backend=quic" \
    in_client python3 /work/tests/e2e/quic_client.py 198.51.100.1 quic.example.test peer
check "quic 20 MB transfer" "$(pattern_sha 20000000)" \
    in_client python3 /work/tests/e2e/quic_client.py 198.51.100.1 quic.example.test "big 20000000"
in_client python3 /work/tests/e2e/quic_client.py 198.51.100.1 nope.example.test peer > /dev/null 2>&1 \
    && fail "quic unknown SNI is dropped" || pass "quic unknown SNI is dropped"
# A spoofed Initial opens a flow of its own beside the client's. Naming the same backend, its socket has the same
# addresses as the client's own flow, and the kernel hands it that flow's packets too: they must still get through.
SPOOFED="python3 /work/tests/e2e/quic_spoofed.py 198.51.100.1 198.51.100.2 quic.example.test"
check "quic: a spoofed Initial for another backend leaves a quiet connection alone" "answered" \
    in_client $SPOOFED api.example.test
check "quic: a spoofed Initial for the same name leaves a quiet connection alone" "answered" \
    in_client $SPOOFED quic.example.test
check "quic: a spoofed Initial for another name of the backend leaves a quiet connection alone" "answered" \
    in_client $SPOOFED example.test

# Hot reload while a slow download is running on the old mapping.
in_client $CURL --limit-rate 4M -o /tmp/sni/slow https://www.example.test/big?n=20000000 &
SLOW=$!
sleep 1
check "cli add updates existing" "updated: www.example.test 10.10.0.5 -> 10.10.0.6 8080 8443" \
    $BIN add -f "$MAP" www.example.test 10.10.0.6 8080 8443
sleep 0.5
check "new connections use reloaded mapping" "peer=198.51.100.2 backend=10.10.0.6:8443" \
    in_client $CURL https://www.example.test/
wait $SLOW
check "connection open across reload completes" "20000000" stat -c %s /tmp/sni/slow
check "cli remove" "removed: api.example.test 10.10.0.6 8080 8443" $BIN remove -f "$MAP" api.example.test
sleep 0.5
in_client $CURL https://api.example.test/ > /dev/null && fail "removed mapping is refused" || pass "removed mapping is refused"
echo "garbage line" >> "$MAP"
sleep 0.5
check "broken file keeps previous mapping" "peer=198.51.100.2 backend=10.10.0.6:8443" \
    in_client $CURL https://www.example.test/
grep -q "reload failed" /tmp/sni/proxy.log && pass "broken file is reported" || fail "broken file is reported"
sed -i '$d' "$MAP"
$BIN ls -f "$MAP"

# Emergency withdrawal: an emptied file refuses every name at once; a deleted one keeps the current routes.
cp "$MAP" /tmp/sni/mappings.saved
truncate -s 0 "$MAP"
sleep 0.5
in_client $CURL https://www.example.test/ > /dev/null && fail "emptied file withdraws every route" \
    || pass "emptied file withdraws every route"
cp /tmp/sni/mappings.saved "$MAP"
sleep 0.5
check "routes come back with the file" "peer=198.51.100.2 backend=10.10.0.6:8443" in_client $CURL https://www.example.test/
rm "$MAP"
sleep 0.5
check "deleted file keeps the current routes" "peer=198.51.100.2 backend=10.10.0.6:8443" in_client $CURL https://www.example.test/
cp /tmp/sni/mappings.saved "$MAP"

# hostroute status: the running proxy's report, reflecting what the tests above did.
STATUS=$($BIN status -c "$CONF" 2>&1)
echo "$STATUS" | sed 's/^/    | /'
has() { grep -qE -- "$1" <<< "$STATUS" && pass "status: $2" || fail "status: $2: no line matching /$1/"; }
has '^hostroute .*, up .*, [0-9]+ workers$' "header"
has '^  relayed +[1-9][0-9.k]* +[1-9][0-9.k]* +[1-9]' "relayed HTTP, TLS and QUIC connections counted"
has '^  no mapping for the name +[1-9]' "unknown-name refusals counted"
has '^  QUIC flows confirmed: [1-9]' "confirmed QUIC flows counted"
has '^  10\.10\.0\.5:443 .* [0-9.]+ (MB|GB) .*example\.test' "per-backend traffic with its names (200 MB upload)"
# Piped, every name of a backend shows; for a terminal (here: watch's COLUMNS), each row is one line cut at its width.
has '^  10\.10\.0\.5:443 .*\*\.wild\.example\.test, example\.test, quic\.example\.test$' "piped status lists every name"
check "status rows are cut at the terminal width" "0" \
    sh -c "COLUMNS=110 $BIN status -c $CONF | grep '^  10\.10\.' | awk 'length > 110' | wc -l"
check "and keep the start of their names, not the end" "2 0" \
    sh -c "COLUMNS=110 $BIN status -c $CONF | grep '^  10\.10\.0\.5:' > /tmp/sni/narrow
        echo \$(grep -c '  \*\.wild' /tmp/sni/narrow) \$(grep -c 'quic\.example\.test' /tmp/sni/narrow)"
has '^  10\.10\.0\.6:8443 ' "every mapped backend listed"
as_user() { setpriv --reuid=1000 --regid=1000 --clear-groups "$@"; }
check "status refused to other users (socket directory)" "hostroute: /tmp/sni/run/status.sock: permission denied (run as root)" \
    as_user $BIN status -c "$CONF"
chmod 0755 /tmp/sni/run
chmod 0666 /tmp/sni/run/status.sock
check "status refused to other users (proxy checks the caller)" "hostroute: permission denied (run as root)" \
    as_user $BIN status -c "$CONF"
chmod 0600 /tmp/sni/run/status.sock
chmod 0700 /tmp/sni/run
printf 'mappings = %s\nstatus-socket = /tmp/sni/none.sock\n' "$MAP" > /tmp/sni/other.conf
check "status when the proxy is not running" "hostroute: hostroute is not running (no status socket at /tmp/sni/none.sock)" \
    $BIN status -c /tmp/sni/other.conf

# Graceful stop: open connections finish, new ones are refused, process exits.
in_client $CURL --limit-rate 4M -o /tmp/sni/slow https://www.example.test/big?n=12000000 &
SLOW=$!
# QUIC connections that keep talking across the stop: workers with nothing open finish first, and the ones still
# serving these must keep receiving their packets.
QUICS=""
for i in 1 2 3 4 5 6; do
    in_client python3 /work/tests/e2e/quic_client.py 198.51.100.1 quic.example.test peer 5 > /tmp/sni/quic-$i 2>&1 &
    QUICS="$QUICS $!"
done
sleep 1
kill -TERM $PROXY
sleep 0.3
in_client $CURL https://www.example.test/ > /dev/null && fail "draining proxy refuses new connections" \
    || pass "draining proxy refuses new connections"
wait $SLOW
check "connection open across shutdown completes" "12000000" stat -c %s /tmp/sni/slow
wait $QUICS
check "QUIC connections open across shutdown keep working" "6" sh -c "cat /tmp/sni/quic-* | grep -c '^every request answered$'"
# QUIC flows from the tests above count as finished after 30 s of silence while draining.
for _ in $(seq 450); do kill -0 $PROXY 2>/dev/null || break; sleep 0.1; done
kill -0 $PROXY 2>/dev/null && fail "proxy exits after draining" || pass "proxy exits after draining"

echo "--- proxy log"
cat /tmp/sni/proxy.log
exit $FAILED
