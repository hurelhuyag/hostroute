#!/bin/bash
# Torture tests: hostile traffic against the running proxy (see setup.sh for the topology). Each phase runs an
# attack while legitimate clients keep making requests, then checks that the legitimate traffic got through, the
# attack got nothing back, and the proxy's file descriptors and memory return to their baseline.
MAPPINGS="www.example.test        10.10.0.5
quic.example.test       10.10.0.5
flood.example.test      10.10.0.7
blackhole.example.test  10.10.0.99
closed.example.test     10.10.0.5 9 9"
BIN=/work/target/leak-check/release/hostroute # built with --features leak-check: SIGUSR1 logs live heap bytes
. /work/tests/e2e/setup.sh
ATTACK="python3 /work/tests/e2e/attack.py"
ip netns exec backend $ATTACK sink > /tmp/sni/sink.log 2>&1 &
CURL="curl -sk --max-time 5 --resolve www.example.test:443:198.51.100.1"
sysctl -qw net.ipv4.tcp_syncookies=1

fds() { ls /proc/$PROXY/fd 2>/dev/null | wc -l; }
# Sockets are what a leaked connection or flow would hold. Pipes are a bounded reuse pool (2 per relayed
# connection, kept per worker), so they are checked against the pool cap rather than the baseline.
sockets() { find /proc/$PROXY/fd -lname 'socket:*' 2>/dev/null | wc -l; }
pipes() { find /proc/$PROXY/fd -lname 'pipe:*' 2>/dev/null | wc -l; }
rss_mb() { awk '/VmRSS/{print int($2/1024)}' /proc/$PROXY/status 2>/dev/null; }
heap_report() { # "BLOCKS BYTES": exact live allocations and heap bytes, from the leak-check allocator
    local before
    before=$(grep -c 'heap live' /tmp/sni/proxy.log)
    kill -USR1 $PROXY
    for _ in $(seq 50); do
        [ "$(grep -c 'heap live' /tmp/sni/proxy.log)" -gt "$before" ] && break
        sleep 0.02
    done
    grep 'heap live' /tmp/sni/proxy.log | tail -1 | awk '{print $(NF-2), $NF}'
}
heap() { heap_report | awk '{print $2}'; }
blocks() { heap_report | awk '{print $1}'; }
WORKERS=$(($(ls /proc/$PROXY/task | wc -l) - 1))
PIPE_CAP=$((WORKERS * 1024 * 2))
BASE_FDS=$(fds)
BASE_SOCKETS=$(sockets)
BASE_RSS=$(rss_mb)
BASE_HEAP=$(heap)

# Legitimate HTTPS requests in a loop for the duration of a phase.
legit_start() {
    rm -f /tmp/sni/stop
    (
        ok=0 n=0
        while [ ! -e /tmp/sni/stop ]; do
            n=$((n + 1))
            in_client $CURL https://www.example.test/ 2>/dev/null | grep -q peer=198.51.100.2 && ok=$((ok + 1))
            sleep 0.05
        done
        echo "$ok $n" > /tmp/sni/legit
    ) &
    LEGIT=$!
}
legit_stop() { touch /tmp/sni/stop; wait $LEGIT; read -r LEGIT_OK LEGIT_N < /tmp/sni/legit; }
legit_quic() { in_client timeout 20 python3 /work/tests/e2e/quic_client.py 198.51.100.1 quic.example.test peer 2>/dev/null; }

# Peak fds and RSS of the proxy while a phase runs.
sampler_start() {
    rm -f /tmp/sni/stop-sampler
    (
        pf=0 pr=0 ps=0
        while [ ! -e /tmp/sni/stop-sampler ]; do
            f=$(fds) r=$(rss_mb) k=$(sockets)
            [ "${f:-0}" -gt $pf ] && pf=$f
            [ "${r:-0}" -gt $pr ] && pr=$r
            [ "${k:-0}" -gt $ps ] && ps=$k
            sleep 0.2
        done
        echo "$pf $pr $ps" > /tmp/sni/peak
    ) &
    SAMPLER=$!
}
sampler_stop() { touch /tmp/sni/stop-sampler; wait $SAMPLER; read -r PEAK_FDS PEAK_RSS PEAK_SOCKETS < /tmp/sni/peak; }

settled() { # seconds: wait for every connection/flow socket to be closed, and the pipe pool to be within its cap
    for _ in $(seq $(($1 * 10))); do
        [ "$(sockets)" -le "$BASE_SOCKETS" ] && [ "$(pipes)" -le $PIPE_CAP ] && return 0
        sleep 0.1
    done
    return 1
}

# phase NAME MIN_LEGIT_PERCENT SETTLE_SECONDS EXPECT_REGEX command...
phase() {
    local name=$1 min=$2 settle=$3 expect=$4
    shift 4
    legit_start
    sampler_start
    "$@" > /tmp/sni/out 2>&1
    legit_stop
    sampler_stop
    local out pct
    out=$(tail -1 /tmp/sni/out)
    pct=$((LEGIT_N > 0 ? 100 * LEGIT_OK / LEGIT_N : 0))
    local msg="$name: attack[$out] legit=$LEGIT_OK/$LEGIT_N peak_fds=$PEAK_FDS"
    if ! kill -0 $PROXY 2>/dev/null; then
        fail "$msg: PROXY DIED"
        tail -20 /tmp/sni/proxy.log
        exit 1
    elif ! [[ $out =~ $expect ]]; then
        fail "$msg: expected attack result /$expect/"
        cat /tmp/sni/out
    elif [ $pct -lt "$min" ]; then
        fail "$msg: legitimate success below $min%"
    elif ! settled "$settle"; then
        fail "$msg: sockets did not return to baseline $BASE_SOCKETS (now $(sockets), pipes $(pipes))"
    else
        pass "$msg heap=$(($(heap) / 1024))KB"
    fi
}

echo "baseline: fds=$BASE_FDS sockets=$BASE_SOCKETS heap=$((BASE_HEAP / 1024))KB rss=${BASE_RSS}MB workers=$WORKERS"

phase "garbage first flights (23 kinds x 20 conns)" 99 15 "summary bad=0" $ATTACK garbage 20
grep '^BAD' /tmp/sni/out
phase "slowloris, 1 byte / 50 ms (read cap)" 99 10 "closed=500/500 seconds=[0-5]\." in_client $ATTACK slowloris 500 0.05
phase "slowloris, 1 byte / 1 s (handshake timeout)" 99 10 "closed=500/500 seconds=1[0-2]\." \
    in_client $ATTACK slowloris 500 1
phase "2000 idle connections" 99 10 "closed=2000/2000 .* bytes_back=0" in_client $ATTACK idle 2000 60
phase "RST right after ClientHello x3000" 99 15 "sent=3000" in_client $ATTACK rst 3000
phase "backend black hole" 99 10 "closed=300/300 last_close=(1?[0-9]|20)\..* bytes_back=0" \
    in_client $ATTACK backend-down 300 blackhole.example.test
phase "backend refuses" 99 10 "closed=300/300 last_close=[0-2]\..* bytes_back=0" \
    in_client $ATTACK backend-down 300 closed.example.test
phase "spoofed SYN flood 10 s" 95 10 "sent=[0-9]+" in_client $ATTACK synflood 10

for kind in random short-header small-initial forged-initial version-negotiation unknown-version huge-dcid \
    unmapped-sni no-sni; do
    phase "spoofed UDP flood: $kind" 99 5 "sent=[0-9]+" in_client $ATTACK udpflood 3 $kind
    # Slack for the legitimate request in flight (client + backend socket).
    [ "$PEAK_SOCKETS" -le $((BASE_SOCKETS + 2)) ] && pass "  $kind creates no flows" \
        || fail "  $kind created flows: peak sockets $PEAK_SOCKETS vs baseline $BASE_SOCKETS"
done

check "no reply to any hostile datagram (no reflection)" "sent=450 bytes_back=0" in_client $ATTACK udp-noreply

# Valid Initials for a mapped domain from spoofed sources: the worst UDP case, since the proxy must open flows.
legit_start
sampler_start
in_client $ATTACK udpflood 12 valid-mapped > /tmp/sni/out 2>&1 &
FLOOD=$!
sleep 3
quic_ok=0
for _ in 1 2 3; do legit_quic | grep -q peer=198.51.100.2 && quic_ok=$((quic_ok + 1)); done
wait $FLOOD
legit_stop
sampler_stop
FLOOD_SENT=$(cat /tmp/sni/out)
echo "  spoofed valid-Initial flood: $FLOOD_SENT peak_fds=$PEAK_FDS peak_rss=${PEAK_RSS}MB legit_https=$LEGIT_OK/$LEGIT_N"
[ $quic_ok -eq 3 ] && pass "real QUIC clients connect during a spoofed Initial flood" \
    || fail "real QUIC clients connect during a spoofed Initial flood: $quic_ok/3"
[ "$PEAK_SOCKETS" -le $((BASE_SOCKETS + WORKERS * 2048 + 8)) ] \
    && pass "unconfirmed flows stay within the cap (peak sockets $PEAK_SOCKETS)" \
    || fail "unconfirmed flows stay within the cap: peak sockets $PEAK_SOCKETS"
[ "$PEAK_RSS" -le $((BASE_RSS + 512)) ] && pass "memory bounded under flood" || fail "memory under flood: ${PEAK_RSS}MB"
settled 25 && pass "spoofed flows expire unconfirmed" || fail "spoofed flows linger: sockets $(sockets) vs $BASE_SOCKETS"

# Rapid mapping edits under load.
reload_storm() {
    for i in $(seq 150); do
        $BIN add -f "$MAP" "d$i.example.test" 10.10.0.6 > /dev/null || return 1
        $BIN remove -f "$MAP" "d$((i - 1)).example.test" > /dev/null 2>&1
    done
    echo "edits=300"
}
phase "300 mapping edits under load" 100 5 "edits=300" reload_storm
grep -q "reload failed" /tmp/sni/proxy.log && fail "a reload failed during the storm" || pass "every reload succeeded"

# Connection churn: thousands of complete legitimate connections must leave nothing behind.
churn() {
    seq 3000 | xargs -P 100 -I{} ip netns exec client $CURL https://www.example.test/ 2>/dev/null \
        | grep -c peer=198.51.100.2
}
phase "3000 legitimate connections, 100 concurrent" 99 10 "^3000$" churn

# Leak test: the same mixed cycle eight times, each creating thousands of connections and flows. After every
# cycle, sockets must be back at baseline and the number of live heap allocations must not grow: a leaked object
# is a leaked allocation. Live bytes may still step up when some worker's table doubles its capacity for a new
# peak (realloc keeps the allocation count), so bytes are only held to a bound.
leak_cycle() {
    in_client $ATTACK garbage 5 > /dev/null 2>&1
    in_client $ATTACK rst 500 > /dev/null 2>&1
    in_client $ATTACK slowloris 200 0.02 > /dev/null 2>&1
    in_client $ATTACK udpflood 3 valid-mapped > /dev/null 2>&1
    in_client $ATTACK udpflood 1 no-sni > /dev/null 2>&1
    seq 1000 | xargs -P 100 -I{} ip netns exec client $CURL https://www.example.test/ > /dev/null 2>&1
    for _ in 1 2 3; do legit_quic > /dev/null; done
    settled 30
}
HEAPS=()
BLOCKS=()
for cycle in 1 2 3 4 5 6 7 8; do
    leak_cycle || fail "leak cycle $cycle: sockets $(sockets) vs $BASE_SOCKETS"
    sleep 1
    read -r b h <<< "$(heap_report)"
    BLOCKS+=("$b")
    HEAPS+=("$h")
    echo "  leak cycle $cycle: allocations=$b heap=$((h / 1024))KB sockets=$(sockets) pipes=$(pipes) rss=$(rss_mb)MB"
done
GROWTH=$((BLOCKS[7] - BLOCKS[1]))
[ $GROWTH -le 16 ] && pass "no allocation growth over cycles 2-8 ($GROWTH)" \
    || fail "live allocations grew by $GROWTH over cycles 2-8: leak"
BYTES=$((HEAPS[7] - HEAPS[1]))
[ $BYTES -le 1048576 ] && pass "heap bytes bounded over cycles 2-8 (+$((BYTES / 1024))KB of table capacity)" \
    || fail "heap bytes grew $((BYTES / 1024))KB over cycles 2-8"

kill -0 $PROXY && pass "proxy survived everything" || fail "proxy died"
echo "final: fds=$(fds) rss=$(rss_mb)MB"

# Descriptor exhaustion: a proxy with a tiny limit, pushed far past it. It must refuse the excess promptly (reset),
# never fail mid-connection or exceed its limit, and serve again once the load is gone.
kill -KILL $PROXY
wait $PROXY 2> /dev/null
(
    ulimit -n 600
    exec setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=$CAPS --ambient-caps=$CAPS \
        --bounding-set=$CAPS $BIN run -c "$CONF" > /tmp/sni/proxy-small.log 2>&1
) &
PROXY=$!
for _ in $(seq 50); do grep -q listening /tmp/sni/proxy-small.log && break; sleep 0.1; done
grep -o '[0-9]* file descriptors each' /tmp/sni/proxy-small.log
sampler_start
in_client python3 /work/tests/bench/idle.py 198.51.100.1 300 > /tmp/sni/idle-small.out 2>&1 &
HOLD=$!
for _ in $(seq 300); do grep -q held /tmp/sni/idle-small.out && break; sleep 0.1; done
sleep 1
sampler_stop
# `in_client ... &` backgrounds a shell; killing that would leave the Python client holding every connection.
pkill -f /work/tests/bench/idle.py
wait $HOLD 2> /dev/null
grep -q held /tmp/sni/idle-small.out && pass "300 connections against a 600-descriptor proxy: excess refused promptly" \
    || fail "connections against a tiny limit hung: $(tail -2 /tmp/sni/idle-small.out)"
[ "$PEAK_FDS" -lt 600 ] && pass "  stayed under its limit (peak fds $PEAK_FDS)" || fail "  peak fds $PEAK_FDS >= 600"
grep -q 'file descriptor limit' /tmp/sni/proxy-small.log && pass "  reported the limit" || fail "  no limit warning logged"
kill -0 $PROXY 2> /dev/null && pass "  survived" || fail "  died: $(tail -3 /tmp/sni/proxy-small.log)"
# The load is gone once the proxy has closed its connections; until then it is still at its limit and rightly refuses.
settled 30 || fail "  connections of the load still open after 30 s: sockets $(sockets) vs $BASE_SOCKETS"
check "  serves again after the load" "peer=198.51.100.2 backend=10.10.0.5:443" \
    in_client curl -sk --max-time 5 --resolve www.example.test:443:198.51.100.1 https://www.example.test/
exit $FAILED
