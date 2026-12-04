#!/bin/bash
# Benchmark: hostroute vs nginx (stream + ssl_preread) vs HAProxy (mode tcp + req.ssl_sni), all routing TLS by
# SNI in transparent mode (the backend sees the client's IP), plus "direct" (no proxy) as the ceiling.
# CPUs: the proxy gets PROXY_CORES (default 1) so that it, not the origin or the load generator, is the bottleneck;
# origin and load generator split the rest. Runs inside the privileged container started by run.sh.
NETWORK_ONLY=1
. /work/tests/e2e/setup.sh
B=/tmp/bench
mkdir -p $B/www
DURATION=${DURATION:-15}
N=${PROXY_CORES:-1}
PROXY_CPUS=0-$((N - 1))
REST=$(($(nproc) - N))
ORIGIN_CPUS=$N-$((N + REST / 2 - 1))
LOAD_CPUS=$((N + REST / 2))-$(($(nproc) - 1))
echo "cpus: proxy $PROXY_CPUS, origin $ORIGIN_CPUS, load $LOAD_CPUS"

head -c 100 /dev/urandom > $B/www/small
head -c 100000000 /dev/urandom > $B/www/100m
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=bench -days 1 \
    -keyout $B/key.pem -out $B/cert.pem 2>/dev/null
echo "198.51.100.1 www.example.test" >> /etc/hosts
echo "10.10.0.5 direct.example.test" >> /etc/hosts

# Origin: nginx serving static files over TLS 1.3, on its own CPUs, in the backend namespace.
cat > $B/origin.conf <<EOF
worker_processes $((REST / 2));
worker_cpu_affinity auto;
worker_rlimit_nofile 400000;
pid $B/origin.pid;
error_log $B/origin.err;
events { worker_connections 200000; }
http {
    access_log off;
    sendfile on;
    keepalive_requests 10000000;
    keepalive_timeout 300s;
    ssl_protocols TLSv1.3;
    ssl_certificate $B/cert.pem;
    ssl_certificate_key $B/key.pem;
    server {
        listen 10.10.0.5:443 ssl reuseport backlog=65535;
        root $B/www;
    }
}
EOF
ip netns exec backend taskset -c $ORIGIN_CPUS nginx -c $B/origin.conf

cat > $B/nginx.conf <<EOF
load_module /usr/lib/nginx/modules/ngx_stream_module.so;
user root;
worker_processes $N;
worker_cpu_affinity auto;
worker_rlimit_nofile 400000;
pid $B/nginx.pid;
error_log $B/nginx.err;
events { worker_connections 200000; }
stream {
    map \$ssl_preread_server_name \$backend { www.example.test 10.10.0.5:443; }
    server {
        listen 443 reuseport backlog=65535;
        ssl_preread on;
        proxy_pass \$backend;
        proxy_bind \$remote_addr transparent;
    }
}
EOF

cat > $B/haproxy.cfg <<EOF
global
    nbthread $N
    cpu-map auto:1/1-$N $PROXY_CPUS
    maxconn 400000
defaults
    mode tcp
    maxconn 400000
    timeout connect 10s
    timeout client 300s
    timeout server 300s
    option splice-auto
frontend sni
    bind :443 backlog 65535
    tcp-request inspect-delay 10s
    tcp-request content accept if { req.ssl_hello_type 1 }
    use_backend www if { req.ssl_sni -i www.example.test }
backend www
    source 0.0.0.0 usesrc clientip
    server origin 10.10.0.5:443
EOF

echo "www.example.test 10.10.0.5" > $B/mappings
mkdir -p -m 700 $B/run
printf 'mappings = %s\ntls = 0.0.0.0:443\nudp = 0.0.0.0:443\nstatus-socket = %s\n' $B/mappings $B/run/status.sock \
    > $B/hostroute.conf

start_proxy() {
    case $1 in
        hostroute) taskset -c $PROXY_CPUS $BIN run -c $B/hostroute.conf > $B/sni.log 2>&1 & ;;
        nginx) taskset -c $PROXY_CPUS nginx -c $B/nginx.conf ;;
        haproxy) taskset -c $PROXY_CPUS haproxy -f $B/haproxy.cfg -db > $B/haproxy.log 2>&1 & ;;
        direct) ;;
    esac
    sleep 1
}
stop_proxy() {
    case $1 in
        hostroute) pkill -KILL -f "$BIN run" ;;
        nginx) nginx -c $B/nginx.conf -s stop ;;
        haproxy) pkill -KILL -x haproxy ;;
    esac
    sleep 2
}
proxy_pids() {
    case $1 in
        hostroute) pgrep -f "$BIN run" ;;
        nginx) local m; m=$(cat $B/nginx.pid 2>/dev/null) && [ -n "$m" ] && { echo "$m"; pgrep -P "$m"; } ;;
        haproxy) pgrep -x haproxy ;;
    esac
}
cpu_ticks() { # user+system clock ticks of the proxy's processes
    local t=0
    for p in $(proxy_pids "$1"); do t=$((t + $(awk '{print $14 + $15}' /proc/$p/stat 2>/dev/null || echo 0))); done
    echo $t
}
rss_kb() {
    local t=0
    for p in $(proxy_pids "$1"); do t=$((t + $(awk '/VmRSS/{print $2}' /proc/$p/status 2>/dev/null || echo 0))); done
    echo $t
}
host_for() { [ "$1" = direct ] && echo direct.example.test || echo www.example.test; }
wrk_run() { # target, wrk args...
    local target=$1
    shift
    ip netns exec client taskset -c $LOAD_CPUS wrk "$@" 2>&1
}
to_bytes() { # "1.23GB" -> bytes
    awk -v v="$1" 'BEGIN{n=v+0; u=v; gsub(/[0-9.]/,"",u); m=1; if(u=="KB")m=1024; if(u=="MB")m=1048576; if(u=="GB")m=1073741824; if(u=="TB")m=1099511627776; printf "%.0f", n*m}'
}

declare -A R
TARGETS=${TARGETS:-direct hostroute haproxy nginx}
TESTS=${TESTS:-keepalive connections bulk single idle quic}
want() { [[ " $TESTS " == *" $1 "* ]]; }

# QUIC: only hostroute routes it by SNI, so there is nothing to compare with. The load is QUIC-shaped datagrams
# (see quic.py), echoed by the origin, so both directions are loaded alike; what the proxy relayed is read from
# its own status report (the load generator and the origin may each drop what they cannot take).
if want quic; then
    ip netns exec backend taskset -c $ORIGIN_CPUS python3 /work/tests/bench/quic.py origin 10.10.0.5 $((REST / 2)) \
        > $B/quic-origin.log 2>&1 &
    for _ in $(seq 50); do grep -q ready $B/quic-origin.log && break; sleep 0.1; done
fi
quic_relayed() { # bytes relayed for the origin, both directions, as the proxy counts them
    $BIN status -c $B/hostroute.conf | awk '$1=="10.10.0.5:443"{print $5 $6, $7 $8}' | while read -r up down; do
        echo $(($(to_bytes "$up") + $(to_bytes "$down")))
    done
}
quic_run() { # name, flows per process, datagram size, datagrams per send: restarts the proxy, so its counts start at 0
    stop_proxy hostroute
    start_proxy hostroute
    local c0 c1 bytes
    c0=$(cpu_ticks hostroute)
    ip netns exec client taskset -c $LOAD_CPUS python3 /work/tests/bench/quic.py load 198.51.100.1 www.example.test \
        $((REST / 2)) "$2" "$3" "$4" "$DURATION" || echo "quic load failed"
    c1=$(cpu_ticks hostroute)
    bytes=$(quic_relayed)
    add quic,$1,dgrams "$(awk -v b="$bytes" -v s="$3" -v d="$DURATION" 'BEGIN{printf "%.0f", b/s/d}')"
    add quic,$1,gbit "$(awk -v b="$bytes" -v d="$DURATION" 'BEGIN{printf "%.2f", b*8/d/1e9}')"
    add quic,$1,cpu_dgrams "$(cpu_per $((c1 - c0)) $((bytes / $3)) 1000000)"
    add quic,$1,cpu_bytes "$(cpu_per $((c1 - c0)) "$bytes" 10000000000)"
    echo "quic $1: $bytes bytes relayed, $((c1 - c0)) cpu ticks"
}
ROUNDS=${ROUNDS:-3}
HZ=$(getconf CLK_TCK)
add() { R[$1]="${R[$1]:-} $2"; } # append one round's value
median() { tr ' ' '\n' <<< "${R[$1]:-}" | grep -v '^$' | sort -g | awk '{v[NR]=$1} END{if (NR) print (NR%2 ? v[(NR+1)/2] : (v[NR/2]+v[NR/2+1])/2); else print "-"}'; }
to_ms() { awk -v v="$1" 'BEGIN{n=v+0; if (v ~ /us$/) n/=1000; else if (v ~ /[0-9]s$/ && v !~ /ms$/) n*=1000; printf "%.2f", n}'; }
cpu_per() { awk -v ticks="$1" -v hz=$HZ -v n="$2" -v unit="$3" 'BEGIN{ if (n>0) printf "%.3f", ticks/hz/(n/unit); else print "" }'; }

# Rounds interleave the targets so drifting background load on the host hits all of them alike; medians reported.
for round in $(seq $ROUNDS); do
for t in $TARGETS; do
    start_proxy $t
    h=$(host_for $t)
    echo "=== round $round: $t"

    if want keepalive; then
        c0=$(cpu_ticks $t)
        out=$(wrk_run $t -t$((REST / 2)) -c256 -d${DURATION}s --latency https://$h/small)
        c1=$(cpu_ticks $t)
        rps=$(awk '/Requests\/sec/{printf "%.0f", $2}' <<< "$out")
        add $t,rps $rps
        add $t,p50 "$(to_ms "$(awk '$1=="50%"{print $2}' <<< "$out")")"
        add $t,p99 "$(to_ms "$(awk '$1=="99%"{print $2}' <<< "$out")")"
        add $t,rps_cpu "$(cpu_per $((c1 - c0)) $((rps * DURATION)) 1000000)"
        echo "$out" | grep -E 'Requests/sec|errors'
    fi

    if want connections; then
        c0=$(cpu_ticks $t)
        out=$(wrk_run $t -t$((REST / 2)) -c256 -d${DURATION}s -H "Connection: close" https://$h/small)
        c1=$(cpu_ticks $t)
        cps=$(awk '/Requests\/sec/{printf "%.0f", $2}' <<< "$out")
        add $t,cps $cps
        add $t,cps_cpu "$(cpu_per $((c1 - c0)) $((cps * DURATION)) 100000)"
        echo "$out" | grep -E 'Requests/sec|errors'
    fi

    if want bulk; then
        c0=$(cpu_ticks $t)
        out=$(wrk_run $t -t$((REST / 2)) -c32 -d${DURATION}s https://$h/100m)
        c1=$(cpu_ticks $t)
        bytes=$(to_bytes "$(awk '/Transfer\/sec/{print $2}' <<< "$out")")
        add $t,bulk "$(awk -v b=$bytes 'BEGIN{printf "%.2f", b*8/1e9}')"
        add $t,bulk_cpu "$(cpu_per $((c1 - c0)) $((bytes * DURATION)) 10000000000)"
        echo "$out" | grep -E 'Transfer/sec|errors'
    fi

    if want single; then
        out=$(wrk_run $t -t1 -c1 -d${DURATION}s https://$h/100m)
        bytes=$(to_bytes "$(awk '/Transfer\/sec/{print $2}' <<< "$out")")
        add $t,single "$(awk -v b=$bytes 'BEGIN{printf "%.2f", b*8/1e9}')"
        echo "$out" | grep -E 'Transfer/sec|errors'
    fi

    if want quic && [ $t = hostroute ]; then
        # Requests and responses of many clients: single small datagrams, nothing for the kernel to batch.
        quic_run small 64 300 1
        # Transfers: full-size datagrams in the batches QUIC stacks send them in (GSO) and the kernel receives
        # them in (GRO).
        quic_run bulk 2 1200 40
    fi

    if want idle && [ $round = 1 ]; then
        # Process memory for 10k connections that completed routing and sit idle. (Only meaningful where the
        # proxy touches its buffers: nginx's lazily used ones do not show in RSS.)
        m0=$(rss_kb $t)
        ip netns exec client python3 /work/tests/bench/idle.py "$(getent hosts $h | awk '{print $1}')" 10000 \
            > $B/idle.out &
        IDLE=$!
        for _ in $(seq 300); do grep -q held $B/idle.out && break; sleep 0.1; done
        sleep 2
        m1=$(rss_kb $t)
        R[$t,idle_kb]=$((m1 - m0))
        kill $IDLE 2>/dev/null
        wait $IDLE 2>/dev/null
        cat $B/idle.out
    fi
    stop_proxy $t
done
done

echo
echo "RESULTS: median of $ROUNDS rounds, ${DURATION}s per test; proxy on $N CPU(s); TLS 1.3; transparent mode"
echo "(cpu = proxy user+sys seconds; memory = 10k idle routed connections, first round)"
printf "%-10s %10s %8s %8s %10s %10s %10s %9s %10s %9s %9s\n" target "req/s" "p50 ms" "p99 ms" "cpu/1Mreq" \
    "conn/s" "cpu/100kc" "bulk Gb/s" "cpu/10GB" "1conn Gb/s" "RSS MB"
for t in $TARGETS; do
    rss=-
    if [ $t != direct ] && [ -n "${R[$t,idle_kb]:-}" ]; then
        rss=$(awk -v k=${R[$t,idle_kb]} 'BEGIN{printf "%.1f", k/1024}')
    fi
    cpu() { [ $t = direct ] && echo - || median $t,$1; }
    printf "%-10s %10s %8s %8s %10s %10s %10s %9s %10s %9s %9s\n" $t "$(median $t,rps)" "$(median $t,p50)" \
        "$(median $t,p99)" "$(cpu rps_cpu)" "$(median $t,cps)" "$(cpu cps_cpu)" "$(median $t,bulk)" "$(cpu bulk_cpu)" \
        "$(median $t,single)" "$rss"
done
if want quic && [[ " $TARGETS " == *" hostroute "* ]]; then
    echo
    echo "QUIC through hostroute (synthetic QUIC-shaped datagrams, both directions counted)"
    printf "  %-58s %9s datagrams/s  %7s cpu s per 1M datagrams\n" "small: $((REST / 2 * 64)) flows of single 300-byte datagrams" \
        "$(median quic,small,dgrams)" "$(median quic,small,cpu_dgrams)"
    printf "  %-58s %9s Gbit/s       %7s cpu s per 10 GB\n" "bulk: $((REST / 2 * 2)) flows of 1200-byte datagrams, 40 per batch" \
        "$(median quic,bulk,gbit)" "$(median quic,bulk,cpu_bytes)"
fi
