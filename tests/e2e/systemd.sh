#!/bin/bash
# Tests the shipped unit file under a real systemd (PID 1 of the container, see run.sh): installs the files where
# the packages put them, starts hostroute.service, and checks it works unprivileged and sandboxed.
NETWORK_ONLY=1
. /work/tests/e2e/setup.sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=test -days 1 \
    -keyout /tmp/sni/key.pem -out /tmp/sni/cert.pem 2> /dev/null
ip netns exec backend python3 /work/tests/e2e/backend.py /tmp/sni/cert.pem /tmp/sni/key.pem > /tmp/sni/backend.log 2>&1 &
sh /work/contrib/hostroute-routing.sh down # the unit must set routing up itself

install -Dm755 /work/target/release/hostroute /usr/bin/hostroute
install -Dm755 /work/contrib/hostroute-routing.sh /usr/libexec/hostroute/hostroute-routing.sh
install -Dm644 /work/contrib/hostroute.service /usr/lib/systemd/system/hostroute.service
install -Dm644 /work/packaging/mappings /etc/hostroute/mappings
install -Dm644 /work/packaging/hostroute.conf /etc/hostroute/hostroute.conf
hostroute add www.example.test,quic.example.test 10.10.0.5 > /dev/null
for _ in $(seq 300); do grep -q ready /tmp/sni/backend.log && break; sleep 0.1; done

systemctl daemon-reload
systemctl start hostroute
for _ in $(seq 50); do journalctl -u hostroute | grep -q listening && break; sleep 0.1; done
check "service is active" "active" systemctl is-active hostroute
PID=$(systemctl show -p MainPID --value hostroute)
read -r _ uid _ < <(grep '^Uid:' /proc/$PID/status)
[ "$uid" != 0 ] && pass "runs as dynamic user (uid $uid)" || fail "runs as root"
check "effective capabilities are exactly NET_ADMIN + NET_BIND_SERVICE" "0000000000001400" \
    awk '/^CapEff:/{print $2}' /proc/$PID/status
check "routing set up by ExecStartPre" "1" sh -c "nft list tables | grep -c 'inet hostroute'"

CURL="curl -sk --max-time 10 --resolve www.example.test:443:198.51.100.1"
check "transparent TLS through the sandboxed service" "peer=198.51.100.2 backend=10.10.0.5:443" \
    in_client $CURL https://www.example.test/
check "QUIC through the sandboxed service" "peer=198.51.100.2 backend=quic" \
    in_client python3 /work/tests/e2e/quic_client.py 198.51.100.1 quic.example.test peer

hostroute add api.example.test 10.10.0.6 8080 8443 > /dev/null
sleep 0.5
check "edit picked up by the running service" "peer=198.51.100.2 backend=10.10.0.6:8443" \
    in_client curl -sk --max-time 10 --resolve api.example.test:443:198.51.100.1 https://api.example.test/
before=$(journalctl -u hostroute | grep -c 'reloaded 3 mappings')
systemctl reload hostroute
sleep 0.5
check "systemctl reload re-reads the mappings" "$((before + 1))" sh -c "journalctl -u hostroute | grep -c 'reloaded 3 mappings'"

systemctl stop hostroute
check "service stops" "inactive" systemctl is-active hostroute
check "routing removed by ExecStopPost" "0" sh -c "nft list tables | grep -c 'inet hostroute'"

echo "--- systemd-analyze security (lower is better)"
systemd-analyze security hostroute --no-pager 2> /dev/null | tail -1
echo "--- journal"
journalctl -u hostroute --no-pager | tail -12
exit $FAILED
