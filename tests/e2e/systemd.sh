#!/bin/bash
# Tests the shipped unit file under a real systemd (PID 1 of the container, see run.sh): installs the files where
# the packages put them, starts hostroute.service, and checks it works unprivileged and sandboxed.
NETWORK_ONLY=1
. /work/tests/e2e/setup.sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=test -days 1 \
    -addext 'subjectAltName=DNS:example.test,DNS:*.example.test' \
    -keyout /tmp/sni/key.pem -out /tmp/sni/cert.pem 2> /dev/null
ip netns exec backend python3 /work/tests/e2e/backend.py /tmp/sni/cert.pem /tmp/sni/key.pem > /tmp/sni/backend.log 2>&1 &
sh /work/contrib/hostroute-routing.sh down # the unit must set routing up itself
# As on a netplan host: systemd-networkd already runs, managing a link, when hostroute is installed.
ip link add nd0 type dummy
mkdir -p /run/systemd/network
printf '[Match]\nName=nd0\n\n[Network]\nAddress=192.0.2.1/24\n' > /run/systemd/network/10-test-nd0.network
systemctl restart systemd-networkd
for _ in $(seq 50); do networkctl status nd0 2> /dev/null | grep -q 'State: routable' && break; sleep 0.1; done

install -Dm755 /work/target/release/hostroute /usr/bin/hostroute
install -Dm755 /work/contrib/hostroute-routing.sh /usr/libexec/hostroute/hostroute-routing.sh
install -Dm644 /work/contrib/hostroute.service /usr/lib/systemd/system/hostroute.service
install -Dm644 /work/contrib/hostroute-check.service /usr/lib/systemd/system/hostroute-check.service
install -Dm644 /work/contrib/hostroute-check.timer /usr/lib/systemd/system/hostroute-check.timer
install -Dm644 /work/contrib/hostroute-networkd.conf /usr/lib/systemd/networkd.conf.d/hostroute.conf
sh /work/packaging/postinstall.sh > /dev/null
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
check "source ports of finished connections are reusable (ExecStartPre)" "1" sysctl -n net.ipv4.tcp_tw_reuse

CURL="curl -sk --max-time 10 --resolve www.example.test:443:198.51.100.1"
check "transparent TLS through the sandboxed service" "peer=198.51.100.2 backend=10.10.0.5:443" \
    in_client $CURL https://www.example.test/
check "QUIC through the sandboxed service" "peer=198.51.100.2 backend=quic" \
    in_client python3 /work/tests/e2e/quic_client.py 198.51.100.1 quic.example.test peer
check "hostroute status reaches the sandboxed service" "1" \
    sh -c "hostroute status | grep -cE '^  10\.10\.0\.5:443 +[0-9]+ +[1-9]'"
check "status socket is in the RuntimeDirectory, owner-only" "srw------- 700" \
    sh -c "echo \$(stat -c %A /run/hostroute/status.sock) \$(stat -c %a /run/hostroute)"

hostroute add api.example.test 10.10.0.6 8080 8443 > /dev/null
sleep 0.5
check "edit picked up by the running service" "peer=198.51.100.2 backend=10.10.0.6:8443" \
    in_client curl -sk --max-time 10 --resolve api.example.test:443:198.51.100.1 https://api.example.test/
before=$(journalctl -u hostroute | grep -c 'reloaded 3 mappings')
systemctl reload hostroute
sleep 0.5
check "systemctl reload re-reads the mappings" "$((before + 1))" sh -c "journalctl -u hostroute | grep -c 'reloaded 3 mappings'"

# systemd-networkd deletes routing rules it did not create when it starts (an update restarts it) and when it
# reconfigures a link (`netplan apply`). Without the policy rule, replies of every backend are forwarded away instead
# of reaching the proxy: all sites down, silently. Both, under the running service, with networkd as installed.
check "networkd manages a link (as on a netplan host)" "1" sh -c "networkctl status nd0 | grep -c 'State: routable'"
networkctl reconfigure nd0
sleep 1
check "routing rule survives networkd reconfiguring a link" "1" sh -c "ip -4 rule | grep -c 'fwmark 0x4852 lookup 18514'"
systemctl restart systemd-networkd
for _ in $(seq 50); do networkctl status nd0 2> /dev/null | grep -q 'State: routable' && break; sleep 0.1; done
check "routing rule survives a networkd restart" "1" sh -c "ip -4 rule | grep -c 'fwmark 0x4852 lookup 18514'"
check "and backends are reachable after both" "peer=198.51.100.2 backend=10.10.0.5:443" in_client $CURL https://www.example.test/

# The certificate check: started with the service, sandboxed without capabilities. Both backends now present the
# one test certificate (*.example.test), so it must report it and fail.
check "certificate check timer runs with the service" "active" systemctl is-active hostroute-check.timer
systemctl start hostroute-check.service 2> /dev/null # fails by design here: the finding
check "certificate check fails on a certificate shared across backends" "failed" systemctl is-active hostroute-check
journalctl -u hostroute-check --no-pager | grep -q "unsupported config: same TLS certificate (sha256 .*) on different backends: .*www.example.test → 10.10.0.5:443; api.example.test → 10.10.0.6:8443" \
    && pass "certificate check logs the shared certificate" || { fail "certificate check logs the shared certificate"; journalctl -u hostroute-check --no-pager | tail -5; }

# Nobody watches this service: however often it dies, systemd must start it again, never give up on it (as it does
# by default after 5 starts within 10 s, leaving every tenant down until someone logs in).
for _ in $(seq 7); do
    PID=$(systemctl show -p MainPID --value hostroute)
    [ "$PID" != 0 ] && kill -ABRT "$PID"
    for _ in $(seq 50); do
        NEW=$(systemctl show -p MainPID --value hostroute)
        [ "$NEW" != 0 ] && [ "$NEW" != "$PID" ] && break
        systemctl is-failed -q hostroute && break
        sleep 0.1
    done
done
for _ in $(seq 50); do journalctl -u hostroute --since -3s | grep -q listening && break; sleep 0.1; done
check "service is restarted after 7 crashes in a row" "active" systemctl is-active hostroute
check "and serves again" "peer=198.51.100.2 backend=10.10.0.5:443" in_client $CURL https://www.example.test/
# The certificate check timer is restarted with the service each time: it must never hit a start limit (which
# would leave it failed, and the hourly check off, after the service itself recovered).
check "certificate check timer never hits a start limit" "0" \
    sh -c "journalctl -u hostroute-check.timer --no-pager | grep -c 'start-limit-hit'"
check "certificate check timer runs again after the crashes" "active" systemctl is-active hostroute-check.timer

systemctl stop hostroute
check "service stops" "inactive" systemctl is-active hostroute
check "routing removed by ExecStopPost" "0" sh -c "nft list tables | grep -c 'inet hostroute'"
check "status socket removed on stop" "gone" sh -c "test -e /run/hostroute/status.sock && echo present || echo gone"
check "certificate check timer stops with the service" "inactive" systemctl is-active hostroute-check.timer

echo "--- systemd-analyze security (lower is better)"
systemd-analyze security hostroute --no-pager 2> /dev/null | tail -1
echo "--- journal"
journalctl -u hostroute --no-pager | tail -12
exit $FAILED
