#!/bin/sh
# End-to-end tests: builds the release binary, then runs a suite in a privileged, network-less container with
# real network namespaces, nftables and policy routing. Needs Docker.
#   tests/e2e/run.sh           functional tests (inside.sh)
#   tests/e2e/run.sh torture   attack and resource-exhaustion tests (torture.sh)
#   tests/e2e/run.sh systemd   the shipped unit file under a real systemd (systemd.sh)
set -eu
cd "$(dirname "$0")/../.."
# Image builds are quiet unless they fail; then their whole output is shown (which step, which download).
build() {
    log=$(mktemp)
    docker build -t "$@" > "$log" 2>&1 || { cat "$log"; rm -f "$log"; exit 1; }
    rm -f "$log"
}
SUITE=${1:-inside}
cargo build --release
[ "$SUITE" = torture ] && cargo build --release --features leak-check --target-dir target/leak-check
build hostroute-e2e tests/e2e
if [ "$SUITE" = systemd ]; then
    build hostroute-systemd tests/e2e/systemd
    id=$(docker run -d --privileged --network none --tmpfs /run --tmpfs /run/lock -v "$PWD:/work:ro" hostroute-systemd)
    trap 'docker rm -f "$id" > /dev/null' EXIT
    for _ in $(seq 50); do docker exec "$id" systemctl is-system-running 2> /dev/null | grep -qE 'running|degraded' && break; sleep 0.2; done
    docker exec "$id" bash /work/tests/e2e/systemd.sh
else
    exec docker run --rm --privileged --network none -v "$PWD:/work:ro" hostroute-e2e bash /work/tests/e2e/$SUITE.sh
fi
