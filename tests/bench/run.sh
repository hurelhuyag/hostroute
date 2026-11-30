#!/bin/sh
# Benchmark hostroute against nginx and HAProxy in a privileged, network-less container. Needs Docker.
#   DURATION=30 tests/bench/run.sh
set -eu
cd "$(dirname "$0")/../.."
# Image builds are quiet unless they fail; then their whole output is shown (which step, which download).
build() {
    log=$(mktemp)
    docker build -t "$@" > "$log" 2>&1 || { cat "$log"; rm -f "$log"; exit 1; }
    rm -f "$log"
}
cargo build --release
build hostroute-e2e tests/e2e
build hostroute-bench tests/bench
exec docker run --rm --privileged --network none -e DURATION="${DURATION:-15}" -e TARGETS -e TESTS -e PROXY_CORES -e ROUNDS -v "$PWD:/work:ro" hostroute-bench \
    bash /work/tests/bench/bench.sh
