#!/bin/sh
# Benchmark hostroute against nginx and HAProxy in a privileged, network-less container. Needs Docker.
#   DURATION=30 tests/bench/run.sh
set -eu
cd "$(dirname "$0")/../.."
cargo build --release
docker build -q -t hostroute-e2e tests/e2e > /dev/null
docker build -q -t hostroute-bench tests/bench > /dev/null
exec docker run --rm --privileged --network none -e DURATION="${DURATION:-15}" -e TARGETS -e TESTS -e PROXY_CORES -e ROUNDS -v "$PWD:/work:ro" hostroute-bench \
    bash /work/tests/bench/bench.sh
