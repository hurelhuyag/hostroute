#!/bin/sh
# End-to-end tests: builds the release binary, then runs a suite in a privileged, network-less container with
# real network namespaces, nftables and policy routing. Needs Docker.
#   tests/e2e/run.sh           functional tests (inside.sh)
#   tests/e2e/run.sh torture   attack and resource-exhaustion tests (torture.sh)
set -eu
cd "$(dirname "$0")/../.."
SUITE=inside
[ "${1:-}" = torture ] && SUITE=torture
cargo build --release
[ $SUITE = torture ] && cargo build --release --features leak-check --target-dir target/leak-check
docker build -q -t hostroute-e2e tests/e2e > /dev/null
exec docker run --rm --privileged --network none -v "$PWD:/work:ro" hostroute-e2e bash /work/tests/e2e/$SUITE.sh
