#!/bin/sh
# packages.sh DIST_DIR: installs the built x86_64 .deb and .rpm on clean systems the way a user would, letting apt and
# dnf resolve the dependencies, then checks that the installed binary runs and that every program it or its units
# call is present: a dependency missing from the package metadata fails here, not on a user's machine.
# DEB_IMAGE and RPM_IMAGE pick the systems (default: the oldest supported releases, as in the release workflow; the
# binary must have been built for their glibc).
set -eu
dist=$(cd "${1:?usage: packages.sh DIST_DIR}" && pwd)
deb_image=${DEB_IMAGE:-ubuntu:20.04}
rpm_image=${RPM_IMAGE:-rockylinux:8}

# Run on the installed system: the binary starts, and the programs it (openssl: `hostroute check`) and its routing
# helper (nft, ip) call are installed.
check='hostroute 2>&1 | grep -q "^usage:" || { echo "hostroute does not run"; exit 1; }
for p in openssl nft ip; do command -v $p > /dev/null || { echo "$p is not installed"; exit 1; }; done'

echo "--- .deb on $deb_image"
docker run --rm -v "$dist:/dist:ro" "$deb_image" sh -euc "
    apt-get -o Acquire::Retries=5 update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends /dist/*_amd64.deb > /dev/null
    $check"
echo "--- .rpm on $rpm_image"
docker run --rm -v "$dist:/dist:ro" "$rpm_image" sh -euc "
    dnf install -y -q /dist/*.x86_64.rpm > /dev/null
    $check"
echo "packages install with everything they need"
