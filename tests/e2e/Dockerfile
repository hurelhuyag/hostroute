# Test bed for tests/e2e/run.sh. Same distro as the build host so the host-built binary runs unchanged.
# Base image pinned by digest and Python packages by version and hash (requirements.txt), so the image the release
# runs its tests in cannot change underneath it; Dependabot proposes updates to both.
FROM ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db
COPY requirements.txt /tmp/requirements.txt
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        iproute2 nftables python3 python3-pip curl openssl ca-certificates procps \
    && pip3 install --break-system-packages --no-cache-dir --require-hashes -r /tmp/requirements.txt \
    && rm -rf /var/lib/apt/lists/* /tmp/requirements.txt
