# Test bed for tests/e2e/run.sh. Same distro as the build host so the host-built binary runs unchanged.
FROM ubuntu:26.04
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        iproute2 nftables python3 python3-pip curl openssl ca-certificates procps \
    && pip3 install --break-system-packages aioquic \
    && rm -rf /var/lib/apt/lists/*
