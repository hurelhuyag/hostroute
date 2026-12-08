# Test bed for tests/e2e/run.sh. Same distro as the build host so the host-built binary runs unchanged.
# Base image pinned by digest and Python packages by version and hash (requirements.txt), so the image the release
# runs its tests in cannot change underneath it; Dependabot proposes updates to both.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
# Downloads retry: a mirror or PyPI hiccup must not fail a CI run. Separate steps, so a failure names its source.
RUN apt-get -o Acquire::Retries=5 update \
    && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        iproute2 nftables python3 python3-pip curl openssl ca-certificates procps \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /tmp/requirements.txt
RUN pip3 install --break-system-packages --no-cache-dir --retries 10 --require-hashes -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt
