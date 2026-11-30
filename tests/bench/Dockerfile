# Benchmark bed: the e2e image plus the competitors and a load generator.
FROM hostroute-e2e
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nginx libnginx-mod-stream haproxy wrk \
    && rm -rf /var/lib/apt/lists/*
