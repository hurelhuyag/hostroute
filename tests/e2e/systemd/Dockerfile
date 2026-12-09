# The e2e image with systemd as PID 1, to test the shipped unit file for real (DynamicUser, sandboxing).
FROM hostroute-e2e
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd systemd-sysv dbus udev \
    && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
