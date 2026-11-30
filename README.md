# hostroute

[![CI](https://github.com/hurelhuyag/hostroute/actions/workflows/ci.yml/badge.svg)](https://github.com/hurelhuyag/hostroute/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hurelhuyag/hostroute)](https://github.com/hurelhuyag/hostroute/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

A Linux-only TCP/UDP passthrough proxy. It looks at the first bytes of each connection only to pick a backend:
the TLS SNI, the plain-HTTP `Host` header, or the SNI inside a QUIC Initial packet. After that it moves bytes
without reading or changing them. Backends see the client's real IP address, as if behind NAT, with no PROXY
protocol header and no backend changes.

The only configuration is the mapping file. It reloads on change without dropping anything.

## Why hostroute exists

I started hostroute because IPv4 addresses became expensive in my country. My multi-tenant hosting gave every
tenant its own IP, and that no longer made sense, so I redesigned it around shared IPs with tenants told apart by
domain. Non-browser services can use any port, but browsers expect 80 and 443, so every tenant has to share those
two ports. hostroute does the sharing. It looks only at the domain each connection asks for and hands the
connection, untouched, to that tenant's own server, which still sees the visitor's real IP as if it had an address
of its own.

I looked at the existing tools first: nginx, HAProxy, Traefik, and sniproxy. Each covered part of the job, but the
tradeoffs added up:
- a full proxy configuration to maintain for what is really a domain-to-IP table
- plain HTTP that can only be routed by `Host` if the proxy takes over the request
- no QUIC passthrough
- a project that is no longer maintained

I kept asking why nothing simply did this one thing, so I wrote it.

## Mapping file

`/etc/hostroute/mappings` (override with `-f FILE`), one backend per line:

```
# DOMAIN[,DOMAIN...]                  IP           [HTTP_PORT TLS_PORT]
example.com, www.example.com          10.0.50.2
api.example.com                       10.0.50.3    8080 8443
*.apps.example.com                    10.0.50.4
*                                     10.0.50.9
```

- Plain HTTP goes to `HTTP_PORT`, TLS and QUIC go to `TLS_PORT`. Ports default to 80 and 443; give both or neither.
- `*.suffix` matches any name below `suffix`. `*` catches everything else, including clients that send no name.
  The most specific match wins.
- A domain may appear only once in the file. Connections for unmapped names are closed.

Edit it with the CLI. The CLI validates the change, takes a lock (`.mappings.lock` beside the file, readable only
by its owner, so other local users cannot block edits; an edit gives up after 10 s), and atomically replaces the
file:

```
hostroute add    www2.example.com 10.0.50.2          # joins the existing 10.0.50.2 line
hostroute add    shop.example.com,www.shop.example.com 10.0.50.5 8080 8443
hostroute remove www2.example.com
hostroute remove api.example.com 10.0.50.3 8080 8443 # refuses if it maps somewhere else
hostroute ls
```

You can also edit the file by hand. The running proxy reloads it on every change (inotify) or on `SIGHUP`.
A file that fails to parse is rejected with a log line and the previous mappings stay in effect.
Open connections are never affected by a reload.

## Installing

Releases ship `.deb` and `.rpm` packages and plain tarballs for x86_64 and aarch64. The packages need glibc 2.28
or newer: Debian 10+, Ubuntu 20.04+, RHEL/Rocky/Alma 8+, Fedora.

```
sudo apt install ./hostroute_*_amd64.deb      # or: sudo dnf install ./hostroute-*.x86_64.rpm
sudo hostroute add example.com,www.example.com 10.0.50.2
sudo systemctl enable --now hostroute
```

The package does not start the service by itself, because the service takes ports 80 and 443. Upgrades restart a
running instance. `/etc/hostroute/mappings` is kept across upgrades. On removal the deb keeps it (purge deletes it)
and the rpm saves it as `mappings.rpmsave`.

From a tarball or a source build, put the files where the packages would:

```
sudo install -Dm755 hostroute /usr/bin/hostroute
sudo install -Dm755 contrib/hostroute-routing.sh /usr/libexec/hostroute/hostroute-routing.sh
sudo install -Dm644 contrib/hostroute.service /usr/lib/systemd/system/hostroute.service
sudo install -Dm644 packaging/mappings /etc/hostroute/mappings
sudo systemctl daemon-reload && sudo systemctl enable --now hostroute
```

## Running

By default it listens for plain HTTP on tcp `[::]:80`, TLS on tcp `[::]:443` and QUIC on udp `[::]:443` (dual
stack). `--http ADDR:PORT`, `--tls ADDR:PORT` and `--udp ADDR:PORT` replace the defaults. Each TCP port accepts
only its own protocol: TLS sent to the HTTP port, or plain HTTP to the TLS port, is refused like malformed input. `SIGTERM` stops accepting and exits once open connections finish.

### Network requirements

Backends receive connections from the client's IP, so **their replies must route back through the proxy
host**. This holds when the proxy runs on the host the backends live on:

- **LXD containers on a bridge (`lxdbr0`)**: the host is their gateway. Point mappings at the container IPs.
- **Docker Swarm (also inside LXD)**: publish ports with `mode: host`. The default ingress routing mesh
  rewrites the source address, so the real client IP would be lost. Point the mapping at the node, i.e. the
  LXD container IP. Replies go back through Docker's NAT, then the node's default route, to the proxy host.

`contrib/hostroute-routing.sh` (run by the systemd unit) adds an nftables rule and a policy route. Together they
deliver replies addressed to client IPs to the proxy's sockets instead of forwarding them. Needs
`CAP_NET_ADMIN`.

**Give backends addresses in both IP versions.** The proxy can only connect from the client's own address when
the backend has an address of the same version. An IPv6 visitor to an IPv4-only backend still gets through, but
that backend sees the proxy's address instead, and the proxy logs a warning naming it. LXD bridges give
containers IPv6 by default.

The service runs as an unprivileged dynamic user with only `CAP_NET_ADMIN` (transparent sockets) and
`CAP_NET_BIND_SERVICE` (ports 80 and 443), sandboxed by systemd. Only the routing helper runs as root.

## How it works

- One event loop per CPU, pinned. Each has its own `SO_REUSEPORT` listeners, steered by `SO_INCOMING_CPU`.
  Workers share nothing except the mapping table.
- TCP:
  1. `TCP_DEFER_ACCEPT` wakes the proxy only when the first bytes have arrived. It reads the ClientHello or
     request headers, even when they span several TLS records or reads.
  2. It connects to the backend with `IP_TRANSPARENT` from the client's IP and replays those bytes.
  3. From then on `splice(2)` moves data through a pipe in each direction, so payload never enters user space.
     Each direction closes on its own (half-close, like HAProxy and Envoy; nginx needs `proxy_half_close on`):
     a FIN is forwarded only after the data before it, and the other direction stays open. A reset is forwarded
     as a reset.
- QUIC:
  1. It decrypts the client Initial packets (v1 and v2; the keys are public, RFC 9001/9369), reassembling CRYPTO
     frames across datagrams.
  2. Each flow then gets one transparent backend socket bound to the client's ip:port. Client datagrams keep
     arriving on the shared listener (`SO_REUSEPORT` hashes each client to the same worker) and are matched to
     their flow in a hash table. Replies leave through the listener, with the address the client sent to set as
     source (`IP_PKTINFO`).
  3. Datagrams are relayed unmodified, batched with UDP GRO and GSO.
- The mapping is swapped atomically. Workers check a generation counter and do not lock on the hot path.

Timeouts: 10 s for a TCP client to send its first bytes and for the backend to accept. 5 s for a QUIC
ClientHello. UDP flows end after 300 s of silence, or 30 s while the proxy is draining. Relayed TCP connections
have no idle timeout, like NAT: a quiet WebSocket stays up for as long as both ends keep it. A peer that vanishes
is detected by TCP keepalive after about 7 minutes.

## Hostile traffic

- **Refused connections are reset (RST), never answered.** This covers an unknown name, malformed first bytes
  (including the wrong protocol for the port, and a TLS or QUIC server name that is not a valid hostname), a
  timeout, and an unreachable backend. Only a request that carries no name at all goes to `*`. Not a byte is sent back, and unlike a normal close, a reset leaves no
  TIME_WAIT socket on the proxy, so scanners cannot pile those up. The proxy never answers a UDP datagram on its
  own either, so it cannot be used for reflection or amplification.
- **Slow clients:** a TCP client gets 10 s and 64 reads to deliver its first bytes. Clients that connect and
  send nothing are held by the kernel (`TCP_DEFER_ACCEPT`), not the proxy. SYN floods are the kernel's job
  (syncookies).
- **Spoofed QUIC:** Initial keys are public, so a spoofed source can open a flow. A new flow therefore stays
  unconfirmed until the client sends a packet addressed to the connection ID the backend chose, which only a
  client that really receives the backend's replies knows. Unconfirmed flows live 10 s. Each worker keeps at
  most 2048 unconfirmed and 1024 incomplete flows, evicting the oldest, so under a flood real clients still
  get through.
- **Exhaustion:** each worker gets an equal share of the file descriptor limit (`LimitNOFILE`). At its share it
  resets new connections and drops new QUIC flows, and logs that it is at the limit. A connection is refused at
  the door; it never fails halfway because a pipe or backend socket could not be opened.
- **Fairness:** every handler has a work budget (connections accepted, datagrams read, bytes moved per call).
  Leftover work resumes on the next pass, so one flood or one fast connection cannot stall the other
  connections or the timers of its worker.
- **Memory:** every queue is bounded, including what an unfinished QUIC handshake may buffer (16 KB, 256 CRYPTO
  fragments). Timer queues drop entries of finished flows once they exceed twice the number that can be live.
- **Ambiguous HTTP is refused**, not guessed at, because a backend could read it differently than the proxy
  does: a second `Host` header, whitespace before a header colon, folded header lines, an invalid host, or a
  request line naming another host than `Host`.

hostroute routes by the name the client asks for; it does not authenticate or authorize anyone. Put an
internal service in the mapping file only if its backend does its own access control.

## Benchmark

hostroute is compared with the two established tools that can do the same job: route TLS by SNI over TCP, in
transparent mode, so the backend sees the client's IP. The setup:

- **nginx 1.28.3:** `stream` with `ssl_preread`, `proxy_bind $remote_addr transparent`.
- **HAProxy 3.2.25:** `mode tcp`, `req.ssl_sni`, `source 0.0.0.0 usesrc clientip`, `option splice-auto`.
- **direct:** no proxy, as the ceiling.

Neither competitor can route plain HTTP by `Host` without modifying the stream, or route QUIC by SNI, so those
paths have no comparison.

| proxy on **1 core** | hostroute | HAProxy | nginx | direct |
|---|---:|---:|---:|---:|
| Small requests, keep-alive (req/s) | **75.6k** | 65.0k | **75.8k** | 169k |
| … latency p50 / p99 (ms) | 3.17 / 6.46 | 3.52 / 7.37 | 3.20 / 6.34 | 1.02 / 5.02 |
| … proxy CPU per 1M requests (s) | **10.5** | 12.4 | 10.7 | |
| New TLS connections (conn/s)¹ | 5.0k | 4.8k | 4.7k | 5.0k |
| … proxy CPU per 100k connections (s) | **9.8** | 10.9 | 10.6 | |
| Bulk download, 32 connections (Gbit/s) | **21.7** | 20.4 | 11.9 | 27.3 |
| … proxy CPU per 10 GB (s) | **1.85** | 2.02 | 4.43 | |
| Single connection (Gbit/s)² | 9.8 | 8.1 | 10.0 | |
| Memory for 10k idle connections (MB RSS) | **1.9** | 35.9 | n/a³ | |

¹ Every target, including direct, reaches the same rate. That limit is the TLS handshakes in the load generator and
the origin, not the proxies; CPU per connection is the comparable number.
² From a focused rerun with 3 rounds. Single-stream results swing ±25% between runs on this machine; the full run gave
7.3 / 8.1 / 9.2 / 10.3.
³ nginx allocates its buffers but barely touches them, so they don't show up in RSS.

In short:
- **Bulk transfer** is where `splice` wins: 6% more throughput than HAProxy and 80% more than nginx, at 8% and 58%
  less CPU per byte.
- **Small requests:** hostroute ties nginx and uses the least CPU per request. Small reads are copied, not spliced,
  and a short read skips the extra `read()` that would only return EAGAIN.
- **Memory:** idle connections hold no buffers and no pipes.

Setup, reproducible with `tests/bench/run.sh` (`PROXY_CORES`, `ROUNDS`, `DURATION`):
- **Machine:** one Intel i7-1355U laptop (12 threads, mixed performance and efficiency cores), Linux 7.0, one
  Docker container.
- **Network:** client, proxy and origin in separate network namespaces joined by veth links.
- **CPU split:** each proxy pinned to the same single core. The origin (nginx serving files over TLS 1.3, ECDSA
  P-256) got 5 cores and the load generator (`wrk`) 6, so the proxy is the bottleneck.
- **Method:** 15 s per test, 3 rounds alternating between targets, median reported.
- **Caveat:** the laptop ran a desktop session and other work during the runs, so treat differences under ~10% as
  noise.

## Limits

- QUIC connection migration (the client changing IP or port mid-connection) is not followed. The client falls
  back to a new connection.
- HTTP/2 over cleartext with prior knowledge (`h2c`) has no Host header and goes to `*`.
- **Certificates shared across backends.** If one certificate covers names that map to different backends (a
  wildcard, for example), browsers may send requests for one name over an existing HTTP/2 connection to another.
  This is HTTP/2 connection coalescing, and those requests reach the wrong backend. Use separate certificates per
  backend, or have backends answer `421 Misdirected Request` for hosts they don't serve, which makes the browser
  open a new connection.
- Upgrading the binary with `systemctl restart` stops accepting until the new process starts.

## Tests

```
cargo test                    # unit tests and mutation fuzzing of every parser (FUZZ_SCALE=300 for a deep run)
tests/e2e/run.sh              # Docker (privileged): real namespaces, nftables, TLS/HTTP/QUIC/IPv6, reload, drain
tests/e2e/run.sh torture      # attacks under load, with socket and exact live-heap leak checks
tests/e2e/run.sh systemd      # the shipped unit under a real systemd: unprivileged, sandboxed, reload, stop
tests/bench/run.sh            # benchmark against nginx and HAProxy (see Benchmark)
```

The torture suite runs, with legitimate traffic alongside each attack:
- 23 kinds of malformed first flights
- slowloris, fast and slow
- 2000 idle connections
- RST storms
- dead and refusing backends
- spoofed SYN floods
- spoofed UDP floods of nine kinds
- a spoofed flood of valid QUIC Initials
- mapping-edit storms
- connection churn
- an 8-cycle leak test

The leak test uses a `leak-check` build feature that counts live heap bytes.

## License

Apache-2.0, see [LICENSE](LICENSE). Release artifacts also include the licenses of the bundled dependencies
(`THIRD-PARTY-LICENSES`).
