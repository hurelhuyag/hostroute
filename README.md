# hostroute

[![CI](https://github.com/hurelhuyag/hostroute/actions/workflows/ci.yml/badge.svg)](https://github.com/hurelhuyag/hostroute/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hurelhuyag/hostroute)](https://github.com/hurelhuyag/hostroute/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

A Linux-only TCP/UDP passthrough proxy. It reads only enough of each connection to pick a backend, by the
protocol its port carries: the SNI of the TLS handshake on TLS ports (443), the `Host` header on plain-HTTP ports
(80), the SNI inside the QUIC Initial packet on UDP. After that it moves bytes without reading or changing them.
Backends see the client's real IP address, as if behind NAT, with no PROXY protocol header and no backend changes.

Day to day, the only configuration is the mapping file of domains and backends. It reloads on change without
dropping anything. An optional settings file covers the rest (listeners, limits), and everything there has a
default.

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

`/etc/hostroute/mappings` (the `mappings` setting of the [config file](#running); the CLI edits the file the
running proxy reads, or the one given with `-f FILE`), one backend per line:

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

You can also edit the file by hand. The running proxy reloads it on every change (inotify) or on `SIGHUP`: once
the program writing it has closed it or renamed it into place, so that a file is not read half written (a new
file left open for more than 2 s is read as it is).
A file that fails to parse is rejected with a log line and the previous mappings stay in effect. So is a deleted
file: the proxy logs it and keeps routing with the current mappings until the file is back. **To withdraw routes
in an emergency,** remove their lines (`hostroute remove DOMAIN`), or empty the file to withdraw them all
(`truncate -s 0 /etc/hostroute/mappings`): new connections for those names are refused at once, while
connections already open run on.
Open connections are never affected by a reload.

## Installing

Install the latest release, or upgrade an installed one to it:

```
curl -fsSL https://raw.githubusercontent.com/hurelhuyag/hostroute/master/install.sh | sudo sh
```

It picks the `.deb` or `.rpm` for the machine (x86_64 or aarch64), checks it against the release's `SHA256SUMS`,
and installs it with apt or dnf, which pull in its dependencies. Read [install.sh](install.sh) first if you
prefer. Then add mappings and start the service:

```
sudo hostroute add example.com,www.example.com 10.0.50.2
sudo systemctl enable --now hostroute
```

Releases ship `.deb` and `.rpm` packages and plain tarballs for x86_64 and aarch64. The packages need glibc 2.28
or newer: Debian 10+, Ubuntu 20.04+, RHEL/Rocky/Alma 8+, Fedora. To install a downloaded package yourself:
`sudo apt install ./hostroute_*_amd64.deb` or `sudo dnf install ./hostroute-*.x86_64.rpm`.

The package does not start the service by itself, because the service takes ports 80 and 443. Upgrades restart a
running instance. `/etc/hostroute/mappings` and `/etc/hostroute/hostroute.conf` are kept across upgrades. On
removal the deb keeps them (purge deletes them) and the rpm saves changed ones as `.rpmsave`.

From a tarball or a source build, put the files where the packages would:

```
sudo install -Dm755 hostroute /usr/bin/hostroute
sudo install -Dm755 contrib/hostroute-routing.sh /usr/libexec/hostroute/hostroute-routing.sh
sudo install -Dm644 contrib/hostroute.service /usr/lib/systemd/system/hostroute.service
sudo install -Dm644 packaging/mappings /etc/hostroute/mappings
sudo install -Dm644 packaging/hostroute.conf /etc/hostroute/hostroute.conf
sudo systemctl daemon-reload && sudo systemctl enable --now hostroute
```

## Running

`hostroute run` takes its settings from `/etc/hostroute/hostroute.conf`. Every setting is optional, and without the
file it runs on the defaults. The package ships a commented copy that lists them all:

```
#mappings = /etc/hostroute/mappings   # the domain -> backend file
#http = [::]:80                       # listeners; repeat a key for several addresses
#tls = [::]:443
#udp = [::]:443                       # QUIC (HTTP/3)
#max-handshakes = 32768               # see Hostile traffic (default 4096 per CPU)
#handshake-timeout = 10
#udp-idle-timeout = 300
#status-socket = /run/hostroute/status.sock
```

Keep the settings in that file: the service, the scheduled certificate check and every `hostroute` command read it
from there. To keep them elsewhere, set `HOSTROUTE_CONFIG=/path/to/hostroute.conf` in `/etc/default/hostroute`: both
systemd units read that file, and every command takes the variable from its environment. (`-c FILE` points a single
command at another file, for manual runs and tests.)

Changing `mappings` takes effect on restart; until then the CLI keeps to the file the running proxy reads (it asks
the proxy over its status socket, as root): `ls` and `check` use that file and say so, and `add` and `remove`
refuse rather than edit a file that routes nothing yet.

- **Listeners:** each TCP port accepts only its own protocol. TLS sent to an `http` port, or plain HTTP to a `tls`
  port, is refused like malformed input. Setting any listener replaces all three defaults, so list every one you
  want.
- **Applying changes:** the limits apply as soon as the file is saved (or on `systemctl reload hostroute`); a
  changed `handshake-timeout` also applies to connections still handshaking. The mappings path, the listeners and
  the status socket apply on restart; restart right after changing `mappings`, since `hostroute add`, `ls` and
  `check` use the new path at once. A file that fails to parse, or an unknown setting, is rejected with a log
  line, and the current settings stay. Every start and reload logs the limits in effect and the most memory they
  allow.
- **Stopping:** `SIGTERM` stops accepting and exits once open connections finish.
- **Failing:** should the proxy ever die, systemd starts it again after a second, however often that happens.

### Network requirements

Backends receive connections from the client's IP, so **their replies must route back through the proxy
host**. This holds when that host is their default gateway, as it is for containers and VMs on a bridge the host
routes for. It does not for a VM bridged to the physical network, whose gateway is the provider's router.

- **LXD containers on a bridge (`lxdbr0`)**: the host is their gateway. Point mappings at the container IPs.
- **Docker Swarm (also inside LXD)**: publish ports with `mode: host`. The default ingress routing mesh
  rewrites the source address, so the real client IP would be lost. Point the mapping at the node, i.e. the
  LXD container IP. Replies go back through Docker's NAT, then the node's default route, to the proxy host.

**A tenant with more than one route** (a second network interface, a public IP of its own, a VPN) must make sure
that replies to visitors leave through the proxy host. If they take another gateway, connections to its sites time
out, although the server is running and reachable from the host. To check, inside the container or VM, with the IP
from the mapping file:

```sh
ip route get 1.1.1.1 from 10.0.50.2      # "via" must show the proxy host's address on the bridge
```

The simplest fix is a default route through the proxy host. If the default route must stay on the other gateway,
send only what comes from the mapped IP through the proxy host (here `10.0.50.1`):

```sh
ip rule add from 10.0.50.2 lookup 100
ip route add default via 10.0.50.1 table 100
```

These commands last until a reboot or a network restart; make them permanent in the tenant's network configuration
(`routing-policy` and `routes` in netplan). They are not enough for a web server in a Docker container inside the
tenant: its replies are routed before Docker's NAT gives them the mapped IP, so the rule does not match them, and
the check above does not show it. Use the default route there. A mapped IPv6 address needs the same with `ip -6`.

`contrib/hostroute-routing.sh` (run as root by the systemd unit before start and after stop) delivers replies
addressed to client IPs to the proxy's sockets instead of forwarding them. It changes exactly this on the host:

| Change | Scope |
|---|---|
| nftables table `inet hostroute`: packets that belong to one of the proxy's transparent sockets get mark `0x4852` | only packets for the proxy's own connections; other traffic, including traffic forwarded to and from containers, is not touched |
| policy rule `fwmark 0x4852 lookup 18514`, and table `18514` routing everything to the local stack (IPv4 and IPv6) | only packets carrying that mark |
| systemd-networkd setting `ManageForeignRoutingPolicyRules=no` (installed by the package as `/usr/lib/systemd/networkd.conf.d/hostroute.conf`; networkd is restarted once on install, where it runs) | networkd otherwise deletes every routing rule it did not create each time it starts (an update restarts it) or reconfigures a link (`netplan apply`): the rule above would go, and every site with it. With this, networkd leaves rules it did not create alone, any program's, not only hostroute's |
| sysctl `net.ipv4.tcp_migrate_req = 1` (kernel 5.14+; covers IPv6 too) | every program on the host that shares a port through `SO_REUSEPORT`: when one of its listeners closes, connections still queued on it move to another listener instead of being reset |
| sysctl `net.ipv4.tcp_tw_reuse = 1` (covers IPv6 too) | TCP connections the host itself opens: the source port of one that ended can be used again after a second instead of a minute. The proxy connects to a backend from the client's IP, so without this one busy client address (CGNAT, a load test) runs out of ports at about 470 new connections a second to one backend, and is refused |

On stop it removes the table, the rule and table `18514`, and leaves the two sysctls on. All of this lives in
the host's network stack: LXD containers and VMs have their own, so nothing inside them (a tenant's nginx, for
example) sees any of it. It only matters if the host itself runs other software that marks packets or uses policy
routing (a Kubernetes network plugin, `wg-quick` with a full tunnel, another transparent proxy), or that relies on
those sysctls being off; check that mark `0x4852` and table `18514` are free there.

**Tenants on the same bridge cannot reach each other through the shared address.** A container calling another
tenant's domain reaches the proxy, which connects to the other container from the caller's own IP. That container
then answers the caller directly over the bridge, bypassing the proxy, and the connection fails (the same happens
for a container calling its own domain). Let tenants reach each other by their internal addresses (for example
with internal DNS), or put tenants on separate subnets, whose replies route back through the host and the proxy.

**A stateful firewall on the proxy host** (ufw, firewalld, anything that tracks connections) works; the
end-to-end and attack tests pass behind one. It has a price: in the benchmark it added about 10% CPU per small
request and about 20% per small QUIC datagram (bulk transfer was unaffected). And its connection table becomes the
first thing a flood fills: every relayed connection and QUIC flow takes two entries, a spoofed packet to an open
port one. `sysctl net.netfilter.nf_conntrack_count net.netfilter.nf_conntrack_max` shows how full it is, and the
kernel logs `nf_conntrack: table full, dropping packet` when it overflows. A firewall in front of the host has
neither cost.

The service runs as an unprivileged dynamic user with only `CAP_NET_ADMIN` (transparent sockets) and
`CAP_NET_BIND_SERVICE` (ports 80 and 443), sandboxed by systemd. Only the routing helper runs as root.

## Recommended backend setup

hostroute hands each connection to the backend untouched, so the backend's web server decides what it serves.
Each tenant's backend should:

- **Serve only its own names, and answer `421` to every other host, on every request.** hostroute routes a
  connection by its first request; a client can ask for another tenant's host later on the same connection, and
  browsers may reuse an HTTP/2 or HTTP/3 connection for another name (see [Limits](#limits)).
- **Present a certificate covering only the names mapped to it.** `hostroute check` verifies this (see
  [Certificate check](#certificate-check)).
- **Read the visitor's IP from the connection** (`$remote_addr` in nginx, `{remote_host}` in Caddy), and pass it on to
  the application behind it in `X-Real-IP` / `X-Forwarded-For`. There is no PROXY protocol header, and no `real_ip`
  or `trusted_proxies` configuration to set up.
- **Have both an IPv4 and an IPv6 address**, so every visitor's IP is preserved (see [Limits](#limits)).
- **Accept connections promptly**: a backend slow to accept is the weak spot under a slow-client flood (see
  [Hostile traffic](#hostile-traffic)).

The examples below, for [nginx](#nginx) and [Caddy](#caddy), are for a tenant whose site is `www.example.com`, with
the bare `example.com` redirecting to it (its mapping line: `example.com,www.example.com 10.0.50.2`) and the
application listening on `127.0.0.1:8080`.

### nginx

```nginx
# A safety net, not used in normal traffic: hostroute only sends connections opened for this backend's own names.
# Should a client ask for some other host later on such a connection, the correct answer is 421. A TLS handshake
# for an unknown name is refused.
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    listen 443 quic reuseport default_server;       # HTTP/3 (QUIC); drop the quic lines if it is not used
    listen [::]:443 quic reuseport default_server;
    http2 on;
    ssl_reject_handshake on;
    return 421;
}

# Plain HTTP, both names: to the site, over HTTPS.
server {
    listen 80;
    listen [::]:80;
    server_name example.com www.example.com;
    return 301 https://www.example.com$request_uri;
}

# The bare domain over HTTPS: to the site. It needs the certificate too: a browser completes the TLS handshake
# before it can be redirected.
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    listen 443 quic;
    listen [::]:443 quic;
    http2 on;
    server_name example.com;

    ssl_certificate     /etc/ssl/example.com/fullchain.pem;   # covers example.com and www.example.com only
    ssl_certificate_key /etc/ssl/example.com/privkey.pem;
    return 301 https://www.example.com$request_uri;
}

# The site.
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    listen 443 quic;
    listen [::]:443 quic;
    http2 on;
    server_name www.example.com;

    ssl_certificate     /etc/ssl/example.com/fullchain.pem;
    ssl_certificate_key /etc/ssl/example.com/privkey.pem;
    add_header Alt-Svc 'h3=":443"; ma=86400';              # tells browsers HTTP/3 is available

    location / {
        proxy_pass http://127.0.0.1:8080;                   # the tenant's application
        proxy_set_header Host $host;
        # $remote_addr is the visitor's own IP (hostroute is transparent); pass it on to the application.
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Checked with nginx 1.28:
- `http://example.com/a?b`, `http://www.example.com/a?b` and `https://example.com/a?b` all redirect (301) to
  `https://www.example.com/a?b`.
- `https://www.example.com/` reaches the application. It gets the visitor's IP in `X-Real-IP` and
  `X-Forwarded-For`, the original `Host`, and `X-Forwarded-Proto: https`.
- A request for another host gets 421, also as the second request on an open HTTP/1.1 connection, and as another
  `:authority` on an HTTP/2 connection.
- A TLS handshake for an unknown name is refused.

### Caddy

The whole `Caddyfile`. Caddy gets and renews the certificates by itself, one per name, through hostroute; HTTP/2,
HTTP/3 and IPv6 are on by default.

```caddy
# A safety net, not used in normal traffic: hostroute only sends connections opened for this backend's own names.
# Should a client ask for some other host later on such a connection, the correct answer is 421 (Caddy's default is
# an empty 200).
http://, https:// {
	respond 421
}

# Plain HTTP, both names: to the site, over HTTPS.
http://example.com, http://www.example.com {
	redir https://www.example.com{uri} 301
}

# The bare domain over HTTPS: to the site.
example.com {
	redir https://www.example.com{uri} 301
}

# The site.
www.example.com {
	reverse_proxy 127.0.0.1:8080 {
		# The visitor's own IP (hostroute is transparent). Caddy sets Host, X-Forwarded-For and X-Forwarded-Proto
		# by itself.
		header_up X-Real-IP {remote_host}
	}
}
```

Checked with Caddy 2.11: everything listed for nginx above, the 421 also on an open HTTP/3 connection, and
certificates issued through hostroute by both the HTTP and the TLS challenge (against Let's Encrypt's test server,
Pebble).

## How it works

- One event loop per CPU, pinned. Each has its own `SO_REUSEPORT` listeners, steered by `SO_INCOMING_CPU`.
  Workers share nothing except the mapping table.
- TCP:
  1. `TCP_DEFER_ACCEPT` wakes the proxy only when the first bytes have arrived. On a TLS port it reads the
     ClientHello, on a plain-HTTP port the request line and headers up to `Host`, even when they span several
     TLS records or reads. The port decides which; other bytes are refused, never guessed at.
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

Timeouts: 10 s for a TCP client to send its first bytes and for the backend to accept (`handshake-timeout`). 5 s
for a QUIC ClientHello. UDP flows end after 300 s of silence (`udp-idle-timeout`), or 30 s while the proxy is
draining. Relayed TCP connections have no idle timeout, like NAT: a quiet WebSocket stays up for as long as both ends
keep it. A peer that vanishes is detected by TCP keepalive after about 7 minutes.

## Hostile traffic

- **Refused connections are reset (RST), never answered.** This covers an unknown name, malformed first bytes
  (including the wrong protocol for the port, and a TLS or QUIC server name that is not a valid hostname), a
  timeout, and an unreachable backend. Only a request that carries no name at all goes to `*`. Not a byte is sent
  back, and unlike a normal close, a reset leaves no TIME_WAIT socket on the proxy, so scanners cannot pile those up. The proxy never answers a UDP datagram on its
  own either, so it cannot be used for reflection or amplification.
- **Slow clients:** a TCP client gets 10 s and 64 reads to deliver its first bytes. At most 4096 connections per CPU
  may be in that phase at once (`max-handshakes` sets the total; each buffers up to 16 KB, so the default
  bounds that memory to 64 MB per CPU, and the startup log prints the bound in effect). Beyond that the oldest is
  reset, whatever its source address. Real clients finish in milliseconds, so under a slowloris flood the oldest
  are the attacker's and real clients keep getting through. Clients that connect and send nothing are held by the
  kernel (`TCP_DEFER_ACCEPT`), not the proxy. SYN floods are the kernel's job (syncookies).
  - There is no per-IP limit, on purpose. Thousands of real users can share one IPv4 address (mobile carriers,
    CGNAT, offices), while an attacker spreads over many addresses (a botnet, or an IPv6 /64).
  - The handshake phase lasts until the backend accepts. If a backend is slow to accept while a flood is underway,
    real connections waiting on it are among the oldest and can be reset. Keep backends quick to accept, or raise
    `max-handshakes`.
- **Spoofed QUIC:** Initial keys are public, so a spoofed source can open a flow. A new flow therefore stays
  unconfirmed until the client sends a packet addressed to the connection ID the backend chose, which only a
  client that really receives the backend's replies knows (or one the backend's owner tells, see
  [Limits](#limits)). Unconfirmed flows live 10 s. Each worker keeps at most 2048 unconfirmed and 1024 incomplete
  flows, evicting the oldest, so under a flood real clients still get through. Until a flow is confirmed, its
  backend's packets reach the client only up to three times the bytes the client sent (QUIC's anti-amplification
  rule, RFC 9000 §8.1), so a spoofed Initial cannot turn the proxy's address into a reflector. Compliant QUIC
  servers, nginx included, stay within this on their own; it only stops one that does not, and `hostroute status`
  shows the bytes it held back. The one exception is a new flow from an address that already has a confirmed one
  to the same backend: that address is proven, and holding packets back would stall the confirmed connection. A
  spoofed Initial alone cannot take a connection away either: a confirmed flow keeps its client's address and
  packets whatever Initials arrive from that address. A new connection from it (a reused port) is served beside
  the old one and takes the address over when it is confirmed itself.
- **Exhaustion:** each worker gets an equal share of the file descriptor limit (`LimitNOFILE`). At its share it
  resets new connections and drops new QUIC flows, and logs that it is at the limit. A connection is refused at
  the door; it never fails halfway because a pipe or backend socket could not be opened.
- **Fairness:** every handler has a work budget (connections accepted, datagrams read, bytes moved per call).
  Leftover work resumes on the next pass, so one flood or one fast connection cannot stall the other
  connections or the timers of its worker.
- **Memory:** every queue is bounded, including what an unfinished QUIC handshake may buffer (16 KB, 256 CRYPTO
  fragments). Timer queues drop entries of finished flows once they exceed twice the number that can be live.
- **Plain HTTP is routed at the `Host` line**, usually the first header, so large header blocks (big cookies) are
  neither waited for nor scanned. Up to that line, what backends are known to read differently than the proxy is
  refused, not guessed at: whitespace before a header colon, folded header lines (including a folded `Host`
  value), an invalid host, or a request line naming another host than `Host`. The proxy does not validate the rest
  of the request: a carriage return in the middle of a line, for one, is passed on, for the backend to reject.
  Headers after `Host`, and later requests on the same connection, are the backend's to judge: hostroute routes
  connections, not requests.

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
- **QUIC** has no competitor to compare with, so the benchmark compares it with hostroute's own TCP numbers from
  the same run (synthetic QUIC-shaped datagrams, both directions). Bulk datagrams, sent and received in batches
  (GSO and GRO), cost about 1.5 times the CPU per byte of spliced TCP. A single small datagram costs about a
  third of a small TCP request (which is several packets). Nearly all of it is the kernel's per-packet work: the
  proxy makes 2.4 system calls per datagram.

Setup, reproducible with `tests/bench/run.sh` (`PROXY_CORES`, `ROUNDS`, `DURATION`):
- **Machine:** one Intel i7-1355U laptop (12 threads, mixed performance and efficiency cores), Linux 7.0, one
  Docker container.
- **Network:** client, proxy and origin in separate network namespaces joined by veth links.
- **CPU split:** each proxy pinned to the same single core. The origin (nginx serving files over TLS 1.3, ECDSA
  P-256) got 5 cores and the load generator (`wrk`) 6, so the proxy is the bottleneck.
- **Method:** 15 s per test, 3 rounds alternating between targets, median reported.
- **Caveat:** the laptop ran a desktop session and other work during the runs, so treat differences under ~10% as
  noise.

## Status

`sudo hostroute status` shows what the running proxy is doing now, and its counters since it started:

```
hostroute 0.2.0, up 3d 4h, 12 workers
mappings: /etc/hostroute/mappings, 12 names, loaded 2h 13m ago (no failed reloads)
limits: 49152 handshaking connections (4096 per worker, at most 768 MB of buffers), handshake timeout 10s, ...

Now
  TCP connections   1234 relaying, 12 handshaking
  QUIC flows        56 (50 confirmed, 4 unconfirmed, 2 handshaking)
  descriptors       2560 of 523260 in use (0.5%), pipes 40 busy, 64 pooled

Since start                      HTTP        TLS       QUIC
  connections                   12.3k     618.2k      45.1k
  relayed                       12.1k     615.0k      44.8k
  not relayed                     203       3204        301
  relayed TCP connections ended: 627.1k closed, 312 reset; 1021 clients left before naming a host
  QUIC flows confirmed: 44.6k; backend bytes withheld from unconfirmed clients (3x limit): 0 B

Refused TCP connections, since start
  no mapping for the name                                              2981
  backend refused the connection                                        223

Dropped QUIC flows, since start
  no mapping for the name                                               298
  ClientHello never completed                                             3

Backends (totals since start; OPEN is now)
  BACKEND                        OPEN    CONNS    FLOWS TO BACKEND  TO CLIENT CONNECT AVG/MAX  FAILED  NAMES
  10.0.50.2:443                   912   501.2k   40.3k     1.2 GB    45.3 GB  0.10ms/6.51ms       0  example.com, www.example.com
  10.0.50.3:8443                   41    12.0k       0   812.4 MB     2.1 GB  0.07ms/1.20ms     223  api.example.com

Backend connect failures, since start
  10.0.50.3:8443               223 refused
```

- **Now** is the state at this moment.
- **Since start** counts everything since the proxy started. Nothing is kept across restarts, and nothing is
  written anywhere: the numbers are gathered from the workers only when you ask.
- **Refusals and drops** are listed by reason, so a wave of unknown names, a slowloris flood or a failing backend
  shows up by name.
- **Per backend** (one row per address, with the names mapped to it): open connections and flows, totals, traffic
  each way, how long the backend took to accept (average and slowest), and connect failures by kind. In a terminal
  a row stays one line, cut at the screen's edge like a process list in `top`; piped or redirected, it lists every
  name. To keep it on screen and refreshing, use `sudo watch -n 2 hostroute status`.
- **Per request numbers** (status codes, URLs, response times) are not available: hostroute never reads past the
  first request, and the rest is inside TLS. Those belong to the backends' own logs.

The proxy answers on a Unix socket, `/run/hostroute/status.sock` (the `status-socket` setting), that only root
and the proxy's own user may use; the proxy checks the caller too. There is no network listener.

## Certificate check

`hostroute check` connects to every mapped name's backend the way a browser does (the name as SNI), and to the `*`
fallback's with a name no mapping takes, reads the certificate each presents, and reports the configurations that let browsers send one backend's requests to another
(see connection reuse under [Limits](#limits)):

```
hostroute: unsupported config: same TLS certificate (sha256 22:16:6A:8E:E2:13:B3:E2…, for *.example.test,
  example.test) on different backends: example.test, www.example.test → 10.10.0.5:443; api.example.test →
  10.10.0.6:8443. Browsers may reuse one connection for all of these names and send their requests, cookies
  included, to the wrong backend; serve a shared certificate from one backend only, and map all its names there
hostroute: unsupported config: the certificate 10.0.50.2:443 presents for a.com (sha256 …) also covers b.com →
  10.0.50.3:443. Browsers may send those names' requests, cookies included, to 10.0.50.2:443; give it a certificate
  covering only names mapped to it
hostroute: cannot check new.example.com at 10.0.50.7:443: no certificate presented (no TLS server there, or the
  handshake failed)
hostroute: checked 12 names on 5 backends (1 could not be checked): 2 unsupported configs
```

It only reports, never blocks: a backend that is down or renewing its certificate must not cut off a working tenant.
A backend that refuses TLS connections is noted as having no TLS server, not a failure: browsers cannot reuse a
connection there either, so HTTP-only tenants check clean. Exit status: 0 nothing found, 1 an unsupported config,
2 an incomplete check (some names could not be checked, or the check could not run). It checks the mapping file
the proxy uses. It reads certificates over TCP (TLS); a backend that serves QUIC with another certificate than over
TCP, or QUIC only, is not checked there (browsers reach HTTP/3 through a TCP connection or DNS first, and backends
normally present one certificate on both).

The packaged `hostroute-check.timer` runs it a minute after the service starts and then hourly, as an unprivileged
sandboxed job; read it with `journalctl -u hostroute-check`. Status 1 or 2 leaves `hostroute-check.service`
failed, which monitoring sees. It needs the `openssl` command, and costs one TLS handshake per mapped name (about
2 s for 200 names). The proxy itself never runs it.

## Limits

- QUIC connection migration (the client changing IP or port mid-connection) is not followed. The client falls
  back to a new connection.
- **One QUIC connection per client address at a time.** A client that runs two connections from one UDP socket
  keeps only one of them: while the first is in use the second's packets are dropped, and once the second is
  established the first ends. Browsers and common HTTP/3 clients open a socket per connection.
- **QUIC on a host with several public IPs:** a client that reaches the same backend through two of them from the
  same source IP and port can lose the first connection. Clients, and the NATs in front of them, rarely do this.
- **Backends must use QUIC connection IDs** of at least 4 bytes, as nginx, Caddy, HAProxy and the common QUIC
  libraries do by default. The proxy tells a client's connections apart, and a real client from a spoofed
  address, by the ID the backend chose. QUIC to a backend without one is not relayed beyond the first packets,
  and its clients fall back to TCP. IDs of 1 to 3 bytes are relayed, but are short enough to match by chance: a
  client's (encrypted) packets can then reach another tenant's backend, and its connection ends. A client's first
  packet must likewise carry an ID of at least 8 bytes, as QUIC requires; shorter ones are dropped.
- **A hostile tenant can end another tenant's quiet QUIC connections.** Its backend chooses the connection ID that
  confirms a new flow, so it can tell that ID to an accomplice who sends packets with a visitor's address. The
  proxy then takes the visitor to have opened a new connection, to the hostile tenant. The visitor's old
  connection ends and the browser opens another; packets it still sends on the old one can reach the hostile
  tenant, encrypted with keys that tenant does not have. It takes a network that lets spoofed packets out, the
  visitor's exact IP and port, and a connection quiet for at least 2 s. The proxy cannot rule it out: QUIC
  encrypts the connection IDs agreed on later, so it cannot always tell which connection a packet belongs to. TCP
  is not affected.
- **UDP source addresses are taken as they arrive**, and the backend sees them as the client's. Packets from
  outside claiming one of your own internal addresses as source are a matter for the firewall or router in front
  (ingress filtering, reverse-path filtering), like every spoofed packet.
- HTTP/2 over cleartext with prior knowledge (`h2c`) has no Host header and goes to `*`.
- **Routing is decided once per connection**, by its first request or TLS handshake; later requests on the same
  connection go to the same backend whatever their `Host`. Browsers never reuse an HTTP/1.1 connection for
  another name. Over HTTP/2 and HTTP/3 they do (connection coalescing), when the name resolves to the same IP,
  which every tenant here shares, and the certificate the backend presented also covers it: a wildcard or a
  certificate listing several tenants' names. Those requests then reach the backend of the connection's first
  name. So give each backend a certificate covering only the names mapped to it; to share one certificate across
  tenants, serve it from one backend, map all its names there, and forward from that backend. `hostroute check`
  verifies this (see [Certificate check](#certificate-check)). Every backend must also answer
  `421 Misdirected Request` for hosts it doesn't serve, on every request: that stops a coalesced browser request
  (the browser retries on a new connection, which the proxy routes correctly), and a client that sends another
  tenant's `Host` on a second request of a plain-HTTP or TLS keep-alive connection. A catch-all server or
  site block does it; see [Recommended backend setup](#recommended-backend-setup).
- **Upgrading** with `systemctl restart` stops accepting new connections until the old process has drained (its
  open connections finished, or `TimeoutStopSec`, 60 s, passed) and the new one has started. Settings and
  mappings changes need no restart.
- **One backend address per mapping line.** A mapping line takes a single IP. Once the proxy has an IPv6 address
  in DNS (an AAAA record), visitors using the IP version the backend's mapped address lacks reach it from the
  proxy's own address, not their own. Until then (A records only), every visitor arrives over IPv4 and this
  never happens.

## Tests

```
cargo test                    # unit tests and mutation fuzzing of every parser (FUZZ_SCALE=300 for a deep run)
tests/e2e/run.sh              # Docker (privileged): real namespaces, nftables, TLS/HTTP/QUIC/IPv6, reload, drain
tests/e2e/run.sh torture      # attacks under load, with socket and exact live-heap leak checks
tests/e2e/run.sh systemd      # the shipped unit under a real systemd: unprivileged, sandboxed, reload, crashes
tests/bench/run.sh            # benchmark against nginx and HAProxy (see Benchmark)
tests/packages.sh DIST        # the built .deb and .rpm, installed with apt and dnf on clean systems (on release)
tests/install_test.sh         # install.sh against the published releases: install, upgrade, tampered download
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
