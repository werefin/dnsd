# dnsd

A small DNS server for our own machines. You list names and IPs in a file, in
the same format as `/etc/hosts`. dnsd answers those names, and the reverse
(IP --> name) as well. Every other name is forwarded to normal upstream resolvers,
so machines can use dnsd as their only DNS server.

- Reads `/etc/hosts`-style records: IPv4, IPv6, several names per IP, and wildcards (`*.apps.internal`).
- Knows that a server can be on several networks: list it once per network, and each client gets
  the address it can reach (say, the VPN address for VPN users and the LAN address for the LAN).
- Gives web apps their own names: with `http://127.0.0.1:8081  shop.internal` in the file, typing
  `shop.internal` in a browser opens the app on port 8081. See [Web apps](#web-apps).
- Answers reverse lookups (PTR) automatically: the first name on a line is the one returned.
- Reloads within 2 seconds of the file changing, or immediately on `SIGHUP`. If an edit has a
  mistake, dnsd logs it and keeps serving the last good records.
- Answers over UDP and TCP, with EDNS. Large answers are truncated correctly so clients retry over TCP.
- Answers only private and loopback networks by default, so it can't become an open resolver.
- One static binary. Its only dependency beyond the standard library is Go's own `golang.org/x/net/dns/dnsmessage`.

## Records file

```
# IP          names...
10.0.0.10     db.internal   postgres.internal
fd00::10      db.internal
10.0.0.20     *.apps.internal
```

See `hosts.example`. Names are case-insensitive. A wildcard covers any name below it
(`shop.apps.internal`, `a.b.apps.internal`), but not `apps.internal` itself.

**A server on several networks.** List it once per network:

```
192.168.1.10    grafana.internal     # on the LAN
10.8.0.10       grafana.internal     # on the VPN
```

When one of a name's addresses is dnsd's own address on the way to the client, the client gets
just that one: VPN users (and networks routed through the VPN) get 10.8.0.10, LAN users get
192.168.1.10. For any other name with several addresses, clients get them all, in rotating order.

## Web apps

DNS turns a name into an IP address, never into a port, so on its own it can't send
`shop.internal` to the app on port 8081. Run dnsd with `-http 10.0.0.2:80` (this server's own
address) and write the app's web address in place of an IP:

```
# web address           names...
http://127.0.0.1:8081   shop.internal
http://127.0.0.1:3000   grafana.internal   metrics.internal
http://10.0.0.30:8080   *.dev.internal
```

Those names then resolve to 10.0.0.2, where dnsd passes each request on to the app the name
belongs to: `http://shop.internal/cart` is served by `http://127.0.0.1:8081/cart`. WebSockets,
streaming and apps on other machines work too, and a new line applies within 2 seconds.

- The app sees the name the browser used in the `Host` header, so its links and redirects work.
- Only clients inside `-allow` are served, as for DNS.
- A name is either an address or an app, not both.

**It's plain HTTP.** Browsers that try HTTPS first fall back to HTTP when nothing answers on
port 443. In "HTTPS-only" mode they show a warning first, which can be accepted per site.

**A browser ignores dnsd.** It uses its own "Secure DNS" (DNS-over-HTTPS), which knows none of
these names: turn it off, or set it to use the system's DNS.

**The app says "Blocked request" or "Invalid host header".** Some development servers reject
names they don't know: allow the name in the app (for Vite, `server.allowedHosts`).

**Names under a real domain**, such as `shop.example.com`, work, but dnsd's clients see this
answer instead of the real one.

## How a query is answered

1. **Clients outside `-allow` get REFUSED.**
2. **A name or IP in the records file** gets its records. If the name exists but has no
   record of the requested type (for example AAAA for an IPv4-only name), the reply is
   an empty NOERROR.
3. **An unknown name inside one of the `-zones`** gets NXDOMAIN. Internal names never leak upstream.
4. **Anything else** is forwarded unchanged to the first `-upstream` resolver that answers.
   If none answer, the client gets SERVFAIL.

We recommend `internal` as the zone: it is the top-level domain reserved for private networks.

## Replacing dnsmasq

| dnsmasq | dnsd |
|---|---|
| `address=/grafana.internal/10.0.0.10` | `10.0.0.10  grafana.internal` in the records file (add `*.grafana.internal` for names below it) |
| names in `/etc/hosts` | the records file: dnsd doesn't read `/etc/hosts` |
| `server=1.1.1.1`, `no-resolv` | `-upstream 1.1.1.1` |
| `listen-address=` | `-listen`, with a port: `-listen 127.0.0.1:53,10.0.0.2:53` |
| `bind-dynamic` | not needed: the service retries until every `-listen` address exists |
| `localise-queries` | built in, for every name: see "A server on several networks" |
| editing the config, then a restart | editing the records file: applied within 2 seconds |

Not in dnsd: DHCP, and a cache for forwarded answers (clients' own resolvers cache them).

Switch over with `sudo systemctl disable --now dnsmasq && sudo systemctl enable --now dnsd`, and back
the same way.

## Install

```sh
go install github.com/werefin/dnsd@latest   # needs Go 1.26+, or: go build -o dnsd .
sudo install "$(go env GOPATH)/bin/dnsd" /usr/local/bin/
sudo install -D -m 644 hosts.example /etc/dnsd/hosts    # then edit it
dnsd -check -hosts /etc/dnsd/hosts      # validate before starting
sudo cp dnsd.service /etc/systemd/system/    # then adjust the flags in ExecStart
sudo systemctl enable --now dnsd
```

Then point clients at the server's IP: in their network or DHCP settings, or in
`/etc/resolv.conf` with `nameserver <server-ip>`.

**"bind: address already in use" on port 53.** On Ubuntu and Debian, systemd-resolved
already listens on 127.0.0.53:53. Either listen on the server's LAN address only
(`-listen 10.0.0.2:53`), or set `DNSStubListener=no` in `/etc/systemd/resolved.conf`
and restart systemd-resolved.

**"bind: address already in use" on port 80.** Another web server already listens there. Give
it another port and list it in the records file like any other app.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `-hosts` | `/etc/dnsd/hosts` | records file |
| `-listen` | `:53` | addresses to serve on, comma-separated (UDP and TCP) |
| `-upstream` | `1.1.1.1,8.8.8.8` | resolvers for all other names; empty disables forwarding |
| `-zones` | none | domains we own: unknown names in them get NXDOMAIN |
| `-allow` | loopback + private ranges | networks allowed to query |
| `-ttl` | `60` | TTL of local answers, in seconds |
| `-http` | off | this server's IP and port to serve the [web apps](#web-apps) on, such as `10.0.0.2:80` |
| `-log` | off | log every query and web request |
| `-check` | | validate the file and flags, then exit |

## Testing

```sh
go test -race ./...
dig @<server-ip> db.internal
dig @<server-ip> -x 10.0.0.10
curl -H 'Host: shop.internal' http://<server-ip>/
```

## License

MIT, see [LICENSE](LICENSE).
