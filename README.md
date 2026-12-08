## dnsd

<img src="logo.svg" width="96" alt="dnsd logo">

A small DNS server for your own machines. List names and IPs in a file in the `/etc/hosts`
format: dnsd answers them, and their reverse lookups, and forwards every other name to public
resolvers, so it can be a network's only DNS server.

- Applies edits to the file within 2 seconds, and keeps the last good version if an edit has a mistake
- Wildcards (`*.apps.internal`), IPv4 and IPv6, UDP and TCP
- A server on several networks (say a LAN and a VPN) is listed once per network: each client gets the address it can reach
- Optional web routing: `http://127.0.0.1:8081  shop.internal` makes `shop.internal` open the app on port 8081
- Answers only private networks by default, so it can't become an open resolver
- A single binary, nothing else to install

### Records file

```
# IP or web address      names...
10.0.0.10                db.internal  postgres.internal
fd00::10                 db.internal
10.0.0.20                *.apps.internal
192.168.1.10             grafana.internal     # this server on the LAN
10.8.0.10                grafana.internal     # and on the VPN
http://127.0.0.1:8081    shop.internal        # a web app, needs -http
```

Unlisted names inside `-zones` get "no such name" instead of being forwarded. Web apps need
`-http 10.0.0.2:80` (this server's own address): their names resolve to it, and dnsd passes each
request on to the app.

### Install

```sh
git clone https://github.com/werefin/dnsd && cd dnsd
go build -o dnsd .                                    # needs Go 1.26+
sudo install dnsd /usr/local/bin/
sudo install -D -m 644 hosts.example /etc/dnsd/hosts  # then edit it
sudo cp dnsd.service /etc/systemd/system/             # then adjust the flags in ExecStart
sudo systemctl enable --now dnsd
dig @<server-ip> db.internal
```

Then point clients at the server's IP. If port 53 is already taken by systemd-resolved, listen on
the server's own address: `-listen 10.0.0.2:53`.

### Flags

| Flag | Default | Meaning |
|---|---|---|
| `-hosts` | `/etc/dnsd/hosts` | records file |
| `-listen` | `:53` | addresses to serve on, comma-separated |
| `-upstream` | `1.1.1.1,8.8.8.8` | resolvers for all other names; empty disables forwarding |
| `-zones` | none | domains you own: unlisted names in them aren't forwarded |
| `-allow` | private networks | networks allowed to query |
| `-ttl` | `60` | TTL of local answers, in seconds |
| `-http` | off | this server's IP and port to serve web apps on |
| `-log` | off | log every query and web request |
| `-check` | | validate the file and flags, then exit |

### License

MIT
