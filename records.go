package main

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// records is one loaded snapshot of the records file. It is never modified
// after loading: a reload builds a new snapshot and swaps it in atomically
type records struct {
	addrs  map[string][]netip.Addr // lower-case FQDN ("db.internal.") --> its addresses
	apps   map[string]*url.URL     // FQDN of a web app --> where dnsd's web proxy sends its requests
	names  map[netip.Addr]string   // address --> canonical (first listed) name, for reverse lookups
	parent map[string]bool         // ancestors of listed names ("apps.internal." for "*.apps.internal.")
	serial uint32                  // load time, used as the SOA serial
	stamp  string                  // modification time and size of the file version loaded
}

// parseRecords reads the familiar /etc/hosts format, plus wildcards and web apps:
//
//	10.0.0.10              db.internal  postgres.internal   # comments are fine
//	fd00::10               db.internal
//	10.0.0.20              *.apps.internal
//	http://127.0.0.1:8081  shop.internal    # a web app, served through dnsd -http
func parseRecords(r io.Reader) (*records, error) {
	rs := &records{addrs: map[string][]netip.Addr{}, apps: map[string]*url.URL{}, names: map[netip.Addr]string{},
		parent: map[string]bool{}, serial: uint32(time.Now().Unix())}
	sc := bufio.NewScanner(r)
	for line := 1; sc.Scan(); line++ {
		text, _, _ := strings.Cut(sc.Text(), "#")
		fields := strings.Fields(text)
		if len(fields) == 0 {
			continue
		}
		var (
			ip  netip.Addr
			app *url.URL
			err error
		)
		if strings.Contains(fields[0], "://") {
			u, err := url.Parse(fields[0])
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" {
				return nil, fmt.Errorf("line %d: %q is not a web address such as http://127.0.0.1:8080", line, fields[0])
			}
			app = u
		} else if ip, err = netip.ParseAddr(fields[0]); err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("line %d: %q is not an IP address, nor a web address such as http://127.0.0.1:8080", line, fields[0])
		}
		if len(fields) == 1 {
			return nil, fmt.Errorf("line %d: no names given for %s", line, fields[0])
		}
		ip = ip.Unmap()
		for _, field := range fields[1:] {
			name, err := canonical(field, true)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", line, err)
			}
			for p := name; strings.Count(p, ".") > 1; {
				_, p, _ = strings.Cut(p, ".")
				rs.parent[p] = true
			}
			switch _, isHost := rs.addrs[name]; {
			case isHost && app != nil, rs.apps[name] != nil && app == nil:
				return nil, fmt.Errorf("line %d: %s is listed both with an IP address and with a web address", line, field)
			case rs.apps[name] != nil && rs.apps[name].String() != app.String():
				return nil, fmt.Errorf("line %d: %s is already the app at %s", line, field, rs.apps[name])
			case app != nil:
				rs.apps[name] = app
				continue
			}
			if !slices.Contains(rs.addrs[name], ip) {
				rs.addrs[name] = append(rs.addrs[name], ip)
			}
			if _, taken := rs.names[ip]; !taken && !strings.HasPrefix(name, "*.") {
				rs.names[ip] = name
			}
		}
	}
	return rs, sc.Err()
}

// canonical validates a domain name and returns it lower-cased with a trailing dot
func canonical(name string, wildcardOK bool) (string, error) {
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	if n == "" || len(n) > 240 {
		return "", fmt.Errorf("invalid name %q", name)
	}
	labels := strings.Split(n, ".")
	for i, l := range labels {
		if l == "*" && i == 0 && wildcardOK && len(labels) > 1 {
			continue
		}
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' ||
			strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return "", fmt.Errorf("invalid name %q", name)
		}
	}
	return n + ".", nil
}

// find returns the entry of the records file that answers for name: the name
// itself, or else the closest wildcard above it ("*.b.c." before "*.c.")
func (rs *records) find(name string) (string, bool) {
	listed := func(key string) bool { _, ok := rs.addrs[key]; return ok || rs.apps[key] != nil }
	if listed(name) {
		return name, true
	}
	for rest := name; ; {
		_, parent, ok := strings.Cut(rest, ".")
		if !ok || parent == "" {
			return "", false
		}
		if listed("*." + parent) {
			return "*." + parent, true
		}
		rest = parent
	}
}

// reverseName turns "10.0.0.10.in-addr.arpa." back into 10.0.0.10, and the
// 32-nibble ip6.arpa form back into an IPv6 address
func reverseName(name string) (netip.Addr, bool) {
	if s, ok := strings.CutSuffix(name, ".in-addr.arpa."); ok {
		parts := strings.Split(s, ".")
		if len(parts) != 4 {
			return netip.Addr{}, false
		}
		slices.Reverse(parts)
		ip, err := netip.ParseAddr(strings.Join(parts, "."))
		return ip, err == nil && ip.Is4()
	}
	if s, ok := strings.CutSuffix(name, ".ip6.arpa."); ok {
		nibbles := strings.Split(s, ".")
		if len(nibbles) != 32 {
			return netip.Addr{}, false
		}
		var b [16]byte
		for i, n := range nibbles { // nibbles[0] is the lowest nibble of the address
			v, err := strconv.ParseUint(n, 16, 8)
			if err != nil || len(n) != 1 {
				return netip.Addr{}, false
			}
			b[15-i/2] |= byte(v) << (4 * (i % 2))
		}
		return netip.AddrFrom16(b), true
	}
	return netip.Addr{}, false
}
