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

// records is one loaded snapshot of the records file; it is never modified
// after loading: a reload builds a new snapshot and swaps it in atomically
type records struct {
	addrs  map[string][]netip.Addr // lower-case FQDN ("db.internal.") --> its addresses
	apps   map[string]*url.URL     // FQDN of a web app --> where dnsd's web proxy sends its requests
	names  map[netip.Addr]string   // address --> canonical (first listed) name, for reverse lookups
	parent map[string]bool         // ancestors of listed names ("apps.internal." for "*.apps.internal.")
	serial uint32                  // load time, used as the SOA serial
	stamp  string                  // modification time and size of the file version loaded
}

// parseRecords reads the familiar /etc/hosts format, plus wildcards and web apps
func parseRecords(r io.Reader) (*records, error) {
	rs := &records{
		addrs:  map[string][]netip.Addr{},
		apps:   map[string]*url.URL{},
		names:  map[netip.Addr]string{},
		parent: map[string]bool{},
		serial: uint32(time.Now().Unix()),
	}
	sc := bufio.NewScanner(r)
	for line := 1; sc.Scan(); line++ {
		text, _, _ := strings.Cut(sc.Text(), "#")
		fields := strings.Fields(text)
		if len(fields) == 0 {
			continue
		}
		ip, app, err := parseTarget(fields[0])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if len(fields) == 1 {
			return nil, fmt.Errorf("line %d: no names given for %s", line, fields[0])
		}
		for _, field := range fields[1:] {
			name, err := canonical(field, true)
			if err == nil {
				err = rs.add(name, ip, app)
			}
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", line, err)
			}
		}
	}
	return rs, sc.Err()
}

// parseTarget reads the first field of a line: an IP address, or the web address of an app
func parseTarget(field string) (netip.Addr, *url.URL, error) {
	if !strings.Contains(field, "://") {
		ip, err := netip.ParseAddr(field)
		if err != nil || ip.Zone() != "" {
			err := fmt.Errorf("%q is not an IP address, nor a web address such as http://127.0.0.1:8080", field)
			return netip.Addr{}, nil, err
		}
		return ip.Unmap(), nil, nil
	}
	u, err := url.Parse(field)
	web := err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != ""
	if !web || u.RawQuery != "" || u.Fragment != "" {
		return netip.Addr{}, nil, fmt.Errorf("%q is not a web address such as http://127.0.0.1:8080", field)
	}
	return netip.Addr{}, u, nil
}

// add records one name of a line, at ip or as the web app at app;
// a name is either an address or an app, never both
func (rs *records) add(name string, ip netip.Addr, app *url.URL) error {
	shown := strings.TrimSuffix(name, ".")
	_, isAddr := rs.addrs[name]
	prev := rs.apps[name]
	switch {
	case (app != nil && isAddr) || (app == nil && prev != nil):
		return fmt.Errorf("%s is listed both with an IP address and with a web address", shown)
	case app != nil && prev != nil && prev.String() != app.String():
		return fmt.Errorf("%s is already the app at %s", shown, prev)
	}
	rs.markParents(name)
	if app != nil {
		rs.apps[name] = app
		return nil
	}
	if !slices.Contains(rs.addrs[name], ip) {
		rs.addrs[name] = append(rs.addrs[name], ip)
	}
	if _, taken := rs.names[ip]; !taken && !strings.HasPrefix(name, "*.") {
		rs.names[ip] = name // first name listed for an address answers its reverse lookups
	}
	return nil
}

// markParents notes the names above name ("b.c." and "c." for "a.b.c."), which
// exist even without records of their own
func (rs *records) markParents(name string) {
	for p := name; strings.Count(p, ".") > 1; {
		_, p, _ = strings.Cut(p, ".")
		rs.parent[p] = true
	}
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

// find returns the entry of the records file that answers for name: name
// itself, or else the closest wildcard above it ("*.b.c." before "*.c.")
func (rs *records) find(name string) (string, bool) {
	listed := func(key string) bool {
		_, ok := rs.addrs[key]
		return ok || rs.apps[key] != nil
	}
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
