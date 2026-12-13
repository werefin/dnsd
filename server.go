package main

import (
	"encoding/binary"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"

	"golang.org/x/net/dns/dnsmessage"
)

// By default only loopback and private networks may query, so a server whose
// port 53 is accidentally exposed doesn't become an open resolver
const defaultAllow = "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7,fe80::/10"

type server struct {
	records  atomic.Pointer[records]
	webIP    netip.Addr     // what web app names resolve to: this server, where -http listens
	upstream []string       // host:port of resolvers for every other name
	zones    []string       // domains we own, as FQDNs, longest first
	allow    []netip.Prefix // who may query us at all
	ttl      uint32
	verbose  bool
	forwards *limiter      // caps upstream queries in flight per client
	udpSlots chan struct{} // bounds concurrent UDP queries
	tcpSlots chan struct{} // bounds open TCP connections
}

func newServer(upstream, zones, allow string, ttl uint32, verbose bool) (*server, error) {
	s := &server{
		ttl:      ttl,
		verbose:  verbose,
		forwards: newLimiter(),
		udpSlots: make(chan struct{}, 4096),
		tcpSlots: make(chan struct{}, 512),
	}
	for _, u := range split(upstream) {
		host, _, err := net.SplitHostPort(u)
		if err != nil {
			host, u = u, net.JoinHostPort(u, "53") // no port given: use 53
		}
		if _, err := netip.ParseAddr(host); err != nil {
			return nil, fmt.Errorf("-upstream: %q must be an IP address, not a name", host)
		}
		s.upstream = append(s.upstream, u)
	}
	for _, z := range split(zones) {
		z, err := canonical(z, false)
		if err != nil {
			return nil, fmt.Errorf("-zones: %w", err)
		}
		s.zones = append(s.zones, z)
	}
	slices.SortFunc(s.zones, func(a, b string) int { return len(b) - len(a) })
	for _, a := range split(allow) {
		p, err := parsePrefix(a)
		if err != nil {
			return nil, fmt.Errorf("-allow: %w", err)
		}
		s.allow = append(s.allow, p)
	}
	return s, nil
}

// split reads a comma- or space-separated flag value
func split(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}

// parsePrefix accepts a network (10.0.0.0/8) or a single address (10.0.0.1)
func parsePrefix(s string) (netip.Prefix, error) {
	if ip, err := netip.ParseAddr(s); err == nil {
		ip = ip.Unmap()
		return netip.PrefixFrom(ip, ip.BitLen()), nil
	}
	return netip.ParsePrefix(s)
}

// handle answers one query and returns the wire-format response, or nil to stay silent
func (s *server) handle(req []byte, from netip.Addr, udp bool) []byte {
	if len(req) < 12 || req[2]&0x80 != 0 {
		return nil // too short to answer, or a response someone sent us: ignore
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(req); err != nil || len(msg.Questions) != 1 {
		h := dnsmessage.Header{ID: binary.BigEndian.Uint16(req), Response: true, RCode: dnsmessage.RCodeFormatError}
		out, _ := (&dnsmessage.Message{Header: h}).Pack()
		return out
	}
	q := msg.Questions[0]
	name := strings.ToLower(q.Name.String())
	zone := s.zoneOf(name)
	resp := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 msg.ID,
			Response:           true,
			OpCode:             msg.OpCode,
			RecursionDesired:   msg.RecursionDesired,
			RecursionAvailable: len(s.upstream) > 0,
		},
		Questions: msg.Questions,
	}
	source := "local"

	answers, known := s.answer(q, name, from)
	switch {
	case !s.allowed(from):
		resp.RCode, source = dnsmessage.RCodeRefused, "not allowed"
	case msg.OpCode != 0 || (q.Class != dnsmessage.ClassINET && q.Class != dnsmessage.ClassANY):
		resp.RCode = dnsmessage.RCodeNotImplemented
	case known:
		resp.Authoritative = true
		resp.Answers = answers
		if name == zone && (q.Type == dnsmessage.TypeSOA || q.Type == dnsmessage.TypeALL) {
			resp.Answers = append(resp.Answers, s.soa(zone))
		} else if len(answers) == 0 && zone != "" {
			resp.Authorities = []dnsmessage.Resource{s.soa(zone)} // NODATA: name exists, not this type
		}
	case zone != "":
		resp.Authoritative = true
		resp.RCode = dnsmessage.RCodeNameError
		resp.Authorities = []dnsmessage.Resource{s.soa(zone)}
	case len(s.upstream) == 0:
		resp.RCode, source = dnsmessage.RCodeRefused, "not ours"
	case !s.forwards.take(from):
		// This client already has perClientForwards queries waiting upstream; refuse
		// more so its stalls can't use up the pool and deny service to everyone else
		resp.RCode, source = dnsmessage.RCodeServerFailure, "too many queries in flight from this client"
	default:
		out, err := s.forward(req, udp)
		s.forwards.done(from)
		if err == nil {
			s.logQuery(from, q, dnsmessage.RCode(out[3]&0x0f), binary.BigEndian.Uint16(out[6:]), "forwarded")
			return out
		}
		resp.RCode, source = dnsmessage.RCodeServerFailure, "upstream failed: "+err.Error()
	}

	out, err := pack(&resp, msg, udp)
	if err != nil {
		log.Printf("[ERROR] DNS failed to build the answer for %s: %v", name, err)
		return nil
	}
	s.logQuery(from, q, resp.RCode, uint16(len(resp.Answers)), source)
	return out
}

// pack encodes resp, speaking EDNS back to clients that use it; an answer too
// big for UDP goes out empty and truncated, so the client retries over TCP
func pack(resp *dnsmessage.Message, req dnsmessage.Message, udp bool) ([]byte, error) {
	limit := 512 // classic limit, for clients without EDNS
	for _, rr := range req.Additionals {
		if rr.Header.Type == dnsmessage.TypeOPT {
			limit = min(max(int(rr.Header.Class), 512), 1232)
			var opt dnsmessage.ResourceHeader
			opt.SetEDNS0(1232, resp.RCode, false)
			resp.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
		}
	}
	out, err := resp.Pack()
	if err == nil && udp && len(out) > limit {
		resp.Answers, resp.Authorities, resp.Truncated = nil, nil, true
		out, err = resp.Pack()
	}
	return out, err
}

// answer looks a name up in the records; known reports whether the name
// exists here at all: it can exist without records of the asked type
func (s *server) answer(q dnsmessage.Question, name string, from netip.Addr) (rrs []dnsmessage.Resource, known bool) {
	rs := s.records.Load()
	hdr := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: s.ttl}

	if ip, ok := reverseName(name); ok {
		target, ok := rs.names[ip]
		if ok && (q.Type == dnsmessage.TypePTR || q.Type == dnsmessage.TypeALL) {
			ptr := &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(target)}
			rrs = append(rrs, dnsmessage.Resource{Header: hdr, Body: ptr})
		}
		return rrs, ok
	}

	key, ok := rs.find(name)
	if !ok {
		// Inside our zones, the zone itself and the parents of listed names exist
		// even without records of their own; saying NXDOMAIN there would make
		// resolvers believe nothing below them exists either (RFC 8020)
		zone := s.zoneOf(name)
		return nil, zone != "" && (name == zone || rs.parent[name])
	}
	addrs := rs.addrs[key]
	if rs.apps[key] != nil {
		addrs = []netip.Addr{s.webIP} // web apps are reached through dnsd's own web proxy
	}
	if len(addrs) > 1 {
		addrs = onClientNetwork(addrs, from)
	}

	// Start at a random address: spreads the load like round-robin, but unlike a shared
	// counter it tells no client anything about other clients' lookups (an idle scan)
	start := rand.IntN(len(addrs))
	for _, a := range slices.Concat(addrs[start:], addrs[:start]) {
		switch {
		case a.Is4() && (q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeALL):
			rrs = append(rrs, dnsmessage.Resource{Header: hdr, Body: &dnsmessage.AResource{A: a.As4()}})
		case a.Is6() && (q.Type == dnsmessage.TypeAAAA || q.Type == dnsmessage.TypeALL):
			rrs = append(rrs, dnsmessage.Resource{Header: hdr, Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
		}
	}
	return rrs, true
}

// onClientNetwork handles this server listed once per network (LAN, VPN):
// it keeps only the address the client reaches us on, the one it can use;
// addresses of the other IP family stay
func onClientNetwork(addrs []netip.Addr, client netip.Addr) []netip.Addr {
	own := facing(client)
	if !slices.Contains(addrs, own) {
		return addrs // not this server's own addresses: give them all
	}
	var kept []netip.Addr
	for _, a := range addrs {
		if a == own || a.Is4() != own.Is4() {
			kept = append(kept, a)
		}
	}
	return kept
}

// facing returns this server's own address on the way to client: source
// address the kernel picks to reach it; nothing is sent
func facing(client netip.Addr) netip.Addr {
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(client, 53)))
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

func (s *server) zoneOf(name string) string {
	for _, z := range s.zones {
		if name == z || strings.HasSuffix(name, "."+z) {
			return z
		}
	}
	return ""
}

func (s *server) allowed(ip netip.Addr) bool {
	for _, p := range s.allow {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// soa is the start-of-authority record that lets resolvers cache "no such name" answers
func (s *server) soa(zone string) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(zone), Class: dnsmessage.ClassINET, TTL: s.ttl},
		Body: &dnsmessage.SOAResource{
			NS:      dnsmessage.MustNewName("ns." + zone),
			MBox:    dnsmessage.MustNewName("hostmaster." + zone),
			Serial:  s.records.Load().serial,
			Refresh: 3600,
			Retry:   600,
			Expire:  86400,
			MinTTL:  s.ttl,
		},
	}
}

func (s *server) logQuery(from netip.Addr, q dnsmessage.Question, rcode dnsmessage.RCode,
	answers uint16, source string) {
	if !s.verbose {
		return
	}
	qtype := strings.TrimPrefix(q.Type.String(), "Type")
	result := strings.TrimPrefix(rcode.String(), "RCode")
	log.Printf("[INFO] DNS [REQ] %s %s %s --> %s, %d answers (%s)", from, qtype, q.Name, result, answers, source)
}
