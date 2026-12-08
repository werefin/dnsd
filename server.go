package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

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
	turn     atomic.Uint32 // rotates multi-address answers (round-robin)
	udpSlots chan struct{} // bounds concurrent UDP queries
	tcpSlots chan struct{} // bounds open TCP connections
}

func newServer(upstream, zones, allow string, ttl uint32, verbose bool) (*server, error) {
	s := &server{ttl: ttl, verbose: verbose, udpSlots: make(chan struct{}, 4096), tcpSlots: make(chan struct{}, 512)}
	for _, u := range split(upstream) {
		host, _, err := net.SplitHostPort(u)
		if err != nil {
			host, u = u, net.JoinHostPort(u, "53")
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
		p, err := netip.ParsePrefix(a)
		if ip, ipErr := netip.ParseAddr(a); ipErr == nil {
			p, err = netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()), nil
		}
		if err != nil {
			return nil, fmt.Errorf("-allow: %w", err)
		}
		s.allow = append(s.allow, p)
	}
	return s, nil
}

func split(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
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
	resp := dnsmessage.Message{
		Header: dnsmessage.Header{ID: msg.ID, Response: true, OpCode: msg.OpCode,
			RecursionDesired: msg.RecursionDesired, RecursionAvailable: len(s.upstream) > 0},
		Questions: msg.Questions,
	}
	source, zone := "local", s.zoneOf(name)
	switch answers, known := s.answer(q, name, from); {
	case !s.allowed(from):
		resp.RCode, source = dnsmessage.RCodeRefused, "not allowed"
	case msg.OpCode != 0 || (q.Class != dnsmessage.ClassINET && q.Class != dnsmessage.ClassANY):
		resp.RCode = dnsmessage.RCodeNotImplemented
	case known:
		resp.Authoritative, resp.Answers = true, answers
		if name == zone && (q.Type == dnsmessage.TypeSOA || q.Type == dnsmessage.TypeALL) {
			resp.Answers = append(resp.Answers, s.soa(zone))
		} else if len(answers) == 0 && zone != "" {
			resp.Authorities = []dnsmessage.Resource{s.soa(zone)} // NODATA: the name exists, not this type
		}
	case zone != "":
		resp.Authoritative, resp.RCode = true, dnsmessage.RCodeNameError
		resp.Authorities = []dnsmessage.Resource{s.soa(zone)}
	case len(s.upstream) == 0:
		resp.RCode, source = dnsmessage.RCodeRefused, "not ours"
	default:
		out, err := s.forward(req, udp)
		if err == nil {
			s.logQuery(from, q, dnsmessage.RCode(out[3]&0x0f), binary.BigEndian.Uint16(out[6:]), "forwarded")
			return out
		}
		resp.RCode, source = dnsmessage.RCodeServerFailure, "upstream failed: "+err.Error()
	}

	// Speak EDNS back to clients that use it; plain clients get the classic 512-byte limit
	limit := 512
	for _, rr := range msg.Additionals {
		if rr.Header.Type == dnsmessage.TypeOPT {
			limit = min(max(int(rr.Header.Class), 512), 1232)
			var opt dnsmessage.ResourceHeader
			opt.SetEDNS0(1232, resp.RCode, false)
			resp.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
		}
	}
	out, err := resp.Pack()
	if err == nil && udp && len(out) > limit {
		// Too big for UDP: send an empty, truncated answer so the client retries over TCP
		resp.Answers, resp.Authorities, resp.Truncated = nil, nil, true
		out, err = resp.Pack()
	}
	if err != nil {
		log.Printf("[ERROR] DNS failed to build the answer for %s: %v", name, err)
		return nil
	}
	s.logQuery(from, q, resp.RCode, uint16(len(resp.Answers)), source)
	return out
}

// answer looks a name up in the records. known reports whether the name
// exists here at all: it can exist without records of the asked type
func (s *server) answer(q dnsmessage.Question, name string, from netip.Addr) (rrs []dnsmessage.Resource, known bool) {
	rs := s.records.Load()
	hdr := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: s.ttl}
	if ip, ok := reverseName(name); ok {
		target, ok := rs.names[ip]
		if ok && (q.Type == dnsmessage.TypePTR || q.Type == dnsmessage.TypeALL) {
			rrs = append(rrs, dnsmessage.Resource{Header: hdr, Body: &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(target)}})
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
		// This server, listed once per network (LAN, VPN...): give the client only the
		// address it reaches us on, the one it can use. Addresses of the other family stay
		if own := facing(from); slices.Contains(addrs, own) {
			addrs = slices.DeleteFunc(slices.Clone(addrs), func(a netip.Addr) bool { return a.Is4() == own.Is4() && a != own })
		}
	}
	n := int(s.turn.Add(1)) % len(addrs)
	for _, a := range slices.Concat(addrs[n:], addrs[:n]) {
		switch {
		case a.Is4() && (q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeALL):
			rrs = append(rrs, dnsmessage.Resource{Header: hdr, Body: &dnsmessage.AResource{A: a.As4()}})
		case a.Is6() && (q.Type == dnsmessage.TypeAAAA || q.Type == dnsmessage.TypeALL):
			rrs = append(rrs, dnsmessage.Resource{Header: hdr, Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
		}
	}
	return rrs, true
}

// facing returns this server's own address on the way to client: the source
// address the kernel picks to reach it. Nothing is sent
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
			NS: dnsmessage.MustNewName("ns." + zone), MBox: dnsmessage.MustNewName("hostmaster." + zone),
			Serial: s.records.Load().serial, Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: s.ttl,
		},
	}
}

func (s *server) logQuery(from netip.Addr, q dnsmessage.Question, rcode dnsmessage.RCode, answers uint16, source string) {
	if s.verbose {
		log.Printf("[INFO] DNS [REQ] %s %s %s --> %s, %d answers (%s)", from, strings.TrimPrefix(q.Type.String(), "Type"),
			q.Name, strings.TrimPrefix(rcode.String(), "RCode"), answers, source)
	}
}

// forward relays the client's query byte for byte (EDNS options and DNSSEC
// bits included) to the first upstream that answers
func (s *server) forward(req []byte, udp bool) ([]byte, error) {
	var err error
	for _, up := range s.upstream {
		var resp []byte
		if resp, err = exchange(up, req, udp); err == nil {
			return resp, nil
		}
	}
	return nil, err
}

// exchange sends one query to a DNS server and waits for its answer. The query
// goes out under a fresh random ID, so off-path attackers can't guess it
func exchange(server string, req []byte, udp bool) ([]byte, error) {
	network := map[bool]string{true: "udp", false: "tcp"}[udp]
	c, err := net.DialTimeout(network, server, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	q, id := slices.Clone(req), uint16(rand.Uint32())
	binary.BigEndian.PutUint16(q, id)
	if !udp {
		q = append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
	}
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	for {
		resp := make([]byte, 65535)
		if udp {
			n, err := c.Read(resp)
			if err != nil {
				return nil, err
			}
			resp = resp[:n]
		} else if resp, err = readMsg(c); err != nil {
			return nil, err
		}
		if len(resp) >= 12 && binary.BigEndian.Uint16(resp) == id {
			binary.BigEndian.PutUint16(resp, binary.BigEndian.Uint16(req))
			return resp, nil
		}
	}
}

// readMsg reads one length-prefixed DNS message from a TCP stream
func readMsg(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(r, msg)
	return msg, err
}

func (s *server) serveUDP(pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		select {
		case s.udpSlots <- struct{}{}:
		default:
			continue // overloaded: drop it, the client will retry
		}
		req, from := slices.Clone(buf[:n]), addr.(*net.UDPAddr).AddrPort().Addr().Unmap()
		go func() {
			defer func() { <-s.udpSlots }()
			if out := s.handle(req, from, true); out != nil {
				pc.WriteTo(out, addr)
			}
		}()
	}
}

func (s *server) serveTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case s.tcpSlots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() {
			defer func() { c.Close(); <-s.tcpSlots }()
			from := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
			for {
				c.SetDeadline(time.Now().Add(10 * time.Second))
				req, err := readMsg(c)
				if err != nil {
					return
				}
				out := s.handle(req, from, false)
				if out == nil {
					return
				}
				if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)); err != nil {
					return
				}
			}
		}()
	}
}

func (s *server) load(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	rs, err := parseRecords(f)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if len(rs.apps) > 0 && !s.webIP.IsValid() {
		return fmt.Errorf("%s lists web apps, but dnsd was started without -http to serve them", path)
	}
	rs.stamp = stampOf(fi)
	s.records.Store(rs)
	apps := ""
	if len(rs.apps) > 0 {
		apps = fmt.Sprintf(" and %d web apps", len(rs.apps))
	}
	log.Printf("[INFO] DNS [OK] loaded %d names%s from %s", len(rs.addrs), apps, path)
	return nil
}

// watch reloads the records when the file changes or on SIGHUP. A broken edit
// never takes the server down: the last good records keep being served
func (s *server) watch(path string) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	last := s.records.Load().stamp // the version actually loaded, so no edit slips through
	for {
		select {
		case <-hup:
		case <-time.After(2 * time.Second):
			if fileStamp(path) == last {
				continue
			}
			time.Sleep(250 * time.Millisecond) // let the editor finish writing
		}
		last = fileStamp(path)
		if err := s.load(path); err != nil {
			log.Printf("[ERROR] DNS failed to reload, still serving the previous records: %v", err)
		}
	}
}

func fileStamp(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return stampOf(fi)
}

func stampOf(fi os.FileInfo) string { return fmt.Sprint(fi.ModTime().UnixNano(), fi.Size()) }
