package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const testRecords = `
# app servers
10.0.0.10   db.internal  postgres.internal
fd00::10    db.internal
10.0.0.20   *.apps.internal
10.0.0.30   WEB.Internal   # names are case-insensitive
`

// start runs a server on a random local port with the given records, and
// with web app names resolving to webIP, if given
func start(t *testing.T, recs, upstream, zones, allow string, webIP ...netip.Addr) (*server, string) {
	t.Helper()
	s, err := newServer(upstream, zones, allow, 60, testing.Verbose())
	if err != nil {
		t.Fatal(err)
	}
	if len(webIP) > 0 {
		s.webIP = webIP[0]
	}
	rs, err := parseRecords(strings.NewReader(recs))
	if err != nil {
		t.Fatal(err)
	}
	s.records.Store(rs)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	go s.serveUDP(pc.(*net.UDPConn))
	go s.serveTCP(ln)
	t.Cleanup(func() { pc.Close(); ln.Close() })
	return s, pc.LocalAddr().String()
}

// query builds a question with ID 0xbeef, with EDNS if asked
func query(t *testing.T, name string, qtype dnsmessage.Type, edns bool) []byte {
	t.Helper()
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0xbeef, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: qtype, Class: dnsmessage.ClassINET}},
	}
	if edns {
		var opt dnsmessage.ResourceHeader
		opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
		m.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
	}
	req, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func ask(t *testing.T, addr, name string, qtype dnsmessage.Type, udp, edns bool) dnsmessage.Message {
	t.Helper()
	out, err := exchange(addr, query(t, name, qtype, edns), udp)
	if err != nil {
		t.Fatalf("%s %s: %v", qtype, name, err)
	}
	var resp dnsmessage.Message
	if err := resp.Unpack(out); err != nil {
		t.Fatal(err)
	}
	if resp.ID != 0xbeef {
		t.Fatalf("response ID = %#x, want the query's 0xbeef", resp.ID)
	}
	return resp
}

// values renders the answer section as plain strings for easy comparison
func values(m dnsmessage.Message) []string {
	var out []string
	for _, rr := range m.Answers {
		switch b := rr.Body.(type) {
		case *dnsmessage.AResource:
			out = append(out, net.IP(b.A[:]).String())
		case *dnsmessage.AAAAResource:
			out = append(out, net.IP(b.AAAA[:]).String())
		case *dnsmessage.PTRResource:
			out = append(out, b.PTR.String())
		}
	}
	slices.Sort(out)
	return out
}

func TestLocalAnswers(t *testing.T) {
	_, addr := start(t, testRecords, "", "internal", defaultAllow)
	tests := []struct {
		name  string
		qtype dnsmessage.Type
		rcode dnsmessage.RCode
		want  string
	}{
		{"db.internal.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, "10.0.0.10"},
		{"db.internal.", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, "fd00::10"},
		{"postgres.internal.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, "10.0.0.10"},
		{"Web.INTERNAL.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, "10.0.0.30"},
		{"shop.apps.internal.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, "10.0.0.20"},
		{"a.b.apps.internal.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, "10.0.0.20"},
		{"apps.internal.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, ""},        // exists (parent of a wildcard), no address
		{"internal.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, ""},             // zone itself exists
		{"db.internal.", dnsmessage.TypeMX, dnsmessage.RCodeSuccess, ""},         // name exists, no MX: NODATA
		{"postgres.internal.", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, ""}, // fd00::10 is listed for db only
		{"web.internal.", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, ""},
		{"nope.internal.", dnsmessage.TypeA, dnsmessage.RCodeNameError, ""},
		{"10.0.0.10.in-addr.arpa.", dnsmessage.TypePTR, dnsmessage.RCodeSuccess, "db.internal."},
		{"30.0.0.10.in-addr.arpa.", dnsmessage.TypePTR, dnsmessage.RCodeSuccess, "web.internal."},
		{"0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa.", dnsmessage.TypePTR, dnsmessage.RCodeSuccess, "db.internal."},
		{"example.com.", dnsmessage.TypeA, dnsmessage.RCodeRefused, ""}, // not ours and forwarding is off
	}
	for _, udp := range []bool{true, false} {
		for _, tt := range tests {
			resp := ask(t, addr, tt.name, tt.qtype, udp, false)
			if resp.RCode != tt.rcode || strings.Join(values(resp), ",") != tt.want {
				t.Errorf("udp=%v %s %s = %s %v, want %s [%s]", udp, tt.qtype, tt.name, resp.RCode, values(resp), tt.rcode, tt.want)
			}
			if resp.Questions[0].Name.String() != tt.name {
				t.Errorf("question echoed as %s, want the original casing %s", resp.Questions[0].Name, tt.name)
			}
			if tt.rcode != dnsmessage.RCodeRefused && !resp.Authoritative {
				t.Errorf("%s %s: local answer not marked authoritative", tt.qtype, tt.name)
			}
			negative := tt.rcode == dnsmessage.RCodeNameError || (tt.rcode == dnsmessage.RCodeSuccess && tt.want == "")
			if negative && (len(resp.Authorities) != 1 || resp.Authorities[0].Header.Type != dnsmessage.TypeSOA) {
				t.Errorf("%s %s: negative answer without SOA, so resolvers can't cache it", tt.qtype, tt.name)
			}
		}
	}
}

func TestZoneApexAnswersSOA(t *testing.T) {
	_, addr := start(t, testRecords, "", "internal", defaultAllow)
	resp := ask(t, addr, "internal.", dnsmessage.TypeSOA, true, false)
	if resp.RCode != dnsmessage.RCodeSuccess || len(resp.Answers) != 1 || resp.Answers[0].Header.Type != dnsmessage.TypeSOA {
		t.Errorf("SOA internal = %s with %d answers, want the zone's SOA", resp.RCode, len(resp.Answers))
	}
}

func TestForwarding(t *testing.T) {
	_, upstream := start(t, "192.0.2.1 ext.example\n", "", "", "0.0.0.0/0,::/0")
	_, addr := start(t, testRecords, upstream, "internal", defaultAllow)
	for _, udp := range []bool{true, false} {
		if got := values(ask(t, addr, "ext.example.", dnsmessage.TypeA, udp, true)); !slices.Equal(got, []string{"192.0.2.1"}) {
			t.Errorf("udp=%v: forwarded answer = %v, want [192.0.2.1]", udp, got)
		}
	}
	// Names in our own zones are never leaked upstream
	if resp := ask(t, addr, "nope.internal.", dnsmessage.TypeA, true, false); resp.RCode != dnsmessage.RCodeNameError {
		t.Errorf("unknown name in own zone: %s, want NXDOMAIN", resp.RCode)
	}
	// A dead upstream gives SERVFAIL rather than silence
	_, broken := start(t, testRecords, "127.0.0.1:1", "", defaultAllow)
	if resp := ask(t, broken, "ext.example.", dnsmessage.TypeA, true, false); resp.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("dead upstream: %s, want SERVFAIL", resp.RCode)
	}
}

func TestOnlyAllowedClients(t *testing.T) {
	_, addr := start(t, testRecords, "", "", "192.0.2.0/24")
	if resp := ask(t, addr, "db.internal.", dnsmessage.TypeA, true, false); resp.RCode != dnsmessage.RCodeRefused || len(resp.Answers) > 0 {
		t.Errorf("client outside -allow got %s %v, want REFUSED", resp.RCode, values(resp))
	}
}

func TestTruncationAndTCP(t *testing.T) {
	var recs strings.Builder
	for i := 1; i <= 60; i++ {
		fmt.Fprintf(&recs, "10.1.0.%d big.internal\n", i)
	}
	_, addr := start(t, recs.String(), "", "", defaultAllow)
	if resp := ask(t, addr, "big.internal.", dnsmessage.TypeA, true, false); !resp.Truncated || len(resp.Answers) != 0 {
		t.Errorf("60 answers over plain UDP: truncated=%v answers=%d, want an empty truncated reply", resp.Truncated, len(resp.Answers))
	}
	if resp := ask(t, addr, "big.internal.", dnsmessage.TypeA, true, true); resp.Truncated || len(resp.Answers) != 60 {
		t.Errorf("60 answers over EDNS UDP: truncated=%v answers=%d, want all 60", resp.Truncated, len(resp.Answers))
	}
	if resp := ask(t, addr, "big.internal.", dnsmessage.TypeA, false, false); len(resp.Answers) != 60 {
		t.Errorf("60 answers over TCP: got %d", len(resp.Answers))
	}
	firsts := map[string]bool{}
	for range 10 {
		firsts[ask(t, addr, "big.internal.", dnsmessage.TypeA, false, false).Answers[0].Body.GoString()] = true
	}
	if len(firsts) < 2 {
		t.Error("answers not spread: 10 queries all started with the same address")
	}
}

// TestRealClient checks that an ordinary resolver (Go's own) works against dnsd,
// including falling back to TCP when the answer doesn't fit in UDP
func TestRealClient(t *testing.T) {
	_, addr := start(t, testRecords+"10.2.0.1 big.internal\n10.2.0.2 big.internal\n", "", "internal", defaultAllow)
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	ctx := context.Background()
	if ips, err := r.LookupHost(ctx, "db.internal"); err != nil || !slices.Equal(slices.Sorted(slices.Values(ips)), []string{"10.0.0.10", "fd00::10"}) {
		t.Errorf("LookupHost(db.internal) = %v, %v", ips, err)
	}
	if names, err := r.LookupAddr(ctx, "10.0.0.10"); err != nil || !slices.Equal(names, []string{"db.internal."}) {
		t.Errorf("LookupAddr(10.0.0.10) = %v, %v", names, err)
	}
	_, err := r.LookupHost(ctx, "missing.internal")
	if dnsErr, ok := err.(*net.DNSError); !ok || !dnsErr.IsNotFound {
		t.Errorf("LookupHost(missing.internal) error = %v, want not found", err)
	}
}

func TestReloadKeepsLastGoodRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(path, []byte("10.0.0.1 a.internal\n"), 0o644)
	s, err := newServer("", "", defaultAllow, 60, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.load(path); err != nil {
		t.Fatal(err)
	}
	go s.watch(path)
	os.WriteFile(path, []byte("10.0.0.1 a.internal\n10.0.0.2 b.internal\n"), 0o644)
	waitFor(t, s, "b.internal.", true)
	os.WriteFile(path, []byte("this is not valid\n"), 0o644) // a broken edit
	time.Sleep(3 * time.Second)
	waitFor(t, s, "b.internal.", true) // still the previous records
}

// waitFor waits up to 6 seconds for the records to know name (or not)
func waitFor(t *testing.T, s *server, name string, want bool) {
	t.Helper()
	for deadline := time.Now().Add(6 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if _, ok := s.records.Load().find(name); ok == want {
			return
		}
	}
	t.Fatalf("after editing the file, %s known = %v, want %v", name, !want, want)
}

func TestParseErrors(t *testing.T) {
	for _, bad := range []string{"not-an-ip db.internal", "10.0.0.1", "10.0.0.1 bad..name", "10.0.0.1 -dash.internal", "10.0.0.1 a.*.internal", "fe80::1%eth0 x.internal",
		"127.0.0.1:8080 shop.internal", "ftp://10.0.0.1 shop.internal", "http://:8080 shop.internal", "http://127.0.0.1:8080",
		"10.0.0.1 shop.internal\nhttp://127.0.0.1:8080 shop.internal", "http://127.0.0.1:8080 shop.internal\n10.0.0.1 shop.internal",
		"http://127.0.0.1:8080 shop.internal\nhttp://127.0.0.1:9090 shop.internal"} {
		if _, err := parseRecords(strings.NewReader(bad)); err == nil {
			t.Errorf("parseRecords(%q) accepted invalid input", bad)
		}
	}
}

func TestMalformedQueries(t *testing.T) {
	s, _ := start(t, testRecords, "", "", defaultAllow)
	from := netip.MustParseAddr("127.0.0.1")
	if out := s.handle([]byte{1, 2, 3}, from, from, true); out != nil {
		t.Error("answered a 3-byte packet")
	}
	garbage := append(binary.BigEndian.AppendUint16(nil, 0x1234), make([]byte, 20)...)
	garbage[5] = 7 // claims 7 questions that aren't there
	out := s.handle(garbage, from, from, true)
	var resp dnsmessage.Message
	if err := resp.Unpack(out); err != nil || resp.RCode != dnsmessage.RCodeFormatError || resp.ID != 0x1234 {
		t.Errorf("garbage query: got %v %v, want FORMERR with ID 0x1234", resp.RCode, err)
	}
}

func TestWebApps(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s %s %s", r.Host, r.URL.Path, r.Header.Get("X-Forwarded-Host"))
	}))
	defer app.Close()
	recs := testRecords + "\n" + app.URL + "  shop.internal  Shop2.internal\n" +
		app.URL + "/dev  *.dev.internal\n" +
		"10.0.0.40  db.dev.internal\n" + // a listed address beats the wildcard app
		"http://127.0.0.1:1  down.internal\n"
	s, addr := start(t, recs, "", "internal", defaultAllow, netip.MustParseAddr("10.0.0.2"))

	for name, want := range map[string]string{"shop.internal.": "10.0.0.2", "x.dev.internal.": "10.0.0.2", "db.dev.internal.": "10.0.0.40", "db.internal.": "10.0.0.10"} {
		if got := strings.Join(values(ask(t, addr, name, dnsmessage.TypeA, true, false)), ","); got != want {
			t.Errorf("A %s = %s, want %s", name, got, want)
		}
	}
	if got := values(ask(t, addr, "shop.internal.", dnsmessage.TypeAAAA, true, false)); len(got) != 0 {
		t.Errorf("AAAA shop.internal = %v, want none: web address is IPv4 only", got)
	}

	web := httptest.NewServer(s)
	defer web.Close()
	get := func(host, path string) (int, string) {
		t.Helper()
		return fetch(t, web.URL+path, host)
	}
	for _, tt := range []struct{ host, path, want string }{
		{"shop.internal", "/cart", "shop.internal /cart shop.internal"},
		{"SHOP2.internal:80", "/", "SHOP2.internal:80 / SHOP2.internal:80"},
		{"x.dev.internal", "/a", "x.dev.internal /dev/a x.dev.internal"},
	} {
		if code, body := get(tt.host, tt.path); code != 200 || body != tt.want {
			t.Errorf("GET http://%s%s = %d %q, want 200 %q", tt.host, tt.path, code, body, tt.want)
		}
	}
	for _, host := range []string{"db.dev.internal", "nope.internal", "127.0.0.1"} {
		if code, _ := get(host, "/"); code != 404 {
			t.Errorf("GET http://%s/ = %d, want 404: it isn't an app", host, code)
		}
	}
	if code, body := get("down.internal", "/"); code != 502 || !strings.Contains(body, "not answering") {
		t.Errorf("an app that is down = %d %q, want 502", code, body)
	}

	strict, _ := start(t, recs, "", "", "192.0.2.0/24", netip.MustParseAddr("10.0.0.2"))
	closed := httptest.NewServer(strict)
	defer closed.Close()
	if code, _ := fetch(t, closed.URL, "shop.internal"); code != 403 {
		t.Errorf("client outside -allow got %d, want 403", code)
	}
}

func fetch(t *testing.T, url, host string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	req.Host = host
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// A server listed once per network gives each client the address it reaches the server on
// Test client is on loopback, so 127.0.0.1 is the one it can reach
func TestAddressPerNetwork(t *testing.T) {
	recs := "192.0.2.7 lab.internal\n127.0.0.1 lab.internal\nfd00::7 lab.internal\n" +
		"192.0.2.8 other.internal\n192.0.2.9 other.internal\n"
	_, addr := start(t, recs, "", "internal", defaultAllow)
	for _, tt := range []struct {
		name  string
		qtype dnsmessage.Type
		want  string
	}{
		{"lab.internal.", dnsmessage.TypeA, "127.0.0.1"},
		{"lab.internal.", dnsmessage.TypeAAAA, "fd00::7"},            // other family is untouched
		{"other.internal.", dnsmessage.TypeA, "192.0.2.8,192.0.2.9"}, // not this server: all of them
	} {
		if got := strings.Join(values(ask(t, addr, tt.name, tt.qtype, true, false)), ","); got != tt.want {
			t.Errorf("%s %s = %s, want %s", tt.qtype, tt.name, got, tt.want)
		}
	}
}

func TestWebAppsNeedHTTP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(path, []byte("http://127.0.0.1:8080 shop.internal\n"), 0o644)
	s, err := newServer("", "", defaultAllow, 60, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.load(path); err == nil || !strings.Contains(err.Error(), "-http") {
		t.Errorf("loading web apps without -http: %v, want an error that names -http", err)
	}
}

// Bad flag values are refused at startup; good ones are normalized
func TestServerFlags(t *testing.T) {
	for _, bad := range [][3]string{
		{"dns.google", "", defaultAllow}, // upstream must be an IP address, not a name
		{"", "bad..zone", defaultAllow},
		{"", "", "10.0.0.0/33"},
		{"", "", "not-a-network"},
	} {
		if _, err := newServer(bad[0], bad[1], bad[2], 60, false); err == nil {
			t.Errorf("newServer(%q, %q, %q) accepted invalid flags", bad[0], bad[1], bad[2])
		}
	}
	s, err := newServer("192.0.2.1, 192.0.2.2:5353", "internal,lab.internal", "192.0.2.10,10.0.0.0/8", 60, false)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"192.0.2.1:53", "192.0.2.2:5353"}; !slices.Equal(s.upstream, want) {
		t.Errorf("upstream = %v, want %v: port 53 added when missing", s.upstream, want)
	}
	if want := []string{"lab.internal.", "internal."}; !slices.Equal(s.zones, want) {
		t.Errorf("zones = %v, want %v: longest first", s.zones, want)
	}
	for ip, want := range map[string]bool{"192.0.2.10": true, "192.0.2.11": false, "10.9.8.7": true} {
		if got := s.allowed(netip.MustParseAddr(ip)); got != want {
			t.Errorf("allowed(%s) = %v, want %v", ip, got, want)
		}
	}
	if d, _ := newServer("", "", defaultAllow, 60, false); !d.allowed(netip.MustParseAddr("fe80::1%eth0")) {
		t.Error("link-local client refused by default: its address carries a zone")
	}
}

func TestNames(t *testing.T) {
	for in, want := range map[string]string{
		"DB.Internal":     "db.internal.",
		"db.internal.":    "db.internal.",
		"_srv.internal":   "_srv.internal.",
		"*.apps.internal": "*.apps.internal.",
	} {
		if got, err := canonical(in, true); err != nil || got != want {
			t.Errorf("canonical(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", ".", "*", "a..b", "-a.internal", "a-.internal", "a b.internal", "ä.internal",
		strings.Repeat("a", 64) + ".internal",  // a label is at most 63 characters
		strings.Repeat("a.", 121) + "internal", // a name is at most 240 here
	} {
		if _, err := canonical(bad, true); err == nil {
			t.Errorf("canonical(%q) accepted an invalid name", bad)
		}
	}
	if _, err := canonical("*.apps.internal", false); err == nil {
		t.Error("canonical accepted a wildcard where none is allowed")
	}
}

func TestReverseNames(t *testing.T) {
	for name, want := range map[string]string{
		"1.0.0.10.in-addr.arpa.": "10.0.0.1",
		"0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa.": "fd00::10",
	} {
		if ip, ok := reverseName(name); !ok || ip.String() != want {
			t.Errorf("reverseName(%q) = %s, %v, want %s", name, ip, ok, want)
		}
	}
	for _, bad := range []string{"0.0.10.in-addr.arpa.", "256.0.0.10.in-addr.arpa.", "x.0.0.10.in-addr.arpa.",
		"1.0.d.f.ip6.arpa.", strings.Repeat("g.", 32) + "ip6.arpa.", strings.Repeat("00.", 32) + "ip6.arpa.", "db.internal."} {
		if ip, ok := reverseName(bad); ok {
			t.Errorf("reverseName(%q) = %s, want no address", bad, ip)
		}
	}
}

func TestQueryKinds(t *testing.T) {
	s, addr := start(t, testRecords, "", "internal", defaultAllow)
	if got := strings.Join(values(ask(t, addr, "db.internal.", dnsmessage.TypeALL, true, false)), ","); got != "10.0.0.10,fd00::10" {
		t.Errorf("ANY db.internal = %s, want every address of the name", got)
	}
	if resp := ask(t, addr, "10.0.0.10.in-addr.arpa.", dnsmessage.TypeA, true, false); resp.RCode != dnsmessage.RCodeSuccess || len(resp.Answers) != 0 {
		t.Errorf("A for an existing reverse name = %s %v, want an empty NOERROR", resp.RCode, values(resp))
	}
	if got := values(ask(t, addr, "20.0.0.10.in-addr.arpa.", dnsmessage.TypePTR, true, false)); len(got) != 0 {
		t.Errorf("PTR for an address listed only as a wildcard = %v, want none", got)
	}

	hasOPT := func(m dnsmessage.Message) bool {
		return slices.ContainsFunc(m.Additionals, func(r dnsmessage.Resource) bool { return r.Header.Type == dnsmessage.TypeOPT })
	}
	if !hasOPT(ask(t, addr, "db.internal.", dnsmessage.TypeA, true, true)) {
		t.Error("EDNS query answered without EDNS")
	}
	if hasOPT(ask(t, addr, "db.internal.", dnsmessage.TypeA, true, false)) {
		t.Error("plain query answered with EDNS")
	}

	from := netip.MustParseAddr("127.0.0.1")
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("db.internal."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	chaos := q
	chaos.Class = dnsmessage.ClassCHAOS
	for _, m := range []dnsmessage.Message{
		{Header: dnsmessage.Header{ID: 1, OpCode: 2}, Questions: []dnsmessage.Question{q}}, // a STATUS query
		{Header: dnsmessage.Header{ID: 2}, Questions: []dnsmessage.Question{chaos}},
	} {
		req, _ := m.Pack()
		var resp dnsmessage.Message
		if err := resp.Unpack(s.handle(req, from, from, true)); err != nil || resp.RCode != dnsmessage.RCodeNotImplemented {
			t.Errorf("opcode %d class %s = %s %v, want NOTIMP", m.OpCode, m.Questions[0].Class, resp.RCode, err)
		}
	}
	reply, _ := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 3, Response: true}, Questions: []dnsmessage.Question{q}}).Pack()
	if out := s.handle(reply, from, from, true); out != nil {
		t.Error("answered a packet that is itself a response: two servers could loop")
	}
}

// reply from upstream with another query's ID is ignored, so off-path forgeries don't get through
func TestUpstreamForgedReply(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		n, client, err := pc.ReadFrom(buf)
		var q dnsmessage.Message
		if err != nil || q.Unpack(buf[:n]) != nil {
			return
		}
		reply := func(id uint16, ip [4]byte) {
			a := dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: ip},
			}
			out, _ := (&dnsmessage.Message{Header: dnsmessage.Header{ID: id, Response: true}, Questions: q.Questions, Answers: []dnsmessage.Resource{a}}).Pack()
			pc.WriteTo(out, client)
		}
		reply(q.ID+1, [4]byte{192, 0, 2, 66}) // a forgery arrives first
		reply(q.ID, [4]byte{192, 0, 2, 1})
	}()
	_, addr := start(t, testRecords, pc.LocalAddr().String(), "internal", defaultAllow)
	if got := values(ask(t, addr, "ext.example.", dnsmessage.TypeA, true, false)); !slices.Equal(got, []string{"192.0.2.1"}) {
		t.Errorf("forwarded answer = %v, want [192.0.2.1], not the forgery", got)
	}
}

// deleted records file keeps the last records in service, and its return is picked up
func TestReloadAfterDelete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(path, []byte("10.0.0.1 a.internal\n"), 0o644)
	s, err := newServer("", "", defaultAllow, 60, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.load(path); err != nil {
		t.Fatal(err)
	}
	go s.watch(path)
	os.Remove(path)
	time.Sleep(3 * time.Second)
	if _, ok := s.records.Load().find("a.internal."); !ok {
		t.Fatal("records lost when the file was deleted")
	}
	os.WriteFile(path, []byte("10.0.0.2 b.internal\n"), 0o644)
	waitFor(t, s, "b.internal.", true)
}

// SIGHUP reloads at once, even an edit that left the file's time and size unchanged
func TestReloadOnSIGHUP(t *testing.T) {
	guard := make(chan os.Signal, 1) // keeps SIGHUP from stopping the test binary
	signal.Notify(guard, syscall.SIGHUP)
	defer signal.Stop(guard)

	path := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(path, []byte("10.0.0.1 a.internal\n"), 0o644)
	s, err := newServer("", "", defaultAllow, 60, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.load(path); err != nil {
		t.Fatal(err)
	}
	go s.watch(path)
	time.Sleep(300 * time.Millisecond) // let watch subscribe to SIGHUP

	fi, _ := os.Stat(path)
	os.WriteFile(path, []byte("10.0.0.2 a.internal\n"), 0o644) // same size
	os.Chtimes(path, fi.ModTime(), fi.ModTime())               // and same time: polling can't see it
	syscall.Kill(os.Getpid(), syscall.SIGHUP)
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if slices.Equal(s.records.Load().addrs["a.internal."], []netip.Addr{netip.MustParseAddr("10.0.0.2")}) {
			return
		}
	}
	t.Fatal("SIGHUP did not reload the records")
}

// -log writes one line per query
func TestQueryLog(t *testing.T) {
	var buf syncBuffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	s, err := newServer("", "internal", defaultAllow, 60, true)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := parseRecords(strings.NewReader(testRecords))
	if err != nil {
		t.Fatal(err)
	}
	s.records.Store(rs)
	from := netip.MustParseAddr("127.0.0.1")
	s.handle(query(t, "db.internal.", dnsmessage.TypeA, false), from, from, true)
	s.handle(query(t, "nope.internal.", dnsmessage.TypeA, false), from, from, true)
	for _, want := range []string{
		"[INFO] DNS [REQ] 127.0.0.1 A db.internal. --> Success, 1 answers (local)",
		"[INFO] DNS [REQ] 127.0.0.1 A nope.internal. --> NameError, 0 answers (local)",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("log is missing %q:\n%s", want, buf.String())
		}
	}
}

// web app gets the whole request: method, body, and who asked
func TestWebAppRequest(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s %s|%s|%s", r.Method, r.URL.Path, body, r.Header.Get("X-Forwarded-For"), r.Header.Get("X-Forwarded-Proto"))
	}))
	defer app.Close()
	s, _ := start(t, app.URL+" shop.internal\n", "", "internal", defaultAllow, netip.MustParseAddr("10.0.0.2"))
	web := httptest.NewServer(s)
	defer web.Close()
	req, _ := http.NewRequest("POST", web.URL+"/order", strings.NewReader("two coffees"))
	req.Host = "shop.internal"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if want := "POST /order two coffees|127.0.0.1|http"; string(body) != want {
		t.Errorf("app saw %q, want %q", body, want)
	}
}

// syncBuffer collects output written from several goroutines
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (w *syncBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *syncBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// TestRoundRobinIdleScan: a shared counter behind answer order would leak others' lookups, like an
// idle scan's IP ID; an attacker probing before and after a victim's lookup must not beat chance
func TestRoundRobinIdleScan(t *testing.T) {
	recs := testRecords + "10.9.0.1 pool.internal\n10.9.0.2 pool.internal\n10.9.0.3 pool.internal\n"
	_, addr := start(t, recs, "", "internal", defaultAllow)
	probe := func() byte { // which of pool.internal's 3 addresses comes first
		resp := ask(t, addr, "pool.internal.", dnsmessage.TypeA, true, false)
		return resp.Answers[0].Body.(*dnsmessage.AResource).A[3]
	}
	const trials = 300
	right := 0
	for range trials {
		before := probe()
		victim := rand.IntN(2) == 1
		if victim {
			ask(t, addr, "db.internal.", dnsmessage.TypeA, true, false) // someone else's lookup, another name
		}
		after := probe()
		guess := after != before%3+1 // order moved more than the attacker's own probe explains
		if guess == victim {
			right++
		}
	}
	t.Logf("attacker guessed right %d of %d times (chance: about half)", right, trials)
	if right > trials*7/10 {
		t.Errorf("attacker spotted other clients' lookups %d%% of the time through dnsd's answer order, want no better than chance",
			right*100/trials)
	}
}

// TestForwardLimiterPerClient checks the cap counts per IP and frees on done
func TestForwardLimiterPerClient(t *testing.T) {
	l := newLimiter()
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	for i := range perClientForwards {
		if !l.take(a) {
			t.Fatalf("take %d of %d refused", i+1, perClientForwards)
		}
	}
	if l.take(a) {
		t.Error("took more than the per-client cap")
	}
	if !l.take(b) {
		t.Error("a different client was blocked by the first client's forwards")
	}
	l.done(a)
	if !l.take(a) {
		t.Error("a freed slot was not reusable")
	}
}

// TestFloodDoesNotDenyOthers is the forward-table exhaustion DoS: one client stalls
// many queries upstream, and must not stop another client's query being forwarded
func TestFloodDoesNotDenyOthers(t *testing.T) {
	stall, err := net.ListenPacket("udp", "127.0.0.1:0") // an upstream that never answers
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stall.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			if _, _, err := stall.ReadFrom(buf); err != nil {
				return
			}
		}
	}()

	s, err := newServer(stall.LocalAddr().String(), "internal", defaultAllow, 60, false)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := parseRecords(strings.NewReader(testRecords))
	if err != nil {
		t.Fatal(err)
	}
	s.records.Store(rs)

	attacker, victim := netip.MustParseAddr("10.0.0.123"), netip.MustParseAddr("10.0.0.200")
	req := query(t, "ext.example.", dnsmessage.TypeA, false) // not local: it forwards

	for range perClientForwards { // attacker fills its cap with forwards that stall
		go s.handle(req, attacker, netip.Addr{}, true)
	}
	time.Sleep(300 * time.Millisecond) // let them reach the upstream and hold their slots

	start := time.Now() // the attacker's next query is refused at once, not queued behind the stalls
	rcode := rcodeOf(t, s.handle(req, attacker, netip.Addr{}, true))
	if d := time.Since(start); d > time.Second {
		t.Errorf("a capped client waited %v, want an immediate refusal", d)
	}
	if rcode != dnsmessage.RCodeServerFailure {
		t.Errorf("a query over the cap got %s, want SERVFAIL", rcode)
	}

	start = time.Now() // the victim is a different IP: its query is still forwarded (so it stalls upstream)
	s.handle(req, victim, netip.Addr{}, true)
	if d := time.Since(start); d < time.Second {
		t.Errorf("victim query returned in %v without reaching the upstream: the attacker's flood denied it", d)
	}
}

// rcodeOf unpacks a response and returns its code
func rcodeOf(t *testing.T, out []byte) dnsmessage.RCode {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(out); err != nil {
		t.Fatal(err)
	}
	return m.RCode
}

// TestUpstream0x20: a reply with the right ID but wrong question case (a forger who didn't guess
// the 0x20 case) is rejected, and the real one echoing the scrambled question is accepted
func TestUpstream0x20(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		n, client, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		got := append([]byte(nil), buf[:n]...)
		end := 12
		for end < len(got) && got[end] != 0 {
			end += int(got[end]) + 1
		}
		end += 5 // null + type + class
		reply := func(flipCase bool, ip byte) []byte {
			m := append([]byte(nil), got[:end]...)
			if flipCase {
				for i := 12; i < end-5; i++ {
					if c := m[i] | 0x20; c >= 'a' && c <= 'z' {
						m[i] ^= 0x20 // wrong case: differs from what dnsd sent
					}
				}
			}
			m[2] |= 0x80                                                           // response bit
			binary.BigEndian.PutUint16(m[6:], 1)                                   // ancount = 1
			rr := []byte{0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, ip} // A record
			return append(m, rr...)
		}
		pc.WriteTo(reply(true, 66), client) // forgery: right ID, wrong 0x20 case
		pc.WriteTo(reply(false, 1), client) // real: exact question echoed back
	}()
	_, addr := start(t, testRecords, pc.LocalAddr().String(), "internal", defaultAllow)
	if got := values(ask(t, addr, "ext.example.", dnsmessage.TypeA, true, false)); !slices.Equal(got, []string{"192.0.2.1"}) {
		t.Errorf("answer = %v, want [192.0.2.1]: the wrong-case forgery must be ignored", got)
	}
}

// Listening on every address, dnsd replies from the one asked, or the client drops the reply;
// a server listed once per network answers with that same address
func TestReplyFromAddressAsked(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs 127.0.0.2, a second loopback address only Linux has by default")
	}
	s, err := newServer("", "internal", defaultAllow, 60, false)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := parseRecords(strings.NewReader("192.0.2.7 lab.internal\n127.0.0.2 lab.internal\n"))
	if err != nil {
		t.Fatal(err)
	}
	s.records.Store(rs)
	pc, err := net.ListenPacket("udp", ":0") // every address of this host, like -listen :53
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go s.serveUDP(pc.(*net.UDPConn))
	addr := fmt.Sprintf("127.0.0.2:%d", pc.LocalAddr().(*net.UDPAddr).Port)
	if got := values(ask(t, addr, "lab.internal.", dnsmessage.TypeA, true, false)); !slices.Equal(got, []string{"127.0.0.2"}) {
		t.Errorf("lab.internal asked at 127.0.0.2 = %v, want [127.0.0.2]", got)
	}
}

// Once an upstream stops answering, queries go first to one that answers;
// they don't each wait for the dead one to time out
func TestUpstreamFailover(t *testing.T) {
	dead, err := net.ListenPacket("udp", "127.0.0.1:0") // takes queries, never answers
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dead.Close() })
	var asked atomic.Int32
	go func() {
		buf := make([]byte, 512)
		for {
			if _, _, err := dead.ReadFrom(buf); err != nil {
				return
			}
			asked.Add(1)
		}
	}()
	_, good := start(t, "192.0.2.1 ext.example\n", "", "", "0.0.0.0/0,::/0")
	s, _ := start(t, testRecords, dead.LocalAddr().String()+","+good, "internal", defaultAllow)
	from := netip.MustParseAddr("127.0.0.1")
	for range 3 {
		var resp dnsmessage.Message
		err := resp.Unpack(s.handle(query(t, "ext.example.", dnsmessage.TypeA, false), from, from, true))
		if err != nil || !slices.Equal(values(resp), []string{"192.0.2.1"}) {
			t.Fatalf("forwarded answer = %v %v, want [192.0.2.1]", values(resp), err)
		}
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("dead upstream asked %d times, want once", n)
	}
}

// Queries pipelined on one TCP connection are answered as each is ready;
// a local answer isn't held up behind a slow forward sent before it
func TestTCPPipelining(t *testing.T) {
	stall, err := net.Listen("tcp", "127.0.0.1:0") // upstream that takes connections, never answers
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stall.Close() })
	_, addr := start(t, testRecords, stall.Addr().String(), "internal", defaultAllow)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	slow, fast := query(t, "ext.example.", dnsmessage.TypeA, false), query(t, "db.internal.", dnsmessage.TypeA, false)
	binary.BigEndian.PutUint16(fast, 0x1111)
	writeMsg(c, slow)
	writeMsg(c, fast)
	c.SetDeadline(time.Now().Add(time.Second))
	if out, err := readMsg(c); err != nil || binary.BigEndian.Uint16(out) != 0x1111 {
		t.Errorf("first reply: %v, want the local answer (ID 0x1111) before the slow forward", err)
	}
}
