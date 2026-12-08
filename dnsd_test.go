package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	go s.serveUDP(pc)
	go s.serveTCP(ln)
	t.Cleanup(func() { pc.Close(); ln.Close() })
	return s, pc.LocalAddr().String()
}

func ask(t *testing.T, addr, name string, qtype dnsmessage.Type, udp, edns bool) dnsmessage.Message {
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
	out, err := exchange(addr, req, udp)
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
	first := func() dnsmessage.ResourceBody {
		return ask(t, addr, "big.internal.", dnsmessage.TypeA, false, false).Answers[0].Body
	}
	if a, b := first().GoString(), first().GoString(); a == b {
		t.Errorf("answers not rotated between queries: both start with %s", a)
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
	waitFor := func(name string, want bool) {
		t.Helper()
		for deadline := time.Now().Add(6 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if _, ok := s.records.Load().find(name); ok == want {
				return
			}
		}
		t.Fatalf("after editing the file, %s known = %v, want %v", name, !want, want)
	}
	os.WriteFile(path, []byte("10.0.0.1 a.internal\n10.0.0.2 b.internal\n"), 0o644)
	waitFor("b.internal.", true)
	os.WriteFile(path, []byte("this is not valid\n"), 0o644) // a broken edit…
	time.Sleep(3 * time.Second)
	waitFor("b.internal.", true) // leaves the previous records in place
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
	if out := s.handle([]byte{1, 2, 3}, from, true); out != nil {
		t.Error("answered a 3-byte packet")
	}
	garbage := append(binary.BigEndian.AppendUint16(nil, 0x1234), make([]byte, 20)...)
	garbage[5] = 7 // claims 7 questions that aren't there
	out := s.handle(garbage, from, true)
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
		t.Errorf("AAAA shop.internal = %v, want none: the web address is IPv4 only", got)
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
// The test client is on loopback, so 127.0.0.1 is the one it can reach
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
		{"lab.internal.", dnsmessage.TypeAAAA, "fd00::7"},            // the other family is untouched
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
