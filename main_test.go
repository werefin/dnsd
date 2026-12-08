package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// TestBinary builds and runs dnsd itself: flags, -check, serving DNS and a web app, stopping
func TestBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the program")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "dnsd")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	run := func(args ...string) (string, error) {
		out, err := exec.Command(bin, args...).CombinedOutput()
		return string(out), err
	}

	if out, err := run("-check", "-hosts", "hosts.example"); err != nil || !strings.Contains(out, "ok") {
		t.Errorf("dnsd -check hosts.example = %v %q, want ok", err, out)
	}

	hosts := filepath.Join(dir, "hosts")
	os.WriteFile(hosts, []byte("http://127.0.0.1:1 shop.internal\n"), 0o644)
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"-check", "-hosts", "hosts.example", "-http", ":80"}, "must be this server's IP"},
		{[]string{"-check", "-hosts", "hosts.example", "-upstream", "dns.google"}, "must be an IP address"},
		{[]string{"-check", "-hosts", filepath.Join(dir, "missing")}, "failed to load records"},
		{[]string{"-check", "-hosts", hosts}, "without -http"},
	} {
		if out, err := run(tt.args...); err == nil || !strings.Contains(out, tt.want) {
			t.Errorf("dnsd %s = %v %q, want an error saying %q", strings.Join(tt.args, " "), err, out, tt.want)
		}
	}

	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello from the app")
	}))
	defer app.Close()
	os.WriteFile(hosts, []byte("10.0.0.10 db.internal\n"+app.URL+" shop.internal\n"), 0o644)
	dnsAddr, webAddr := freeAddr(t), freeAddr(t)
	cmd := exec.Command(bin, "-hosts", hosts, "-listen", dnsAddr, "-http", webAddr, "-zones", "internal", "-upstream", "")
	var out syncBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	waitListening(t, webAddr) // DNS listens first, so it's ready too

	if got := values(ask(t, dnsAddr, "db.internal.", dnsmessage.TypeA, true, false)); !slices.Equal(got, []string{"10.0.0.10"}) {
		t.Errorf("db.internal = %v, want [10.0.0.10]", got)
	}
	if got := values(ask(t, dnsAddr, "shop.internal.", dnsmessage.TypeA, false, false)); !slices.Equal(got, []string{"127.0.0.1"}) {
		t.Errorf("shop.internal over TCP = %v, want [127.0.0.1], the -http address", got)
	}
	if code, body := fetch(t, "http://"+webAddr+"/", "shop.internal"); code != 200 || body != "hello from the app" {
		t.Errorf("http://shop.internal/ = %d %q, want the app's page", code, body)
	}

	cmd.Process.Signal(syscall.SIGTERM)
	if err := cmd.Wait(); err != nil {
		t.Errorf("dnsd did not stop cleanly on SIGTERM: %v", err)
	}
	for _, want := range []string{"[INFO] DNS [OK] loaded 1 names and 1 web apps", "[INFO] DNS serving on",
		"[INFO] WEB serving web apps on", "[INFO] DNS stopping"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output is missing %q:\n%s", want, out.String())
		}
	}
}

// freeAddr returns a local address with a port nobody uses right now
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// waitListening waits up to 5 seconds for something to accept connections on addr
func waitListening(t *testing.T, addr string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return
		}
	}
	t.Fatalf("nothing listening on %s after 5 seconds", addr)
}
