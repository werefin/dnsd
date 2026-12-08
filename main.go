// Command dnsd is a small DNS server for your own machines
//
// It answers the names you list in a hosts-style file (and the reverse,
// IP --> name), reloads that file as soon as it changes, and forwards every
// other question to upstream resolvers
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	hosts := flag.String("hosts", "/etc/dnsd/hosts", "records file: an IP address followed by its names, one per line")
	listen := flag.String("listen", ":53", "comma-separated addresses to serve DNS on, over both UDP and TCP")
	upstream := flag.String("upstream", "1.1.1.1,8.8.8.8", "comma-separated resolvers for all other names; empty disables forwarding")
	zones := flag.String("zones", "", "comma-separated domains this server owns: unknown names in them get NXDOMAIN instead of being forwarded")
	allow := flag.String("allow", defaultAllow, "comma-separated networks allowed to query this server")
	ttl := flag.Uint("ttl", 60, "time-to-live of local answers, in seconds")
	httpAddr := flag.String("http", "", "this server's IP address and port to serve the web apps of the records file on, such as 10.0.0.2:80; their names resolve to that IP")
	verbose := flag.Bool("log", false, "log every query and web request")
	check := flag.Bool("check", false, "only validate the records file and the flags, then exit")
	flag.Parse()

	s, err := newServer(*upstream, *zones, *allow, uint32(*ttl), *verbose)
	if err != nil {
		log.Fatalf("[ERROR] failed to parse flags: %v", err)
	}
	if *httpAddr != "" {
		ap, err := netip.ParseAddrPort(*httpAddr)
		if err != nil || ap.Addr().IsUnspecified() {
			log.Fatalf("[ERROR] failed to parse flags: -http %q must be this server's IP address and a port, such as 10.0.0.2:80", *httpAddr)
		}
		s.webIP = ap.Addr().Unmap()
	}
	if err := s.load(*hosts); err != nil {
		log.Fatalf("[ERROR] failed to load records: %v", err)
	}
	if *check {
		fmt.Println("ok")
		return
	}
	for _, addr := range split(*listen) {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			log.Fatalf("[ERROR] failed to listen: %v", err)
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Fatalf("[ERROR] failed to listen: %v", err)
		}
		go s.serveUDP(pc)
		go s.serveTCP(ln)
	}
	forwarding := strings.Join(s.upstream, ", ")
	if forwarding == "" {
		forwarding = "nobody (forwarding disabled)"
	}
	log.Printf("[INFO] DNS serving on %s (udp+tcp), forwarding other names to %s", *listen, forwarding)
	if *httpAddr != "" {
		ln, err := net.Listen("tcp", *httpAddr)
		if err != nil {
			log.Fatalf("[ERROR] failed to listen: %v", err)
		}
		go func() { log.Fatalf("[ERROR] WEB stopped: %v", s.serveWeb(ln)) }()
		log.Printf("[INFO] WEB serving web apps on %s", *httpAddr)
	}
	go s.watch(*hosts)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	log.Print("[INFO] DNS stopping")
}
