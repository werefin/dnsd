package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"time"
)

func (s *server) serveWeb(ln net.Listener) error {
	web := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	return web.Serve(ln)
}

// ServeHTTP passes each browser request on to the web app its name belongs to
// a request for http://shop.internal/cart goes to http://127.0.0.1:8081/cart
// when the records file says "http://127.0.0.1:8081 shop.internal"
func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	from, _ := netip.ParseAddrPort(r.RemoteAddr)
	if !s.allowed(from.Addr().Unmap()) {
		http.Error(w, "This server only answers its own networks", http.StatusForbidden)
		return
	}
	rs := s.records.Load()
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	var target *url.URL
	if name, err := canonical(host, false); err == nil {
		if key, ok := rs.find(name); ok {
			target = rs.apps[key]
		}
	}
	if target == nil {
		http.Error(w, fmt.Sprintf("No web app is called %s", host), http.StatusNotFound)
		return
	}
	if s.verbose {
		log.Printf("[INFO] WEB [REQ] %s %s %s%s --> %s", from.Addr(), r.Method, host, r.URL.Path, target)
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host // apps build their links and redirects from the name the browser used
			pr.SetXForwarded()
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() != nil {
				return // browser went away: nothing to tell anyone
			}
			log.Printf("[ERROR] WEB failed to reach %s for %s: %v", target, host, err)
			msg := fmt.Sprintf("%s is set up, but its app at %s is not answering", host, target)
			http.Error(w, msg, http.StatusBadGateway)
		},
	}
	proxy.ServeHTTP(w, r)
}
