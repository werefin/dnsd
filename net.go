package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// perClientForwards caps how many upstream queries one client IP may have in
// flight at once; a client that stalls this many can't take any more of the
// pool, so it can't starve everyone else (a forward-table exhaustion DoS)
const perClientForwards = 64

// limiter counts the upstream queries in flight for each client IP
type limiter struct {
	mu       sync.Mutex
	inFlight map[netip.Addr]int
}

func newLimiter() *limiter { return &limiter{inFlight: map[netip.Addr]int{}} }

// take records one more forward in flight for ip, or returns false if ip is already at the cap
func (l *limiter) take(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.inFlight[ip] >= perClientForwards {
		return false
	}
	l.inFlight[ip]++
	return true
}

// done releases one of ip's in-flight forwards
func (l *limiter) done(ip netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.inFlight[ip]--; l.inFlight[ip] <= 0 {
		delete(l.inFlight, ip)
	}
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
			continue // overloaded: drop it, clients retry
		}
		req := slices.Clone(buf[:n])
		from := addr.(*net.UDPAddr).AddrPort().Addr().Unmap()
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
			c.Close() // too many open connections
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
				if out == nil || writeMsg(c, out) != nil {
					return
				}
			}
		}()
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

// exchange sends one query to a DNS server and waits for its answer --> query
// goes out under a fresh random ID and with its name's letter case randomized
// (DNS 0x20); a reply is accepted only if it echoes that ID and that exact
// question, so an off-path attacker must guess all three to forge an answer
func exchange(server string, req []byte, udp bool) ([]byte, error) {
	network := "tcp"
	if udp {
		network = "udp"
	}
	c, err := net.DialTimeout(network, server, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))

	q, id := slices.Clone(req), uint16(rand.Uint32())
	binary.BigEndian.PutUint16(q, id)
	end := scramble(q) // randomize the name's case, and find where the question ends
	if udp {
		_, err = c.Write(q)
	} else {
		err = writeMsg(c, q)
	}
	if err != nil {
		return nil, err
	}

	for {
		var resp []byte
		if udp {
			buf := make([]byte, 65535)
			n, err := c.Read(buf)
			if err != nil {
				return nil, err
			}
			resp = buf[:n]
		} else if resp, err = readMsg(c); err != nil {
			return nil, err
		}
		if len(resp) >= end && binary.BigEndian.Uint16(resp) == id && bytes.Equal(resp[12:end], q[12:end]) {
			binary.BigEndian.PutUint16(resp, binary.BigEndian.Uint16(req)) // back to the client's own ID
			copy(resp[12:end], req[12:end])                                // and its own letter case
			return resp, nil
		}
	}
}

// scramble randomizes the letter case of the question name in q (DNS 0x20
// encoding) and returns the index just past the question (name, type, class);
// on a query the name has no compression, so a plain label walk reaches the end
func scramble(q []byte) int {
	i := 12
	for i < len(q) && q[i] != 0 {
		if q[i]&0xc0 != 0 {
			return len(q) // a pointer where none is expected: don't touch, match the whole message
		}
		for j := i + 1; j <= i+int(q[i]) && j < len(q); j++ {
			if c := q[j] | 0x20; c >= 'a' && c <= 'z' && rand.Uint32()&1 == 0 {
				q[j] ^= 0x20
			}
		}
		i += int(q[i]) + 1
	}
	return min(i+5, len(q)) // null terminator + 2-byte type + 2-byte class
}

// readMsg reads one DNS message from a TCP stream, where each carries a 2-byte length first
func readMsg(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(r, msg)
	return msg, err
}

// writeMsg writes one DNS message to a TCP stream, behind its 2-byte length
func writeMsg(w io.Writer, msg []byte) error {
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...))
	return err
}
