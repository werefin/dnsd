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

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// perClientForwards caps upstream queries in flight per client IP, so a client stalling
// many of them can't starve everyone else (a forward-table exhaustion DoS)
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

// serveUDP replies from the address each query was sent to; otherwise a host with several
// addresses may reply from another of them, and clients drop such replies
func (s *server) serveUDP(c *net.UDPConn) {
	// a socket is IPv4, IPv6 or both: one of these may fail
	ipv4.NewPacketConn(c).SetControlMessage(ipv4.FlagDst, true)
	ipv6.NewPacketConn(c).SetControlMessage(ipv6.FlagDst, true)
	buf, oob := make([]byte, 65535), make([]byte, 256)
	for {
		n, oobn, _, addr, err := c.ReadMsgUDPAddrPort(buf, oob)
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
		req, local := slices.Clone(buf[:n]), dstOf(oob[:oobn])
		go func() {
			defer func() { <-s.udpSlots }()
			out := s.handle(req, addr.Addr().Unmap(), local, true)
			if out == nil {
				return
			}
			if _, _, err := c.WriteMsgUDPAddrPort(out, srcAt(local), addr); err != nil {
				c.WriteToUDPAddrPort(out, addr) // say, a query sent to a broadcast address
			}
		}()
	}
}

// dstOf reads the address a packet was sent to from its control messages
func dstOf(oob []byte) netip.Addr {
	var ip net.IP
	if cm := new(ipv4.ControlMessage); cm.Parse(oob) == nil && cm.Dst != nil {
		ip = cm.Dst
	} else if cm := new(ipv6.ControlMessage); cm.Parse(oob) == nil && cm.Dst != nil {
		ip = cm.Dst
	}
	a, _ := netip.AddrFromSlice(ip)
	return a.Unmap()
}

// srcAt builds the control message that sends a packet from local
func srcAt(local netip.Addr) []byte {
	switch {
	case local.Is4():
		return (&ipv4.ControlMessage{Src: local.AsSlice()}).Marshal()
	case local.Is6():
		return (&ipv6.ControlMessage{Src: local.AsSlice()}).Marshal()
	}
	return nil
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
			go s.serveConn(c)
		default:
			c.Close() // too many open connections
		}
	}
}

// serveConn answers the queries of one TCP connection; pipelined queries are
// answered as each is ready, so a slow forward doesn't hold up those behind it
func (s *server) serveConn(c net.Conn) {
	var wg sync.WaitGroup
	var writing sync.Mutex
	pending := make(chan struct{}, 16) // queries of this connection being answered
	defer func() { wg.Wait(); c.Close(); <-s.tcpSlots }()
	from := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	local := c.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	for {
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		req, err := readMsg(c)
		if err != nil {
			return
		}
		pending <- struct{}{}
		wg.Go(func() {
			defer func() { <-pending }()
			if out := s.handle(req, from, local, false); out != nil {
				writing.Lock()
				defer writing.Unlock()
				c.SetWriteDeadline(time.Now().Add(10 * time.Second))
				writeMsg(c, out)
			}
		})
	}
}

// forward relays the client's query byte for byte (EDNS and DNSSEC bits included) to the upstream
// that answered last, then to the others; a dead upstream costs one timeout, not one per query
func (s *server) forward(req []byte, udp bool) ([]byte, error) {
	var err error
	first := int(s.lastGood.Load())
	for i := range s.upstream {
		k := (first + i) % len(s.upstream)
		var resp []byte
		if resp, err = exchange(s.upstream[k], req, udp); err == nil {
			if k != first {
				s.lastGood.Store(uint32(k))
			}
			return resp, nil
		}
	}
	return nil, err
}

// replyBufs are read buffers big enough for any UDP reply, reused across forwards
var replyBufs = sync.Pool{New: func() any { return new([65535]byte) }}

// exchange sends one query under a fresh random ID, its name's letter case randomized (DNS 0x20);
// a reply must echo that ID and exact question, so a forger must guess ID, case and source port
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

	buf := replyBufs.Get().(*[65535]byte)
	defer replyBufs.Put(buf)
	for {
		var resp []byte
		if udp {
			n, err := c.Read(buf[:])
			if err != nil {
				return nil, err
			}
			resp = slices.Clone(buf[:n])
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

// scramble randomizes the letter case of q's question name (DNS 0x20) and returns the index just
// past the question; a query's name is never compressed, so a plain label walk finds its end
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
