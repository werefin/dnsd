package main

import (
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"time"
)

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

// exchange sends one query to a DNS server and waits for its answer; query
// goes out under a fresh random ID, so off-path attackers can't guess it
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
		if len(resp) >= 12 && binary.BigEndian.Uint16(resp) == id {
			binary.BigEndian.PutUint16(resp, binary.BigEndian.Uint16(req)) // back to the client's own ID
			return resp, nil
		}
	}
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
