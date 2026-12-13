package netproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
)

// SOCKS5Server is the local host-side SOCKS5 server consumed by tun2socks.
// Every TCP CONNECT rotates across Pool (resolving Fake-IPs back to domains
// and attributing the connection to its originating tmux pane), and UDP
// ASSOCIATE intercepts DNS queries with FakeDNS.
type SOCKS5Server struct {
	pool    *Pool
	dns     *FakeDNS
	tracker *PaneTracker
	ln      net.Listener
	wg      sync.WaitGroup
}

// StartSOCKS5Server listens on 127.0.0.1:0 and starts serving SOCKS5 connections.
func StartSOCKS5Server(pool *Pool, dns *FakeDNS, tracker *PaneTracker) (*SOCKS5Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &SOCKS5Server{
		pool:    pool,
		dns:     dns,
		tracker: tracker,
		ln:      ln,
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// Addr returns the "127.0.0.1:<port>" listen address.
func (s *SOCKS5Server) Addr() string {
	return s.ln.Addr().String()
}

// Close stops accepting new connections.
func (s *SOCKS5Server) Close() error {
	return s.ln.Close()
}

func (s *SOCKS5Server) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *SOCKS5Server) handleConn(c net.Conn) {
	defer c.Close()

	// 1. Greeting: VER, NMETHODS, METHODS...
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	// Accept NO AUTH (0x00)
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// 2. Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 0x05 {
		return
	}
	cmd := req[1]
	host, dstIP, dstPort, err := readSOCKS5Addr(c, req[3])
	if err != nil {
		return
	}

	switch cmd {
	case 0x01: // CONNECT
		s.handleConnect(c, host, dstIP, dstPort)
	case 0x03: // UDP ASSOCIATE
		s.handleUDPAssociate(c)
	default:
		_ = writeSOCKS5Reply(c, 0x07, net.IPv4(0, 0, 0, 0), 0)
	}
}

func (s *SOCKS5Server) handleConnect(client net.Conn, host string, dstIP netip.Addr, dstPort uint16) {
	var paneID string
	if s.tracker != nil && dstIP.IsValid() {
		paneID = s.tracker.FindPane(dstIP, dstPort)
	}

	targetHost := host
	if s.dns != nil && dstIP.IsValid() {
		if dom, ok := s.dns.LookupDomain(dstIP); ok {
			targetHost = dom
		}
	}
	targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(int(dstPort)))

	upstream, chosen, err := s.pool.Dial(context.Background(), targetAddr)
	if err != nil {
		_ = writeSOCKS5Reply(client, 0x05, net.IPv4(0, 0, 0, 0), 0)
		return
	}
	defer upstream.Close()

	if s.tracker != nil && paneID != "" {
		s.tracker.ConnStart(paneID, chosen.Label)
		defer s.tracker.ConnEnd(paneID)
	}

	if err := writeSOCKS5Reply(client, 0x00, net.IPv4(127, 0, 0, 1), 0); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, client)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

// handleUDPAssociate intercepts UDP port 53 (DNS) packets from tun2socks and
// answers them via FakeDNS so hardcoded DNS servers (e.g. 8.8.8.8:53) never leak.
func (s *SOCKS5Server) handleUDPAssociate(ctrl net.Conn) {
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = writeSOCKS5Reply(ctrl, 0x01, net.IPv4(0, 0, 0, 0), 0)
		return
	}
	defer udpConn.Close()

	udpAddr := udpConn.LocalAddr().(*net.UDPAddr)
	if err := writeSOCKS5Reply(ctrl, 0x00, net.IPv4(127, 0, 0, 1), uint16(udpAddr.Port)); err != nil {
		return
	}

	// Close UDP relay when the TCP control connection closes.
	go func() {
		_, _ = io.Copy(io.Discard, ctrl)
		_ = udpConn.Close()
	}()

	buf := make([]byte, 65535)
	for {
		n, src, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 10 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
			continue // ignore fragmented or malformed SOCKS5 UDP packets
		}
		atyp := buf[3]
		var hdrLen int
		var dstPort uint16
		switch atyp {
		case 0x01: // IPv4
			if n < 10 {
				continue
			}
			dstPort = binary.BigEndian.Uint16(buf[8:10])
			hdrLen = 10
		case 0x04: // IPv6
			if n < 22 {
				continue
			}
			dstPort = binary.BigEndian.Uint16(buf[20:22])
			hdrLen = 22
		case 0x03: // Domain
			dlen := int(buf[4])
			if n < 7+dlen {
				continue
			}
			dstPort = binary.BigEndian.Uint16(buf[5+dlen : 7+dlen])
			hdrLen = 7 + dlen
		default:
			continue
		}

		if dstPort != 53 || s.dns == nil {
			// Non-DNS UDP is dropped to prevent leaks over HTTP/SOCKS5 proxies.
			continue
		}
		resp, err := s.dns.HandleQuery(buf[hdrLen:n])
		if err != nil {
			continue
		}
		pkt := make([]byte, hdrLen+len(resp))
		copy(pkt[:hdrLen], buf[:hdrLen])
		copy(pkt[hdrLen:], resp)
		_, _ = udpConn.WriteToUDP(pkt, src)
	}
}

func readSOCKS5Addr(r io.Reader, atyp byte) (host string, ip netip.Addr, port uint16, err error) {
	switch atyp {
	case 0x01:
		var b [4]byte
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return "", netip.Addr{}, 0, err
		}
		ip = netip.AddrFrom4(b)
		host = ip.String()
	case 0x04:
		var b [16]byte
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return "", netip.Addr{}, 0, err
		}
		ip = netip.AddrFrom16(b)
		host = ip.String()
	case 0x03:
		var lb [1]byte
		if _, err = io.ReadFull(r, lb[:]); err != nil {
			return "", netip.Addr{}, 0, err
		}
		db := make([]byte, int(lb[0]))
		if _, err = io.ReadFull(r, db); err != nil {
			return "", netip.Addr{}, 0, err
		}
		host = string(db)
		if parsed, perr := netip.ParseAddr(host); perr == nil {
			ip = parsed
		}
	default:
		return "", netip.Addr{}, 0, fmt.Errorf("unsupported atyp %d", atyp)
	}
	var pb [2]byte
	if _, err = io.ReadFull(r, pb[:]); err != nil {
		return "", netip.Addr{}, 0, err
	}
	port = binary.BigEndian.Uint16(pb[:])
	return host, ip, port, nil
}

func writeSOCKS5Reply(w io.Writer, rep byte, bindIP net.IP, bindPort uint16) error {
	ip4 := bindIP.To4()
	if ip4 == nil {
		return errors.New("expected ipv4 bind address")
	}
	var buf [10]byte
	buf[0] = 0x05
	buf[1] = rep
	buf[2] = 0x00
	buf[3] = 0x01
	copy(buf[4:8], ip4)
	binary.BigEndian.PutUint16(buf[8:10], bindPort)
	_, err := w.Write(buf[:])
	return err
}
