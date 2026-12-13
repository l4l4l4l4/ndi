package netproxy

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// FakeDNS allocates deterministic IPv4 addresses in 198.18.0.0/15 (RFC 2544) for
// DNS A queries so that every domain connection through tun0 carries its
// original hostname to the upstream proxy with zero local DNS leaks.
type FakeDNS struct {
	mu       sync.RWMutex
	domainIP map[string]netip.Addr
	ipDomain map[netip.Addr]string
	next     uint32
}

const (
	fakeBaseIP = uint32(198)<<24 | uint32(18)<<16 | 1 // 198.18.0.1
	fakeSpan   = uint32(131070)                        // 198.18.0.1 .. 198.19.255.254
)

// NewFakeDNS creates a Fake-IP DNS responder.
func NewFakeDNS() *FakeDNS {
	return &FakeDNS{
		domainIP: make(map[string]netip.Addr),
		ipDomain: make(map[netip.Addr]string),
	}
}

// Allocate returns (or creates) the Fake-IPv4 for domain.
func (f *FakeDNS) Allocate(domain string) netip.Addr {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if d == "" || d == "localhost" || strings.HasSuffix(d, ".localhost") {
		return netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	f.mu.RLock()
	if ip, ok := f.domainIP[d]; ok {
		f.mu.RUnlock()
		return ip
	}
	f.mu.RUnlock()

	f.mu.Lock()
	defer f.mu.Unlock()
	if ip, ok := f.domainIP[d]; ok {
		return ip
	}
	offset := f.next % fakeSpan
	f.next++
	v := fakeBaseIP + offset
	ip := netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
	if prev, occupied := f.ipDomain[ip]; occupied && prev != d {
		delete(f.domainIP, prev)
	}
	f.domainIP[d] = ip
	f.ipDomain[ip] = d
	return ip
}

// LookupDomain resolves a Fake-IP back to its original domain name.
func (f *FakeDNS) LookupDomain(ip netip.Addr) (string, bool) {
	if !ip.Is4() {
		return "", false
	}
	b := ip.As4()
	if b[0] != 198 || (b[1] != 18 && b[1] != 19) {
		return "", false
	}
	f.mu.RLock()
	d, ok := f.ipDomain[ip]
	f.mu.RUnlock()
	return d, ok
}

// HandleQuery processes a raw DNS wire query and returns a raw DNS wire response.
func (f *FakeDNS) HandleQuery(query []byte) ([]byte, error) {
	if len(query) < 12 {
		return nil, errors.New("dns packet too short")
	}
	qdcount := binary.BigEndian.Uint16(query[4:6])
	if qdcount == 0 {
		return buildDNSError(query, 1), nil // FORMERR
	}
	name, nextOff, err := decodeDNSName(query, 12)
	if err != nil || nextOff+4 > len(query) {
		return buildDNSError(query, 1), nil
	}
	qtype := binary.BigEndian.Uint16(query[nextOff : nextOff+2])
	qclass := binary.BigEndian.Uint16(query[nextOff+2 : nextOff+4])
	qEnd := nextOff + 4

	// Build response header: copy ID, set QR=1, RD=copied, RA=1, RCODE=0.
	resp := make([]byte, 0, qEnd+32)
	resp = append(resp, query[0], query[1])
	flags := uint16(0x8080) | (binary.BigEndian.Uint16(query[2:4]) & 0x0100) // QR=1, RA=1, preserve RD
	resp = binary.BigEndian.AppendUint16(resp, flags)
	resp = binary.BigEndian.AppendUint16(resp, 1) // QDCOUNT=1

	if qclass == 1 && qtype == 1 { // IN A
		ip := f.Allocate(name)
		ip4 := ip.As4()
		resp = binary.BigEndian.AppendUint16(resp, 1) // ANCOUNT=1
		resp = binary.BigEndian.AppendUint16(resp, 0) // NSCOUNT
		resp = binary.BigEndian.AppendUint16(resp, 0) // ARCOUNT
		resp = append(resp, query[12:qEnd]...)
		// Answer: pointer to offset 12 (0xC00C), TYPE=A(1), CLASS=IN(1), TTL=1, RDLENGTH=4
		resp = append(resp, 0xc0, 0x0c)
		resp = binary.BigEndian.AppendUint16(resp, 1)
		resp = binary.BigEndian.AppendUint16(resp, 1)
		resp = binary.BigEndian.AppendUint32(resp, 1)
		resp = binary.BigEndian.AppendUint16(resp, 4)
		resp = append(resp, ip4[:]...)
		return resp, nil
	}

	// For AAAA or other record types, return NOERROR with 0 answers (NODATA)
	// so dual-stack clients immediately fall back to our IPv4 Fake-IP.
	resp = binary.BigEndian.AppendUint16(resp, 0) // ANCOUNT=0
	resp = binary.BigEndian.AppendUint16(resp, 0) // NSCOUNT
	resp = binary.BigEndian.AppendUint16(resp, 0) // ARCOUNT
	resp = append(resp, query[12:qEnd]...)
	return resp, nil
}

func buildDNSError(query []byte, rcode uint16) []byte {
	resp := make([]byte, 12)
	resp[0], resp[1] = query[0], query[1]
	flags := uint16(0x8080) | (binary.BigEndian.Uint16(query[2:4]) & 0x0100) | (rcode & 0x0f)
	binary.BigEndian.PutUint16(resp[2:4], flags)
	return resp
}

func decodeDNSName(msg []byte, off int) (string, int, error) {
	var labels []string
	visited := 0
	origOff := off
	jumped := false
	for {
		if off >= len(msg) {
			return "", 0, errors.New("truncated dns name")
		}
		l := int(msg[off])
		if l == 0 {
			off++
			if !jumped {
				origOff = off
			}
			break
		}
		if l&0xc0 == 0xc0 {
			if off+1 >= len(msg) {
				return "", 0, errors.New("truncated dns pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3fff)
			if !jumped {
				origOff = off + 2
				jumped = true
			}
			off = ptr
			visited++
			if visited > 16 {
				return "", 0, errors.New("dns pointer loop")
			}
			continue
		}
		off++
		if off+l > len(msg) {
			return "", 0, errors.New("truncated dns label")
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
		if !jumped {
			origOff = off
		}
	}
	return strings.Join(labels, "."), origOff, nil
}

// ServeUnixDNS serves length-prefixed (2-byte big-endian) DNS packets over a
// Unix stream socket so the netns DNS stub can forward queries to FakeDNS.
func (f *FakeDNS) ServeUnixDNS(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			var lenBuf [2]byte
			for {
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lenBuf[:]))
				if n == 0 || n > 4096 {
					return
				}
				req := make([]byte, n)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				resp, err := f.HandleQuery(req)
				if err != nil || len(resp) > 4096 {
					return
				}
				binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
				if _, err := c.Write(lenBuf[:]); err != nil {
					return
				}
				if _, err := c.Write(resp); err != nil {
					return
				}
			}
		}(conn)
	}
}

// QueryUnixDNS sends one raw DNS query over the Unix stream socket and returns the response.
func QueryUnixDNS(sockPath string, query []byte) ([]byte, error) {
	if len(query) == 0 || len(query) > 4096 {
		return nil, errors.New("invalid dns query size")
	}
	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(query)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n == 0 || n > 4096 {
		return nil, errors.New("invalid dns response size")
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}
