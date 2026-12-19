package netproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestParseProxy(t *testing.T) {
	cases := []struct {
		raw        string
		wantScheme string
		wantAddr   string
		wantUser   string
		wantPass   string
		wantLabel  string
		wantErr    bool
	}{
		{"socks5://1.2.3.4:1080", "socks5", "1.2.3.4:1080", "", "", "1.2.3.4:1080", false},
		{"socks5h://u:p@1.2.3.4:1080#nl1", "socks5", "1.2.3.4:1080", "u", "p", "nl1", false},
		{"http://user:pass@proxy.local:8080", "http", "proxy.local:8080", "user", "pass", "proxy.local:8080", false},
		{"https://proxy.local", "https", "proxy.local:443", "", "", "proxy.local:443", false},
		{"10.0.0.1:3128", "http", "10.0.0.1:3128", "", "", "10.0.0.1:3128", false},
		{"10.0.0.1:3128:alice:secret", "http", "10.0.0.1:3128", "alice", "secret", "10.0.0.1:3128", false},
		{"", "", "", "", "", "", true},
		{"ftp://1.2.3.4:21", "", "", "", "", "", true},
		{"badspec", "", "", "", "", "", true},
	}
	for _, tc := range cases {
		p, err := ParseProxy(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseProxy(%q): expected error, got %+v", tc.raw, p)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseProxy(%q): unexpected error: %v", tc.raw, err)
			continue
		}
		if p.Scheme != tc.wantScheme || p.Addr != tc.wantAddr || p.User != tc.wantUser || p.Pass != tc.wantPass || p.Label != tc.wantLabel {
			t.Errorf("ParseProxy(%q) = %+v, want scheme=%s addr=%s user=%s pass=%s label=%s",
				tc.raw, p, tc.wantScheme, tc.wantAddr, tc.wantUser, tc.wantPass, tc.wantLabel)
		}
	}
}

func TestResolveProxies(t *testing.T) {
	dir := t.TempDir()
	listFile := filepath.Join(dir, "proxies.txt")
	content := "# comment\n\nsocks5://1.1.1.1:1080#one\n2.2.2.2:8080:u:p\nsocks5://1.1.1.1:1080#one\n"
	if err := os.WriteFile(listFile, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	ps, err := ResolveProxies([]string{"http://3.3.3.3:8080,socks5://1.1.1.1:1080#one"}, []string{listFile})
	if err != nil {
		t.Fatalf("ResolveProxies: %v", err)
	}
	if len(ps) != 3 {
		t.Fatalf("expected 3 unique proxies, got %d: %+v", len(ps), ps)
	}
	if ps[0].Label != "3.3.3.3:8080" || ps[1].Label != "one" || ps[2].Label != "2.2.2.2:8080" {
		t.Fatalf("unexpected order/labels: %+v", ps)
	}
}

func buildDNSQuery(id uint16, domain string, qtype uint16) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint16(b, id)
	b = binary.BigEndian.AppendUint16(b, 0x0100) // RD=1
	b = binary.BigEndian.AppendUint16(b, 1)      // QDCOUNT=1
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	for _, lbl := range strings.Split(domain, ".") {
		b = append(b, byte(len(lbl)))
		b = append(b, lbl...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, 1) // IN
	return b
}

func TestFakeDNS(t *testing.T) {
	dns := NewFakeDNS()
	q := buildDNSQuery(0x1234, "example.com", 1) // A
	resp, err := dns.HandleQuery(q)
	if err != nil {
		t.Fatalf("HandleQuery A: %v", err)
	}
	if len(resp) < 16 {
		t.Fatalf("short response: %d", len(resp))
	}
	if binary.BigEndian.Uint16(resp[6:8]) != 1 {
		t.Fatalf("expected ANCOUNT=1, got %d", binary.BigEndian.Uint16(resp[6:8]))
	}
	ip4 := netip.AddrFrom4([4]byte{resp[len(resp)-4], resp[len(resp)-3], resp[len(resp)-2], resp[len(resp)-1]})
	dom, ok := dns.LookupDomain(ip4)
	if !ok || dom != "example.com" {
		t.Fatalf("LookupDomain(%s) = (%q, %v), want (example.com, true)", ip4, dom, ok)
	}

	// AAAA returns NODATA (ANCOUNT=0)
	q6 := buildDNSQuery(0x5678, "example.com", 28)
	resp6, err := dns.HandleQuery(q6)
	if err != nil {
		t.Fatalf("HandleQuery AAAA: %v", err)
	}
	if binary.BigEndian.Uint16(resp6[6:8]) != 0 {
		t.Fatalf("expected ANCOUNT=0 for AAAA, got %d", binary.BigEndian.Uint16(resp6[6:8]))
	}

	// Unix socket round-trip
	sock := filepath.Join(t.TempDir(), "dns.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go dns.ServeUnixDNS(ln)

	got, err := QueryUnixDNS(sock, q)
	if err != nil {
		t.Fatalf("QueryUnixDNS: %v", err)
	}
	if !bytes.Equal(got, resp) {
		t.Fatalf("Unix DNS response mismatch")
	}
}

// startMockHTTPConnectProxy starts a mock HTTP CONNECT proxy that records the
// requested target host:port and replies with its own tag.
func startMockHTTPConnectProxy(t *testing.T, tag string, hits *atomic.Int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				hits.Add(1)
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				_, _ = fmt.Fprintf(conn, "%s->%s", tag, req.Host)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestSOCKS5ServerRotationAndFakeIP(t *testing.T) {
	var hits1, hits2 atomic.Int32
	addr1 := startMockHTTPConnectProxy(t, "P1", &hits1)
	addr2 := startMockHTTPConnectProxy(t, "P2", &hits2)

	p1, err := ParseProxy("http://" + addr1 + "#proxy1")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := ParseProxy("http://" + addr2 + "#proxy2")
	if err != nil {
		t.Fatal(err)
	}

	pool := NewPool([]Proxy{p1, p2})
	dns := NewFakeDNS()
	fakeIP := dns.Allocate("ifconfig.me")

	srv, err := StartSOCKS5Server(pool, dns, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Connect twice via SOCKS5 using the Fake-IP; verify it rotates P1 -> P2
	// and sends "ifconfig.me:443" (not the Fake-IP) to each upstream proxy!
	localProxy, err := ParseProxy("socks5://" + srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	var results []string
	for i := 0; i < 2; i++ {
		c, err := dialViaProxy(context.Background(), localProxy, net.JoinHostPort(fakeIP.String(), "443"))
		if err != nil {
			t.Fatalf("conn %d: %v", i, err)
		}
		data, _ := io.ReadAll(c)
		_ = c.Close()
		results = append(results, string(data))
	}
	if results[0] != "P1->ifconfig.me:443" || results[1] != "P2->ifconfig.me:443" {
		t.Fatalf("unexpected rotation/FakeIP results: %v", results)
	}
	if hits1.Load() != 1 || hits2.Load() != 1 {
		t.Fatalf("expected 1 hit each, got P1=%d P2=%d", hits1.Load(), hits2.Load())
	}
}

// startMockSOCKS5Proxy starts a mock upstream SOCKS5 server requiring
// username/password auth and verifying ATYP=0x03 (remote DNS, socks5h).
func startMockSOCKS5Proxy(t *testing.T, wantUser, wantPass string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var greet [2]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != 0x05 {
					return
				}
				methods := make([]byte, int(greet[1]))
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				// Require username/password auth (0x02)
				_, _ = conn.Write([]byte{0x05, 0x02})
				var ah [2]byte
				if _, err := io.ReadFull(conn, ah[:]); err != nil || ah[0] != 0x01 {
					return
				}
				ub := make([]byte, int(ah[1]))
				if _, err := io.ReadFull(conn, ub); err != nil {
					return
				}
				var pl [1]byte
				if _, err := io.ReadFull(conn, pl[:]); err != nil {
					return
				}
				pb := make([]byte, int(pl[0]))
				if _, err := io.ReadFull(conn, pb); err != nil {
					return
				}
				if string(ub) != wantUser || string(pb) != wantPass {
					_, _ = conn.Write([]byte{0x01, 0x01})
					return
				}
				_, _ = conn.Write([]byte{0x01, 0x00})

				var req [4]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x01 {
					return
				}
				atyp := req[3]
				host, _, port, err := readSOCKS5Addr(conn, atyp)
				if err != nil {
					return
				}
				_ = writeSOCKS5Reply(conn, 0x00, net.IPv4(127, 0, 0, 1), 0)
				_, _ = fmt.Fprintf(conn, "ATYP=%02x HOST=%s PORT=%d", atyp, host, port)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestSOCKS5HUpstreamReceivesDomainAndFailClosed(t *testing.T) {
	upstreamAddr := startMockSOCKS5Proxy(t, "alice", "s3cr3t")
	p, err := ParseProxy("socks5h://alice:s3cr3t@" + upstreamAddr + "#nl1")
	if err != nil {
		t.Fatalf("ParseProxy socks5h: %v", err)
	}
	pool := NewPool([]Proxy{p})
	dns := NewFakeDNS()
	fakeIP := dns.Allocate("check.example.org")

	srv, err := StartSOCKS5Server(pool, dns, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	localProxy, err := ParseProxy("socks5://" + srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	c, err := dialViaProxy(context.Background(), localProxy, net.JoinHostPort(fakeIP.String(), "443"))
	if err != nil {
		t.Fatalf("dial via local socks5 -> upstream socks5h: %v", err)
	}
	got, _ := io.ReadAll(c)
	_ = c.Close()

	want := "ATYP=03 HOST=check.example.org PORT=443"
	if string(got) != want {
		t.Fatalf("upstream received %q, want %q (domain must resolve on upstream proxy)", string(got), want)
	}

	// Clearing pool MUST fail closed (never fall back to direct dial).
	pool.Set(nil)
	if c2, err := dialViaProxy(context.Background(), localProxy, net.JoinHostPort(fakeIP.String(), "443")); err == nil {
		_ = c2.Close()
		t.Fatalf("expected fail-closed error when proxy pool is empty")
	}
}

func TestIsProjectFrozenAndCgroup(t *testing.T) {
	tmp := t.TempDir()
	tmuxDir := filepath.Join(tmp, "tmux-1000")
	if err := os.MkdirAll(tmuxDir, 0700); err != nil {
		t.Fatal(err)
	}
	tmuxSock := filepath.Join(tmuxDir, "default")
	marker := filepath.Join(tmp, "frozen")

	if isProjectFrozen("", 0, tmuxSock) {
		t.Fatalf("expected not frozen when neither marker nor socket exists")
	}
	if err := os.WriteFile(marker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if isProjectFrozen("", 0, tmuxSock) {
		t.Fatalf("expected not frozen when tmux socket is missing (stale marker)")
	}
	if err := os.WriteFile(tmuxSock, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if !isProjectFrozen("", 0, tmuxSock) {
		t.Fatalf("expected frozen when marker and tmux socket both exist")
	}

	cgDir := filepath.Join(tmp, "cg")
	if err := os.MkdirAll(cgDir, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(cgDir, "cgroup.events"), []byte("populated 0\nfrozen 1\n"), 0644)
	if isCgroupFrozen(cgDir) {
		t.Fatalf("empty cgroup must not report frozen")
	}
	_ = os.WriteFile(filepath.Join(cgDir, "cgroup.events"), []byte("populated 1\nfrozen 0\n"), 0644)
	_ = os.WriteFile(filepath.Join(cgDir, "cgroup.freeze"), []byte("0\n"), 0644)
	if isCgroupFrozen(cgDir) {
		t.Fatalf("thawed populated cgroup must not report frozen")
	}
	_ = os.WriteFile(filepath.Join(cgDir, "cgroup.events"), []byte("populated 1\nfrozen 1\n"), 0644)
	if !isCgroupFrozen(cgDir) {
		t.Fatalf("populated frozen cgroup must report frozen")
	}
}
