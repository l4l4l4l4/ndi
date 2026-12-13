// Package netproxy implements transparent per-project network proxying over a
// rootless user+network namespace (tun0 + tun2socks), with per-connection proxy
// rotation, Fake-IP DNS (zero DNS leaks), and per-pane tmux status attribution.
package netproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Proxy represents one parsed upstream proxy endpoint.
type Proxy struct {
	Raw      string // original normalized spec (may contain credentials)
	Scheme   string // "socks5", "http", "https"
	Addr     string // "host:port"
	User     string
	Pass     string
	Label    string // safe display label for tmux status bar (no credentials)
}

// ParseProxy parses a proxy specification in any of these formats:
//   - socks5://[user:pass@]host:port[#label]
//   - socks5h://[user:pass@]host:port[#label]
//   - http://[user:pass@]host:port[#label]
//   - https://[user:pass@]host:port[#label]
//   - host:port
//   - host:port:user:pass
func ParseProxy(raw string) (Proxy, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Proxy{}, errors.New("empty proxy spec")
	}

	var customLabel string
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		customLabel = strings.TrimSpace(s[idx+1:])
		s = strings.TrimSpace(s[:idx])
	}

	if !strings.Contains(s, "://") {
		// Support shorthand host:port or host:port:user:pass
		parts := strings.Split(s, ":")
		switch len(parts) {
		case 2:
			s = "http://" + s
		case 4:
			s = fmt.Sprintf("http://%s:%s@%s:%s",
				url.UserPassword(parts[2], parts[3]).Username(),
				parts[3], parts[0], parts[1])
			// Build cleanly via url.URL below so special chars in user/pass are escaped.
			u := &url.URL{
				Scheme: "http",
				User:   url.UserPassword(parts[2], parts[3]),
				Host:   net.JoinHostPort(parts[0], parts[1]),
			}
			s = u.String()
		default:
			return Proxy{}, fmt.Errorf("invalid proxy spec %q", raw)
		}
	}

	u, err := url.Parse(s)
	if err != nil {
		return Proxy{}, fmt.Errorf("parse proxy %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "socks5", "socks5h":
		scheme = "socks5"
	case "http", "https":
	default:
		return Proxy{}, fmt.Errorf("unsupported proxy scheme %q in %q", u.Scheme, raw)
	}
	host := u.Hostname()
	port := u.Port()
	if host == "" {
		return Proxy{}, fmt.Errorf("missing host in proxy %q", raw)
	}
	if port == "" {
		switch scheme {
		case "socks5":
			port = "1080"
		case "https":
			port = "443"
		default:
			port = "8080"
		}
	}
	if pnum, err := strconv.Atoi(port); err != nil || pnum < 1 || pnum > 65535 {
		return Proxy{}, fmt.Errorf("invalid port %q in proxy %q", port, raw)
	}

	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	addr := net.JoinHostPort(host, port)
	label := customLabel
	if label == "" {
		label = addr
	}

	norm := &url.URL{
		Scheme:   scheme,
		Host:     addr,
		Fragment: customLabel,
	}
	if user != "" || pass != "" {
		norm.User = url.UserPassword(user, pass)
	}

	return Proxy{
		Raw:    norm.String(),
		Scheme: scheme,
		Addr:   addr,
		User:   user,
		Pass:   pass,
		Label:  label,
	}, nil
}

// ParseProxyListFile reads one proxy per line from path, skipping blank lines
// and '#' comments.
func ParseProxyListFile(path string) ([]Proxy, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []Proxy
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p, err := ParseProxy(line)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, lineNo, err)
		}
		out = append(out, p)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ResolveProxies combines inline proxy specs and proxy-list file paths,
// deduplicating while preserving order.
func ResolveProxies(inline []string, listFiles []string) ([]Proxy, error) {
	seen := make(map[string]struct{})
	var out []Proxy
	add := func(p Proxy) {
		if _, ok := seen[p.Raw]; ok {
			return
		}
		seen[p.Raw] = struct{}{}
		out = append(out, p)
	}
	for _, raw := range inline {
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			p, err := ParseProxy(part)
			if err != nil {
				return nil, err
			}
			add(p)
		}
	}
	for _, f := range listFiles {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		ps, err := ParseProxyListFile(f)
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			add(p)
		}
	}
	return out, nil
}

// Pool manages a thread-safe rotating list of upstream proxies.
type Pool struct {
	mu      sync.RWMutex
	proxies []Proxy
	rr      atomic.Uint64
}

// NewPool creates a rotating proxy pool.
func NewPool(proxies []Proxy) *Pool {
	p := &Pool{}
	p.Set(proxies)
	return p
}

// Set replaces the proxy list atomically.
func (p *Pool) Set(proxies []Proxy) {
	cp := make([]Proxy, len(proxies))
	copy(cp, proxies)
	p.mu.Lock()
	p.proxies = cp
	p.mu.Unlock()
}

// Add appends unique proxies to the pool.
func (p *Pool) Add(proxies []Proxy) {
	p.mu.Lock()
	defer p.mu.Unlock()
	seen := make(map[string]struct{}, len(p.proxies))
	for _, existing := range p.proxies {
		seen[existing.Raw] = struct{}{}
	}
	for _, item := range proxies {
		if _, ok := seen[item.Raw]; !ok {
			seen[item.Raw] = struct{}{}
			p.proxies = append(p.proxies, item)
		}
	}
}

// List returns a copy of the current proxy list.
func (p *Pool) List() []Proxy {
	p.mu.RLock()
	defer p.mu.RUnlock()
	cp := make([]Proxy, len(p.proxies))
	copy(cp, p.proxies)
	return cp
}

// Len returns the number of proxies currently in the pool.
func (p *Pool) Len() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.proxies)
}

// FirstLabel returns the label of the first proxy, or "" if empty.
func (p *Pool) FirstLabel() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.proxies) == 0 {
		return ""
	}
	return p.proxies[0].Label
}

// Dial connects to targetAddr ("host:port") by rotating to the next proxy in
// the pool on every call, with automatic failover to remaining proxies on error.
func (p *Pool) Dial(ctx context.Context, targetAddr string) (net.Conn, Proxy, error) {
	list := p.List()
	if len(list) == 0 {
		return nil, Proxy{}, errors.New("proxy pool is empty")
	}
	start := int((p.rr.Add(1) - 1) % uint64(len(list)))
	var lastErr error
	for i := 0; i < len(list); i++ {
		pr := list[(start+i)%len(list)]
		conn, err := dialViaProxy(ctx, pr, targetAddr)
		if err == nil {
			return conn, pr, nil
		}
		lastErr = fmt.Errorf("%s: %w", pr.Label, err)
	}
	return nil, Proxy{}, fmt.Errorf("all %d proxies failed (last: %w)", len(list), lastErr)
}

func dialViaProxy(ctx context.Context, pr Proxy, targetAddr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", pr.Addr)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	}

	switch pr.Scheme {
	case "socks5":
		if err := socks5Handshake(conn, pr.User, pr.Pass, targetAddr); err != nil {
			_ = conn.Close()
			return nil, err
		}
	case "https":
		host, _, _ := net.SplitHostPort(pr.Addr)
		tlsConn := tls.Client(conn, &tls.Config{ServerName: host})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tlsConn
		if err := httpConnectHandshake(conn, pr.User, pr.Pass, targetAddr); err != nil {
			_ = conn.Close()
			return nil, err
		}
	case "http":
		if err := httpConnectHandshake(conn, pr.User, pr.Pass, targetAddr); err != nil {
			_ = conn.Close()
			return nil, err
		}
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("unsupported scheme %q", pr.Scheme)
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func httpConnectHandshake(conn net.Conn, user, pass, targetAddr string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)
	if user != "" || pass != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return err
	}
	// Read response headers byte-by-byte up to \r\n\r\n so we never over-read
	// tunnel payload bytes sent immediately after the 200 status line.
	var hdr []byte
	var one [1]byte
	for len(hdr) < 16384 {
		n, err := conn.Read(one[:])
		if n > 0 {
			hdr = append(hdr, one[0])
			if len(hdr) >= 4 && bytes.Equal(hdr[len(hdr)-4:], []byte("\r\n\r\n")) {
				break
			}
		}
		if err != nil {
			return err
		}
	}
	if len(hdr) < 4 || !bytes.Equal(hdr[len(hdr)-4:], []byte("\r\n\r\n")) {
		return errors.New("HTTP CONNECT response header too large")
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(hdr)), &http.Request{Method: http.MethodConnect})
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP CONNECT %s: %s", targetAddr, resp.Status)
	}
	return nil
}

func socks5Handshake(conn net.Conn, user, pass, targetAddr string) error {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid target port %q", portStr)
	}

	// 1. Greeting
	var greeting []byte
	if user != "" || pass != "" {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		return err
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return err
	}
	if methodResp[0] != 0x05 {
		return fmt.Errorf("socks5 bad version %d", methodResp[0])
	}
	switch methodResp[1] {
	case 0x00:
		// No auth required
	case 0x02:
		if len(user) > 255 || len(pass) > 255 {
			return errors.New("socks5 credentials too long")
		}
		auth := make([]byte, 0, 3+len(user)+len(pass))
		auth = append(auth, 0x01, byte(len(user)))
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		if _, err := conn.Write(auth); err != nil {
			return err
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return err
		}
		if authResp[1] != 0x00 {
			return errors.New("socks5 authentication failed")
		}
	default:
		return fmt.Errorf("socks5 unsupported auth method %d", methodResp[1])
	}

	// 2. CONNECT request (prefer domain name ATYP=0x03 so DNS resolves on proxy)
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("socks5 domain too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)
	if _, err := conn.Write(req); err != nil {
		return err
	}

	// 3. Read reply
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != 0x05 {
		return fmt.Errorf("socks5 bad reply version %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed (code %d)", hdr[1])
	}
	var discardLen int
	switch hdr[3] {
	case 0x01:
		discardLen = 4 + 2
	case 0x04:
		discardLen = 16 + 2
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return err
		}
		discardLen = int(lb[0]) + 2
	default:
		return fmt.Errorf("socks5 bad reply atyp %d", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(discardLen)); err != nil {
		return err
	}
	return nil
}
