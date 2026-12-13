package netproxy

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	hostFwdCmdList    byte = 'L'
	hostFwdCmdConnect byte = 'C'
)

// HostForwarder runs on the host side of netproxy and relays connections from
// a project's isolated netns directly to the host's loopback (127.0.0.1 / ::1),
// bypassing the upstream proxy pool.
type HostForwarder struct {
	enabled      atomic.Bool
	excludePorts map[uint16]struct{}
}

// NewHostForwarder creates a HostForwarder. Excluded ports (plus port 53) are
// never advertised or dialed.
func NewHostForwarder(enabled bool, exclude ...uint16) *HostForwarder {
	ex := map[uint16]struct{}{53: {}}
	for _, p := range exclude {
		if p != 0 {
			ex[p] = struct{}{}
		}
	}
	hf := &HostForwarder{excludePorts: ex}
	hf.enabled.Store(enabled)
	return hf
}

// SetEnabled enables or disables host localhost forwarding live.
func (h *HostForwarder) SetEnabled(v bool) {
	h.enabled.Store(v)
}

// Enabled reports whether host localhost forwarding is currently active.
func (h *HostForwarder) Enabled() bool {
	return h.enabled.Load()
}

// ServeUnix serves hostfwd.sock requests until ln is closed.
func (h *HostForwarder) ServeUnix(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go h.handleConn(conn)
	}
}

func (h *HostForwarder) handleConn(c net.Conn) {
	defer c.Close()

	var cmd [1]byte
	if _, err := io.ReadFull(c, cmd[:]); err != nil {
		return
	}
	switch cmd[0] {
	case hostFwdCmdList:
		var ports []uint16
		if h.enabled.Load() {
			ports = ScanHostLoopbackTCPPorts(h.excludePorts)
		}
		if ports == nil {
			ports = []uint16{}
		}
		_ = json.NewEncoder(c).Encode(ports)

	case hostFwdCmdConnect:
		var hdr [3]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		port := binary.BigEndian.Uint16(hdr[0:2])
		family := hdr[2]
		if !h.enabled.Load() || port == 0 {
			_, _ = c.Write([]byte{1})
			return
		}
		if _, blocked := h.excludePorts[port]; blocked {
			_, _ = c.Write([]byte{1})
			return
		}

		upstream, err := dialHostLoopback(port, family)
		if err != nil {
			_, _ = c.Write([]byte{1})
			return
		}
		defer upstream.Close()

		if _, err := c.Write([]byte{0}); err != nil {
			return
		}
		pipeBidirectional(c, upstream)
	}
}

func dialHostLoopback(port uint16, family byte) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	v4 := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
	v6 := net.JoinHostPort("::1", strconv.Itoa(int(port)))
	if family == 6 {
		if c, err := d.Dial("tcp6", v6); err == nil {
			return c, nil
		}
		return d.Dial("tcp4", v4)
	}
	if c, err := d.Dial("tcp4", v4); err == nil {
		return c, nil
	}
	return d.Dial("tcp6", v6)
}

func pipeBidirectional(a, b net.Conn) {
	done := make(chan struct{}, 2)
	copySide := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go copySide(b, a)
	go copySide(a, b)
	<-done
	<-done
}

// ScanHostLoopbackTCPPorts inspects /proc/net/tcp and /proc/net/tcp6 and
// returns all sorted TCP ports currently listening on loopback or wildcard
// addresses (127.0.0.1, 0.0.0.0, ::1, ::), excluding port 0, 53, and exclude.
func ScanHostLoopbackTCPPorts(exclude map[uint16]struct{}) []uint16 {
	found := make(map[uint16]struct{})
	if f, err := os.Open("/proc/net/tcp"); err == nil {
		parseProcNetTCP(f, false, found, exclude)
		_ = f.Close()
	}
	if f, err := os.Open("/proc/net/tcp6"); err == nil {
		parseProcNetTCP(f, true, found, exclude)
		_ = f.Close()
	}
	if len(found) == 0 {
		return nil
	}
	out := make([]uint16, 0, len(found))
	for p := range found {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func parseProcNetTCP(r io.Reader, ipv6 bool, out map[uint16]struct{}, exclude map[uint16]struct{}) {
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue // skip header
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 || fields[3] != "0A" { // 0A == TCP_LISTEN
			continue
		}
		local := fields[1]
		colon := strings.LastIndexByte(local, ':')
		if colon <= 0 || colon+1 >= len(local) {
			continue
		}
		hexIP := local[:colon]
		portVal, err := strconv.ParseUint(local[colon+1:], 16, 16)
		if err != nil || portVal == 0 {
			continue
		}
		port := uint16(portVal)
		if port == 53 {
			continue
		}
		if _, blocked := exclude[port]; blocked {
			continue
		}
		if !isLoopbackOrWildcardHex(hexIP, ipv6) {
			continue
		}
		out[port] = struct{}{}
	}
}

func isLoopbackOrWildcardHex(hexIP string, ipv6 bool) bool {
	if !ipv6 {
		if len(hexIP) != 8 {
			return false
		}
		v, err := strconv.ParseUint(hexIP, 16, 32)
		if err != nil {
			return false
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(v))
		ip := netip.AddrFrom4(b)
		return ip.IsUnspecified() || ip == netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	if len(hexIP) != 32 {
		return false
	}
	var b [16]byte
	for i := 0; i < 4; i++ {
		v, err := strconv.ParseUint(hexIP[i*8:(i+1)*8], 16, 32)
		if err != nil {
			return false
		}
		binary.NativeEndian.PutUint32(b[i*4:(i+1)*4], uint32(v))
	}
	ip := netip.AddrFrom16(b)
	return ip.IsUnspecified() || ip.IsLoopback()
}

// NetnsHostForwarder runs inside the project's isolated netns, mirroring
// host loopback TCP listening ports on 127.0.0.1 / ::1 and relaying accepted
// connections over sockPath to HostForwarder.
type NetnsHostForwarder struct {
	sockPath  string
	mu        sync.Mutex
	listeners map[uint16][]net.Listener
}

// NewNetnsHostForwarder creates a netns-side port forwarder backed by sockPath.
func NewNetnsHostForwarder(sockPath string) *NetnsHostForwarder {
	return &NetnsHostForwarder{
		sockPath:  sockPath,
		listeners: make(map[uint16][]net.Listener),
	}
}

// SyncOnce fetches the current host listening port list and reconciles local
// listeners inside the netns.
func (n *NetnsHostForwarder) SyncOnce() {
	ports, err := queryHostFwdPorts(n.sockPath)
	if err != nil {
		return
	}
	want := make(map[uint16]struct{}, len(ports))
	for _, p := range ports {
		want[p] = struct{}{}
	}

	n.mu.Lock()
	defer n.mu.Unlock()

	// Close listeners for ports no longer listening on host (or when disabled).
	for port, lns := range n.listeners {
		if _, ok := want[port]; !ok {
			for _, ln := range lns {
				_ = ln.Close()
			}
			delete(n.listeners, port)
		}
	}

	// Open listeners for newly discovered host ports.
	for port := range want {
		if _, exists := n.listeners[port]; exists {
			continue
		}
		var opened []net.Listener
		if ln4, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			opened = append(opened, ln4)
			go n.acceptLoop(ln4, port, 4)
		}
		if ln6, err := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", port)); err == nil {
			opened = append(opened, ln6)
			go n.acceptLoop(ln6, port, 6)
		}
		if len(opened) > 0 {
			n.listeners[port] = opened
		}
	}
}

// Run polls hostfwd.sock periodically until stopCh is closed, then closes all
// local listeners.
func (n *NetnsHostForwarder) Run(stopCh <-chan struct{}) {
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			n.Close()
			return
		case <-ticker.C:
			n.SyncOnce()
		}
	}
}

// Close closes all active netns loopback listeners.
func (n *NetnsHostForwarder) Close() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for port, lns := range n.listeners {
		for _, ln := range lns {
			_ = ln.Close()
		}
		delete(n.listeners, port)
	}
}

func (n *NetnsHostForwarder) acceptLoop(ln net.Listener, port uint16, family byte) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go n.relayConn(c, port, family)
	}
}

func (n *NetnsHostForwarder) relayConn(client net.Conn, port uint16, family byte) {
	defer client.Close()

	relay, err := net.DialTimeout("unix", n.sockPath, 3*time.Second)
	if err != nil {
		return
	}
	defer relay.Close()

	var req [4]byte
	req[0] = hostFwdCmdConnect
	binary.BigEndian.PutUint16(req[1:3], port)
	req[3] = family
	if _, err := relay.Write(req[:]); err != nil {
		return
	}
	var status [1]byte
	if _, err := io.ReadFull(relay, status[:]); err != nil || status[0] != 0 {
		return
	}
	pipeBidirectional(client, relay)
}

func queryHostFwdPorts(sockPath string) ([]uint16, error) {
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{hostFwdCmdList}); err != nil {
		return nil, err
	}
	var ports []uint16
	if err := json.NewDecoder(conn).Decode(&ports); err != nil {
		return nil, err
	}
	return ports, nil
}
