package netproxy

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseProcNetTCP(t *testing.T) {
	// Helper to format a 4-byte IPv4 address in native endianness like /proc/net/tcp.
	fmtIPv4 := func(a, b, c, d byte) string {
		raw := [4]byte{a, b, c, d}
		return fmt.Sprintf("%08X", binary.NativeEndian.Uint32(raw[:]))
	}
	fmtIPv6 := func(b [16]byte) string {
		return fmt.Sprintf("%08X%08X%08X%08X",
			binary.NativeEndian.Uint32(b[0:4]),
			binary.NativeEndian.Uint32(b[4:8]),
			binary.NativeEndian.Uint32(b[8:12]),
			binary.NativeEndian.Uint32(b[12:16]),
		)
	}

	v4Sample := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		fmt.Sprintf("   0: %s:1F4C 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 1", fmtIPv4(127, 0, 0, 1)),   // 8012 LISTEN on 127.0.0.1 -> include
		fmt.Sprintf("   1: %s:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 2", fmtIPv4(127, 0, 0, 1)),   // 53 -> exclude
		fmt.Sprintf("   2: %s:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 3", fmtIPv4(0, 0, 0, 0)),     // 5432 LISTEN on 0.0.0.0 -> include
		fmt.Sprintf("   3: %s:270F 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 4", fmtIPv4(127, 0, 0, 1)),   // 9999 -> custom excluded
		fmt.Sprintf("   4: %s:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 5", fmtIPv4(192, 168, 1, 5)), // non-loopback -> exclude
		fmt.Sprintf("   5: %s:2328 0100007F:ABCD 01 00000000:00000000 00:00000000 00000000 1000 0 6", fmtIPv4(127, 0, 0, 1)),   // ESTABLISHED (01) -> exclude
	}, "\n")

	var v6Loopback [16]byte
	v6Loopback[15] = 1
	var v6Any [16]byte
	v6Sample := strings.Join([]string{
		"  sl  local_address                         remote_address                        st",
		fmt.Sprintf("   0: %s:2CA6 %s:0000 0A", fmtIPv6(v6Loopback), fmtIPv6(v6Any)), // 11430 LISTEN on ::1 -> include
		fmt.Sprintf("   1: %s:0BB8 %s:0000 0A", fmtIPv6(v6Any), fmtIPv6(v6Any)),      // 3000 LISTEN on :: -> include
	}, "\n")

	out := make(map[uint16]struct{})
	exclude := map[uint16]struct{}{9999: {}}
	parseProcNetTCP(strings.NewReader(v4Sample), false, out, exclude)
	parseProcNetTCP(strings.NewReader(v6Sample), true, out, exclude)

	want := []uint16{3000, 5432, 8012, 11430}
	if len(out) != len(want) {
		t.Fatalf("got ports %v, want %v", out, want)
	}
	for _, p := range want {
		if _, ok := out[p]; !ok {
			t.Errorf("missing expected port %d in %v", p, out)
		}
	}
}

func TestHostForwarderRelayAndToggle(t *testing.T) {
	// Start a local echo server on host 127.0.0.1:0.
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	echoPort := uint16(echoLn.Addr().(*net.TCPAddr).Port)

	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	sockPath := filepath.Join(t.TempDir(), "hostfwd.sock")
	unixLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer unixLn.Close()

	hf := NewHostForwarder(false)
	go hf.ServeUnix(unixLn)

	// Disabled: list must be empty and connect must be rejected.
	ports, err := queryHostFwdPorts(sockPath)
	if err != nil {
		t.Fatalf("queryHostFwdPorts (disabled): %v", err)
	}
	if len(ports) != 0 {
		t.Fatalf("expected 0 ports when disabled, got %v", ports)
	}
	if ok := tryHostFwdConnect(t, sockPath, echoPort); ok {
		t.Fatal("expected connect to be rejected when disabled")
	}

	// Enable live: echoPort should appear in list and relay data cleanly.
	hf.SetEnabled(true)
	ports, err = queryHostFwdPorts(sockPath)
	if err != nil {
		t.Fatalf("queryHostFwdPorts (enabled): %v", err)
	}
	found := false
	for _, p := range ports {
		if p == echoPort {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected echoPort %d in scanned ports %v", echoPort, ports)
	}

	c, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer c.Close()
	var req [4]byte
	req[0] = hostFwdCmdConnect
	binary.BigEndian.PutUint16(req[1:3], echoPort)
	req[3] = 4
	if _, err := c.Write(req[:]); err != nil {
		t.Fatalf("write req: %v", err)
	}
	var st [1]byte
	if _, err := io.ReadFull(c, st[:]); err != nil || st[0] != 0 {
		t.Fatalf("expected status 0, got %v (err=%v)", st[0], err)
	}
	msg := "hello host localhost"
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if uc, ok := c.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	if string(got) != msg {
		t.Fatalf("got %q, want %q", string(got), msg)
	}
}

func tryHostFwdConnect(t *testing.T, sockPath string, port uint16) bool {
	t.Helper()
	c, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer c.Close()
	var req [4]byte
	req[0] = hostFwdCmdConnect
	binary.BigEndian.PutUint16(req[1:3], port)
	req[3] = 4
	if _, err := c.Write(req[:]); err != nil {
		return false
	}
	var st [1]byte
	if _, err := io.ReadFull(c, st[:]); err != nil {
		return false
	}
	return st[0] == 0
}
