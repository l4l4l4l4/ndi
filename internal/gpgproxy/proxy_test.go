package gpgproxy

import (
	"bufio"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestSocketDirHashMatchesGPGConf(t *testing.T) {
	// Verified directly against `gpgconf --homedir /tmp/test-gnupg --list-dirs socketdir`.
	got := SocketDirHash("/tmp/test-gnupg")
	want := "d.urh1m343hrnzs5i4y1hygxck"
	if got != want {
		t.Fatalf("SocketDirHash(/tmp/test-gnupg) = %q, want %q", got, want)
	}
}

func TestParseColonsKeyLabels(t *testing.T) {
	sample := strings.Join([]string{
		"pub:u:4096:1:AAAABBBBCCCCDDDD:1700000000:::u:::scESC::::::23::0:",
		"fpr:::::::::1111222233334444555566667777888899990000:",
		"grp:::::::::AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555:",
		"uid:u::::1700000000::HASH::Alice <alice@example.com>::::::::::0:",
		"sub:u:4096:1:1111222233334444:1700000000::::::e::::::23:",
		"fpr:::::::::0000999988887777666655554444333322221111:",
		"grp:::::::::FFFF0000EEEE1111DDDD2222CCCC3333BBBB4444:",
	}, "\n")
	labels := parseColonsKeyLabels(sample)
	if got := labels["AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555"]; !strings.Contains(got, "Alice <alice@example.com>") {
		t.Fatalf("unexpected primary label: %q", got)
	}
	if got := labels["FFFF0000EEEE1111DDDD2222CCCC3333BBBB4444"]; !strings.Contains(got, "Alice <alice@example.com>") || !strings.Contains(got, "[E]") {
		t.Fatalf("unexpected subkey label: %q", got)
	}
}

type mockDecider struct {
	mu      sync.Mutex
	allowed map[string]bool // "op:KEYGRIP" -> true
	calls   []string
}

func (m *mockDecider) Decide(_ context.Context, _ uint32, op, keygrip, _ string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := op + ":" + strings.ToUpper(keygrip)
	m.calls = append(m.calls, k)
	return m.allowed[k], nil
}

func startFakeAgent(t *testing.T, sock string) (*[]string, *sync.Mutex, func()) {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen fake agent: %v", err)
	}
	var mu sync.Mutex
	var seen []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				r := bufio.NewReader(conn)
				_ = writeAssuanLine(conn, "OK Pleased to meet you")
				for {
					line, err := readAssuanLine(r)
					if err != nil {
						return
					}
					mu.Lock()
					seen = append(seen, line)
					mu.Unlock()
					cmd, _ := splitAssuanCmd(line)
					switch cmd {
					case "BYE":
						_ = writeAssuanLine(conn, "OK closing")
						return
					case "PKDECRYPT":
						_ = writeAssuanLine(conn, "INQUIRE CIPHERTEXT")
						for {
							cl, err := readAssuanLine(r)
							if err != nil {
								return
							}
							if cl == "END" || cl == "CAN" {
								break
							}
						}
						_ = writeAssuanLine(conn, "D (5:value4:cool)")
						_ = writeAssuanLine(conn, "OK")
					case "PKSIGN":
						_ = writeAssuanLine(conn, "D (7:sig-val3:abc)")
						_ = writeAssuanLine(conn, "OK")
					default:
						_ = writeAssuanLine(conn, "OK")
					}
				}
			}(c)
		}
	}()
	return &seen, &mu, func() { _ = ln.Close() }
}

func TestProxyFiltersKeysAndBlocksAdminCommands(t *testing.T) {
	dir := t.TempDir()
	hostSock := filepath.Join(dir, "host.sock")
	proxySock := filepath.Join(dir, "proxy.sock")

	seen, seenMu, stopAgent := startFakeAgent(t, hostSock)
	defer stopAgent()

	const apiKey = "AABBCCDDEEFF00112233445566778899AABBCCDD"
	const signKey = "1111222233334444555566667777888899990000"
	dec := &mockDecider{
		allowed: map[string]bool{
			"decrypt:" + apiKey: true,
			"sign:" + signKey:   true,
		},
	}

	srv, err := Start(Config{
		HostAgent:  hostSock,
		ListenPath: proxySock,
		Decider:    dec,
		KeyLabels:  func(string) string { return "test-key" },
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	if st, err := os.Stat(proxySock); err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 proxy socket, got err=%v mode=%v", err, st.Mode().Perm())
	}

	conn, err := net.Dial("unix", proxySock)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)

	// Greeting
	greet, err := readAssuanLine(r)
	if err != nil || !strings.HasPrefix(greet, "OK ") {
		t.Fatalf("bad greeting: %q err=%v", greet, err)
	}

	send := func(line string) string {
		t.Helper()
		if err := writeAssuanLine(conn, line); err != nil {
			t.Fatalf("write %q: %v", line, err)
		}
		resp, err := readAssuanLine(r)
		if err != nil {
			t.Fatalf("read after %q: %v", line, err)
		}
		return resp
	}

	// Safe, swallowed, & forbidden OPTIONs
	if resp := send("OPTION ttyname=/dev/pts/1"); resp != "OK" {
		t.Fatalf("expected safe OPTION allowed, got %q", resp)
	}
	if resp := send("OPTION putenv=WAYLAND_DISPLAY=wayland-1"); resp != "OK" {
		t.Fatalf("expected safe putenv allowed, got %q", resp)
	}
	if resp := send("OPTION putenv=XDG_SESSION_TYPE=wayland"); resp != "OK" {
		t.Fatalf("expected XDG_SESSION_TYPE putenv allowed, got %q", resp)
	}
	if resp := send("OPTION putenv=GTK_IM_MODULE=evil"); resp != "OK" {
		t.Fatalf("expected GTK_IM_MODULE putenv swallowed with OK, got %q", resp)
	}
	if resp := send("OPTION putenv=DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/ndi/project-demo/bus"); resp != "OK" {
		t.Fatalf("expected DBUS_SESSION_BUS_ADDRESS putenv swallowed with OK, got %q", resp)
	}
	if resp := send("OPTION putenv=LD_PRELOAD=/tmp/evil.so"); !strings.HasPrefix(resp, "ERR ") {
		t.Fatalf("expected dangerous putenv blocked, got %q", resp)
	}

	// Dangerous admin commands must be blocked without ever touching host agent.
	for _, bad := range []string{"EXPORT_KEY " + apiKey, "DELETE_KEY " + apiKey, "KILLAGENT", "GET_PASSPHRASE x", "SCD SERIALNO"} {
		if resp := send(bad); !strings.HasPrefix(resp, "ERR ") {
			t.Fatalf("expected %q blocked, got %q", bad, resp)
		}
	}

	// Allowed PKDECRYPT with INQUIRE CIPHERTEXT round-trip
	if resp := send("SETKEY " + strings.ToLower(apiKey)); resp != "OK" {
		t.Fatalf("SETKEY failed: %q", resp)
	}
	if err := writeAssuanLine(conn, "PKDECRYPT"); err != nil {
		t.Fatalf("write PKDECRYPT: %v", err)
	}
	if line, err := readAssuanLine(r); err != nil || line != "INQUIRE CIPHERTEXT" {
		t.Fatalf("expected INQUIRE CIPHERTEXT, got %q err=%v", line, err)
	}
	_ = writeAssuanLine(conn, "D (7:enc-val)")
	_ = writeAssuanLine(conn, "END")
	if data, err := readAssuanLine(r); err != nil || !strings.HasPrefix(data, "D ") {
		t.Fatalf("expected D payload, got %q err=%v", data, err)
	}
	if okLine, err := readAssuanLine(r); err != nil || okLine != "OK" {
		t.Fatalf("expected OK after PKDECRYPT, got %q err=%v", okLine, err)
	}

	// Signing with apiKey must be denied (only decrypt was granted on apiKey)
	if resp := send("PKSIGN"); !strings.HasPrefix(resp, "ERR ") {
		t.Fatalf("expected PKSIGN on decrypt-only key denied, got %q", resp)
	}

	// RESET clears currentKey
	if resp := send("RESET"); resp != "OK" {
		t.Fatalf("RESET failed: %q", resp)
	}
	if resp := send("PKDECRYPT"); !strings.HasPrefix(resp, "ERR ") {
		t.Fatalf("expected PKDECRYPT without key rejected, got %q", resp)
	}

	// SIGKEY + allowed PKSIGN
	if resp := send("SIGKEY " + signKey); resp != "OK" {
		t.Fatalf("SIGKEY failed: %q", resp)
	}
	if err := writeAssuanLine(conn, "PKSIGN"); err != nil {
		t.Fatalf("write PKSIGN: %v", err)
	}
	if data, err := readAssuanLine(r); err != nil || !strings.HasPrefix(data, "D ") {
		t.Fatalf("expected D sig-val, got %q err=%v", data, err)
	}
	if okLine, err := readAssuanLine(r); err != nil || okLine != "OK" {
		t.Fatalf("expected OK after PKSIGN, got %q err=%v", okLine, err)
	}

	_ = send("BYE")

	// Verify host agent never saw any forbidden command or denied PKSIGN on apiKey.
	seenMu.Lock()
	defer seenMu.Unlock()
	pksignCount := 0
	for _, cmd := range *seen {
		for _, forbidden := range []string{"EXPORT_KEY", "DELETE_KEY", "KILLAGENT", "GET_PASSPHRASE", "SCD", "LD_PRELOAD", "GTK_IM_MODULE", "DBUS_SESSION_BUS_ADDRESS"} {
			if strings.Contains(cmd, forbidden) {
				t.Fatalf("host agent received forbidden command: %q", cmd)
			}
		}
		if strings.HasPrefix(cmd, "PKSIGN") {
			pksignCount++
		}
	}
	if pksignCount != 1 {
		t.Fatalf("expected host agent to receive exactly 1 allowed PKSIGN, got %d (seen=%v)", pksignCount, *seen)
	}
}
