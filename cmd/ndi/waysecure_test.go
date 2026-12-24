package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestStartWaySecurePassesValidFlagsAndCloseFD(t *testing.T) {
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	outSock := filepath.Join(tmp, "wayland-0")

	// Fake way-secure that records argv/env, verifies fd 3 is open, binds --socket-path, and exits 0.
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	script := "#!" + py + "\n" + `import os, socket, sys
args = sys.argv[1:]
open(sys.argv[0] + ".args", "w").write("\n".join(args))
open(sys.argv[0] + ".env", "w").write(os.environ.get("XDG_RUNTIME_DIR","") + "\n" + os.environ.get("WAYLAND_DISPLAY",""))
# Verify -c 3 fd is open
os.fstat(3)
open(sys.argv[0] + ".fd3", "w").write("ok")
idx = args.index("--socket-path")
sock_path = args[idx + 1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock_path)
s.listen(1)
s.close()
`
	fakeBin := filepath.Join(binDir, "way-secure")
	if err := os.WriteFile(fakeBin, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	closer, err := startWaySecure("chromium", outSock, "/run/user/1000", "wayland-1")
	if err != nil {
		t.Fatalf("startWaySecure failed: %v", err)
	}
	defer closer.Close()

	gotArgsRaw, err := os.ReadFile(fakeBin + ".args")
	if err != nil {
		t.Fatalf("read args: %v", err)
	}
	gotArgs := strings.Split(strings.TrimSpace(string(gotArgsRaw)), "\n")
	wantArgs := []string{
		"-e", "ndi",
		"-a", "org.ndi.app_chromium",
		"-i", strconv.Itoa(os.Getpid()),
		"-c", "3",
		"--socket-path", outSock,
	}
	if strings.Join(gotArgs, "|") != strings.Join(wantArgs, "|") {
		t.Fatalf("argv mismatch:\n got: %v\nwant: %v", gotArgs, wantArgs)
	}
	gotEnvRaw, err := os.ReadFile(fakeBin + ".env")
	if err != nil {
		t.Fatalf("read env: %v", err)
	}
	if string(gotEnvRaw) != "/run/user/1000\nwayland-1" {
		t.Fatalf("unexpected env: %q", string(gotEnvRaw))
	}
	if fd3, err := os.ReadFile(fakeBin + ".fd3"); err != nil || string(fd3) != "ok" {
		t.Fatalf("expected fd 3 to be open in way-secure child: %v %q", err, string(fd3))
	}
}

func TestStartWaySecureFailsFastAndCleansUp(t *testing.T) {
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	fakeBin := filepath.Join(binDir, "way-secure")
	script := "#!" + sh + "\necho 'compositor lacks wp_security_context_manager_v1' >&2\nexit 1\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	outSock := filepath.Join(tmp, "wayland-0")
	start := time.Now()
	closer, err := startWaySecure("demo", outSock, tmp, "wayland-1")
	elapsed := time.Since(start)
	if err == nil {
		_ = closer.Close()
		t.Fatalf("expected error from failing way-secure")
	}
	if !strings.Contains(err.Error(), "wp_security_context_manager_v1") {
		t.Fatalf("expected stderr detail in error, got: %v", err)
	}
	if elapsed > 1*time.Second {
		t.Fatalf("startWaySecure took too long on immediate failure: %v", elapsed)
	}
	if _, serr := os.Stat(outSock); !os.IsNotExist(serr) {
		t.Fatalf("expected outSock cleaned up on failure")
	}
}

func TestStartWaySecureRealBinaryAcceptsFlags(t *testing.T) {
	if _, err := exec.LookPath("way-secure"); err != nil {
		t.Skip("way-secure not installed in PATH")
	}
	tmp := t.TempDir()
	wlSock := filepath.Join(tmp, "wayland-mock")
	ln, err := net.Listen("unix", wlSock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	connected := make(chan bool, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			connected <- true
			_ = conn.Close()
		} else {
			connected <- false
		}
	}()

	outSock := filepath.Join(tmp, "wayland-sec")
	closer, err := startWaySecure("demo", outSock, tmp, "wayland-mock")
	if err == nil {
		_ = closer.Close()
		t.Fatalf("expected error against mock socket that closes immediately")
	}
	if strings.Contains(err.Error(), "invalid option") {
		t.Fatalf("real way-secure rejected CLI flags: %v", err)
	}
	select {
	case ok := <-connected:
		if !ok {
			t.Fatalf("expected real way-secure to connect to Wayland socket after parsing flags")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("real way-secure did not connect to Wayland socket (err=%v)", err)
	}
}
