package ctl

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestGpgSocketDirHashAndPublicHome(t *testing.T) {
	hash := GpgSocketDirHash("/tmp/ndi/project-demo/gnupg")
	if len(hash) != 26 || hash[:2] != "d." {
		t.Fatalf("unexpected gpg socket dir hash: %q", hash)
	}

	tmp := t.TempDir()
	hostHome := filepath.Join(tmp, "home")
	hostGnupg := filepath.Join(hostHome, ".gnupg")
	hostRT := filepath.Join(tmp, "rt")
	extraSock := filepath.Join(hostRT, "gnupg", "S.gpg-agent.extra")
	_ = os.MkdirAll(filepath.Join(hostGnupg, "private-keys-v1.d"), 0700)
	_ = os.MkdirAll(filepath.Dir(extraSock), 0700)
	_ = os.WriteFile(filepath.Join(hostGnupg, "pubring.kbx"), []byte("pub"), 0600)
	_ = os.WriteFile(filepath.Join(hostGnupg, "private-keys-v1.d", "secret.key"), []byte("secret"), 0600)
	_ = os.WriteFile(extraSock, nil, 0600)

	dst := filepath.Join(tmp, "proj-gnupg")
	if !SetupPublicGnupgHome(hostHome, dst, hostRT, extraSock, true) {
		t.Fatal("SetupPublicGnupgHome returned false")
	}
	if !Exists(filepath.Join(dst, "pubring.kbx")) {
		t.Fatal("pubring.kbx not copied")
	}
	if Exists(filepath.Join(dst, "private-keys-v1.d")) {
		t.Fatal("private-keys-v1.d must never be copied")
	}
	link := filepath.Join(hostRT, "gnupg", GpgSocketDirHash(dst), "S.gpg-agent")
	target, err := os.Readlink(link)
	if err != nil || target != extraSock {
		t.Fatalf("S.gpg-agent symlink = %q (%v), want %q", target, err, extraSock)
	}
}

func TestEnvHelpers(t *testing.T) {
	env := []string{"PATH=" + WrapperBinDir + ":/usr/bin", "FOO=1"}
	env = StripWrapperPath(env)
	env = SetEnv(env, "FOO", "2")
	env = SetEnvIfUnset(env, "FOO", "3")
	env = SetEnvIfUnset(env, "BAR", "4")
	env = UnsetEnv(env, "FOO")
	want := map[string]bool{"PATH=/usr/bin": true, "BAR=4": true}
	if len(env) != len(want) {
		t.Fatalf("unexpected env: %v", env)
	}
	for _, e := range env {
		if !want[e] {
			t.Fatalf("unexpected env entry %q", e)
		}
	}
}

func TestSetupIsolatedRuntimeDir(t *testing.T) {
	tmp := t.TempDir()
	hostRT := filepath.Join(tmp, "host-rt")
	rtDir := filepath.Join(tmp, "app-rt")
	if err := os.MkdirAll(filepath.Join(hostRT, "pulse"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"wayland-1", "pipewire-0", "pulse/native"} {
		if err := os.WriteFile(filepath.Join(hostRT, f), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}

	SetupIsolatedRuntimeDir(rtDir, hostRT, "", true, true)
	if _, err := os.Lstat(filepath.Join(rtDir, "wayland-1")); !os.IsNotExist(err) {
		t.Fatalf("expected no wayland-1 symlink when waylandDisplay is empty")
	}
	if target, err := os.Readlink(filepath.Join(rtDir, "pipewire-0")); err != nil || target != filepath.Join(hostRT, "pipewire-0") {
		t.Fatalf("unexpected pipewire-0 link: target=%q err=%v", target, err)
	}
	fi, err := os.Lstat(filepath.Join(rtDir, "pulse"))
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("expected real pulse dir, got fi=%v err=%v", fi, err)
	}
	if target, err := os.Readlink(filepath.Join(rtDir, "pulse", "native")); err != nil || target != filepath.Join(hostRT, "pulse", "native") {
		t.Fatalf("unexpected pulse/native link: target=%q err=%v", target, err)
	}

	projRT := filepath.Join(tmp, "proj-rt")
	SetupIsolatedRuntimeDir(projRT, hostRT, "wayland-1", false, false)
	if target, err := os.Readlink(filepath.Join(projRT, "wayland-1")); err != nil || target != filepath.Join(hostRT, "wayland-1") {
		t.Fatalf("unexpected wayland-1 link: target=%q err=%v", target, err)
	}
	if _, err := os.Lstat(filepath.Join(projRT, "pipewire-0")); !os.IsNotExist(err) {
		t.Fatalf("expected no pipewire-0 when disabled")
	}
}

func TestRequestClosesConnectionsNoLeak(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "ctl.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var active int64
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}),
		ConnState: func(_ net.Conn, st http.ConnState) {
			switch st {
			case http.StateNew:
				atomic.AddInt64(&active, 1)
			case http.StateClosed, http.StateHijacked:
				atomic.AddInt64(&active, -1)
			}
		},
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	for i := 0; i < 15; i++ {
		out, err := Request(sock, "GET", "/status", nil, 2*time.Second)
		if err != nil || string(out) != "ok" {
			t.Fatalf("Request #%d failed: out=%q err=%v", i, string(out), err)
		}
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && atomic.LoadInt64(&active) > 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := atomic.LoadInt64(&active); got != 0 {
		t.Fatalf("expected 0 leaked server connections after Request loop, got %d", got)
	}
}

func TestIsWaylandUnavailableStderr(t *testing.T) {
	if !isWaylandUnavailableStderr("err: wayland.c:3249: no monitors\nwayland: no monitors") {
		t.Fatalf("expected no monitors to be detected")
	}
	if !isWaylandUnavailableStderr("wayland: failed to connect to wayland; no compositor running?") {
		t.Fatalf("expected failed to connect to wayland to be detected")
	}
	if isWaylandUnavailableStderr("warn: wayland.c:1888: compositor does not implement the xdg-toplevel-icon protocol") {
		t.Fatalf("benign warning must not be flagged as wayland unavailable")
	}
}

func TestHostRuntimeDirSkipsProjectTmp(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/tmp/ndi/project-caller/run")
	if got := HostRuntimeDir(1000); got != "/run/user/1000" {
		t.Fatalf("got %q, want /run/user/1000", got)
	}
	t.Setenv("XDG_RUNTIME_DIR", "")
	if got := HostRuntimeDir(1000); got != "/run/user/1000" {
		t.Fatalf("got %q, want /run/user/1000", got)
	}
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/2000")
	if got := HostRuntimeDir(1000); got != "/run/user/2000" {
		t.Fatalf("got %q, want /run/user/2000", got)
	}
}
