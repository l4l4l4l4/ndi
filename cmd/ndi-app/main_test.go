package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ndi/internal/config"
	"ndi/internal/ctl"
)

func TestAppendPolicyBindsProtectsSandboxMounts(t *testing.T) {
	tmpDir := t.TempDir()
	home := filepath.Join(tmpDir, "home")
	appHome := filepath.Join(home, ".local/share/ndi/homes/ayugram")
	homesDir := filepath.Join(home, ".local/share/ndi/homes")
	fontsDir := filepath.Join(home, ".local/share/fonts")
	allowedRO := filepath.Join(tmpDir, "docs")
	allowedRW := filepath.Join(tmpDir, "downloads")
	for _, d := range []string{appHome, fontsDir, allowedRO, allowedRW} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}

	pol := config.Policy{
		RO: []string{
			"/",
			"/dev",
			"/dev/*",
			"/dev/null",
			"/dev/shm",
			"/proc",
			"/run",
			"/run/user/1000",
			"/tmp",
			home,
			filepath.Join(home, ".local"),
			filepath.Join(home, ".local/share"),
			filepath.Join(home, ".local/share/ndi"),
			homesDir + "/",
			homesDir + "/*",
			appHome,
			fontsDir,
			allowedRO,
		},
		RW: []string{
			"/dev",
			"/dev/null",
			"/dev/shm/*",
			"/tmp/*",
			homesDir,
			appHome,
			allowedRW,
		},
	}

	got := appendPolicyBinds(nil, pol, home, appHome, "/run/user/1000")
	want := []string{
		"--ro-bind", fontsDir, fontsDir,
		"--ro-bind", allowedRO, allowedRO,
		"--bind", allowedRW, allowedRW,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected bwrap binds:\ngot:  %v\nwant: %v", got, want)
	}
}

func TestAppendPolicyBindsUsesDevBindForDevices(t *testing.T) {
	if _, err := os.Stat("/dev/dri"); err != nil {
		t.Skip("/dev/dri not present in test environment")
	}
	pol := config.Policy{
		RO: []string{"/dev/dri"},
	}
	got := appendPolicyBinds(nil, pol, "/home/alice", "/home/alice/.local/share/ndi/homes/app", "/run/user/1000")
	want := []string{"--dev-bind", "/dev/dri", "/dev/dri"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("expected --dev-bind for /dev/dri:\ngot:  %v\nwant: %v", got, want)
	}
}

func TestAppendPolicyBindsDeduplicatesPreExistingDevBind(t *testing.T) {
	if _, err := os.Stat("/dev/dri"); err != nil {
		t.Skip("/dev/dri not present in test environment")
	}
	existing := []string{"--dev-bind", "/dev/dri", "/dev/dri"}
	pol := config.Policy{RO: []string{"/dev/dri/"}}
	got := appendPolicyBinds(existing, pol, "/home/alice", "/home/alice/.local/share/ndi/homes/app", "/run/user/1000")
	if !reflect.DeepEqual(got, existing) {
		t.Fatalf("expected /dev/dri not to be duplicated:\ngot:  %v\nwant: %v", got, existing)
	}
}

func TestAppHelpers(t *testing.T) {
	if !appSharesHostTmp(config.Policy{RW: []string{"/tmp"}}) {
		t.Fatalf("expected rw /tmp to enable host /tmp sharing")
	}
	if !appSharesHostTmp(config.Policy{RW: []string{"/tmp/"}}) {
		t.Fatalf("expected rw /tmp/ to enable host /tmp sharing")
	}
	if appSharesHostTmp(config.Policy{RO: []string{"/tmp"}}) {
		t.Fatalf("ro /tmp must not enable host /tmp bind")
	}
	if !hasPortalTalk([]string{"org.freedesktop.Notifications", "org.freedesktop.portal.*"}) {
		t.Fatalf("expected portal wildcard to match")
	}
	if hasPortalTalk([]string{"org.freedesktop.Notifications"}) {
		t.Fatalf("unexpected portal match")
	}
	if !hasDconfTalk([]string{"ca.desrt.dconf"}) {
		t.Fatalf("expected ca.desrt.dconf to match")
	}
	if !hasDconfTalk([]string{"ca.desrt.*"}) {
		t.Fatalf("expected ca.desrt.* wildcard to match")
	}
	if hasDconfTalk([]string{"org.freedesktop.Notifications"}) {
		t.Fatalf("unexpected dconf match")
	}
	if got := extractPortalTarget([]string{"chromium", "--new-tab", "https://example.com"}); got != "https://example.com" {
		t.Fatalf("got %q, want https://example.com", got)
	}
	if got := extractPortalTarget([]string{"chromium", "--version"}); got != "" {
		t.Fatalf("expected empty URI, got %q", got)
	}
	tmpFile := filepath.Join(t.TempDir(), "board.kicad_pcb")
	if err := os.WriteFile(tmpFile, []byte("(kicad_pcb)"), 0644); err != nil {
		t.Fatal(err)
	}
	if got := extractPortalTarget([]string{"pcbnew", tmpFile}); got != tmpFile {
		t.Fatalf("extractPortalTarget(file) = %q, want %q", got, tmpFile)
	}
	if got := extractPortalTarget([]string{"pcbnew", "--headless", tmpFile}); got != "" {
		t.Fatalf("extractPortalTarget(--headless file) = %q, want empty", got)
	}
	if got := extractPortalTarget([]string{"pcbnew"}); got != "" {
		t.Fatalf("extractPortalTarget(no args) = %q, want empty", got)
	}
}

func TestPolicyAllowsUnix(t *testing.T) {
	pol := config.Policy{
		Unix: []string{
			"/run/user/1000/gnupg/S.gpg-agent.extra",
			"/run/user/1000/ssh-*",
		},
	}
	if !policyAllowsUnix(pol, "/run/user/1000/gnupg/S.gpg-agent.extra") {
		t.Fatalf("expected exact unix socket match")
	}
	if policyAllowsUnix(pol, "/run/user/1000/gnupg/S.gpg-agent") {
		t.Fatalf("full S.gpg-agent must not match S.gpg-agent.extra")
	}
	if !policyAllowsUnix(pol, "/run/user/1000/ssh-agent.sock") {
		t.Fatalf("expected wildcard unix socket match")
	}
	if policyAllowsUnix(config.Policy{}, "/run/user/1000/gnupg/S.gpg-agent.extra") {
		t.Fatalf("empty policy must fail closed")
	}
}

func TestAppendHomeMirrorBinds(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	appHome := filepath.Join(home, ".local/share/ndi/homes/chromium")
	downloads := filepath.Join(home, "Downloads")
	hidden := filepath.Join(home, ".config")
	nested := filepath.Join(home, "Projects/foo")
	for _, d := range []string{appHome, downloads, hidden, nested} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}

	pol := config.Policy{
		RW: []string{
			downloads,
			downloads + "/",
			hidden,
			nested,
			filepath.Join(home, "Downloads/*"),
			"/tmp",
		},
	}

	got := appendHomeMirrorBinds(nil, pol, home, appHome)
	want := []string{"--bind", downloads, filepath.Join(appHome, "Downloads")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected mirror binds:\ngot:  %v\nwant: %v", got, want)
	}
}

func TestAcquireAppTmpLifecycle(t *testing.T) {
	tmp := t.TempDir()
	appTmp := filepath.Join(tmp, "app-strawberry")
	if err := os.MkdirAll(filepath.Join(appTmp, "ro-dir"), 0700); err != nil {
		t.Fatal(err)
	}
	staleLock := filepath.Join(appTmp, "kdsingleapp-boobay-strawberry.lock")
	if err := os.WriteFile(staleLock, []byte("3\n.strawberry-wrapped\n"), 0600); err != nil {
		t.Fatal(err)
	}
	roFile := filepath.Join(appTmp, "ro-dir", "nested")
	if err := os.WriteFile(roFile, []byte("x"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(appTmp, "ro-dir"), 0500); err != nil {
		t.Fatal(err)
	}

	// First instance with no active holder must wipe stale lockfiles/dirs.
	release1, err := acquireAppTmp(appTmp)
	if err != nil {
		t.Fatalf("acquireAppTmp first: %v", err)
	}
	entries, err := os.ReadDir(appTmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected stale appTmp entries to be wiped, found %d", len(entries))
	}

	// Primary instance creates its live single-instance lockfile.
	liveLock := filepath.Join(appTmp, "kdsingleapp-boobay-strawberry.lock")
	if err := os.WriteFile(liveLock, []byte("3\n.strawberry-wrapped\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Concurrent secondary instance must preserve live files while primary runs.
	release2, err := acquireAppTmp(appTmp)
	if err != nil {
		t.Fatalf("acquireAppTmp second: %v", err)
	}
	if _, err := os.Stat(liveLock); err != nil {
		t.Fatalf("expected live lockfile to be preserved for secondary instance: %v", err)
	}

	// Secondary instance exiting must NOT wipe primary's live files.
	release2()
	if _, err := os.Stat(liveLock); err != nil {
		t.Fatalf("expected live lockfile to survive secondary exit: %v", err)
	}

	// Last instance exiting must clean appTmp.
	release1()
	entries, err = os.ReadDir(appTmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected appTmp to be cleaned on last exit, found %d entries", len(entries))
	}
}

func TestCleanupStaleAppWorkDirs(t *testing.T) {
	rt := t.TempDir()
	stale := filepath.Join(rt, "ndi-app-mpv-111")
	fresh := filepath.Join(rt, "ndi-app-mpv-222")
	live := filepath.Join(rt, "ndi-app-mpv-333")
	other := filepath.Join(rt, "ndi-app-chromium-444")
	for _, d := range []string{stale, fresh, live, other} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	ln, err := net.Listen("unix", filepath.Join(live, "bus"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	oldTime := time.Now().Add(-5 * time.Minute)
	for _, d := range []string{stale, live, other} {
		_ = os.Chtimes(d, oldTime, oldTime)
	}
	cleanupStaleAppWorkDirs(rt, "mpv")

	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("expected stale mpv work dir to be removed")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("expected fresh mpv work dir to remain: %v", err)
	}
	if _, err := os.Stat(live); err != nil {
		t.Fatalf("expected live mpv work dir to remain: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("expected other app work dir to remain: %v", err)
	}
}

func TestDesktopTargetsPreserveAppArguments(t *testing.T) {
	args, targets := takeDesktopTargets([]string{
		"browser", "--flag", desktopTargetsStart, "https://example.com", "/tmp/file #1.html", desktopTargetsEnd, "--trailing",
	})
	if !slices.Equal(args, []string{"browser", "--flag", "https://example.com", "/tmp/file #1.html", "--trailing"}) {
		t.Fatalf("unexpected app arguments %q", args)
	}
	if !slices.Equal(targets, []string{"https://example.com", "/tmp/file #1.html"}) {
		t.Fatalf("unexpected desktop targets %q", targets)
	}
	targets[1] = "/run/user/1000/doc/by-app/test/id/file #1.html"
	if args[3] != targets[1] {
		t.Fatal("document path was not passed to the application")
	}
	args, targets = takeDesktopTargets([]string{"browser", desktopTargetsStart, desktopTargetsEnd})
	if len(args) != 1 || len(targets) != 0 {
		t.Fatalf("empty desktop field became args %q, targets %q", args, targets)
	}
}

func TestAppOpenDoesNotFallBackToLaunchingBrowser(t *testing.T) {
	t.Setenv("NDI_SCOPE", "project:test")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	t.Setenv("PATH", t.TempDir())
	bin := filepath.Join(t.TempDir(), "missing-browser")
	if got := run(ctl.Env{}, []string{"chromium", "--", bin, "https://example.com"}); got != 1 {
		t.Fatalf("run returned %d, want opening error (1) without attempting exec (127)", got)
	}
}

func TestAppOpenDesktopTargetsWithFlagsDelegatesToNdiOpen(t *testing.T) {
	binDir := t.TempDir()
	logFile := filepath.Join(binDir, "open.log")
	fakeOpen := filepath.Join(binDir, "ndi-open")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + logFile + "'\nexit 0\n"
	if err := os.WriteFile(fakeOpen, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("NDI_SCOPE", "app:ayugram")
	bin := filepath.Join(t.TempDir(), "missing-browser")
	got := run(ctl.Env{}, []string{
		"librewolf", "--", bin, "--name", "librewolf",
		desktopTargetsStart, "https://example.com", desktopTargetsEnd,
	})
	if got != 0 {
		t.Fatalf("run returned %d, want 0 from delegated ndi-open", got)
	}
	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(raw)) != "-- https://example.com" {
		t.Fatalf("ndi-open args = %q, want %q", strings.TrimSpace(string(raw)), "-- https://example.com")
	}
}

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
