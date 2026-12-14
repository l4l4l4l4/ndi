package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"ndi/internal/config"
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
	env := setEnvIfUnset([]string{"FOO=1"}, "GTK_USE_PORTAL", "1")
	env = setEnvIfUnset(env, "GTK_USE_PORTAL", "0")
	if !reflect.DeepEqual(env, []string{"FOO=1", "GTK_USE_PORTAL=1"}) {
		t.Fatalf("setEnvIfUnset unexpectedly overwrote existing var: %v", env)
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

	// GUI app with audio: pipewire + pulse/native symlinked, pulse dir is real 0700, no relative wayland symlink.
	setupIsolatedRuntimeDir(rtDir, hostRT, "", true, true)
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

	// Project mode with relative WAYLAND_DISPLAY: symlinks wayland-1 too.
	projRT := filepath.Join(tmp, "proj-rt")
	setupIsolatedRuntimeDir(projRT, hostRT, "wayland-1", false, false)
	if target, err := os.Readlink(filepath.Join(projRT, "wayland-1")); err != nil || target != filepath.Join(hostRT, "wayland-1") {
		t.Fatalf("unexpected wayland-1 link: target=%q err=%v", target, err)
	}
	if _, err := os.Lstat(filepath.Join(projRT, "pipewire-0")); !os.IsNotExist(err) {
		t.Fatalf("expected no pipewire-0 when disabled")
	}
}

func TestCmdGrant(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(home, ".config/ndi")
	docs := filepath.Join(home, "Documents/work")
	if err := os.MkdirAll(docs, 0755); err != nil {
		t.Fatal(err)
	}
	cfg := envCfg{
		home:      home,
		uid:       1000,
		configDir: cfgDir,
	}

	if rc := cmdGrant(cfg, []string{"--app", "chromium", "rw", docs}); rc != 0 {
		t.Fatalf("cmdGrant app failed with %d", rc)
	}
	pol, err := config.ParseFile(filepath.Join(cfgDir, "apps", "chromium"), home)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(pol.RW, []string{docs}) {
		t.Fatalf("expected RW [%s], got %v", docs, pol.RW)
	}

	if rc := cmdGrant(cfg, []string{"--project", "demo", "ro", docs}); rc != 0 {
		t.Fatalf("cmdGrant project failed with %d", rc)
	}
	ppol, err := config.ParseFile(filepath.Join(cfgDir, "projects", "demo", "_project"), home)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ppol.RO, []string{docs}) {
		t.Fatalf("expected project RO [%s], got %v", docs, ppol.RO)
	}

	if rc := cmdGrant(cfg, []string{"--app", "bad/name", "ro", docs}); rc == 0 {
		t.Fatalf("expected invalid app name to fail")
	}
	if rc := cmdGrant(cfg, []string{"--app", "chromium", "exec", docs}); rc == 0 {
		t.Fatalf("expected invalid mode to fail")
	}
}

func TestAppendPolicyBindsFilteredLiveRoot(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	appHome := filepath.Join(home, ".local/share/ndi/homes/chromium")
	review := filepath.Join(home, "projects/def/qpcr/vibe/review")
	downloads := filepath.Join(home, "Downloads")
	for _, d := range []string{appHome, review, downloads} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}

	pol := config.Policy{
		RO: []string{review, "/etc/hosts"},
		RW: []string{downloads},
	}
	// When live root is active (onlyBwrapManaged=true), home/data paths are served
	// live by /run/ndi/mounts/<app> and must NOT be statically overmounted by bwrap.
	got := appendPolicyBindsFiltered(nil, pol, home, appHome, "/run/user/1000", true)
	want := []string{"--ro-bind", "/etc/hosts", "/etc/hosts"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected filtered bwrap binds:\ngot:  %v\nwant: %v", got, want)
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
