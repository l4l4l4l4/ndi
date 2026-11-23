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
	allowedRO := filepath.Join(tmpDir, "docs")
	allowedRW := filepath.Join(tmpDir, "downloads")
	if err := os.MkdirAll(allowedRO, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(allowedRW, 0755); err != nil {
		t.Fatal(err)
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
			"/home/alice",
			allowedRO,
		},
		RW: []string{
			"/dev",
			"/dev/null",
			"/dev/shm/*",
			"/tmp/*",
			allowedRW,
		},
	}

	got := appendPolicyBinds(nil, pol, "/home/alice", "/run/user/1000")
	want := []string{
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
	got := appendPolicyBinds(nil, pol, "/home/alice", "/run/user/1000")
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
	if got := extractPortalURI([]string{"chromium", "--new-tab", "https://example.com"}); got != "https://example.com" {
		t.Fatalf("got %q, want https://example.com", got)
	}
	if got := extractPortalURI([]string{"chromium", "--version"}); got != "" {
		t.Fatalf("expected empty URI, got %q", got)
	}
}
