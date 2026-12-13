package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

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

func TestOpenTarget(t *testing.T) {
	for _, tc := range []struct {
		arg, path, uri string
	}{
		{"./notes 100%.txt", "./notes 100%.txt", ""},
		{"file://localhost/tmp/notes%20%231.txt", "/tmp/notes #1.txt", ""},
		{"https://example.com/?a=b&c=d", "", "https://example.com/?a=b&c=d"},
		{"mailto:user@example.com", "", "mailto:user@example.com"},
		{"tg:join?invite=123", "", "tg:join?invite=123"},
	} {
		path, uri, err := openTarget(tc.arg)
		if err != nil || path != tc.path || uri != tc.uri {
			t.Errorf("openTarget(%q) = (%q, %q, %v), want (%q, %q, nil)", tc.arg, path, uri, err, tc.path, tc.uri)
		}
	}
	if _, _, err := openTarget("file://remote.example/tmp/notes.txt"); err == nil {
		t.Fatal("remote file URI was accepted as a local file")
	}
}

func TestOpenMissingFileReturnsFileError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.txt")
	if err := openWithPortal("", path, ""); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("openWithPortal(%q) = %v, want a file error", path, err)
	}
}

func TestAppOpenDoesNotFallBackToLaunchingBrowser(t *testing.T) {
	t.Setenv("NDI_SCOPE", "project:test")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	bin := filepath.Join(t.TempDir(), "missing-browser")
	if got := cmdApp(envCfg{}, []string{"chromium", "--", bin, "https://example.com"}); got != 1 {
		t.Fatalf("cmdApp returned %d, want opening error without attempting exec", got)
	}
}

func TestAppOpenDesktopTargetsWithFlagsDelegatesToPortal(t *testing.T) {
	t.Setenv("NDI_SCOPE", "app:ayugram")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	bin := filepath.Join(t.TempDir(), "missing-browser")
	got := cmdApp(envCfg{}, []string{
		"librewolf", "--", bin, "--name", "librewolf",
		desktopTargetsStart, "https://example.com", desktopTargetsEnd,
	})
	if got != 1 {
		t.Fatalf("cmdApp returned %d, want portal open error (1) without attempting exec (127)", got)
	}
}
