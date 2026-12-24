package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"ndi/internal/dbusproxy"
)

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
		path, uri, err := dbusproxy.ParseOpenTarget(tc.arg)
		if err != nil || path != tc.path || uri != tc.uri {
			t.Errorf("ParseOpenTarget(%q) = (%q, %q, %v), want (%q, %q, nil)", tc.arg, path, uri, err, tc.path, tc.uri)
		}
	}
	if _, _, err := dbusproxy.ParseOpenTarget("file://remote.example/tmp/notes.txt"); err == nil {
		t.Fatal("remote file URI was accepted as a local file")
	}
}

func TestOpenMissingFileReturnsFileError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.txt")
	if err := openWithPortal("", path, ""); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("openWithPortal(%q) = %v, want a file error", path, err)
	}
}
