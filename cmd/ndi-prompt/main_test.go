package main

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"ndi/internal/config"
	"ndi/internal/ctl"
)

func TestCmdGrant(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(home, ".config/ndi")
	docs := filepath.Join(home, "Documents/work")
	if err := os.MkdirAll(docs, 0755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(tmp, "ctl.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { _ = srv.Close() })

	cfg := ctl.Env{
		Home:      home,
		UID:       1000,
		ConfigDir: cfgDir,
		Socket:    sock,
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

	vfsWild := "dev(254,0):/tmp/podman/storage/graph/overlay/*/"
	if rc := cmdGrant(cfg, []string{"--project", "demo", "rw", vfsWild}); rc != 0 {
		t.Fatalf("cmdGrant virtual FS wildcard failed with %d", rc)
	}
	ppol, err = config.ParseFile(filepath.Join(cfgDir, "projects", "demo", "_project"), home)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ppol.RW, []string{vfsWild}) {
		t.Fatalf("expected project RW [%s], got %v", vfsWild, ppol.RW)
	}

	if rc := cmdGrant(cfg, []string{"--app", "bad/name", "ro", docs}); rc == 0 {
		t.Fatalf("expected invalid app name to fail")
	}
	if rc := cmdGrant(cfg, []string{"--app", "chromium", "exec", docs}); rc == 0 {
		t.Fatalf("expected invalid mode to fail")
	}
	cfgDown := cfg
	cfgDown.Socket = filepath.Join(tmp, "missing.sock")
	if rc := cmdGrant(cfgDown, []string{"--app", "chromium", "ro", docs}); rc == 0 {
		t.Fatalf("expected cmdGrant to fail closed when daemon sync is unreachable")
	}
}

func TestFormatPromptHeaderGPUAndAgent(t *testing.T) {
	evFile := promptEvent{
		Kind:      "project",
		Name:      "autocad",
		Program:   "python3",
		Type:      "file",
		Operation: "read",
		Args:      []string{"/dev/nvidiactl"},
	}
	if got, want := formatPromptHeader(evFile, "/home/u"), "project: autocad · python3\ngpu: read /dev/nvidiactl"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	evUnix := promptEvent{
		Kind:      "project",
		Name:      "autocad",
		Program:   "python3",
		Type:      "network",
		Operation: "bind",
		Args:      []string{"unix", "stream", "@cuda-uvmfd-4026531836-1498812"},
	}
	if got, want := formatPromptHeader(evUnix, "/home/u"), "project: autocad · python3\ngpu: unix @cuda-uvmfd-4026531836-1498812"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	hdr := formatPromptHeader(promptEvent{
		Kind:      "project",
		Name:      "alpha",
		Type:      "agent",
		Operation: "ask",
		Args:      []string{"beta", "what port?"},
	}, "/home/u")
	if !strings.Contains(hdr, "agent ask -> beta") || !strings.Contains(hdr, "what port?") {
		t.Fatalf("unexpected agent prompt header: %q", hdr)
	}
}
