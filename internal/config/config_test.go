package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseAndAppendRoundTrip(t *testing.T) {
	dir := t.TempDir()
	home := "/home/alice"
	f := filepath.Join(dir, "apps", "chromium")
	for _, line := range []string{
		"gpu",
		"audio",
		"camera",
		"internet",
		"rw ~/Downloads",
		"ro ~/.password-store",
		"unix /run/user/1000/gnupg/S.gpg-agent",
		"dbus talk org.freedesktop.Notifications",
		"dbus own org.chromium.Chromium.*",
		"deny dbus talk org.freedesktop.secrets",
		"deny dbus own org.mpris.MediaPlayer2.*",
		"internet", // duplicate should be ignored
	} {
		if err := AppendRule(f, line, -1, -1); err != nil {
			t.Fatalf("AppendRule(%q): %v", line, err)
		}
	}

	p, err := ParseFile(f, home)
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	if !p.GPU || !p.Audio || !p.Camera || !p.Internet {
		t.Fatalf("expected gpu/audio/camera/internet true, got %+v", p)
	}
	if !reflect.DeepEqual(p.RW, []string{"/home/alice/Downloads"}) {
		t.Fatalf("unexpected RW: %v", p.RW)
	}
	if !reflect.DeepEqual(p.RO, []string{"/home/alice/.password-store"}) {
		t.Fatalf("unexpected RO: %v", p.RO)
	}
	if !reflect.DeepEqual(p.DBusTalk, []string{"org.freedesktop.Notifications"}) {
		t.Fatalf("unexpected DBusTalk: %v", p.DBusTalk)
	}
	if !reflect.DeepEqual(p.DBusOwn, []string{"org.chromium.Chromium.*"}) {
		t.Fatalf("unexpected DBusOwn: %v", p.DBusOwn)
	}
	if !reflect.DeepEqual(p.DenyDBusTalk, []string{"org.freedesktop.secrets"}) {
		t.Fatalf("unexpected DenyDBusTalk: %v", p.DenyDBusTalk)
	}
	if !reflect.DeepEqual(p.DenyDBusOwn, []string{"org.mpris.MediaPlayer2.*"}) {
		t.Fatalf("unexpected DenyDBusOwn: %v", p.DenyDBusOwn)
	}
	if !PolicyAllowsDBus(p, "talk", "org.freedesktop.Notifications") {
		t.Fatalf("expected talk Notifications allowed")
	}
	if !PolicyAllowsDBus(p, "talk", "org.chromium.Chromium.foo") {
		t.Fatalf("expected own to imply talk")
	}
	if PolicyAllowsDBus(p, "own", "org.freedesktop.Notifications") {
		t.Fatalf("talk must not imply own")
	}
	if !PolicyDeniesDBus(p, "talk", "org.freedesktop.secrets") {
		t.Fatalf("expected deny talk secrets")
	}
	if !PolicyDeniesDBus(p, "own", "org.mpris.MediaPlayer2.chromium.instance1") {
		t.Fatalf("expected deny own wildcard mpris")
	}
}

func TestLoadStore(t *testing.T) {
	dir := t.TempDir()
	home := "/home/alice"
	_ = AppendRule(filepath.Join(dir, "apps", "chromium"), "internet", -1, -1)
	_ = AppendRule(filepath.Join(dir, "programs", "nvim"), "rw ~/.local/share/nvim", -1, -1)
	_ = AppendRule(filepath.Join(dir, "projects", "demo", "_project"), "root ~/projects/demo", -1, -1)
	_ = AppendRule(filepath.Join(dir, "projects", "demo", "git"), "internet", -1, -1)

	st, err := LoadStore(dir, home, "/home/alice/projects")
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	if !st.Apps["chromium"].Internet {
		t.Fatalf("missing chromium internet")
	}
	if !reflect.DeepEqual(st.Programs["nvim"].RW, []string{"/home/alice/.local/share/nvim"}) {
		t.Fatalf("missing global nvim rule: %+v", st.Programs["nvim"])
	}
	proj := st.Projects["demo"]
	if proj.Base.Root != "/home/alice/projects/demo" {
		t.Fatalf("bad project root: %q", proj.Base.Root)
	}
	if !proj.Programs["git"].Internet {
		t.Fatalf("missing demo/git internet")
	}
	_ = os.RemoveAll(dir)
}
