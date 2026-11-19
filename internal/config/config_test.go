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
		"internet",
		"rw ~/Downloads",
		"ro ~/.password-store",
		"unix /run/user/1000/gnupg/S.gpg-agent",
		"dbus talk org.freedesktop.Notifications",
		"dbus own org.chromium.Chromium.*",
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
	if !p.GPU || !p.Audio || !p.Internet {
		t.Fatalf("expected gpu/audio/internet true, got %+v", p)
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
}

func TestProtectedWriteTarget(t *testing.T) {
	cfg := "/home/alice/.config/ndi"
	for _, bad := range []string{
		"/",
		cfg,
		cfg + "/apps/chromium",
		"/home/alice/.config",
		"/etc",
		"/nix/store/foo",
		"proc:/1076/oom_score_adj",
		"sys:/class/net",
	} {
		if !IsProtectedWriteTarget(bad, cfg) {
			t.Errorf("expected %q to be protected", bad)
		}
	}
	for _, ok := range []string{
		"/home/alice/Downloads",
		"/home/alice/projects/demo",
		"/booba/music",
	} {
		if IsProtectedWriteTarget(ok, cfg) {
			t.Errorf("expected %q NOT to be protected", ok)
		}
	}
}

func TestLoadStore(t *testing.T) {
	dir := t.TempDir()
	home := "/home/alice"
	_ = AppendRule(filepath.Join(dir, "apps", "chromium"), "internet", -1, -1)
	_ = AppendRule(filepath.Join(dir, "projects", "demo", "_project"), "root ~/projects/demo", -1, -1)
	_ = AppendRule(filepath.Join(dir, "projects", "demo", "git"), "internet", -1, -1)

	st, err := LoadStore(dir, home, "/home/alice/projects")
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	if !st.Apps["chromium"].Internet {
		t.Fatalf("missing chromium internet")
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
