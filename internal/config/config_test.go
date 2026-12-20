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
		"block-exec-env LD_PRELOAD",
		"block-exec-env BASH_FUNC_*",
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
	if !reflect.DeepEqual(p.BlockExecEnv, []string{"LD_PRELOAD", "BASH_FUNC_*"}) {
		t.Fatalf("unexpected BlockExecEnv: %v", p.BlockExecEnv)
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

func TestGPGPolicyParseAndMatch(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "programs", "agy")
	for _, line := range []string{
		"gpg decrypt aabbccddeeff00112233445566778899aabbccdd",
		"gpg sign 1122*",
		"gpg key ffff0000",
		"deny gpg sign aabbccddeeff00112233445566778899aabbccdd",
		"deny gpg 9999*",
	} {
		if err := AppendRule(f, line, -1, -1); err != nil {
			t.Fatalf("AppendRule(%q): %v", line, err)
		}
	}
	p, err := ParseFile(f, "/home/alice")
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	if !PolicyAllowsGPG(p, "decrypt", "AABBCCDDEEFF00112233445566778899AABBCCDD") {
		t.Fatalf("expected case-insensitive decrypt match")
	}
	if PolicyAllowsGPG(p, "sign", "AABBCCDDEEFF00112233445566778899AABBCCDD") {
		t.Fatalf("decrypt must not imply sign")
	}
	if !PolicyAllowsGPG(p, "sign", "11223344") {
		t.Fatalf("expected wildcard sign match")
	}
	if !PolicyAllowsGPG(p, "auth", "ffff0000") || !PolicyAllowsGPG(p, "decrypt", "FFFF0000") {
		t.Fatalf("expected gpg key shorthand to grant decrypt/sign/auth")
	}
	if !PolicyDeniesGPG(p, "sign", "aabbccddeeff00112233445566778899aabbccdd") {
		t.Fatalf("expected deny gpg sign match")
	}
	if !PolicyDeniesGPG(p, "decrypt", "9999ABCD") || !PolicyDeniesGPG(p, "auth", "9999ABCD") {
		t.Fatalf("expected deny gpg <pat> to deny all ops")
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

func TestDocAppID(t *testing.T) {
	if got := DocAppID("chromium"); got != "org.ndi.app_chromium" {
		t.Fatalf("DocAppID(chromium) = %q", got)
	}
	a := DocAppID("orca-slicer")
	b := DocAppID("orca_slicer")
	if a == b {
		t.Fatalf("DocAppID collision: %q == %q", a, b)
	}
	if a != "org.ndi.app_orca_2dslicer" || b != "org.ndi.app_orca_5fslicer" {
		t.Fatalf("unexpected encoded DocAppIDs: %q, %q", a, b)
	}
}

func TestProxyDirectives(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "_project")
	initial := "# header\nroot ~/projects/demo\ninternet\nproxy socks5://1.2.3.4:1080#nl1\nproxy-list ~/proxies.txt\n"
	if err := os.WriteFile(path, []byte(initial), 0644); err != nil {
		t.Fatal(err)
	}
	pol, err := ParseFile(path, "/home/alice")
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	if !reflect.DeepEqual(pol.Proxies, []string{"socks5://1.2.3.4:1080#nl1"}) {
		t.Fatalf("unexpected Proxies: %+v", pol.Proxies)
	}
	if !reflect.DeepEqual(pol.ProxyLists, []string{"/home/alice/proxies.txt"}) {
		t.Fatalf("unexpected ProxyLists: %+v", pol.ProxyLists)
	}
	if err := ReplaceProxyDirectives(path, "/home/alice", []string{"http://5.6.7.8:8080"}, []string{"/home/alice/new.txt"}); err != nil {
		t.Fatalf("ReplaceProxyDirectives: %v", err)
	}
	pol2, err := ParseFile(path, "/home/alice")
	if err != nil {
		t.Fatalf("ParseFile after replace: %v", err)
	}
	if pol2.Root != "/home/alice/projects/demo" || !pol2.Internet {
		t.Fatalf("non-proxy directives were not preserved: %+v", pol2)
	}
	if !reflect.DeepEqual(pol2.Proxies, []string{"http://5.6.7.8:8080"}) || !reflect.DeepEqual(pol2.ProxyLists, []string{"/home/alice/new.txt"}) {
		t.Fatalf("unexpected replaced directives: %+v", pol2)
	}
}

func TestDenyGPUDirective(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "apps", "nogpu")
	if err := AppendRule(path, "deny gpu", -1, -1); err != nil {
		t.Fatalf("AppendRule: %v", err)
	}
	pol, err := ParseFile(path, "/home/alice")
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	if !pol.DenyGPU {
		t.Fatalf("expected DenyGPU=true, got %+v", pol)
	}
	merged := Merge(Policy{GPU: true}, pol)
	if !merged.GPU || !merged.DenyGPU {
		t.Fatalf("expected merged GPU=true DenyGPU=true, got %+v", merged)
	}
}

func TestAgentPolicyParseAndMerge(t *testing.T) {
	dir := t.TempDir()
	baseFile := filepath.Join(dir, "base")
	extraFile := filepath.Join(dir, "extra")
	if err := os.WriteFile(baseFile, []byte("agent agy-freehand\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extraFile, []byte("agent freehand\n"), 0644); err != nil {
		t.Fatal(err)
	}
	basePol, err := ParseFile(baseFile, "/home/alice")
	if err != nil {
		t.Fatal(err)
	}
	if basePol.Agent != "agy-freehand" {
		t.Fatalf("basePol.Agent = %q, want agy-freehand", basePol.Agent)
	}
	extraPol, err := ParseFile(extraFile, "/home/alice")
	if err != nil {
		t.Fatal(err)
	}
	merged := Merge(basePol, extraPol)
	if merged.Agent != "freehand" {
		t.Fatalf("merged.Agent = %q, want freehand", merged.Agent)
	}
	kept := Merge(basePol, Policy{})
	if kept.Agent != "agy-freehand" {
		t.Fatalf("kept.Agent = %q, want agy-freehand", kept.Agent)
	}
}
