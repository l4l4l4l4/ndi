package tomoyo

import (
	"reflect"
	"strings"
	"testing"

	"ndi/internal/config"
)

func TestEscapeUnescape(t *testing.T) {
	orig := `/home/alice/My Notes/file\name.txt`
	esc := Escape(orig)
	if esc != `/home/alice/My\040Notes/file\\name.txt` {
		t.Fatalf("unexpected escape: %q", esc)
	}
	if got := Unescape(esc); got != orig {
		t.Fatalf("roundtrip mismatch: got %q want %q", got, orig)
	}
}

func TestParseDomain(t *testing.T) {
	k, n, p, ok := ParseDomain("<kernel> /iso/app/chromium")
	if !ok || k != "app" || n != "chromium" || p != "" {
		t.Fatalf("bad app parse: %q %q %q %v", k, n, p, ok)
	}
	k, n, p, ok = ParseDomain("<kernel> /iso/project/grants")
	if !ok || k != "project" || n != "grants" || p != "" {
		t.Fatalf("bad project parse: %q %q %q %v", k, n, p, ok)
	}
	k, n, p, ok = ParseDomain("<kernel> /iso/project/grants /prog/git")
	if !ok || k != "project" || n != "grants" || p != "git" {
		t.Fatalf("bad project prog parse: %q %q %q %v", k, n, p, ok)
	}
}

func TestParseQuery(t *testing.T) {
	frame := "Q12-0\n#2026/11/19 16:00:00# profile=1 mode=enforcing granted=no (global-pid=4242) task={ pid=10 ppid=1 uid=1000 gid=100 }\n<kernel> /iso/project/demo\nfile read /home/alice/My\\040Notes/a.md\n"
	req, idOK, err := parseQuery(frame)
	if err != nil || !idOK {
		t.Fatalf("parseQuery failed: idOK=%v err=%v", idOK, err)
	}
	if req.ID != 12 || req.PID != 4242 || req.UID != 1000 || req.Type != "file" || req.Operation != "read" {
		t.Fatalf("unexpected req: %+v", req)
	}
	if !reflect.DeepEqual(req.Args, []string{"/home/alice/My Notes/a.md"}) {
		t.Fatalf("unexpected args: %v", req.Args)
	}
}

func TestExpandPathPatterns(t *testing.T) {
	got := ExpandPathPatterns("/nonexistent/dir")
	want := []string{
		"/nonexistent/dir",
		"/nonexistent/dir/",
		`/nonexistent/dir/\*`,
		`/nonexistent/dir/\*/`,
		`/nonexistent/dir/\{\*\}/\*`,
		`/nonexistent/dir/\{\*\}/\*/`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for _, pat := range []string{"/nonexistent/dir/*", "/nonexistent/dir/**", "/nonexistent/dir/**/", "/nonexistent/dir/**/*"} {
		if g := ExpandPathPatterns(pat); !reflect.DeepEqual(g, want) {
			t.Fatalf("ExpandPathPatterns(%q) = %v, want %v", pat, g, want)
		}
	}
	mid := ExpandPathPatterns("/a/**/b.txt")
	wantMid := []string{"/a/b.txt", `/a/\{\*\}/b.txt`}
	if !reflect.DeepEqual(mid, wantMid) {
		t.Fatalf("ExpandPathPatterns(/a/**/b.txt) = %v, want %v", mid, wantMid)
	}

	// Wildcard folders (trailing "/") expand to the matched directory plus its recursive subtree.
	overlayStarSlash := ExpandPathPatterns("dev(254,0):/tmp/podman/storage/graph/overlay/*/")
	wantOverlayStarSlash := []string{
		`dev(254,0):/tmp/podman/storage/graph/overlay/\*`,
		`dev(254,0):/tmp/podman/storage/graph/overlay/\*/`,
		`dev(254,0):/tmp/podman/storage/graph/overlay/\*/\*`,
		`dev(254,0):/tmp/podman/storage/graph/overlay/\*/\*/`,
		`dev(254,0):/tmp/podman/storage/graph/overlay/\*/\{\*\}/\*`,
		`dev(254,0):/tmp/podman/storage/graph/overlay/\*/\{\*\}/\*/`,
	}
	if !reflect.DeepEqual(overlayStarSlash, wantOverlayStarSlash) {
		t.Fatalf("ExpandPathPatterns(overlay/*/) = %v, want %v", overlayStarSlash, wantOverlayStarSlash)
	}

	overlayDiff := ExpandPathPatterns("dev(254,0):/tmp/podman/storage/graph/overlay/*/diff/")
	wantOverlayDiff := []string{
		`dev(254,0):/tmp/podman/storage/graph/overlay/\*/diff`,
		`dev(254,0):/tmp/podman/storage/graph/overlay/\*/diff/`,
		`dev(254,0):/tmp/podman/storage/graph/overlay/\*/diff/\*`,
		`dev(254,0):/tmp/podman/storage/graph/overlay/\*/diff/\*/`,
		`dev(254,0):/tmp/podman/storage/graph/overlay/\*/diff/\{\*\}/\*`,
		`dev(254,0):/tmp/podman/storage/graph/overlay/\*/diff/\{\*\}/\*/`,
	}
	if !reflect.DeepEqual(overlayDiff, wantOverlayDiff) {
		t.Fatalf("ExpandPathPatterns(overlay/*/diff/) = %v, want %v", overlayDiff, wantOverlayDiff)
	}

	devWildDir := ExpandPathPatterns("dev(*,*):/tmp/podman/")
	wantDevWildDir := []string{
		`dev(\*,\*):/tmp/podman`,
		`dev(\*,\*):/tmp/podman/`,
		`dev(\*,\*):/tmp/podman/\*`,
		`dev(\*,\*):/tmp/podman/\*/`,
		`dev(\*,\*):/tmp/podman/\{\*\}/\*`,
		`dev(\*,\*):/tmp/podman/\{\*\}/\*/`,
	}
	if !reflect.DeepEqual(devWildDir, wantDevWildDir) {
		t.Fatalf("ExpandPathPatterns(dev(*,*):/tmp/podman/) = %v, want %v", devWildDir, wantDevWildDir)
	}

	// Non-slash-bounded "**" must never emit bare \{\*\} (rejected by TOMOYO kernel).
	devDoubleStar := ExpandPathPatterns("dev(**):/tmp/podman/**")
	wantDevDoubleStar := []string{
		`dev(\*):/tmp/podman`,
		`dev(\*):/tmp/podman/`,
		`dev(\*):/tmp/podman/\*`,
		`dev(\*):/tmp/podman/\*/`,
		`dev(\*):/tmp/podman/\{\*\}/\*`,
		`dev(\*):/tmp/podman/\{\*\}/\*/`,
	}
	if !reflect.DeepEqual(devDoubleStar, wantDevDoubleStar) {
		t.Fatalf("ExpandPathPatterns(dev(**):/tmp/podman/**) = %v, want %v", devDoubleStar, wantDevDoubleStar)
	}

	trailingBareDouble := ExpandPathPatterns("dev(254,0):/tmp/podman**")
	wantTrailingBareDouble := []string{
		`dev(254,0):/tmp/podman\*`,
		`dev(254,0):/tmp/podman\*/`,
		`dev(254,0):/tmp/podman\*/\*`,
		`dev(254,0):/tmp/podman\*/\*/`,
		`dev(254,0):/tmp/podman\*/\{\*\}/\*`,
		`dev(254,0):/tmp/podman\*/\{\*\}/\*/`,
	}
	if !reflect.DeepEqual(trailingBareDouble, wantTrailingBareDouble) {
		t.Fatalf("ExpandPathPatterns(dev(254,0):/tmp/podman**) = %v, want %v", trailingBareDouble, wantTrailingBareDouble)
	}

	// Interior /**/ combined with trailing folder "/" expands both 0-depth and 1+-depth subtrees.
	interiorAndTrailing := ExpandPathPatterns("dev(254,0):/tmp/podman/**/diff/")
	wantInterior := []string{
		`dev(254,0):/tmp/podman/diff`,
		`dev(254,0):/tmp/podman/diff/`,
		`dev(254,0):/tmp/podman/diff/\*`,
		`dev(254,0):/tmp/podman/diff/\*/`,
		`dev(254,0):/tmp/podman/diff/\{\*\}/\*`,
		`dev(254,0):/tmp/podman/diff/\{\*\}/\*/`,
		`dev(254,0):/tmp/podman/\{\*\}/diff`,
		`dev(254,0):/tmp/podman/\{\*\}/diff/`,
		`dev(254,0):/tmp/podman/\{\*\}/diff/\*`,
		`dev(254,0):/tmp/podman/\{\*\}/diff/\*/`,
		`dev(254,0):/tmp/podman/\{\*\}/diff/\{\*\}/\*`,
		`dev(254,0):/tmp/podman/\{\*\}/diff/\{\*\}/\*/`,
	}
	if !reflect.DeepEqual(interiorAndTrailing, wantInterior) {
		t.Fatalf("ExpandPathPatterns(interior /**/ + trailing /) = %v, want %v", interiorAndTrailing, wantInterior)
	}
}

func TestSplitVirtualFSPath(t *testing.T) {
	cases := []struct {
		in         string
		wantPrefix string
		wantInner  string
		wantOK     bool
	}{
		{"dev(254,0):/tmp/podman/foo", "dev(254,0):", "/tmp/podman/foo", true},
		{"dev(*,*):/tmp/podman/", "dev(*,*):", "/tmp/podman/", true},
		{"proc:/sys/net/ipv4", "proc:", "/sys/net/ipv4", true},
		{"/home/u/foo:bar/baz", "", "", false},
		{"@/tmp/.X11-unix/X0", "", "", false},
		{"bad prefix:/foo", "", "", false},
	}
	for _, tc := range cases {
		p, inner, ok := SplitVirtualFSPath(tc.in)
		if p != tc.wantPrefix || inner != tc.wantInner || ok != tc.wantOK {
			t.Errorf("SplitVirtualFSPath(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.in, p, inner, ok, tc.wantPrefix, tc.wantInner, tc.wantOK)
		}
	}
}

func TestCompileIsolationAndDefaults(t *testing.T) {
	s := NewSyncer(1000, "/home/alice")
	st := config.Store{
		Apps: map[string]config.Policy{
			"chromium": {},
		},
		Programs: map[string]config.Policy{
			"nvim": {Internet: true},
		},
		Projects: map[string]config.ProjectSpec{
			"demo": {
				Name: "demo",
				Base: config.Policy{Root: "/home/alice/projects/demo"},
				Programs: map[string]config.Policy{
					"wl-copy": {},
				},
			},
		},
	}
	defs := Defaults{
		Project: config.Policy{
			RW:   []string{"/home/alice/Downloads", "/tmp"},
			Unix: []string{"/tmp/*"},
		},
	}
	ex, doms := s.Compile(st, defs)

	// Root "/" must never expand recursively in NDI_BASE_RO.
	for _, bad := range []string{
		`path_group NDI_BASE_RO /\*`,
		`path_group NDI_BASE_RO /\*/`,
		`path_group NDI_BASE_RO /\{\*\}/\*`,
		`path_group NDI_BASE_RO /\{\*\}/\*/`,
	} {
		if ex[bad] {
			t.Fatalf("NDI_BASE_RO must not contain recursive root pattern %q", bad)
		}
	}
	if !ex["path_group NDI_BASE_RO /"] {
		t.Fatalf("expected literal / in NDI_BASE_RO")
	}
	if !ex["path_group NDI_BASE_RO /run/wrappers"] {
		t.Fatalf("expected /run/wrappers in NDI_BASE_RO")
	}

	// Per-child proc knobs (userns uid_map/gid_map/setgroups, oom_score_adj) must be in NDI_BASE_RW
	// so both read/write/truncate and create (O_CREAT) are permitted across apps and projects.
	for _, pat := range []string{
		`path_group NDI_BASE_RW proc:/\$/oom_score_adj`,
		`path_group NDI_BASE_RW proc:/\$/uid_map`,
		`path_group NDI_BASE_RW proc:/\$/gid_map`,
		`path_group NDI_BASE_RW proc:/\$/setgroups`,
	} {
		if !ex[pat] {
			t.Fatalf("missing %q in NDI_BASE_RW", pat)
		}
	}
	appDom := doms[AppDomain("chromium")]
	if !appDom["file create/mkdir/mkfifo/mksock @NDI_BASE_RW 0-07777"] {
		t.Fatalf("missing NDI_BASE_RW create rule on app domain")
	}

	// Project domain must have no internet by default.
	projDom := doms[ProjectDomain("demo")]
	for line := range projDom {
		if len(line) >= 12 && line[:12] == "network inet" {
			t.Fatalf("project domain should not have inet access by default: %q", line)
		}
	}

	// Program aggregator must cover both libexec/bin and Nix .<prog>-wrapped binaries.
	if !ex[`aggregator /nix/store/\{\*\}/wl-copy /prog/wl-copy`] {
		t.Fatalf("missing generic nix store aggregator for wl-copy")
	}
	if !ex[`aggregator /nix/store/\{\*\}/.wl-copy-wrapped /prog/wl-copy`] {
		t.Fatalf("missing wrapped nix store aggregator for wl-copy")
	}

	// Global program rule (programs/nvim) must be applied to every project's /prog/nvim subdomain.
	nvimDom := doms[ProjectProgDomain("demo", "nvim")]
	if nvimDom == nil {
		t.Fatalf("missing global program subdomain %s", ProjectProgDomain("demo", "nvim"))
	}
	if !nvimDom["network inet stream bind/listen/connect 0.0.0.0-255.255.255.255 0-65535"] {
		t.Fatalf("global programs/nvim internet rule not applied to demo/nvim")
	}
}

func TestAbstractUnixSocket(t *testing.T) {
	frame := "Q99-0\n#2026/11/20 00:57:00# profile=1 mode=enforcing granted=no (global-pid=1234) task={ pid=1234 ppid=1 uid=1000 gid=100 }\n<kernel> /iso/project/ndi\nnetwork unix stream connect \\000/tmp/.X11-unix/X0\n"
	req, idOK, err := parseQuery(frame)
	if err != nil || !idOK {
		t.Fatalf("parseQuery failed: idOK=%v err=%v", idOK, err)
	}
	wantArgs := []string{"unix", "stream", "@/tmp/.X11-unix/X0"}
	if !reflect.DeepEqual(req.Args, wantArgs) {
		t.Fatalf("got args %q want %q", req.Args, wantArgs)
	}
	gotPat := ExpandPathPatterns("@/tmp/.X11-unix/X0")
	wantPat := []string{`\000/tmp/.X11-unix/X0`, `\000/tmp/.X11-unix/X0\000`}
	if !reflect.DeepEqual(gotPat, wantPat) {
		t.Fatalf("got pat %v want %v", gotPat, wantPat)
	}
	gotGlob := ExpandPathPatterns("@/tmp/.X11-unix/*")
	wantGlob := []string{`\000/tmp/.X11-unix/\*`}
	if !reflect.DeepEqual(gotGlob, wantGlob) {
		t.Fatalf("got glob %v want %v", gotGlob, wantGlob)
	}
	gotBus := ExpandPathPatterns("@*/bus/*/*")
	wantBus := []string{`\000\*/bus/\*/\*`}
	if !reflect.DeepEqual(gotBus, wantBus) {
		t.Fatalf("got bus %v want %v", gotBus, wantBus)
	}

	// Trailing NUL bytes (e.g. CUDA UVM @"cuda-uvmfd-<id>\0") must be stripped
	// so fuzzel argv and plain-text configs never receive raw NUL bytes.
	cudaFrame := "Q100-0\n#2026/12/04 21:23:00# profile=1 mode=enforcing granted=no (global-pid=1234) task={ pid=1234 ppid=1 uid=1000 gid=100 }\n<kernel> /iso/project/part2kicad\nnetwork unix stream bind \\000cuda-uvmfd-4026531836-1498812\\000\n"
	creq, cidOK, cerr := parseQuery(cudaFrame)
	if cerr != nil || !cidOK {
		t.Fatalf("parseQuery cuda failed: idOK=%v err=%v", cidOK, cerr)
	}
	wantCuda := []string{"unix", "stream", "@cuda-uvmfd-4026531836-1498812"}
	if !reflect.DeepEqual(creq.Args, wantCuda) {
		t.Fatalf("got cuda args %q want %q", creq.Args, wantCuda)
	}
	gotCudaPat := ExpandPathPatterns("@cuda-uvmfd-4026531836-1498812")
	wantCudaPat := []string{`\000cuda-uvmfd-4026531836-1498812`, `\000cuda-uvmfd-4026531836-1498812\000`}
	if !reflect.DeepEqual(gotCudaPat, wantCudaPat) {
		t.Fatalf("got cuda pat %v want %v", gotCudaPat, wantCudaPat)
	}
	gotCudaGlob := ExpandPathPatterns("@cuda-uvmfd-*")
	wantCudaGlob := []string{`\000cuda-uvmfd-\*`}
	if !reflect.DeepEqual(gotCudaGlob, wantCudaGlob) {
		t.Fatalf("got cuda glob %v want %v", gotCudaGlob, wantCudaGlob)
	}

	// Interior NUL bytes must be escaped rather than left raw, and round-trip in ExpandPathPatterns.
	innerFrame := "Q101-0\n#2026/12/04 21:23:00# profile=1 mode=enforcing granted=no (global-pid=1234) task={ pid=1234 ppid=1 uid=1000 gid=100 }\n<kernel> /iso/project/demo\nnetwork unix stream bind \\000foo\\000bar\\000\\000\n"
	ireq, iidOK, ierr := parseQuery(innerFrame)
	if ierr != nil || !iidOK {
		t.Fatalf("parseQuery inner nul failed: idOK=%v err=%v", iidOK, ierr)
	}
	wantInner := []string{"unix", "stream", `@foo\000bar`}
	if !reflect.DeepEqual(ireq.Args, wantInner) {
		t.Fatalf("got inner args %q want %q", ireq.Args, wantInner)
	}
	gotInnerPat := ExpandPathPatterns(ireq.Args[2])
	wantInnerPat := []string{`\000foo\000bar`, `\000foo\000bar\000`}
	if !reflect.DeepEqual(gotInnerPat, wantInnerPat) {
		t.Fatalf("got inner pat %v want %v", gotInnerPat, wantInnerPat)
	}
}

func TestSessionShellFoldedIntoProject(t *testing.T) {
	s := NewSyncer(1000, "/home/u")
	st := config.Store{
		Projects: map[string]config.ProjectSpec{
			"demo": {
				Name: "demo",
				Base: config.Policy{Root: "/home/u/projects/demo"},
				Programs: map[string]config.Policy{
					"tmux": {RO: []string{"/opt/tmux-extra"}},
				},
			},
		},
		Programs: map[string]config.Policy{
			"agy": {Internet: true},
		},
	}
	ex, doms := s.Compile(st, Defaults{})
	if doms[ProjectProgDomain("demo", "tmux")] != nil {
		t.Fatalf("tmux must not create a trapping /prog/tmux subdomain")
	}
	for line := range doms[ProjectDomain("demo")] {
		if strings.HasPrefix(line, "file execute /prog/tmux ") {
			t.Fatalf("tmux must not emit /prog/tmux domain transition rule: %q", line)
		}
	}
	if doms[ProjectProgDomain("demo", "agy")] == nil {
		t.Fatalf("real program agy must still get /prog/agy subdomain")
	}
	// Verify tmux's RO rule was folded into project base domain's RO path_group.
	found := false
	for line := range ex {
		if line == "path_group "+groupTag("RO", "proj/demo")+" /opt/tmux-extra" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected tmux policy to be merged into project base domain")
	}
}

func TestLocalhostAndProgramDefaults(t *testing.T) {
	s := NewSyncer(1000, "/home/u")
	st := config.Store{
		Projects: map[string]config.ProjectSpec{
			"demo": {
				Name: "demo",
				Base: config.Policy{Root: "/home/u/projects/demo"},
			},
		},
	}
	defs := Defaults{
		Programs: map[string]config.Policy{
			"nvim": {
				RO:        []string{"/home/u/.config/nvim"},
				RW:        []string{"/home/u/.local/state/nvim"},
				Localhost: true,
			},
		},
	}
	_, doms := s.Compile(st, defs)
	nvimDom := doms[ProjectProgDomain("demo", "nvim")]
	if nvimDom == nil {
		t.Fatalf("expected Nix-configured default program subdomain for nvim")
	}
	if !nvimDom["network inet stream bind/listen/connect 127.0.0.1 0-65535"] {
		t.Fatalf("missing IPv4 localhost rule on nvim domain")
	}
	if !nvimDom["network inet stream bind/listen/connect ::1 0-65535"] {
		t.Fatalf("missing IPv6 localhost rule on nvim domain")
	}
	if nvimDom["network inet stream bind/listen/connect 0.0.0.0-255.255.255.255 0-65535"] {
		t.Fatalf("localhost must not grant full internet")
	}
}

func TestCompileCameraGrant(t *testing.T) {
	s := NewSyncer(1000, "/home/u")
	st := config.Store{
		Apps: map[string]config.Policy{
			"chromium": {Camera: true},
			"notes":    {},
		},
	}
	_, doms := s.Compile(st, Defaults{})
	chrome := doms[AppDomain("chromium")]
	if !chrome[`file read/write/append/truncate /dev/video\*`] {
		t.Fatalf("expected /dev/video* rule when camera granted")
	}
	if !chrome[`file read/write/append/truncate /dev/media\*`] {
		t.Fatalf("expected /dev/media* rule when camera granted")
	}
	if !chrome["network unix stream connect /run/user/1000/pipewire-0"] {
		t.Fatalf("expected pipewire-0 connect rule when camera granted")
	}
	notes := doms[AppDomain("notes")]
	if notes[`file read/write/append/truncate /dev/video\*`] {
		t.Fatalf("camera rule must not be emitted without camera grant")
	}
	if notes["network unix stream connect /run/user/1000/ndi-gpg-agent.sock"] {
		t.Fatalf("ndi-gpg-agent.sock must not be emitted")
	}
	if notes[`network unix stream connect /run/user/1000/wayland-\*`] || notes["network unix stream connect /run/user/1000/bus"] {
		t.Fatalf("GUI app domain must never allow raw host wayland or host bus sockets")
	}
	if !notes[`network unix stream connect /run/user/1000/ndi-app-notes-\*/\*`] {
		t.Fatalf("expected app-scoped proxy socket rule for notes")
	}
	if notes["network unix stream connect /run/user/1000/gnupg/S.gpg-agent.extra"] {
		t.Fatalf("S.gpg-agent.extra must be fail-closed without explicit unix grant")
	}
}

func TestParseProcessStatus(t *testing.T) {
	if q := formatProcessStatusQuery(12345); q != "global-pid 12345\n" {
		t.Fatalf("unexpected .process_status query: %q", q)
	}
	dom, err := parseProcessStatus("12345 1 <kernel> /iso/project/def /prog/agy", 12345)
	if err != nil || dom != "<kernel> /iso/project/def /prog/agy" {
		t.Fatalf("unexpected parse: dom=%q err=%v", dom, err)
	}
	dom, err = parseProcessStatus("PID=42 profile=0 <kernel>\n", 42)
	if err != nil || dom != "<kernel>" {
		t.Fatalf("unexpected PID= parse: dom=%q err=%v", dom, err)
	}
	if _, err := parseProcessStatus("999 1 <kernel> /iso/app/foo\n", 123); err == nil {
		t.Fatalf("expected error on mismatched PID")
	}
}

func TestProgTransitionEnvGuardAndOrdering(t *testing.T) {
	s := NewSyncer(1000, "/home/u")
	st := config.Store{
		Apps: map[string]config.Policy{
			"notes": {},
		},
		Programs: map[string]config.Policy{
			"tmux-voice": {RO: []string{"/home/u/.password-store/elevenlabs.io/token.gpg"}},
		},
		Projects: map[string]config.ProjectSpec{
			"demo": {
				Name: "demo",
				Base: config.Policy{Root: "/home/u/projects/demo"},
			},
		},
	}
	ex, doms := s.Compile(st, Defaults{})

	// Must use conditional `file execute /prog/<prog> /prog/<prog> exec.envp[...]=NULL`
	// rather than unconditional `no_keep_domain`.
	if ex["no_keep_domain /prog/tmux-voice from "+ProjectDomain("demo")] {
		t.Fatalf("must not emit unconditional no_keep_domain for /prog/tmux-voice")
	}
	projDom := doms[ProjectDomain("demo")]
	if !projDom[progKeepFallback] {
		t.Fatalf("project base domain missing %q fallback", progKeepFallback)
	}
	if !doms[ProjectProgDomain("demo", "tmux-voice")][progKeepFallback] {
		t.Fatalf("prog domain missing %q fallback", progKeepFallback)
	}
	if !doms[AppDomain("notes")][progKeepFallback] {
		t.Fatalf("app domain missing %q fallback", progKeepFallback)
	}

	var transRule string
	for line := range projDom {
		if strings.HasPrefix(line, "file execute /prog/tmux-voice /prog/tmux-voice ") {
			transRule = line
			break
		}
	}
	if transRule == "" {
		t.Fatalf("missing guarded /prog/tmux-voice transition rule in project domain")
	}
	for _, want := range []string{
		`exec.envp["LD_PRELOAD"]=NULL`,
		`exec.envp["LD_LIBRARY_PATH"]=NULL`,
		`exec.envp["BASH_ENV"]=NULL`,
		`exec.envp["BASH_FUNC_\*"]=NULL`,
		`exec.envp["PYTHONPATH"]=NULL`,
		`exec.envp["PASSWORD_STORE_DIR"]=NULL`,
	} {
		if !strings.Contains(transRule, want) {
			t.Fatalf("transition rule missing %s: %q", want, transRule)
		}
	}

	// Verify initial sync places conditional transition BEFORE keep fallback.
	initOps := diffDomainOps(nil, projDom)
	transIdx, fallbackIdx := -1, -1
	for i, op := range initOps {
		if op == transRule {
			transIdx = i
		}
		if op == progKeepFallback {
			fallbackIdx = i
		}
	}
	if transIdx < 0 || fallbackIdx < 0 || transIdx >= fallbackIdx {
		t.Fatalf("initial ops ordering broken: transIdx=%d fallbackIdx=%d ops=%v", transIdx, fallbackIdx, initOps)
	}

	// Verify incremental sync adding a new program deletes and re-appends keep fallback LAST.
	st2 := config.Store{
		Apps: st.Apps,
		Programs: map[string]config.Policy{
			"tmux-voice": st.Programs["tmux-voice"],
			"git":        {Unix: []string{"/run/user/1000/gnupg/S.gpg-agent.ssh"}},
		},
		Projects: st.Projects,
	}
	_, doms2 := s.Compile(st2, Defaults{})
	incOps := diffDomainOps(projDom, doms2[ProjectDomain("demo")])
	delFallback, addGit, addFallback := -1, -1, -1
	for i, op := range incOps {
		if op == "delete "+progKeepFallback {
			delFallback = i
		}
		if strings.HasPrefix(op, "file execute /prog/git /prog/git ") {
			addGit = i
		}
		if op == progKeepFallback {
			addFallback = i
		}
	}
	if !(delFallback >= 0 && delFallback < addGit && addGit < addFallback) {
		t.Fatalf("incremental ops ordering broken: del=%d addGit=%d addFallback=%d ops=%v", delFallback, addGit, addFallback, incOps)
	}

	// Verify legacy `ro /prog` rules in ~/.config/ndi are filtered out of NDI_RO_*
	// so they can never shadow guarded `/prog/<prog>` domain transitions.
	st3 := config.Store{
		Programs: map[string]config.Policy{
			"zsh": {RO: []string{"/prog", "/home/u/.config/zsh"}},
			"nnn": {RW: []string{"/home/u/.config/nnn"}},
		},
		Projects: st.Projects,
	}
	ex3, _ := s.Compile(st3, Defaults{})
	roPrefix := "path_group " + groupTag("RO", "proj/demo") + " /prog"
	for line := range ex3 {
		if strings.HasPrefix(line, roPrefix) {
			t.Fatalf("legacy virtual /prog path must not leak into NDI_RO path_group: %q", line)
		}
	}
}

func TestParseKernelSeedPolicies(t *testing.T) {
	exRaw := strings.Join([]string{
		"<kernel> keep_domain any from <kernel>",
		"<kernel> path_group NDI_RO_deadbeef /prog/\\*",
		"<kernel> aggregator /nix/store/\\{\\*\\}/nnn /prog/nnn",
		"<kernel> no_keep_domain /prog/nnn from <kernel> /iso/project/def",
		"<kernel> keep_domain any from <kernel> /iso/project/def",
		"<kernel> path_group CUSTOM_USER_GROUP /opt/foo",
	}, "\n")
	gotEx := parseKernelExceptionPolicy(exRaw)
	if gotEx["keep_domain any from <kernel>"] {
		t.Fatalf("must never manage root <kernel> boot keep_domain line")
	}
	if gotEx["path_group CUSTOM_USER_GROUP /opt/foo"] {
		t.Fatalf("must not manage non-NDI path_group")
	}
	for _, want := range []string{
		`path_group NDI_RO_deadbeef /prog/\*`,
		`aggregator /nix/store/\{\*\}/nnn /prog/nnn`,
		`no_keep_domain /prog/nnn from <kernel> /iso/project/def`,
		`keep_domain any from <kernel> /iso/project/def`,
	} {
		if !gotEx[want] {
			t.Fatalf("missing seeded exception line %q in %v", want, gotEx)
		}
	}

	domRaw := strings.Join([]string{
		"<kernel>",
		"use_profile 0",
		"",
		"task manual_domain_transition <kernel> /iso/project/def",
		"",
		"<kernel> /iso/project/def",
		"use_profile 1",
		"",
		"file execute/read @NDI_BASE_RO",
		`file execute /prog/nnn /prog/nnn exec.envp["LD_PRELOAD"]=NULL`,
		`file execute /prog/\* keep`,
		"",
	}, "\n")
	gotDom := parseKernelDomainPolicy(domRaw)
	if len(gotDom["<kernel>"]) != 0 {
		t.Fatalf("must not seed root <kernel> domain rules")
	}
	defRules := gotDom["<kernel> /iso/project/def"]
	if !defRules[`file execute /prog/nnn /prog/nnn exec.envp["LD_PRELOAD"]=NULL`] || !defRules[progKeepFallback] {
		t.Fatalf("missing seeded /prog execute rules: %v", defRules)
	}
	if defRules["file execute/read @NDI_BASE_RO"] {
		t.Fatalf("must not seed non-/prog ACLs with kernel-reordered perm strings")
	}
}

func TestAppDomainAllowsPerAppDocumentPortalDir(t *testing.T) {
	s := NewSyncer(1000, "/home/u")
	st := config.Store{
		Apps: map[string]config.Policy{
			"chromium": {},
			"gimp":     {},
		},
	}
	ex, _ := s.Compile(st, Defaults{})
	chromGrp := groupTag("RW", "app/chromium")
	gimpGrp := groupTag("RW", "app/gimp")

	wantChrom := "path_group " + chromGrp + ` /run/user/1000/doc/by-app/org.ndi.app_chromium/\{\*\}/\*`
	if !ex[wantChrom] {
		t.Fatalf("missing per-app doc portal RW rule %q", wantChrom)
	}
	wrongCross := "path_group " + chromGrp + ` /run/user/1000/doc/by-app/org.ndi.app_gimp/\{\*\}/\*`
	if ex[wrongCross] {
		t.Fatalf("chromium must not receive gimp's doc portal dir")
	}
	wantGimp := "path_group " + gimpGrp + ` /run/user/1000/doc/by-app/org.ndi.app_gimp/\{\*\}/\*`
	if !ex[wantGimp] {
		t.Fatalf("missing gimp doc portal RW rule %q", wantGimp)
	}
}

func TestProjectProxyDomainAllowsInetWithoutLeakingToDirectDomain(t *testing.T) {
	k, n, p, ok := ParseDomain("<kernel> /iso/project-proxy/demo")
	if !ok || k != "project" || n != "demo" || p != "" || !IsProjectProxyDomain("<kernel> /iso/project-proxy/demo") {
		t.Fatalf("bad proxy project parse: %q %q %q %v", k, n, p, ok)
	}
	k, n, p, ok = ParseDomain("<kernel> /iso/project-proxy/demo /prog/curl")
	if !ok || k != "project" || n != "demo" || p != "curl" || !IsProjectProxyDomain("<kernel> /iso/project-proxy/demo /prog/curl") {
		t.Fatalf("bad proxy prog parse: %q %q %q %v", k, n, p, ok)
	}
	if IsProjectProxyDomain("<kernel> /iso/project/demo") {
		t.Fatalf("direct project domain must not report IsProjectProxyDomain")
	}

	s := NewSyncer(1000, "/home/u")
	st := config.Store{
		Projects: map[string]config.ProjectSpec{
			"demo": {
				Name: "demo",
				Base: config.Policy{
					Root:    "/home/u/projects/demo",
					Proxies: []string{"socks5h://1.2.3.4:1080"},
				},
				Programs: map[string]config.Policy{
					"curl":    {},
					"offline": {DenyInternet: true},
				},
			},
			"blocked": {
				Name: "blocked",
				Base: config.Policy{
					Root:         "/home/u/projects/blocked",
					DenyInternet: true,
				},
			},
		},
	}
	ex, doms := s.Compile(st, Defaults{})

	// Direct project domain must NOT receive any inet rules just because `proxy` is configured
	// (prevents an already-running unproxied tmux server from getting direct host internet).
	for line := range doms[ProjectDomain("demo")] {
		if strings.HasPrefix(line, "network inet ") {
			t.Fatalf("direct project domain must not have inet rules without explicit internet: %q", line)
		}
	}

	// Proxy project domain & its /prog/curl subdomain MUST get full inet rules in-kernel.
	wantInet := []string{
		"network inet stream bind/listen/connect 0.0.0.0-255.255.255.255 0-65535",
		"network inet dgram bind/send 0.0.0.0-255.255.255.255 0-65535",
		"network inet stream bind/listen/connect ::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 0-65535",
		"network inet dgram bind/send ::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 0-65535",
	}
	for _, dom := range []string{ProjectProxyDomain("demo"), ProjectProxyProgDomain("demo", "curl")} {
		rules := doms[dom]
		if rules == nil {
			t.Fatalf("missing proxy domain %s", dom)
		}
		for _, want := range wantInet {
			if !rules[want] {
				t.Fatalf("domain %s missing %q", dom, want)
			}
		}
	}
	if !doms["<kernel>"]["task manual_domain_transition "+ProjectProxyDomain("demo")] {
		t.Fatalf("missing manual_domain_transition for proxy project domain")
	}
	if !ex["keep_domain any from "+ProjectProxyDomain("demo")] {
		t.Fatalf("missing keep_domain for proxy project domain")
	}
	if !ex["keep_domain any from "+ProjectProxyProgDomain("demo", "curl")] {
		t.Fatalf("missing keep_domain for proxy project prog domain")
	}

	// Explicit `deny internet` must still suppress inet rules even in the proxy domain.
	for _, dom := range []string{ProjectProxyDomain("blocked"), ProjectProxyProgDomain("demo", "offline")} {
		for line := range doms[dom] {
			if strings.HasPrefix(line, "network inet ") {
				t.Fatalf("deny internet domain %s must not have inet rule %q", dom, line)
			}
		}
	}
}

func TestCompileGPUForProjectsAndApps(t *testing.T) {
	s := NewSyncer(1000, "/home/u")
	st := config.Store{
		Apps: map[string]config.Policy{
			"blender": {},
			"nogpu":   {DenyGPU: true},
		},
		Projects: map[string]config.ProjectSpec{
			"aitorch": {
				Name: "aitorch",
				Base: config.Policy{
					Root: "/home/u/projects/aitorch",
					GPU:  true,
				},
				Programs: map[string]config.Policy{
					"python":   {},
					"cpu-only": {DenyGPU: true},
				},
			},
			"plain": {
				Name: "plain",
				Base: config.Policy{
					Root: "/home/u/projects/plain",
				},
				Programs: map[string]config.Policy{
					"nvtool": {GPU: true},
				},
			},
		},
	}
	defs := Defaults{
		App: config.Policy{GPU: true},
	}
	_, doms := s.Compile(st, defs)

	wantGPU := []string{
		`file read /dev/dri/`,
		`file read /dev/dri/\*/`,
		`file read/write/append/truncate /dev/dri/\*`,
		`file read/write/append/truncate /dev/dri/\{\*\}/\*`,
		`file read/write/append/truncate /dev/nvidia\*`,
		`file read /dev/nvidia-caps/`,
		`file read/write/append/truncate /dev/nvidia-caps/\*`,
		`file read /dev/nvidia-caps-imex-channels/`,
		`file read/write/append/truncate /dev/nvidia-caps-imex-channels/\*`,
		`file read/write/append/truncate /dev/kfd`,
		`network unix stream bind/listen/connect \000cuda-uvmfd-\*`,
		`network unix dgram bind/send \000cuda-uvmfd-\*`,
		`network unix seqpacket bind/listen/connect \000cuda-uvmfd-\*`,
		`network unix stream connect /run/nvidia-persistenced/socket`,
		`network unix stream connect /var/run/nvidia-persistenced/socket`,
	}

	// Project with `gpu`, its proxy domain, its inherited prog subdomain,
	// per-program `gpu` in plain project, and default-gpu app must all get full GPU/CUDA rules.
	for _, dom := range []string{
		AppDomain("blender"),
		ProjectDomain("aitorch"),
		ProjectProxyDomain("aitorch"),
		ProjectProgDomain("aitorch", "python"),
		ProjectProxyProgDomain("aitorch", "python"),
		ProjectProgDomain("plain", "nvtool"),
		ProjectProxyProgDomain("plain", "nvtool"),
	} {
		rules := doms[dom]
		if rules == nil {
			t.Fatalf("missing domain %s", dom)
		}
		for _, want := range wantGPU {
			if !rules[want] {
				t.Fatalf("domain %s missing GPU rule %q", dom, want)
			}
		}
	}

	// Plain project base, `deny gpu` app, and `deny gpu` program subdomain must NOT have GPU rules.
	for _, dom := range []string{
		AppDomain("nogpu"),
		ProjectDomain("plain"),
		ProjectProxyDomain("plain"),
		ProjectProgDomain("aitorch", "cpu-only"),
		ProjectProxyProgDomain("aitorch", "cpu-only"),
	} {
		rules := doms[dom]
		for _, bad := range wantGPU {
			if rules[bad] {
				t.Fatalf("domain %s must not have GPU rule %q", dom, bad)
			}
		}
	}
}

func TestIsGPURequest(t *testing.T) {
	allowCases := []struct {
		qType, op string
		args      []string
	}{
		{"file", "read", []string{"/dev/nvidiactl"}},
		{"file", "write", []string{"/dev/nvidia0"}},
		{"file", "read", []string{"/dev/nvidia-uvm"}},
		{"file", "write", []string{"/dev/nvidia-uvm-tools"}},
		{"file", "read", []string{"/dev/nvidia-modeset"}},
		{"file", "read", []string{"/dev/nvidia-caps/"}},
		{"file", "read", []string{"/dev/nvidia-caps/nvidia-cap1"}},
		{"file", "write", []string{"/dev/nvidia-caps-imex-channels/channel0"}},
		{"file", "read", []string{"/dev/dri/"}},
		{"file", "write", []string{"/dev/dri/renderD128"}},
		{"file", "read", []string{"/dev/dri/by-path/pci-0000:01:00.0-render"}},
		{"file", "write", []string{"/dev/kfd"}},
		{"network", "bind", []string{"unix", "stream", "@cuda-uvmfd-4026531836-1498812"}},
		{"network", "connect", []string{"unix", "stream", "/run/nvidia-persistenced/socket"}},
		{"network", "connect", []string{"unix", "stream", "/var/run/nvidia-persistenced/socket"}},
	}
	for _, tc := range allowCases {
		if !IsGPURequest(tc.qType, tc.op, tc.args) {
			t.Errorf("IsGPURequest(%q, %q, %v) = false, want true", tc.qType, tc.op, tc.args)
		}
	}

	denyCases := []struct {
		qType, op string
		args      []string
	}{
		{"file", "read", []string{"/dev/nvme0n1"}},
		{"file", "read", []string{"/dev/video0"}},
		{"file", "read", []string{"/dev/"}},
		{"file", "unlink", []string{"/dev/nvidia0"}},
		{"file", "execute", []string{"/dev/nvidia0"}},
		{"network", "connect", []string{"unix", "stream", "@/tmp/.X11-unix/X0"}},
		{"network", "bind", []string{"unix", "stream", "/run/nvidia-persistenced/socket"}},
	}
	for _, tc := range denyCases {
		if IsGPURequest(tc.qType, tc.op, tc.args) {
			t.Errorf("IsGPURequest(%q, %q, %v) = true, want false", tc.qType, tc.op, tc.args)
		}
	}
}

func TestCompileLayeredPathGroupsAvoidCartesianExplosion(t *testing.T) {
	s := NewSyncer(1000, "/home/u")
	st := config.Store{
		Programs: map[string]config.Policy{
			"git":  {RO: []string{"/home/u/.gitconfig"}, RW: []string{"/home/u/.cache/git"}},
			"node": {RO: []string{"/home/u/.npmrc"}, RW: []string{"/home/u/.npm"}},
		},
		Projects: map[string]config.ProjectSpec{
			"p1": {Name: "p1", Base: config.Policy{Root: "/home/u/projects/p1"}},
			"p2": {Name: "p2", Base: config.Policy{Root: "/home/u/projects/p2"}, Programs: map[string]config.Policy{
				"git": {RW: []string{"/home/u/extra-p2-git"}},
			}},
			"p3": {Name: "p3", Base: config.Policy{Root: "/home/u/projects/p3"}},
		},
	}
	defs := Defaults{
		Project: config.Policy{RW: []string{"/home/u/Downloads", "/tmp"}},
	}
	ex, doms := s.Compile(st, defs)

	// Shared project defaults and global program groups must be emitted once, not per project.
	if !ex["path_group NDI_PROJ_DEF_RW /tmp"] {
		t.Fatalf("missing shared NDI_PROJ_DEF_RW /tmp")
	}
	gitRO := groupTag("RO", "prog/git")
	gitRW := groupTag("RW", "prog/git")
	if !ex["path_group "+gitRO+" /home/u/.gitconfig"] {
		t.Fatalf("missing shared global prog/git RO group")
	}
	if !ex["path_group "+gitRW+" /home/u/.cache/git"] {
		t.Fatalf("missing shared global prog/git RW group")
	}
	// p1/git has no per-project override, so it must NOT allocate a proj/p1/git path_group.
	p1GitRW := groupTag("RW", "proj/p1/git")
	for line := range ex {
		if strings.HasPrefix(line, "path_group "+p1GitRW+" ") {
			t.Fatalf("unexpected per-project-program path_group for unmodified p1/git: %q", line)
		}
	}
	// p2/git has a per-project override and must get its own group plus cross-layer rename.
	p2GitRW := groupTag("RW", "proj/p2/git")
	if !ex["path_group "+p2GitRW+" /home/u/extra-p2-git"] {
		t.Fatalf("missing per-project override group for p2/git")
	}
	p2GitDom := doms[ProjectProgDomain("p2", "git")]
	p2ProjRW := groupTag("RW", "proj/p2")
	for _, want := range []string{
		"file read/execute @" + gitRO,
		"file read/write/append/unlink/rmdir/truncate/execute/symlink @NDI_PROJ_DEF_RW",
		"file read/write/append/unlink/rmdir/truncate/execute/symlink @" + p2ProjRW,
		"file read/write/append/unlink/rmdir/truncate/execute/symlink @" + gitRW,
		"file read/write/append/unlink/rmdir/truncate/execute/symlink @" + p2GitRW,
		"file link/rename @NDI_PROJ_DEF_RW @" + p2ProjRW,
		"file link/rename @" + p2ProjRW + " @" + p2GitRW,
	} {
		if !p2GitDom[want] {
			t.Fatalf("p2/git domain missing rule %q", want)
		}
	}
}

func TestAppDomainAllowsPrivateRuntimeDir(t *testing.T) {
	s := NewSyncer(1000, "/home/u")
	st := config.Store{Apps: map[string]config.Policy{"fluffychat": {}}}
	ex, doms := s.Compile(st, Defaults{})
	if !ex[`path_group NDI_APP_TMP /run/ndi-rt/\*`] {
		t.Fatalf("expected /run/ndi-rt in NDI_APP_TMP")
	}
	dom := doms[AppDomain("fluffychat")]
	if !dom[`network unix stream bind/listen/connect /run/ndi-rt/\*`] {
		t.Fatalf("expected unix socket bind/connect rule for /run/ndi-rt/*")
	}
}

func TestCompileContainerPrimitivesAndVirtualFS(t *testing.T) {
	s := NewSyncer(1000, "/home/u")
	st := config.Store{
		Projects: map[string]config.ProjectSpec{
			"demo": {
				Name: "demo",
				Base: config.Policy{Root: "/home/u/projects/demo"},
			},
		},
	}
	defs := Defaults{
		Programs: map[string]config.Policy{
			"podman": {
				RO:        []string{"dev(*,*):/nix/store/", "dev(*,*):/etc/"},
				RW:        []string{"tmpfs:/", "overlay:/", "dev(*,*):/tmp/", "proc:/sys/net/"},
				Unix:      []string{"tmpfs:/*"},
				Localhost: true,
			},
		},
	}
	ex, doms := s.Compile(st, defs)

	// sysfs:/ must be in NDI_BASE_RO.
	for _, pat := range []string{`path_group NDI_BASE_RO sysfs:/`, `path_group NDI_BASE_RO sysfs:/\{\*\}/\*`} {
		if !ex[pat] {
			t.Fatalf("missing %q in NDI_BASE_RO", pat)
		}
	}

	// nsfs pseudo-objects and devpts root must be in NDI_BASE_RW.
	for _, pat := range []string{
		`path_group NDI_BASE_RW devpts:/`,
		`path_group NDI_BASE_RW devpts:/\{\*\}/\*`,
		`path_group NDI_BASE_RW net:[\*]`,
		`path_group NDI_BASE_RW mnt:[\*]`,
		`path_group NDI_BASE_RW user:[\*]`,
		`path_group NDI_BASE_RW uts:[\*]`,
		`path_group NDI_BASE_RW ipc:[\*]`,
		`path_group NDI_BASE_RW pid:[\*]`,
		`path_group NDI_BASE_RW pid_for_children:[\*]`,
		`path_group NDI_BASE_RW cgroup:[\*]`,
		`path_group NDI_BASE_RW time:[\*]`,
		`path_group NDI_BASE_RW time_for_children:[\*]`,
	} {
		if !ex[pat] {
			t.Fatalf("missing %q in NDI_BASE_RW", pat)
		}
	}

	podDom := doms[ProjectProgDomain("demo", "podman")]
	if podDom == nil {
		t.Fatalf("missing podman program domain")
	}
	podRW := groupTag("RW", "prog/podman")
	for _, want := range []string{
		"file chown/chgrp @NDI_BASE_RW 0-0xffffffff",
		"network unix stream bind/listen/connect anonymous",
		"network unix dgram bind/send anonymous",
		"network unix seqpacket bind/listen/connect anonymous",
		"file mkchar @" + podRW + " 0-07777 0 0",
		"file link/rename @NDI_BASE_RW @" + podRW,
		"file link/rename @" + podRW + " @NDI_BASE_RW",
		`network unix stream bind/listen/connect tmpfs:/\{\*\}/\*`,
	} {
		if !podDom[want] {
			t.Fatalf("podman domain missing %q", want)
		}
	}

	// Virtual-FS root patterns like tmpfs:/ and overlay:/ must expand recursively.
	for _, want := range []string{
		"path_group " + podRW + " tmpfs:/",
		"path_group " + podRW + ` tmpfs:/\*`,
		"path_group " + podRW + ` tmpfs:/\{\*\}/\*`,
		"path_group " + podRW + " overlay:/",
		"path_group " + podRW + ` overlay:/\{\*\}/\*`,
		"path_group " + podRW + ` dev(\*,\*):/tmp/\{\*\}/\*`,
		"path_group " + podRW + ` proc:/sys/net/\{\*\}/\*`,
	} {
		if !ex[want] {
			t.Fatalf("missing podman path_group line %q", want)
		}
	}
}
