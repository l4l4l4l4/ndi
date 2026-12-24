package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"ndi/internal/config"
	"ndi/internal/dbusproxy"
	"ndi/internal/gpgproxy"
	"ndi/internal/tomoyo"
)

func TestDesktopFileQueryUsesAppPolicy(t *testing.T) {
	d := &daemon{
		uid: 1000,
		defs: tomoyo.Defaults{App: config.Policy{
			RO:   []string{"/home/test/Shared"},
			Deny: []string{"/home/test/Private"},
		}},
		procDomain: func(pid uint32) (string, error) {
			if pid == 1 {
				return "<kernel>", nil
			}
			return "<kernel> /iso/project/test", nil
		},
	}
	handler := d.handler()
	for _, tc := range []struct {
		pid  int32
		path string
		code int
		body string
	}{
		{1, "/home/test/Shared/document.html", http.StatusOK, `{"allow":true}`},
		{1, "/home/test/Private/document.html", http.StatusOK, `{"allow":false}`},
		{2, "/home/test/Shared/document.html", http.StatusForbidden, "forbidden"},
		{1, "relative.html", http.StatusBadRequest, "invalid file query"},
	} {
		body := `{"type":"file","kind":"app","name":"browser","operation":"read","args":["` + tc.path + `"]}`
		req := httptest.NewRequest(http.MethodPost, "/query", strings.NewReader(body))
		req = req.WithContext(context.WithValue(req.Context(), credKey{}, &syscall.Ucred{Uid: d.uid, Pid: tc.pid}))
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		if resp.Code != tc.code || strings.TrimSpace(resp.Body.String()) != tc.body {
			t.Errorf("open file %q from pid %d got %d %q, want %d %q", tc.path, tc.pid, resp.Code, resp.Body, tc.code, tc.body)
		}
	}
}

func TestMatchSimple(t *testing.T) {
	cases := []struct {
		rule   string
		target string
		want   bool
	}{
		{"/home/u/.gemini", "/home/u/.gemini", true},
		{"/home/u/.gemini", "/home/u/.gemini/", true},
		{"/home/u/.gemini", "/home/u/.gemini/a/b/c", true},
		{"/home/u/.gemini", "/home/u/.gemini2/a", false},
		{"/home/u/.gemini/**", "/home/u/.gemini/", true},
		{"/home/u/.gemini/**", "/home/u/.gemini/a/b/c", true},
		{"/home/u/.gemini/**", "/home/u/.gemini2/a", false},
		{"/home/u/.gemini/**/*", "/home/u/.gemini/a/b/c", true},
		{"/home/u/.gemini/*", "/home/u/.gemini/a/b/c", true},
		{"/home/u/foo*.txt", "/home/u/foo123.txt", true},
		{"/home/u/foo*.txt", "/home/u/foo/bar.txt", false},
		{"/a/**/b.txt", "/a/b.txt", true},
		{"/a/**/b.txt", "/a/x/y/b.txt", true},
		{"/run/user/*/gnupg/*", "/run/user/1000/gnupg/S.gpg-agent", true},
		{"@*/bus/*/*", "@5e6e/bus/tmux: server/user", true},
		{"dev(254,0):/tmp/podman/storage/graph/overlay/*/", "dev(254,0):/tmp/podman/storage/graph/overlay/abc123/diff/opt/esp/components/", true},
		{"dev(254,0):/tmp/podman/storage/graph/overlay/*/", "dev(254,0):/tmp/podman/storage/graph/overlay/abc123/", true},
		{"dev(254,0):/tmp/podman/storage/graph/overlay/*/", "dev(254,0):/tmp/podman/storage/graph/overlay/", false},
		{"dev(254,0):/tmp/podman/storage/graph/overlay/*/diff/", "dev(254,0):/tmp/podman/storage/graph/overlay/abc123/diff/opt/esp/components/", true},
		{"dev(254,0):/tmp/podman/storage/graph/overlay/*/diff/", "dev(254,0):/tmp/podman/storage/graph/overlay/abc123/work/work", false},
		{"dev(*,*):/tmp/podman/", "dev(254,0):/tmp/podman/storage/graph/overlay/abc123/diff/file", true},
		{"dev(*,*):/", "dev(254,0):/tmp/podman/storage", true},
		{"dev(254,0):/tmp/podman**", "dev(254,0):/tmp/podman/storage/graph/overlay/abc123", true},
		{"dev(254,0):/tmp/podman**", "dev(254,0):/tmp/podman2/foo", true},
		{"dev(254,0):/", "dev(254,0):/tmp/podman/storage", true},
	}
	for _, tc := range cases {
		if got := matchSimple(tc.rule, tc.target); got != tc.want {
			t.Errorf("matchSimple(%q, %q) = %v, want %v", tc.rule, tc.target, got, tc.want)
		}
	}
}

func TestMatchLiveWildcardDrain(t *testing.T) {
	lr := liveRule{path: "/home/u/.gemini/**", rw: true}
	req := tomoyo.Request{
		Type:      "file",
		Operation: "create",
		Args:      []string{"/home/u/.gemini/antigravity-cli/brain/123/out.txt"},
	}
	if !matchLive(lr, req) {
		t.Fatalf("expected ** liveRule to match nested pending file query")
	}
	roRule := liveRule{path: "/home/u/.gemini/**", rw: false}
	if matchLive(roRule, req) {
		t.Fatalf("RO rule must not match write/create pending query")
	}
	roReq := tomoyo.Request{
		Type:      "file",
		Operation: "read",
		Args:      []string{"/home/u/.gemini/antigravity-cli/brain/123/"},
	}
	if !matchLive(roRule, roReq) {
		t.Fatalf("RO ** rule should match nested pending read query")
	}
}

func TestDenyAlwaysPersistsAndDrainsPending(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(home, ".config/ndi")
	d := &daemon{
		uid:         uint32(os.Getuid()),
		gid:         uint32(os.Getgid()),
		home:        home,
		configDir:   cfgDir,
		projectsDir: filepath.Join(home, "projects"),
		syncCh:      make(chan struct{}, 1),
		pending:     make(map[string]*pendingQuery),
		notify:      make(chan struct{}),
	}

	req1 := tomoyo.Request{Type: "file", Operation: "read", Args: []string{filepath.Join(home, ".claude/settings.json")}}
	req2 := tomoyo.Request{Type: "file", Operation: "read", Args: []string{filepath.Join(home, ".claude/projects/foo")}}
	pq1 := &pendingQuery{
		event:  PromptEvent{Token: "t1", Kind: "project", Name: "demo", Program: "omp", Type: "file", Operation: "read", Args: req1.Args},
		req:    req1,
		ctx:    context.Background(),
		result: make(chan bool, 1),
	}
	pq2 := &pendingQuery{
		event:  PromptEvent{Token: "t2", Kind: "project", Name: "other", Program: "omp", Type: "file", Operation: "read", Args: req2.Args},
		req:    req2,
		ctx:    context.Background(),
		result: make(chan bool, 1),
	}
	d.pending["t1"] = pq1
	d.pending["t2"] = pq2

	if err := d.applyDecision(Decision{Token: "t1", Action: "deny-always", Scope: "global"}); err != nil {
		t.Fatalf("applyDecision: %v", err)
	}
	if got := <-pq1.result; got {
		t.Fatalf("expected pq1 denied")
	}
	if got := <-pq2.result; got {
		t.Fatalf("expected sibling global pending query pq2 drained with false")
	}

	raw, err := os.ReadFile(filepath.Join(cfgDir, "programs", "omp"))
	if err != nil {
		t.Fatalf("read persisted policy: %v", err)
	}
	if !strings.Contains(string(raw), "deny ~/.claude\n") {
		t.Fatalf("expected 'deny ~/.claude' in policy, got:\n%s", string(raw))
	}
	if !d.storeDenies("project", "demo", "omp", req2) {
		t.Fatalf("expected storeDenies to silently deny follow-up query under ~/.claude")
	}
}

func TestTwoArgLinkTargetsUnallowedDestination(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(home, ".config/ndi")
	d := &daemon{
		uid:         uint32(os.Getuid()),
		gid:         uint32(os.Getgid()),
		home:        home,
		configDir:   cfgDir,
		projectsDir: filepath.Join(home, "projects"),
		syncCh:      make(chan struct{}, 1),
		pending:     make(map[string]*pendingQuery),
		notify:      make(chan struct{}),
		store: config.Store{
			Projects: map[string]config.ProjectSpec{
				"TRUSTED": {Name: "TRUSTED", Base: config.Policy{Root: filepath.Join(home, "projects/TRUSTED")}},
			},
		},
	}

	src := filepath.Join(home, ".local/state/ndi/projects/TRUSTED/cache/uv/WHEEL")
	dst := filepath.Join(home, "other-venv/lib/WHEEL")
	req := tomoyo.Request{Type: "file", Operation: "link", Args: []string{src, dst}}

	if d.storeAllows("project", "TRUSTED", "uv", req) {
		t.Fatalf("link to unallowed destination must not be allowed")
	}

	pq := &pendingQuery{
		event:  PromptEvent{Token: "tlink", Kind: "project", Name: "TRUSTED", Program: "uv", Type: "file", Operation: "link", Args: req.Args},
		req:    req,
		ctx:    context.Background(),
		result: make(chan bool, 1),
	}
	d.pending["tlink"] = pq

	if err := d.applyDecision(Decision{Token: "tlink", Action: "allow", Scope: "program"}); err != nil {
		t.Fatalf("applyDecision: %v", err)
	}
	if got := <-pq.result; !got {
		t.Fatalf("expected allow")
	}
	raw, err := os.ReadFile(filepath.Join(cfgDir, "projects/TRUSTED/uv"))
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	if !strings.Contains(string(raw), "rw ~/other-venv/lib\n") {
		t.Fatalf("expected destination dir granted, got:\n%s", string(raw))
	}
	if !d.storeAllows("project", "TRUSTED", "uv", req) {
		t.Fatalf("expected link to be allowed after granting destination")
	}
}

func TestSinglePathOpWithModeArg(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(home, ".config/ndi")
	d := &daemon{
		uid:         uint32(os.Getuid()),
		gid:         uint32(os.Getgid()),
		home:        home,
		configDir:   cfgDir,
		projectsDir: filepath.Join(home, "projects"),
		syncCh:      make(chan struct{}, 1),
		pending:     make(map[string]*pendingQuery),
		notify:      make(chan struct{}),
		store: config.Store{
			Programs: map[string]config.Policy{
				"agy": {RW: []string{filepath.Join(home, ".gemini/antigravity-cli")}},
			},
			Projects: map[string]config.ProjectSpec{
				"services": {Name: "services", Base: config.Policy{Root: filepath.Join(home, "projects/services")}},
			},
		},
	}

	target := filepath.Join(home, ".gemini/antigravity-cli/brain/abc/.system_generated/")
	for _, op := range []string{"mkdir", "create", "chmod", "chown"} {
		req := tomoyo.Request{Type: "file", Operation: op, Args: []string{target, "0755"}}
		if !d.storeAllows("project", "services", "agy", req) {
			t.Fatalf("expected %s with mode arg under allowed dir to be allowed", op)
		}
	}

	// Unallowed mkdir with mode arg must persist the dir path, never "." from "0755".
	unallowed := filepath.Join(home, ".other/sub/")
	req := tomoyo.Request{Type: "file", Operation: "mkdir", Args: []string{unallowed, "0755"}}
	pq := &pendingQuery{
		event:  PromptEvent{Token: "tmkdir", Kind: "project", Name: "services", Program: "agy", Type: "file", Operation: "mkdir", Args: req.Args},
		req:    req,
		ctx:    context.Background(),
		result: make(chan bool, 1),
	}
	d.pending["tmkdir"] = pq
	if err := d.applyDecision(Decision{Token: "tmkdir", Action: "allow", Scope: "global"}); err != nil {
		t.Fatalf("applyDecision: %v", err)
	}
	if got := <-pq.result; !got {
		t.Fatalf("expected allow")
	}
	raw, err := os.ReadFile(filepath.Join(cfgDir, "programs/agy"))
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	if strings.Contains(string(raw), "rw .\n") {
		t.Fatalf("must never persist 'rw .' from mode arg, got:\n%s", string(raw))
	}
	if !strings.Contains(string(raw), "rw ~/.other/sub\n") {
		t.Fatalf("expected 'rw ~/.other/sub' in policy, got:\n%s", string(raw))
	}
}

func TestDBusDecideAllowDenyAlwaysAndPattern(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(home, ".config/ndi")
	d := &daemon{
		uid:         uint32(os.Getuid()),
		gid:         uint32(os.Getgid()),
		home:        home,
		configDir:   cfgDir,
		projectsDir: filepath.Join(home, "projects"),
		syncCh:      make(chan struct{}, 1),
		pending:     make(map[string]*pendingQuery),
		notify:      make(chan struct{}),
	}

	// 1. Allow persists "dbus talk org.freedesktop.secrets" to apps/fluffychat and immediately allows follow-ups.
	done := make(chan bool, 1)
	go func() {
		done <- d.decideDBus(context.Background(), "app", "fluffychat", "", "talk", "org.freedesktop.secrets")
	}()
	var tok string
	for {
		d.mu.Lock()
		for k := range d.pending {
			tok = k
		}
		d.mu.Unlock()
		if tok != "" {
			break
		}
	}
	if err := d.applyDecision(Decision{Token: tok, Action: "allow"}); err != nil {
		t.Fatalf("applyDecision allow: %v", err)
	}
	if !<-done {
		t.Fatalf("expected allow")
	}
	raw, err := os.ReadFile(filepath.Join(cfgDir, "apps", "fluffychat"))
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	if !strings.Contains(string(raw), "dbus talk org.freedesktop.secrets\n") {
		t.Fatalf("unexpected policy:\n%s", raw)
	}
	// Follow-up should succeed immediately without queuing.
	if !d.decideDBus(context.Background(), "app", "fluffychat", "", "talk", "org.freedesktop.secrets") {
		t.Fatalf("expected follow-up talk to be allowed immediately")
	}

	// 2. Deny always persists "deny dbus own ..." and silences follow-ups.
	done2 := make(chan bool, 1)
	go func() {
		done2 <- d.decideDBus(context.Background(), "app", "fluffychat", "", "own", "org.mpris.MediaPlayer2.fluffychat")
	}()
	tok = ""
	for {
		d.mu.Lock()
		for k := range d.pending {
			tok = k
		}
		d.mu.Unlock()
		if tok != "" {
			break
		}
	}
	if err := d.applyDecision(Decision{Token: tok, Action: "deny-always"}); err != nil {
		t.Fatalf("applyDecision deny-always: %v", err)
	}
	if <-done2 {
		t.Fatalf("expected deny-always to return false")
	}
	raw, _ = os.ReadFile(filepath.Join(cfgDir, "apps", "fluffychat"))
	if !strings.Contains(string(raw), "deny dbus own org.mpris.MediaPlayer2.fluffychat\n") {
		t.Fatalf("unexpected policy:\n%s", raw)
	}
	if d.decideDBus(context.Background(), "app", "fluffychat", "", "own", "org.mpris.MediaPlayer2.fluffychat") {
		t.Fatalf("expected follow-up own to be silently denied")
	}

	// 3. Pattern allow in project/program scope persists wildcard rule.
	done3 := make(chan bool, 1)
	go func() {
		done3 <- d.decideDBus(context.Background(), "project", "demo", "secret-tool", "talk", "org.freedesktop.secrets")
	}()
	tok = ""
	for {
		d.mu.Lock()
		for k := range d.pending {
			tok = k
		}
		d.mu.Unlock()
		if tok != "" {
			break
		}
	}
	if err := d.applyDecision(Decision{Token: tok, Action: "pattern", Scope: "global", Value: "org.freedesktop.*"}); err != nil {
		t.Fatalf("applyDecision pattern: %v", err)
	}
	if !<-done3 {
		t.Fatalf("expected pattern allow")
	}
	raw, err = os.ReadFile(filepath.Join(cfgDir, "programs", "secret-tool"))
	if err != nil {
		t.Fatalf("read global program policy: %v", err)
	}
	if !strings.Contains(string(raw), "dbus talk org.freedesktop.*\n") {
		t.Fatalf("unexpected program policy:\n%s", raw)
	}
}

func TestDaemonDeciderHTTPIntegration(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(home, ".config/ndi")
	sock := filepath.Join(tmp, "ctl.sock")

	d := &daemon{
		uid:         uint32(os.Getuid()),
		gid:         uint32(os.Getgid()),
		home:        home,
		configDir:   cfgDir,
		projectsDir: filepath.Join(home, "projects"),
		syncCh:      make(chan struct{}, 1),
		pending:     make(map[string]*pendingQuery),
		notify:      make(chan struct{}),
		defs: tomoyo.Defaults{
			App: config.Policy{DBusTalk: []string{"org.freedesktop.Notifications"}},
		},
	}

	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: d.handler(),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			uc, ok := c.(*net.UnixConn)
			if !ok {
				return ctx
			}
			raw, err := uc.SyscallConn()
			if err != nil {
				return ctx
			}
			var ucred *syscall.Ucred
			_ = raw.Control(func(fd uintptr) {
				ucred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
			})
			if ucred != nil {
				return context.WithValue(ctx, credKey{}, ucred.Uid)
			}
			return ctx
		},
	}
	go srv.Serve(ln)
	t.Cleanup(func() { _ = srv.Close() })

	dec := dbusproxy.NewDaemonDecider(sock, "app", "fluffychat", []string{"im.fluffychat.Fluffychat"}, config.Policy{})

	// Default policy & autoOwn work without prompting.
	if allow, deny := dec.Check("talk", "org.freedesktop.Notifications", ""); !allow || deny {
		t.Fatalf("expected default Notifications allowed, got allow=%v deny=%v", allow, deny)
	}
	if allow, deny := dec.Check("own", "im.fluffychat.Fluffychat", ""); !allow || deny {
		t.Fatalf("expected autoOwn allowed, got allow=%v deny=%v", allow, deny)
	}
	if allow, deny := dec.Check("talk", "org.freedesktop.secrets", ""); allow || deny {
		t.Fatalf("expected secrets undecided, got allow=%v deny=%v", allow, deny)
	}

	// Interactive Decide triggers pending prompt, user allows, rule persists & cache refreshes!
	resCh := make(chan bool, 1)
	go func() {
		allow, err := dec.Decide(context.Background(), "talk", "org.freedesktop.secrets", "")
		if err != nil {
			t.Errorf("Decide error: %v", err)
		}
		resCh <- allow
	}()

	deadline := time.Now().Add(3 * time.Second)
	var tok string
	for time.Now().Before(deadline) {
		d.mu.Lock()
		for k := range d.pending {
			tok = k
		}
		d.mu.Unlock()
		if tok != "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if tok == "" {
		t.Fatalf("expected pending prompt for org.freedesktop.secrets")
	}
	if err := d.applyDecision(Decision{Token: tok, Action: "allow"}); err != nil {
		t.Fatalf("applyDecision: %v", err)
	}
	if !<-resCh {
		t.Fatalf("expected Decide to return true after allow")
	}
	if allow, deny := dec.Check("talk", "org.freedesktop.secrets", ""); !allow || deny {
		t.Fatalf("expected refreshed policy to allow org.freedesktop.secrets, got allow=%v deny=%v", allow, deny)
	}
}

func TestInteractivePromptSurvivesClientDisconnectAndCoalesces(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(home, ".config/ndi")
	d := &daemon{
		uid:         uint32(os.Getuid()),
		gid:         uint32(os.Getgid()),
		home:        home,
		configDir:   cfgDir,
		projectsDir: filepath.Join(home, "projects"),
		syncCh:      make(chan struct{}, 1),
		pending:     make(map[string]*pendingQuery),
		notify:      make(chan struct{}),
		store: config.Store{
			Apps: map[string]config.Policy{"chromium": {}},
		},
	}

	// Simulate a short-lived D-Bus client disconnecting while fuzzel is still open.
	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan bool, 1)
	go func() {
		done1 <- d.decideDBus(ctx1, "app", "chromium", "", "talk", "org.freedesktop.secrets")
	}()

	var tok string
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		d.mu.Lock()
		for k := range d.pending {
			tok = k
		}
		d.mu.Unlock()
		if tok != "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if tok == "" {
		t.Fatalf("expected pending prompt")
	}

	cancel1()
	if <-done1 {
		t.Fatalf("expected cancelled caller 1 to return false")
	}

	// Second caller retries the same query while fuzzel is still open: must coalesce onto tok!
	done2 := make(chan bool, 1)
	go func() {
		done2 <- d.decideDBus(context.Background(), "app", "chromium", "", "talk", "org.freedesktop.secrets")
	}()
	time.Sleep(25 * time.Millisecond)
	d.mu.Lock()
	nPending := len(d.pending)
	d.mu.Unlock()
	if nPending != 1 {
		t.Fatalf("expected coalesced single pending prompt, got %d", nPending)
	}

	// User clicks Allow in fuzzel: must NOT fail with "prompt expired", must persist and wake caller 2.
	if err := d.applyDecision(Decision{Token: tok, Action: "allow"}); err != nil {
		t.Fatalf("applyDecision failed after client 1 disconnect: %v", err)
	}
	if !<-done2 {
		t.Fatalf("expected coalesced caller 2 to be allowed")
	}
	raw, err := os.ReadFile(filepath.Join(cfgDir, "apps", "chromium"))
	if err != nil {
		t.Fatalf("read persisted app policy: %v", err)
	}
	if !strings.Contains(string(raw), "dbus talk org.freedesktop.secrets\n") {
		t.Fatalf("expected persisted dbus rule, got:\n%s", raw)
	}
}

func TestGPGQueryPIDDomainResolutionAndPolicy(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(home, ".config/ndi")
	sock := filepath.Join(tmp, "ctl.sock")

	selfPID := uint32(os.Getpid())
	const targetPID uint32 = 424242
	callerDomain := "<kernel>"

	d := &daemon{
		uid:         uint32(os.Getuid()),
		gid:         uint32(os.Getgid()),
		home:        home,
		configDir:   cfgDir,
		projectsDir: filepath.Join(home, "projects"),
		syncCh:      make(chan struct{}, 1),
		pending:     make(map[string]*pendingQuery),
		notify:      make(chan struct{}),
		store: config.Store{
			Projects: map[string]config.ProjectSpec{
				"def": {Name: "def", Programs: map[string]config.Policy{}},
			},
		},
		procDomain: func(pid uint32) (string, error) {
			if pid == selfPID {
				return callerDomain, nil
			}
			if pid == targetPID {
				return "<kernel> /iso/project/def /prog/agy", nil
			}
			return "", os.ErrNotExist
		},
	}

	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: d.handler(),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			uc, ok := c.(*net.UnixConn)
			if !ok {
				return ctx
			}
			raw, err := uc.SyscallConn()
			if err != nil {
				return ctx
			}
			var ucred *syscall.Ucred
			_ = raw.Control(func(fd uintptr) {
				ucred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
			})
			if ucred != nil {
				return context.WithValue(ctx, credKey{}, ucred)
			}
			return ctx
		},
	}
	go srv.Serve(ln)
	t.Cleanup(func() { _ = srv.Close() })

	dec := gpgproxy.NewDaemonDecider(sock)
	const grip = "AABBCCDDEEFF00112233445566778899AABBCCDD"

	// 1. Interactive decrypt query from project:def / prog:agy -> user allows for program.
	resCh := make(chan bool, 1)
	go func() {
		allow, err := dec.Decide(context.Background(), targetPID, "decrypt", grip, "Alice [E]")
		if err != nil {
			t.Errorf("Decide decrypt error: %v", err)
		}
		resCh <- allow
	}()

	var tok string
	var ev PromptEvent
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		d.mu.Lock()
		for k, pq := range d.pending {
			tok = k
			ev = pq.event
		}
		d.mu.Unlock()
		if tok != "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if tok == "" {
		t.Fatalf("expected pending gpg prompt")
	}
	if ev.Kind != "project" || ev.Name != "def" || ev.Program != "agy" || ev.Type != "gpg" || ev.Operation != "decrypt" {
		t.Fatalf("unexpected gpg prompt event: %+v", ev)
	}
	if err := d.applyDecision(Decision{Token: tok, Action: "allow", Scope: "program"}); err != nil {
		t.Fatalf("applyDecision: %v", err)
	}
	if !<-resCh {
		t.Fatalf("expected decrypt allowed")
	}

	raw, err := os.ReadFile(filepath.Join(cfgDir, "projects", "def", "agy"))
	if err != nil {
		t.Fatalf("read projects/def/agy: %v", err)
	}
	if !strings.Contains(string(raw), "gpg decrypt "+grip+"\n") {
		t.Fatalf("expected persisted gpg decrypt rule, got:\n%s", raw)
	}

	// 2. Subsequent decrypt with same key is allowed immediately without prompting.
	allow, err := dec.Decide(context.Background(), targetPID, "decrypt", grip, "")
	if err != nil || !allow {
		t.Fatalf("expected cached/persisted decrypt allow, got allow=%v err=%v", allow, err)
	}

	// 3. Confined caller attempting PID-based /query must be rejected with 403.
	callerDomain = "<kernel> /iso/project/evil"
	if allow, err := dec.Decide(context.Background(), targetPID, "decrypt", grip, ""); err == nil || allow {
		t.Fatalf("expected 403 forbidden for confined HTTP caller, got allow=%v err=%v", allow, err)
	}
}

func TestAllowDoesNotWidenSensitiveExactPaths(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(home, ".config/ndi")
	d := &daemon{
		uid:         uint32(os.Getuid()),
		gid:         uint32(os.Getgid()),
		home:        home,
		configDir:   cfgDir,
		projectsDir: filepath.Join(home, "projects"),
		syncCh:      make(chan struct{}, 1),
		pending:     make(map[string]*pendingQuery),
		notify:      make(chan struct{}),
	}

	cases := []struct {
		relPath  string
		wantLine string
	}{
		{".password-store/.gpg-id", "ro ~/.password-store/.gpg-id"},
		{".password-store/mail/work.gpg", "ro ~/.password-store/mail/work.gpg"},
		{".password-store-dirty/rpi5/key.gpg", "ro ~/.password-store-dirty/rpi5/key.gpg"},
		{".ssh/known_hosts", "ro ~/.ssh/known_hosts"},
		{".config/sops/age/proj.txt", "ro ~/.config/sops/age/proj.txt"},
		{".cache/mytool/state.json", "ro ~/.cache/mytool"},
	}

	for i, tc := range cases {
		full := filepath.Join(home, tc.relPath)
		_ = os.MkdirAll(filepath.Dir(full), 0700)
		_ = os.WriteFile(full, []byte("x"), 0600)

		tok := string(rune('a' + i))
		req := tomoyo.Request{Type: "file", Operation: "read", Args: []string{full}}
		pq := &pendingQuery{
			event:  PromptEvent{Token: tok, Kind: "project", Name: "demo", Program: "tool", Type: "file", Operation: "read", Args: req.Args},
			req:    req,
			ctx:    context.Background(),
			result: make(chan bool, 1),
		}
		d.pending[tok] = pq
		if err := d.applyDecision(Decision{Token: tok, Action: "allow", Scope: "program"}); err != nil {
			t.Fatalf("case %s applyDecision: %v", tc.relPath, err)
		}
		if !<-pq.result {
			t.Fatalf("case %s expected allow", tc.relPath)
		}
	}

	raw, err := os.ReadFile(filepath.Join(cfgDir, "projects", "demo", "tool"))
	if err != nil {
		t.Fatalf("read persisted policy: %v", err)
	}
	got := string(raw)
	for _, tc := range cases {
		if !strings.Contains(got, tc.wantLine+"\n") {
			t.Errorf("missing expected line %q in:\n%s", tc.wantLine, got)
		}
	}
	for _, forbidden := range []string{"ro ~/.password-store\n", "ro ~/.password-store/mail\n", "ro ~/.ssh\n", "ro ~/.config/sops/age\n"} {
		if strings.Contains(got, forbidden) {
			t.Errorf("must NOT widen sensitive path to %q in:\n%s", strings.TrimSpace(forbidden), got)
		}
	}
}

func TestProxyDomainAllowsInetWithoutPrompt(t *testing.T) {
	d := &daemon{
		uid: 1000,
		store: config.Store{
			Projects: map[string]config.ProjectSpec{
				"demo": {
					Name: "demo",
					Base: config.Policy{Root: "/home/u/projects/demo"},
					Programs: map[string]config.Policy{
						"offline": {DenyInternet: true},
					},
				},
			},
		},
	}

	inetReq := func(dom string) tomoyo.Request {
		return tomoyo.Request{
			Domain:    dom,
			Type:      "network",
			Operation: "connect",
			Args:      []string{"inet", "stream", "198.18.0.1", "443"},
		}
	}

	if !d.storeAllows("project", "demo", "", inetReq(tomoyo.ProjectProxyDomain("demo"))) {
		t.Fatalf("proxied project domain must allow inet without prompting")
	}
	if !d.storeAllows("project", "demo", "curl", inetReq(tomoyo.ProjectProxyProgDomain("demo", "curl"))) {
		t.Fatalf("proxied project program domain must allow inet without prompting")
	}
	if d.storeAllows("project", "demo", "", inetReq(tomoyo.ProjectDomain("demo"))) {
		t.Fatalf("non-proxy project domain must NOT allow inet without explicit internet rule")
	}
	if d.storeAllows("project", "demo", "offline", inetReq(tomoyo.ProjectProxyProgDomain("demo", "offline"))) {
		t.Fatalf("deny internet must still block inet even in proxy domain")
	}
}

func TestGPUInteractivePromptGrantsGPUAndDrainsCUDAQueries(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(home, ".config/ndi")
	d := &daemon{
		uid:         uint32(os.Getuid()),
		gid:         uint32(os.Getgid()),
		home:        home,
		configDir:   cfgDir,
		projectsDir: filepath.Join(home, "projects"),
		syncCh:      make(chan struct{}, 1),
		pending:     make(map[string]*pendingQuery),
		notify:      make(chan struct{}),
		store: config.Store{
			Projects: map[string]config.ProjectSpec{
				"autocad": {Name: "autocad", Base: config.Policy{Root: filepath.Join(home, "projects/autocad")}},
			},
		},
	}

	reqs := []struct {
		tok string
		req tomoyo.Request
	}{
		{"g1", tomoyo.Request{Type: "file", Operation: "read", Args: []string{"/dev/nvidiactl"}}},
		{"g2", tomoyo.Request{Type: "file", Operation: "write", Args: []string{"/dev/nvidiactl"}}},
		{"g3", tomoyo.Request{Type: "file", Operation: "write", Args: []string{"/dev/nvidia-uvm"}}},
		{"g4", tomoyo.Request{Type: "network", Operation: "bind", Args: []string{"unix", "stream", "@cuda-uvmfd-4026531836-1498812"}}},
		{"g5", tomoyo.Request{Type: "file", Operation: "read", Args: []string{"/dev/dri/renderD128"}}},
	}
	pqs := make(map[string]*pendingQuery, len(reqs))
	for _, r := range reqs {
		pq := &pendingQuery{
			event: PromptEvent{
				Token: r.tok, Kind: "project", Name: "autocad", Program: "python3",
				Type: r.req.Type, Operation: r.req.Operation, Args: r.req.Args,
			},
			req:    r.req,
			ctx:    context.Background(),
			result: make(chan bool, 1),
		}
		d.pending[r.tok] = pq
		pqs[r.tok] = pq
	}

	if err := d.applyDecision(Decision{Token: "g1", Action: "allow", Scope: "project"}); err != nil {
		t.Fatalf("applyDecision allow gpu: %v", err)
	}
	for _, r := range reqs {
		if got := <-pqs[r.tok].result; !got {
			t.Fatalf("expected pending GPU/CUDA query %s (%+v) to be allowed", r.tok, r.req)
		}
	}

	raw, err := os.ReadFile(filepath.Join(cfgDir, "projects/autocad/_project"))
	if err != nil {
		t.Fatalf("read persisted policy: %v", err)
	}
	got := string(raw)
	if !strings.Contains(got, "gpu\n") {
		t.Fatalf("expected 'gpu' directive persisted, got:\n%s", got)
	}
	if strings.Contains(got, "/dev") {
		t.Fatalf("must NEVER widen GPU prompt to /dev, got:\n%s", got)
	}

	// Follow-up CUDA queries must be allowed immediately via storeAllows.
	for _, q := range []tomoyo.Request{
		{Type: "file", Operation: "write", Args: []string{"/dev/nvidia0"}},
		{Type: "file", Operation: "read", Args: []string{"/dev/nvidia-caps/nvidia-cap1"}},
		{Type: "network", Operation: "bind", Args: []string{"unix", "stream", "@cuda-uvmfd-4026531836-999999"}},
	} {
		if !d.storeAllows("project", "autocad", "python3", q) {
			t.Fatalf("expected storeAllows to allow follow-up GPU query %+v", q)
		}
	}
}

func TestGPUInteractiveDenyAlwaysAndNoDevWidening(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(home, ".config/ndi")
	d := &daemon{
		uid:         uint32(os.Getuid()),
		gid:         uint32(os.Getgid()),
		home:        home,
		configDir:   cfgDir,
		projectsDir: filepath.Join(home, "projects"),
		syncCh:      make(chan struct{}, 1),
		pending:     make(map[string]*pendingQuery),
		notify:      make(chan struct{}),
		defs: tomoyo.Defaults{
			App: config.Policy{GPU: true},
		},
	}

	// 1. Deny always on a GPU prompt writes `deny gpu`, overrides default GPU, and silently denies follow-ups.
	gpuReq := tomoyo.Request{Type: "file", Operation: "read", Args: []string{"/dev/nvidia0"}}
	pqGPU := &pendingQuery{
		event:  PromptEvent{Token: "dg1", Kind: "app", Name: "nogpu", Type: "file", Operation: "read", Args: gpuReq.Args},
		req:    gpuReq,
		ctx:    context.Background(),
		result: make(chan bool, 1),
	}
	d.pending["dg1"] = pqGPU
	if err := d.applyDecision(Decision{Token: "dg1", Action: "deny-always"}); err != nil {
		t.Fatalf("applyDecision deny-always gpu: %v", err)
	}
	if <-pqGPU.result {
		t.Fatalf("expected deny-always gpu to return false")
	}
	raw, err := os.ReadFile(filepath.Join(cfgDir, "apps/nogpu"))
	if err != nil {
		t.Fatalf("read apps/nogpu: %v", err)
	}
	if !strings.Contains(string(raw), "deny gpu\n") {
		t.Fatalf("expected 'deny gpu' in policy, got:\n%s", raw)
	}
	if d.storeAllows("app", "nogpu", "", gpuReq) {
		t.Fatalf("deny gpu must override default app GPU")
	}
	if !d.storeDenies("app", "nogpu", "", tomoyo.Request{Type: "network", Operation: "bind", Args: []string{"unix", "stream", "@cuda-uvmfd-1-2"}}) {
		t.Fatalf("deny gpu must silently deny follow-up CUDA unix socket queries")
	}

	// 2. Non-GPU device under /dev (e.g. /dev/ttyUSB0) must keep exact device path and NEVER widen to /dev.
	devReq := tomoyo.Request{Type: "file", Operation: "write", Args: []string{"/dev/ttyUSB0"}}
	pqDev := &pendingQuery{
		event:  PromptEvent{Token: "d1", Kind: "project", Name: "serial", Program: "minicom", Type: "file", Operation: "write", Args: devReq.Args},
		req:    devReq,
		ctx:    context.Background(),
		result: make(chan bool, 1),
	}
	d.pending["d1"] = pqDev
	if err := d.applyDecision(Decision{Token: "d1", Action: "allow", Scope: "program"}); err != nil {
		t.Fatalf("applyDecision allow /dev/ttyUSB0: %v", err)
	}
	if !<-pqDev.result {
		t.Fatalf("expected allow /dev/ttyUSB0")
	}
	rawDev, err := os.ReadFile(filepath.Join(cfgDir, "projects/serial/minicom"))
	if err != nil {
		t.Fatalf("read projects/serial/minicom: %v", err)
	}
	if !strings.Contains(string(rawDev), "rw /dev/ttyUSB0\n") || strings.Contains(string(rawDev), "rw /dev\n") {
		t.Fatalf("expected exact 'rw /dev/ttyUSB0' without widening to /dev, got:\n%s", rawDev)
	}
}

func TestShouldLogFastDenyRateLimits(t *testing.T) {
	d := &daemon{}
	t0 := time.Now()
	if ok, sup := d.shouldLogFastDeny("app/fluffychat/mkdir", t0); !ok || sup != 0 {
		t.Fatalf("first event must log with sup=0, got ok=%v sup=%d", ok, sup)
	}
	for i := 0; i < 5; i++ {
		if ok, _ := d.shouldLogFastDeny("app/fluffychat/mkdir", t0.Add(time.Duration(i+1)*time.Second)); ok {
			t.Fatalf("repeat %d within 1m must be suppressed", i)
		}
	}
	if ok, sup := d.shouldLogFastDeny("app/fluffychat/mkdir", t0.Add(61*time.Second)); !ok || sup != 5 {
		t.Fatalf("post-window event must log with sup=5, got ok=%v sup=%d", ok, sup)
	}
}

func TestFolderDecisionWildcardVirtualFS(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(home, ".config/ndi")
	d := &daemon{
		uid:       uint32(os.Getuid()),
		gid:       uint32(os.Getgid()),
		home:      home,
		configDir: cfgDir,
		pending:   make(map[string]*pendingQuery),
		notify:    make(chan struct{}, 1),
	}

	ev1 := PromptEvent{
		Token:     "tok1",
		Kind:      "project",
		Name:      "zimatech",
		Program:   "agy",
		Type:      "file",
		Operation: "read",
		Args:      []string{"dev(254,0):/tmp/podman/storage/graph/overlay/aaa/diff/opt/esp/components/"},
	}
	ev2 := PromptEvent{
		Token:     "tok2",
		Kind:      "project",
		Name:      "zimatech",
		Program:   "agy",
		Type:      "file",
		Operation: "read",
		Args:      []string{"dev(254,0):/tmp/podman/storage/graph/overlay/bbb/diff/opt/esp/tools/foo.py"},
	}
	pq1 := &pendingQuery{event: ev1, req: tomoyo.Request{Type: "file", Operation: "read", Args: ev1.Args}, done: make(chan struct{})}
	pq2 := &pendingQuery{event: ev2, req: tomoyo.Request{Type: "file", Operation: "read", Args: ev2.Args}, done: make(chan struct{})}
	d.pending["tok1"] = pq1
	d.pending["tok2"] = pq2

	// Folder action with wildcard virtual-FS path (even without trailing "/") must persist with trailing "/"
	// and immediately drain other matching pending overlay queries.
	if err := d.applyDecision(Decision{
		Token:  "tok1",
		Action: "folder",
		Scope:  "program",
		Mode:   "ro",
		Value:  "dev(254,0):/tmp/podman/storage/graph/overlay/*/diff",
	}); err != nil {
		t.Fatalf("applyDecision: %v", err)
	}
	if !pq1.allow {
		t.Fatalf("expected pq1 to be allowed")
	}
	select {
	case <-pq2.done:
		if !pq2.allow {
			t.Fatalf("expected pq2 to be drained as allowed")
		}
	default:
		t.Fatalf("expected pq2 to be drained immediately by wildcard folder decision")
	}
	data, err := os.ReadFile(filepath.Join(cfgDir, "projects/zimatech/agy"))
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	wantRule := "ro dev(254,0):/tmp/podman/storage/graph/overlay/*/diff/"
	if !strings.Contains(string(data), wantRule) {
		t.Fatalf("policy file missing %q; got:\n%s", wantRule, string(data))
	}
}

func TestNoWidenPseudoObjectsAndVirtualRoots(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(home, ".config/ndi")
	d := &daemon{
		uid:       1000,
		gid:       100,
		home:      home,
		configDir: cfgDir,
		pending:   make(map[string]*pendingQuery),
		notify:    make(chan struct{}),
		syncCh:    make(chan struct{}, 1),
	}

	cases := []struct {
		tok      string
		op       string
		path     string
		wantRule string
	}{
		{"p1", "chown", "pipe:[12345]", "rw pipe:[12345]"},
		{"p2", "read", "net:[4026532912]", "ro net:[4026532912]"},
		{"p3", "read", "dev(254,0):/etc", "ro dev(254,0):/etc"},
		{"p4", "write", "tmpfs:/foo", "rw tmpfs:/foo"},
		{"p5", "read", "/run/user/1000/secret.sock", "ro /run/user/1000/secret.sock"},
		{"p6", "write", "dev(254,0):/tmp/podman/storage/lock", "rw dev(254,0):/tmp/podman/storage"},
	}

	for _, tc := range cases {
		ev := PromptEvent{
			Token:     tc.tok,
			Kind:      "project",
			Name:      "demo",
			Program:   "podman",
			Type:      "file",
			Operation: tc.op,
			Args:      []string{tc.path},
		}
		pq := &pendingQuery{
			event:  ev,
			req:    tomoyo.Request{Type: "file", Operation: tc.op, Args: []string{tc.path}},
			ctx:    context.Background(),
			result: make(chan bool, 1),
		}
		d.pending[tc.tok] = pq
		if err := d.applyDecision(Decision{Token: tc.tok, Action: "allow", Scope: "program"}); err != nil {
			t.Fatalf("case %s applyDecision: %v", tc.tok, err)
		}
		if !<-pq.result {
			t.Fatalf("case %s expected allow", tc.tok)
		}
	}

	raw, err := os.ReadFile(filepath.Join(cfgDir, "projects/demo/podman"))
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	got := string(raw)
	for _, tc := range cases {
		if !strings.Contains(got, tc.wantRule+"\n") {
			t.Errorf("policy missing %q; got:\n%s", tc.wantRule, got)
		}
	}
	for _, bad := range []string{"ro .\n", "rw .\n", "ro dev(254,0):\n", "rw tmpfs:\n", "ro /run/user/1000\n"} {
		if strings.Contains(got, bad) {
			t.Errorf("policy must not contain over-widened rule %q; got:\n%s", bad, got)
		}
	}

	// Verify matchSimple covers virtual-FS roots and anonymous sockets.
	if !matchSimple("tmpfs:/", "tmpfs:/podman/run.sock") {
		t.Errorf("expected tmpfs:/ to match tmpfs:/podman/run.sock")
	}
	if !matchSimple("tmpfs:/*", "tmpfs:/podman/run.sock") {
		t.Errorf("expected tmpfs:/* to match tmpfs:/podman/run.sock")
	}
	if !matchSimple("dev(*,*):/tmp/", "dev(254,0):/tmp/podman/a/b") {
		t.Errorf("expected dev(*,*):/tmp/ to match dev(254,0):/tmp/podman/a/b")
	}
	if !matchSimple("anonymous", "anonymous") {
		t.Errorf("expected anonymous to match anonymous")
	}
}
