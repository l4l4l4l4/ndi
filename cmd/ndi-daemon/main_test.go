package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"ndi/internal/config"
	"ndi/internal/dbusproxy"
	"ndi/internal/tomoyo"
)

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
