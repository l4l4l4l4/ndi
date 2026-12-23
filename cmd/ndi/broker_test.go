package main

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func startFakeMainAgentSock(t *testing.T, sockPath string, handler func(req map[string]any) map[string]any) func() {
	t.Helper()
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen fake agent sock: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				line, err := bufio.NewReader(conn).ReadBytes('\n')
				if err != nil {
					return
				}
				var req map[string]any
				if json.Unmarshal(line, &req) != nil {
					return
				}
				var resp map[string]any
				if req["op"] == "ping" {
					resp = map[string]any{"ok": true, "state": "idle"}
				} else {
					resp = handler(req)
				}
				out, _ := json.Marshal(resp)
				_, _ = conn.Write(append(out, '\n'))
			}(c)
		}
	}()
	return func() {
		_ = ln.Close()
		wg.Wait()
		_ = os.Remove(sockPath)
	}
}

func TestAgentBrokerAskSendAutoStartAndCycle(t *testing.T) {
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "config")
	projsDir := filepath.Join(tmp, "projects")
	for _, name := range []string{"alpha", "beta"} {
		if err := os.MkdirAll(filepath.Join(cfgDir, "projects", name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "projects", name, "_project"), []byte("root "+filepath.Join(projsDir, name)+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := envCfg{
		uid:         os.Getuid(),
		home:        tmp,
		configDir:   cfgDir,
		projectsDir: projsDir,
	}

	brokerSock := filepath.Join(tmp, "broker.sock")
	srv, err := startAgentBroker(cfg, brokerSock)
	if err != nil {
		t.Fatalf("startAgentBroker: %v", err)
	}
	defer srv.Close()

	betaSock := filepath.Join(tmp, "beta-main.sock")
	alphaSock := filepath.Join(tmp, "alpha-main.sock")

	var mu sync.Mutex
	ensureCalls := 0
	var stopBeta func()
	defer func() {
		mu.Lock()
		fn := stopBeta
		mu.Unlock()
		if fn != nil {
			fn()
		}
	}()

	// Mock authorizer: caller is "alpha" (can be swapped per test)
	currentCaller := "alpha"
	allowAll := true
	srv.authorizeFn = func(_ uint32, _, _, _ string) (brokerAuthResult, error) {
		mu.Lock()
		caller := currentCaller
		ok := allowAll
		mu.Unlock()
		return brokerAuthResult{
			Allow:      ok,
			CallerKind: "project",
			CallerName: caller,
		}, nil
	}
	srv.targetSock = func(target string) string {
		if target == "beta" {
			return betaSock
		}
		return alphaSock
	}
	// Auto-start hook spawns fake beta main socket on demand!
	srv.ensureFn = func(target string) error {
		mu.Lock()
		ensureCalls++
		mu.Unlock()
		if target == "beta" {
			fn := startFakeMainAgentSock(t, betaSock, func(req map[string]any) map[string]any {
				if req["wait"] == true {
					return map[string]any{"ok": true, "reply": "beta heard: " + req["message"].(string)}
				}
				return map[string]any{"ok": true, "queued": false}
			})
			mu.Lock()
			stopBeta = fn
			mu.Unlock()
		}
		return nil
	}

	t.Setenv("NDI_AGENT_BROKER", brokerSock)

	// 1. Ask beta before beta is running -> triggers auto-start and returns reply!
	resp, err := brokerRPC(cfg, brokerReq{Op: "ask", Target: "beta", Message: "ping from alpha", TimeoutSec: 5}, 10*time.Second)
	if err != nil {
		t.Fatalf("brokerRPC ask: %v", err)
	}
	if !resp.OK || resp.Reply != "beta heard: ping from alpha" || resp.From != "alpha" {
		t.Fatalf("unexpected ask response: %+v", resp)
	}
	if ensureCalls != 1 {
		t.Fatalf("expected 1 auto-start ensure call, got %d", ensureCalls)
	}

	// 2. Send beta now that it is running -> does NOT auto-start again.
	resp2, err := brokerRPC(cfg, brokerReq{Op: "send", Target: "beta", Message: "fyi update"}, 5*time.Second)
	if err != nil || !resp2.OK {
		t.Fatalf("unexpected send response: %+v err=%v", resp2, err)
	}
	if ensureCalls != 1 {
		t.Fatalf("expected ensureCalls to remain 1, got %d", ensureCalls)
	}

	// 3. Self-talk rejected.
	respSelf, err := brokerRPC(cfg, brokerReq{Op: "send", Target: "alpha", Message: "talking to myself"}, 5*time.Second)
	if err != nil || respSelf.OK || !strings.Contains(respSelf.Error, "own project") {
		t.Fatalf("expected self-talk error, got %+v err=%v", respSelf, err)
	}

	// 4. Denied authorization rejected.
	mu.Lock()
	allowAll = false
	mu.Unlock()
	respDeny, err := brokerRPC(cfg, brokerReq{Op: "ask", Target: "beta", Message: "secret"}, 5*time.Second)
	if err != nil || respDeny.OK || !strings.Contains(respDeny.Error, "permission denied") {
		t.Fatalf("expected permission denied, got %+v err=%v", respDeny, err)
	}
	mu.Lock()
	allowAll = true
	mu.Unlock()

	// 5. Deadlock cycle detection (alpha -> beta -> alpha).
	if err := srv.registerWait("alpha", "beta"); err != nil {
		t.Fatalf("registerWait alpha->beta: %v", err)
	}
	defer srv.unregisterWait("alpha")
	mu.Lock()
	currentCaller = "beta"
	mu.Unlock()
	respCycle, err := brokerRPC(cfg, brokerReq{Op: "ask", Target: "alpha", Message: "loopback"}, 5*time.Second)
	if err != nil || respCycle.OK || !strings.Contains(respCycle.Error, "cycle") {
		t.Fatalf("expected cycle detection error, got %+v err=%v", respCycle, err)
	}
}

func TestPickSortingAndFormatting(t *testing.T) {
	now := float64(time.Now().Unix())
	items := []projItem{
		{name: "zebra", root: "/home/u/projects/zebra"},
		{name: "older", root: "/home/u/projects/older"},
		{name: "alpha", root: "/home/u/projects/alpha"},
		{name: "gamma", root: "/home/u/projects/gamma"},
		{name: "delta", root: "/home/u/projects/delta"},
	}
	statuses := map[string]agentLiveStatus{
		"zebra": {Alive: false, HasLastInput: true, LastInputAt: now - 3*86400},
		"older": {Alive: false, HasLastInput: true, LastInputAt: 0},
		"alpha": {Alive: true, EffectiveState: "idle", HasLastInput: true, LastInputAt: now - 3720},
		"gamma": {Alive: true, EffectiveState: "busy", Summary: "running bash: go test", HasLastInput: true, LastInputAt: now - 12},
		"delta": {Alive: true, EffectiveState: "done", Summary: "Finished refactoring broker", HasLastInput: true, LastInputAt: now - 120},
	}
	sortProjectsForPick(items, statuses)
	want := []string{"delta", "gamma", "alpha", "zebra", "older"}
	for i, w := range want {
		if items[i].name != w {
			t.Fatalf("pos %d: got %s, want %s", i, items[i].name, w)
		}
	}

	doneLine := formatPickProjectLine(items[0], statuses["delta"], "/home/u")
	if doneLine != "● delta  DONE  2m ago" {
		t.Fatalf("unexpected DONE line: %q", doneLine)
	}
	busyLine := formatPickProjectLine(items[1], statuses["gamma"], "/home/u")
	if !strings.HasPrefix(busyLine, "◐ gamma  BUSY  ") || strings.Contains(busyLine, "running bash") {
		t.Fatalf("unexpected BUSY line: %q", busyLine)
	}
	idleLine := formatPickProjectLine(items[2], statuses["alpha"], "/home/u")
	if idleLine != "○ alpha  IDLE  1h 2m ago" {
		t.Fatalf("unexpected IDLE line: %q", idleLine)
	}
	errLine := formatPickProjectLine(projItem{name: "boom", root: "/home/u/projects/boom"}, agentLiveStatus{
		Alive: true, EffectiveState: "error", Summary: "boom details", HasLastInput: true, LastInputAt: now - 1,
	}, "/home/u")
	if errLine != "✖ boom  ERR  just now" {
		t.Fatalf("unexpected ERR line: %q", errLine)
	}
	offlineAged := formatPickProjectLine(items[3], statuses["zebra"], "/home/u")
	if offlineAged != "  zebra  3d ago" {
		t.Fatalf("unexpected offline aged line: %q", offlineAged)
	}
	offlineEmpty := formatPickProjectLine(items[4], statuses["older"], "/home/u")
	if offlineEmpty != "  older" {
		t.Fatalf("unexpected offline empty line: %q", offlineEmpty)
	}
	idleNoInput := formatPickProjectLine(projItem{name: "fresh", root: "/home/u/projects/fresh"}, agentLiveStatus{
		Alive: true, EffectiveState: "idle", UpdatedAt: now, HasLastInput: true, LastInputAt: 0,
	}, "/home/u")
	if idleNoInput != "○ fresh  IDLE" {
		t.Fatalf("unexpected idle no-input line: %q", idleNoInput)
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

func TestPickHumanAndAgentInputTimestamps(t *testing.T) {
	// Untouched detached tmux session (activity == created, never attached) -> 0
	if got := parseTmuxHumanActivity("1700000000\t1700000000\t\n"); got != 0 {
		t.Fatalf("detached untouched session should return 0, got %v", got)
	}
	// Attached tmux session with human input -> returns session_activity
	if got := parseTmuxHumanActivity("1700000000\t1700000500\t1700000100\n"); got != 1700000500 {
		t.Fatalf("attached session activity = %v, want 1700000500", got)
	}

	// Agent session metadata: ignores 0-turn empty sessions, picks newest updated_at with turns > 0.
	home := t.TempDir()
	cfg := envCfg{home: home, uid: os.Getuid(), configDir: filepath.Join(home, ".config/ndi")}
	sessRoot := filepath.Join(projectStateDir(cfg, "demo"), "agy-freehand", "sessions")
	for _, s := range []struct {
		id      string
		turns   int
		updated float64
	}{
		{"20261220-100000-empty0", 0, 1797999999},
		{"20261220-090000-old001", 2, 1797900000},
		{"20261220-110000-new002", 5, 1797910000},
	} {
		dir := filepath.Join(sessRoot, s.id)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(map[string]any{"id": s.id, "turns": s.turns, "updated_at": s.updated})
		if err := os.WriteFile(filepath.Join(dir, "meta.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if got := lastProjectAgentSessionActivity(cfg, "demo"); got != 1797910000 {
		t.Fatalf("lastProjectAgentSessionActivity = %v, want 1797910000", got)
	}
}

func TestBrokerPickOpAndDelegation(t *testing.T) {
	if !shouldFocusAgentOnPick(agentLiveStatus{Alive: true, EffectiveState: "done"}) {
		t.Fatalf("expected done alive agent to focus")
	}
	if !shouldFocusAgentOnPick(agentLiveStatus{Alive: true, EffectiveState: "error"}) {
		t.Fatalf("expected error alive agent to focus")
	}
	if shouldFocusAgentOnPick(agentLiveStatus{Alive: true, EffectiveState: "busy"}) {
		t.Fatalf("expected busy agent not to auto-focus")
	}
	if shouldFocusAgentOnPick(agentLiveStatus{Alive: false, EffectiveState: "done"}) {
		t.Fatalf("expected dead agent not to auto-focus")
	}

	tmp := t.TempDir()
	sock := filepath.Join(tmp, "broker.sock")
	cfg := envCfg{home: tmp, uid: os.Getuid(), configDir: filepath.Join(tmp, "cfg"), projectsDir: filepath.Join(tmp, "projects")}
	srv, err := startAgentBroker(cfg, sock)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	var picked int
	srv.launchPickFn = func() error {
		picked++
		return nil
	}

	t.Setenv("NDI_SCOPE", "project:caller")
	t.Setenv("NDI_AGENT_BROKER", sock)
	if rc := cmdPick(cfg); rc != 0 {
		t.Fatalf("cmdPick inside NDI_SCOPE returned %d, want 0", rc)
	}
	if picked != 1 {
		t.Fatalf("expected broker launchPickFn to be called once, got %d", picked)
	}
}
