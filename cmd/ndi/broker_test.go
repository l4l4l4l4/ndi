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
		{name: "alpha", root: "/home/u/projects/alpha"},
		{name: "gamma", root: "/home/u/projects/gamma"},
		{name: "delta", root: "/home/u/projects/delta"},
	}
	statuses := map[string]agentLiveStatus{
		"zebra": {Alive: false},
		"alpha": {Alive: true, EffectiveState: "idle", UpdatedAt: now - 30},
		"gamma": {Alive: true, EffectiveState: "busy", Summary: "running bash: go test", UpdatedAt: now - 5},
		"delta": {Alive: true, EffectiveState: "done", Summary: "Finished refactoring broker", UpdatedAt: now - 120},
	}
	sortProjectsForPick(items, statuses)
	want := []string{"delta", "gamma", "alpha", "zebra"}
	for i, w := range want {
		if items[i].name != w {
			t.Fatalf("pos %d: got %s, want %s", i, items[i].name, w)
		}
	}
	line := formatPickProjectLine(items[0], statuses["delta"], "/home/u")
	if !strings.HasPrefix(line, "● delta  DONE ") || !strings.Contains(line, "Finished refactoring broker") {
		t.Fatalf("unexpected DONE line: %q", line)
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
