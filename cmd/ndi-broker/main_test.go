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

	"ndi/internal/ctl"
	"ndi/internal/projects"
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
		if err := os.MkdirAll(filepath.Join(projsDir, name, ".git"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(cfgDir, "projects", name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "projects", name, "_project"), []byte("root "+filepath.Join(projsDir, name)+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := ctl.Env{
		UID:         os.Getuid(),
		Home:        tmp,
		ConfigDir:   cfgDir,
		ProjectsDir: projsDir,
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

	// Mock authorizer: caller is "alpha" (can be swapped per test).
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
	// Auto-start hook spawns fake beta main socket on demand.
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

	// 1. Ask beta before beta is running -> triggers auto-start and returns reply.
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

	// 6. List returns discovered projects.
	respList, err := brokerRPC(cfg, brokerReq{Op: "list"}, 5*time.Second)
	if err != nil || !respList.OK || len(respList.Projects) != 2 {
		t.Fatalf("unexpected list response: %+v err=%v", respList, err)
	}
}

func TestBrokerPickOpAndDelegation(t *testing.T) {
	if !projects.ShouldFocusAgentOnPick(projects.LiveStatus{Alive: true, EffectiveState: "done"}) {
		t.Fatalf("expected done alive agent to focus")
	}
	if !projects.ShouldFocusAgentOnPick(projects.LiveStatus{Alive: true, EffectiveState: "error"}) {
		t.Fatalf("expected error alive agent to focus")
	}
	if projects.ShouldFocusAgentOnPick(projects.LiveStatus{Alive: true, EffectiveState: "busy"}) {
		t.Fatalf("expected busy agent not to auto-focus")
	}
	if projects.ShouldFocusAgentOnPick(projects.LiveStatus{Alive: false, EffectiveState: "done"}) {
		t.Fatalf("expected dead agent not to auto-focus")
	}

	tmp := t.TempDir()
	sock := filepath.Join(tmp, "broker.sock")
	cfg := ctl.Env{Home: tmp, UID: os.Getuid(), ConfigDir: filepath.Join(tmp, "cfg"), ProjectsDir: filepath.Join(tmp, "projects")}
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
	if rc := run(cfg, []string{"pick"}); rc != 0 {
		t.Fatalf("ndi-broker pick returned %d, want 0", rc)
	}
	if picked != 1 {
		t.Fatalf("expected broker launchPickFn to be called once, got %d", picked)
	}
}
