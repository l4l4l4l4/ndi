package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"ndi/internal/config"
)

func TestAgentQueryAllowOnceAllowAlwaysAndDenyAlways(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(home, ".config/ndi")
	if err := os.MkdirAll(filepath.Join(cfgDir, "projects", "alpha"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "projects", "alpha", "_project"), []byte("root "+filepath.Join(home, "projects/alpha")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(tmp, "ctl.sock")

	selfPID := uint32(os.Getpid())
	const alphaPID uint32 = 515151
	const hostPID uint32 = 616161

	st, err := config.LoadStore(cfgDir, home, filepath.Join(home, "projects"))
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}

	d := &daemon{
		uid:         uint32(os.Getuid()),
		gid:         uint32(os.Getgid()),
		home:        home,
		configDir:   cfgDir,
		projectsDir: filepath.Join(home, "projects"),
		syncCh:      make(chan struct{}, 1),
		pending:     make(map[string]*pendingQuery),
		notify:      make(chan struct{}),
		store:       st,
		procDomain: func(pid uint32) (string, error) {
			switch pid {
			case selfPID, hostPID:
				return "<kernel>", nil
			case alphaPID:
				return "<kernel> /iso/project/alpha /prog/ndi", nil
			default:
				return "", os.ErrNotExist
			}
		},
	}

	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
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
			if ucred != nil && ucred.Pid > 0 {
				return context.WithValue(ctx, credKey{}, ucred)
			}
			return ctx
		},
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sock)
			},
		},
	}

	doQuery := func(pid uint32, op, target, preview string) (bool, string, bool) {
		body, _ := json.Marshal(map[string]any{
			"type":      "agent",
			"operation": op,
			"args":      []string{target, preview},
			"pid":       pid,
		})
		resp, err := client.Post("http://ndi/query", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("POST /query: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("POST /query status=%d", resp.StatusCode)
		}
		var res struct {
			Allow      bool   `json:"allow"`
			CallerName string `json:"caller_name"`
			Unconfined bool   `json:"unconfined"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
			t.Fatalf("decode /query: %v", err)
		}
		return res.Allow, res.CallerName, res.Unconfined
	}

	decideNext := func(action, scope string) {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			resp, err := client.Get("http://ndi/pending")
			if err == nil {
				var evs []PromptEvent
				_ = json.NewDecoder(resp.Body).Decode(&evs)
				resp.Body.Close()
				if len(evs) > 0 {
					body, _ := json.Marshal(Decision{
						Token:  evs[0].Token,
						Action: action,
						Scope:  scope,
					})
					dresp, err := client.Post("http://ndi/decide", "application/json", bytes.NewReader(body))
					if err != nil {
						t.Fatalf("POST /decide: %v", err)
					}
					dresp.Body.Close()
					return
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("timed out waiting for pending agent prompt")
	}

	// 1. Unconfined host PID is auto-allowed.
	allow, _, unconf := doQuery(hostPID, "ask", "beta", "hi")
	if !allow || !unconf {
		t.Fatalf("expected host auto-allow, got allow=%v unconf=%v", allow, unconf)
	}

	// 2. alpha -> beta with allow-once allows this call without persisting.
	done1 := make(chan bool, 1)
	go func() {
		a, caller, _ := doQuery(alphaPID, "ask", "beta", "first msg")
		if caller != "alpha" {
			t.Errorf("expected caller alpha, got %q", caller)
		}
		done1 <- a
	}()
	decideNext("allow-once", "")
	if !<-done1 {
		t.Fatal("expected allow-once to allow")
	}

	// 3. Second alpha -> beta still prompts; allow (project) persists `agent-talk beta`.
	done2 := make(chan bool, 1)
	go func() {
		a, _, _ := doQuery(alphaPID, "send", "beta", "second msg")
		done2 <- a
	}()
	decideNext("allow", "project")
	if !<-done2 {
		t.Fatal("expected allow always to allow")
	}
	rawConf, err := os.ReadFile(filepath.Join(cfgDir, "projects", "alpha", "_project"))
	if err != nil || !strings.Contains(string(rawConf), "agent-talk beta") {
		t.Fatalf("expected persisted 'agent-talk beta', got: %q (err=%v)", string(rawConf), err)
	}

	// 4. Third alpha -> beta auto-allows immediately without prompting!
	allow3, caller3, _ := doQuery(alphaPID, "ask", "beta", "third msg")
	if !allow3 || caller3 != "alpha" {
		t.Fatalf("expected auto-allow after allow-always, got allow=%v caller=%q", allow3, caller3)
	}

	// 5. alpha -> gamma with deny-always persists `deny agent-talk gamma` and auto-denies next time.
	done4 := make(chan bool, 1)
	go func() {
		a, _, _ := doQuery(alphaPID, "ask", "gamma", "blocked")
		done4 <- a
	}()
	decideNext("deny-always", "project")
	if <-done4 {
		t.Fatal("expected deny-always to deny")
	}
	allow5, _, _ := doQuery(alphaPID, "ask", "gamma", "blocked again")
	if allow5 {
		t.Fatal("expected subsequent call to gamma to auto-deny")
	}
}
