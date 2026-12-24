package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ndi/internal/ctl"
	"ndi/internal/projects"
)

func TestFindExistingProjectConID(t *testing.T) {
	tree := []byte(`{
		"id": 1,
		"nodes": [
			{
				"id": 10,
				"nodes": [
					{"id": 200, "pid": 1001, "app_id": "chromium-browser"},
					{"id": 201, "pid": 1002, "app_id": "foot"},
					{"id": 202, "pid": 1003, "app_id": "foot"}
				],
				"floating_nodes": [
					{"id": 301, "pid": 1004, "app_id": "foot"}
				]
			}
		]
	}`)
	match := func(pid int, name string) bool {
		return (pid == 1003 && name == "lutracad") || (pid == 1004 && name == "floatingproj")
	}
	if id, ok := findExistingProjectConID(tree, "lutracad", match); !ok || id != 202 {
		t.Fatalf("lutracad: got (%d, %v), want (202, true)", id, ok)
	}
	if id, ok := findExistingProjectConID(tree, "floatingproj", match); !ok || id != 301 {
		t.Fatalf("floatingproj: got (%d, %v), want (301, true)", id, ok)
	}
	if id, ok := findExistingProjectConID(tree, "missing", match); ok {
		t.Fatalf("missing: expected false, got %d", id)
	}
	raw := []byte("/bin/foot\x00--title=ndi: lutracad2\x00-e\x00tmux\x00")
	if containsNullToken(raw, "--title=ndi: lutracad") {
		t.Fatalf("containsNullToken matched prefix instead of exact token")
	}
	if !containsNullToken(raw, "--title=ndi: lutracad2") {
		t.Fatalf("containsNullToken failed to match exact token")
	}
}

func TestThawProjectScopePreservesFrozenMarkerInConfinedScope(t *testing.T) {
	projTmp := t.TempDir()
	marker := filepath.Join(projTmp, "frozen")
	if err := os.WriteFile(marker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NDI_SCOPE", "project:caller")
	if thawed := thawProjectScope("target", projTmp); thawed {
		t.Fatalf("expected thawProjectScope to return false inside NDI_SCOPE")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("frozen marker must not be removed when NDI_SCOPE is set: %v", err)
	}
}

func TestEnsureProjectScopeRaces(t *testing.T) {
	t.Run("post-thaw dying tmux recovers with new scope", func(t *testing.T) {
		now := time.Unix(1700000000, 0)
		hasCalls := 0
		alive := false
		stateSeq := []string{"deactivating", "deactivating", "inactive"}
		stateIdx := 0
		starts := 0

		ops := projectScopeOps{
			hasSession: func(_, _ string) bool {
				hasCalls++
				if hasCalls == 1 {
					return true
				}
				return alive
			},
			activeState: func(string) string {
				if stateIdx < len(stateSeq) {
					s := stateSeq[stateIdx]
					stateIdx++
					return s
				}
				return "inactive"
			},
			resetFailed: func(string) {},
			startScopedTmux: func(string) (string, error) {
				starts++
				alive = true
				return "", nil
			},
			sleep: func(d time.Duration) { now = now.Add(d) },
			now:   func() time.Time { return now },
		}

		started, err := ensureProjectScopeWithOps(ops, "demo", "/tmp/fake.sock", true)
		if err != nil || !started {
			t.Fatalf("got (%v, %v), want (true, nil)", started, err)
		}
		if starts != 1 {
			t.Fatalf("expected 1 scoped start, got %d", starts)
		}
	})

	t.Run("retries on transient Unit already exists", func(t *testing.T) {
		now := time.Unix(1700000000, 0)
		alive := false
		attempts := 0

		ops := projectScopeOps{
			hasSession:  func(_, _ string) bool { return alive },
			activeState: func(string) string { return "inactive" },
			resetFailed: func(string) {},
			startScopedTmux: func(string) (string, error) {
				attempts++
				if attempts == 1 {
					return "Failed to start transient scope unit: Unit ndi-project-demo.scope already exists.", errors.New("exit status 1")
				}
				alive = true
				return "", nil
			},
			sleep: func(d time.Duration) { now = now.Add(d) },
			now:   func() time.Time { return now },
		}

		started, err := ensureProjectScopeWithOps(ops, "demo", "/tmp/fake.sock", false)
		if err != nil || !started {
			t.Fatalf("got (%v, %v), want (true, nil)", started, err)
		}
		if attempts != 2 {
			t.Fatalf("expected 2 attempts, got %d", attempts)
		}
	})

	t.Run("stops stuck active scope with dead tmux", func(t *testing.T) {
		now := time.Unix(1700000000, 0)
		alive := false
		scopeState := "active"
		stopped := 0

		ops := projectScopeOps{
			hasSession:  func(_, _ string) bool { return alive },
			activeState: func(string) string { return scopeState },
			stopScope: func(string) {
				stopped++
				scopeState = "inactive"
			},
			resetFailed: func(string) {},
			startScopedTmux: func(string) (string, error) {
				if scopeState != "inactive" {
					return "Unit already exists", errors.New("exit status 1")
				}
				alive = true
				return "", nil
			},
			sleep: func(d time.Duration) { now = now.Add(d) },
			now:   func() time.Time { return now },
		}

		started, err := ensureProjectScopeWithOps(ops, "demo", "/tmp/fake.sock", false)
		if err != nil || !started {
			t.Fatalf("got (%v, %v), want (true, nil)", started, err)
		}
		if stopped != 1 {
			t.Fatalf("expected stale scope to be stopped once, got %d", stopped)
		}
	})

	t.Run("fails closed when systemd-run fails without direct tmux fallback", func(t *testing.T) {
		now := time.Unix(1700000000, 0)
		directCalls := 0

		ops := projectScopeOps{
			hasSession:  func(_, _ string) bool { return false },
			activeState: func(string) string { return "inactive" },
			startScopedTmux: func(string) (string, error) {
				return "Failed to connect to bus", errors.New("exit status 1")
			},
			startDirectTmux: func() error {
				directCalls++
				return nil
			},
			sleep: func(d time.Duration) { now = now.Add(d) },
			now:   func() time.Time { return now },
		}

		started, err := ensureProjectScopeWithOps(ops, "demo", "/tmp/fake.sock", false)
		if err == nil || started {
			t.Fatalf("got (%v, %v), want (false, error)", started, err)
		}
		if directCalls != 0 {
			t.Fatalf("must not fall back to direct tmux, got %d calls", directCalls)
		}
	})

	t.Run("returns error when both scoped and direct tmux fail", func(t *testing.T) {
		now := time.Unix(1700000000, 0)
		ops := projectScopeOps{
			hasSession:  func(_, _ string) bool { return false },
			activeState: func(string) string { return "inactive" },
			startScopedTmux: func(string) (string, error) {
				return "Unit already exists", errors.New("exit status 1")
			},
			startDirectTmux: func() error { return errors.New("tmux failed") },
			sleep:           func(d time.Duration) { now = now.Add(d) },
			now:             func() time.Time { return now },
		}

		if _, err := ensureProjectScopeWithOps(ops, "demo", "/tmp/fake.sock", false); err == nil {
			t.Fatalf("expected non-nil error when tmux cannot be started")
		}
	})
}

func TestParseSwayFocusSuccess(t *testing.T) {
	if !parseSwayFocusSuccess([]byte(`[{"success":true}]`)) {
		t.Fatalf("expected success=true to pass")
	}
	for _, raw := range []string{
		`[]`,
		`[{"success":false,"error":"not found"}]`,
		`[{"success":true},{"success":false}]`,
		`not json`,
	} {
		if parseSwayFocusSuccess([]byte(raw)) {
			t.Fatalf("expected %s to return false", raw)
		}
	}
}

func TestShouldRetryFastFootExit(t *testing.T) {
	if !shouldRetryFastFootExit(50*time.Millisecond, func() bool { return false }) {
		t.Fatalf("expected fast exit with dead tmux session to retry")
	}
	if shouldRetryFastFootExit(50*time.Millisecond, func() bool { return true }) {
		t.Fatalf("expected fast exit with live tmux session not to retry")
	}
	if shouldRetryFastFootExit(2*time.Second, func() bool { return false }) {
		t.Fatalf("expected normal-duration exit not to retry")
	}
}

func TestAcquireProjectLaunchLockSerializes(t *testing.T) {
	dir := t.TempDir()
	unlock1, err := acquireProjectLaunchLock(dir, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	acquired2 := make(chan struct{})
	go func() {
		unlock2, err := acquireProjectLaunchLock(dir, 2*time.Second)
		if err == nil {
			close(acquired2)
			unlock2()
		}
	}()
	select {
	case <-acquired2:
		t.Fatalf("second locker acquired lock before first released it")
	case <-time.After(80 * time.Millisecond):
	}
	unlock1()
	select {
	case <-acquired2:
	case <-time.After(time.Second):
		t.Fatalf("second locker did not acquire lock after release")
	}
}

func TestPickHumanAndAgentInputTimestamps(t *testing.T) {
	if got := projects.ParseTmuxHumanActivity("1700000000\t1700000000\t\n"); got != 0 {
		t.Fatalf("detached untouched session should return 0, got %v", got)
	}
	if got := projects.ParseTmuxHumanActivity("1700000000\t1700000500\t1700000100\n"); got != 1700000500 {
		t.Fatalf("attached session activity = %v, want 1700000500", got)
	}

	home := t.TempDir()
	cfg := ctl.Env{Home: home, UID: os.Getuid(), ConfigDir: filepath.Join(home, ".config/ndi")}
	sessRoot := filepath.Join(projects.StateDir(home, "demo"), "agy-freehand", "sessions")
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

func TestWrapWithNetnsAndDefaultStateDir(t *testing.T) {
	cfg := ctl.Env{UID: os.Getuid()}
	got := defaultNetproxyStateDir(cfg, "demo")
	projTmp := filepath.Join("/tmp/ndi", "project-demo")
	if got == projTmp || strings.HasPrefix(got, projTmp+"/") {
		t.Fatalf("defaultNetproxyStateDir(%q) must not live inside confined projTmp %q", got, projTmp)
	}

	fakeBinDir := t.TempDir()
	fakeProxy := filepath.Join(fakeBinDir, "ndi-proxy")
	if err := os.WriteFile(fakeProxy, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBinDir+":"+os.Getenv("PATH"))

	argv, err := wrapWithNetns("/run/user/1000/ndi-netproxy/demo", []string{"/bin/echo", "hi"})
	if err != nil {
		t.Fatalf("wrapWithNetns: %v", err)
	}
	want := []string{fakeProxy, "netns-enter", "/run/user/1000/ndi-netproxy/demo", "--", "/bin/echo", "hi"}
	if len(argv) != len(want) {
		t.Fatalf("argv=%v, want %v", argv, want)
	}
	for i := range want {
		if argv[i] != want[i] {
			t.Fatalf("argv[%d]=%q, want %q", i, argv[i], want[i])
		}
	}
}

func TestCmdPickDelegatesToBrokerInConfinedScope(t *testing.T) {
	fakeBinDir := t.TempDir()
	marker := filepath.Join(fakeBinDir, "called.txt")
	fakeBroker := filepath.Join(fakeBinDir, "ndi-broker")
	script := "#!/bin/sh\nprintf '%s' \"$*\" > " + marker + "\n"
	if err := os.WriteFile(fakeBroker, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBinDir+":"+os.Getenv("PATH"))
	t.Setenv("NDI_SCOPE", "project:caller")

	if rc := cmdPick(ctl.Env{}); rc != 0 {
		t.Fatalf("cmdPick returned %d, want 0", rc)
	}
	raw, err := os.ReadFile(marker)
	if err != nil || string(raw) != "pick" {
		t.Fatalf("expected ndi-broker pick to be invoked, got %q (err=%v)", string(raw), err)
	}
}
