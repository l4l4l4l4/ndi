package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"ndi/internal/config"
	"ndi/internal/ctl"
	"ndi/internal/projects"
)

func TestAgyFreehandDriver(t *testing.T) {
	t.Setenv("AGY_FREEHAND_SESSIONS_DIR", "")
	stateDir := t.TempDir()
	projRoot := filepath.Join(t.TempDir(), "demo")
	otherRoot := filepath.Join(t.TempDir(), "other")
	_ = os.MkdirAll(projRoot, 0755)
	_ = os.MkdirAll(otherRoot, 0755)

	root := filepath.Join(stateDir, "agy-freehand", "sessions")
	mkSess := func(id, cwd string, mod time.Time) {
		dir := filepath.Join(root, id)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		meta, _ := json.Marshal(map[string]any{"id": id, "cwd": cwd, "turns": 2})
		mp := filepath.Join(dir, "meta.json")
		if err := os.WriteFile(mp, meta, 0600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(mp, mod, mod)
	}

	now := time.Now()
	mkSess("20261219-100000-aaa111", projRoot, now.Add(-2*time.Hour))
	mkSess("20261219-120000-bbb222", projRoot, now.Add(-1*time.Hour))
	mkSess("20261219-130000-ccc333", otherRoot, now)

	drv := agyFreehandDriver{}
	ids, err := drv.ListSessions("", stateDir, projRoot)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	want := []string{"20261219-120000-bbb222", "20261219-100000-aaa111"}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("ListSessions = %v, want %v", ids, want)
	}
	if !drv.SessionExists("", stateDir, projRoot, "20261219-100000-aaa111") {
		t.Fatalf("expected existing session to return true")
	}
	if drv.SessionExists("", stateDir, projRoot, "../escape") || drv.SessionExists("", stateDir, projRoot, "missing") {
		t.Fatalf("expected invalid/missing session to return false")
	}
	if got := drv.ResumeArgs("abc", []string{"--model", "x"}); !reflect.DeepEqual(got, []string{"-r", "abc", "--model", "x"}) {
		t.Fatalf("ResumeArgs = %v", got)
	}
}

func TestFreehandDriver(t *testing.T) {
	home := t.TempDir()
	fhHome := filepath.Join(home, "custom-freehand")
	t.Setenv("FREEHAND_HOME", fhHome)

	projRoot := filepath.Join(t.TempDir(), "demo")
	otherRoot := filepath.Join(t.TempDir(), "other")
	_ = os.MkdirAll(projRoot, 0755)
	_ = os.MkdirAll(otherRoot, 0755)

	mkSess := func(id, cwd string, mod time.Time) {
		dir := filepath.Join(fhHome, "sessions", id)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		sj, _ := json.Marshal(map[string]any{"id": id, "cwd": cwd, "project": cwd})
		p := filepath.Join(dir, "session.json")
		if err := os.WriteFile(p, sj, 0600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(p, mod, mod)
	}

	now := time.Now()
	mkSess("20261219-100000-111111", projRoot, now.Add(-2*time.Hour))
	mkSess("20261219-110000-222222", projRoot, now.Add(-1*time.Hour))
	mkSess("20261219-120000-333333", otherRoot, now)

	drv := freehandDriver{}
	ids, err := drv.ListSessions(home, "", projRoot)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	want := []string{"20261219-110000-222222", "20261219-100000-111111"}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("ListSessions = %v, want %v", ids, want)
	}
	if !drv.SessionExists(home, "", projRoot, "20261219-100000-111111") {
		t.Fatalf("expected existing session")
	}
	if got := drv.ResumeArgs("abc", []string{"--effort", "high"}); !reflect.DeepEqual(got, []string{"--resume", "abc", "--effort", "high"}) {
		t.Fatalf("ResumeArgs = %v", got)
	}

	parsed := parseFreehandSessionsOutput(`
No sessions here yet.
20261219-110000-222222  2026-12-19 11:00     4 calls    0.12M in  fix proxy
20261219-100000-111111  2026-12-19 10:00     1 calls    0.02M in  (untitled)
`)
	if !reflect.DeepEqual(parsed, want) {
		t.Fatalf("parseFreehandSessionsOutput = %v, want %v", parsed, want)
	}
}

func TestResolveAgentDriverPrecedence(t *testing.T) {
	t.Setenv("NDI_AGENT", "freehand")
	pol := config.Policy{Agent: "agy-freehand"}
	st := projectAgentState{Agent: "freehand"}

	// 1. CLI override wins
	d, err := resolveAgentDriver(pol, st, "agy-freehand")
	if err != nil || d.Name() != "agy-freehand" {
		t.Fatalf("override: got %v, %v", d, err)
	}
	// 2. Saved state wins over policy
	d, err = resolveAgentDriver(pol, st, "")
	if err != nil || d.Name() != "freehand" {
		t.Fatalf("state: got %v, %v", d, err)
	}
	// 3. Policy wins over env
	d, err = resolveAgentDriver(pol, projectAgentState{}, "")
	if err != nil || d.Name() != "agy-freehand" {
		t.Fatalf("policy: got %v, %v", d, err)
	}
	// 4. Env wins when policy empty
	d, err = resolveAgentDriver(config.Policy{}, projectAgentState{}, "")
	if err != nil || d.Name() != "freehand" {
		t.Fatalf("env: got %v, %v", d, err)
	}
	// 5. Unknown agent returns error
	if _, err := resolveAgentDriver(config.Policy{}, projectAgentState{}, "nonexistent"); err == nil {
		t.Fatalf("expected error for unknown agent")
	}
}

func TestAgentLockContention(t *testing.T) {
	dir := t.TempDir()
	f, holder, err := acquireAgentLock(dir, agentLockInfo{PID: 42, Agent: "freehand", TmuxPane: "%7", TmuxSock: "/tmp/s"})
	if err != nil || holder != nil {
		t.Fatalf("initial lock failed: holder=%v err=%v", holder, err)
	}
	defer releaseAgentLock(f)

	if h, locked := inspectAgentLock(dir); !locked || h == nil || h.TmuxPane != "%7" {
		t.Fatalf("inspectAgentLock = (%+v, %v), want locked with pane %%7", h, locked)
	}

	f2, holder2, err2 := acquireAgentLock(dir, agentLockInfo{PID: 99, Agent: "freehand"})
	if !errors.Is(err2, errAgentLocked) || f2 != nil || holder2 == nil || holder2.PID != 42 {
		t.Fatalf("expected errAgentLocked with holder pid 42, got f=%v holder=%+v err=%v", f2, holder2, err2)
	}

	releaseAgentLock(f)
	if _, locked := inspectAgentLock(dir); locked {
		t.Fatalf("expected unlocked after release")
	}
}

func TestRunMainAgentLifecycleBothDrivers(t *testing.T) {
	for _, tc := range []struct {
		name           string
		driver         string
		wantResumeFlag string
	}{
		{name: "agy-freehand", driver: "agy-freehand", wantResumeFlag: "-r"},
		{name: "freehand", driver: "freehand", wantResumeFlag: "--resume"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			projRoot := filepath.Join(home, "proj")
			_ = os.MkdirAll(projRoot, 0755)
			binDir := filepath.Join(home, "bin")
			_ = os.MkdirAll(binDir, 0755)
			argsLog := filepath.Join(home, "args.log")

			cfg := ctl.Env{
				Home:      home,
				UID:       os.Getuid(),
				ConfigDir: filepath.Join(home, ".config/ndi"),
			}
			stateDir := projects.StateDir(cfg.Home, "demo")
			fhHome := filepath.Join(home, ".freehand")
			t.Setenv("FREEHAND_HOME", fhHome)
			t.Setenv("AGY_FREEHAND_SESSIONS_DIR", "")
			t.Setenv("TMUX", "")
			t.Setenv("TMUX_PANE", "")
			t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

			var script string
			if tc.driver == "agy-freehand" {
				sessRoot := filepath.Join(stateDir, "agy-freehand", "sessions")
				script = "#!/bin/sh\n" +
					"printf '%s\\n' \"$*\" >> " + shellQuote(argsLog) + "\n" +
					"if [ \"$1\" != \"-r\" ]; then\n" +
					"  mkdir -p " + shellQuote(filepath.Join(sessRoot, "20261219-200000-main01")) + "\n" +
					"  printf '{\"id\":\"20261219-200000-main01\",\"cwd\":\"%s\",\"turns\":1}\\n' " + shellQuote(projRoot) + " > " + shellQuote(filepath.Join(sessRoot, "20261219-200000-main01", "meta.json")) + "\n" +
					"fi\n"
			} else {
				sessRoot := filepath.Join(fhHome, "sessions")
				script = "#!/bin/sh\n" +
					"printf '%s\\n' \"$*\" >> " + shellQuote(argsLog) + "\n" +
					"if [ \"$1\" != \"--resume\" ]; then\n" +
					"  mkdir -p " + shellQuote(filepath.Join(sessRoot, "20261219-200000-main01")) + "\n" +
					"  printf '{\"id\":\"20261219-200000-main01\",\"cwd\":\"%s\"}\\n' " + shellQuote(projRoot) + " > " + shellQuote(filepath.Join(sessRoot, "20261219-200000-main01", "session.json")) + "\n" +
					"fi\n"
			}
			if err := os.WriteFile(filepath.Join(binDir, tc.driver), []byte(script), 0755); err != nil {
				t.Fatal(err)
			}

			// First run: starts fresh and pins the newly created session ID.
			if rc := runMainAgent(cfg, "demo", projRoot, config.Policy{Agent: tc.driver}, "", nil); rc != 0 {
				t.Fatalf("first runMainAgent rc = %d", rc)
			}
			st, err := loadAgentState(stateDir)
			if err != nil {
				t.Fatal(err)
			}
			if st.Agent != tc.driver || st.Sessions[tc.driver] != "20261219-200000-main01" {
				t.Fatalf("unexpected state after first run: %+v", st)
			}

			// Create a newer side session; main must STILL resume main01, not the side session!
			if tc.driver == "agy-freehand" {
				sideDir := filepath.Join(stateDir, "agy-freehand", "sessions", "20261219-210000-side99")
				_ = os.MkdirAll(sideDir, 0700)
				_ = os.WriteFile(filepath.Join(sideDir, "meta.json"), []byte(`{"id":"20261219-210000-side99","cwd":"`+projRoot+`","turns":3}`), 0600)
			} else {
				sideDir := filepath.Join(fhHome, "sessions", "20261219-210000-side99")
				_ = os.MkdirAll(sideDir, 0700)
				_ = os.WriteFile(filepath.Join(sideDir, "session.json"), []byte(`{"id":"20261219-210000-side99","cwd":"`+projRoot+`"}`), 0600)
			}

			// Second run: resumes main01 with extra args preserved.
			if rc := runMainAgent(cfg, "demo", projRoot, config.Policy{Agent: tc.driver}, "", []string{"--effort", "high"}); rc != 0 {
				t.Fatalf("second runMainAgent rc = %d", rc)
			}
			rawLog, err := os.ReadFile(argsLog)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimRight(string(rawLog), "\n"), "\n")
			if len(lines) != 2 {
				t.Fatalf("expected 2 invocations, got %q", string(rawLog))
			}
			if lines[0] != "" {
				t.Fatalf("first invocation args = %q, want empty", lines[0])
			}
			wantSecond := tc.wantResumeFlag + " 20261219-200000-main01 --effort high"
			if lines[1] != wantSecond {
				t.Fatalf("second invocation args = %q, want %q", lines[1], wantSecond)
			}
		})
	}
}

func TestEnsureMainAgentTmuxModes(t *testing.T) {
	home := t.TempDir()
	projRoot := filepath.Join(home, "proj")
	_ = os.MkdirAll(projRoot, 0755)
	binDir := filepath.Join(home, "bin")
	_ = os.MkdirAll(binDir, 0755)
	tmuxLog := filepath.Join(home, "tmux.log")
	panesFile := filepath.Join(home, "panes.txt")

	fakeTmux := filepath.Join(binDir, "tmux")
	script := `#!/bin/sh
printf '%s\n' "$*" >> ` + shellQuote(tmuxLog) + `
for arg in "$@"; do
  case "$arg" in
    list-panes)
      cat ` + shellQuote(panesFile) + ` 2>/dev/null || true
      exit 0
      ;;
    new-window)
      printf '%%9\t@2\n'
      exit 0
      ;;
    display-message)
      printf '@2\n'
      exit 0
      ;;
  esac
done
exit 0
`
	if err := os.WriteFile(fakeTmux, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	cfg := ctl.Env{Home: home, UID: os.Getuid(), ConfigDir: filepath.Join(home, ".config/ndi")}
	stateDir := projects.StateDir(cfg.Home, "demo")
	_ = os.WriteFile(panesFile, []byte("%1\t@1\t\t0\n"), 0600)

	// 1. --ensure-if-exists with no pinned session: should NOT create a new window.
	if err := ensureMainAgentTmux(cfg, "demo", projRoot, config.Policy{Agent: "agy-freehand"}, fakeTmux, "/tmp/s", agentTmuxEnsureIfExists, "", "agent", nil); err != nil {
		t.Fatal(err)
	}
	log1, _ := os.ReadFile(tmuxLog)
	if strings.Contains(string(log1), "new-window") {
		t.Fatalf("ensure-if-exists unexpectedly created window: %s", string(log1))
	}

	// 2. Pin an existing agy-freehand session; now --ensure-if-exists MUST create detached window.
	sessDir := filepath.Join(stateDir, "agy-freehand", "sessions", "20261219-200000-main01")
	_ = os.MkdirAll(sessDir, 0700)
	_ = os.WriteFile(filepath.Join(sessDir, "meta.json"), []byte(`{"id":"20261219-200000-main01"}`), 0600)
	_ = saveAgentState(stateDir, projectAgentState{
		Agent:    "agy-freehand",
		Sessions: map[string]string{"agy-freehand": "20261219-200000-main01"},
	})
	_ = os.Truncate(tmuxLog, 0)
	if err := ensureMainAgentTmux(cfg, "demo", projRoot, config.Policy{Agent: "agy-freehand"}, fakeTmux, "/tmp/s", agentTmuxEnsureIfExists, "", "agent", nil); err != nil {
		t.Fatal(err)
	}
	log2, _ := os.ReadFile(tmuxLog)
	s2 := string(log2)
	if !strings.Contains(s2, "new-window -b") || !strings.Contains(s2, " -t =demo:1 ") || !strings.Contains(s2, " -d ") || !strings.Contains(s2, "@ndi_main_agent 1") || !strings.Contains(s2, "remain-on-exit on") || !strings.Contains(s2, " run --keepalive") {
		t.Fatalf("unexpected tmux commands for ensure-if-exists:\n%s", s2)
	}

	// 3. When tagged pane is alive, --focus selects it instead of spawning another window.
	_ = os.WriteFile(panesFile, []byte("%1\t@1\t\t0\n%9\t@2\t1\t0\n"), 0600)
	_ = os.Truncate(tmuxLog, 0)
	if err := ensureMainAgentTmux(cfg, "demo", projRoot, config.Policy{Agent: "agy-freehand"}, fakeTmux, "/tmp/s", agentTmuxFocus, "", "agent", nil); err != nil {
		t.Fatal(err)
	}
	log3, _ := os.ReadFile(tmuxLog)
	s3 := string(log3)
	if strings.Contains(s3, "new-window") || !strings.Contains(s3, "select-pane -t %9") {
		t.Fatalf("expected focus on %%9 without new-window:\n%s", s3)
	}

	// 4. When tagged pane is dead, --focus respawns it.
	_ = os.WriteFile(panesFile, []byte("%9\t@2\t1\t1\n"), 0600)
	_ = os.Truncate(tmuxLog, 0)
	if err := ensureMainAgentTmux(cfg, "demo", projRoot, config.Policy{Agent: "agy-freehand"}, fakeTmux, "/tmp/s", agentTmuxFocus, "", "agent", nil); err != nil {
		t.Fatal(err)
	}
	log4, _ := os.ReadFile(tmuxLog)
	if !strings.Contains(string(log4), "respawn-pane -k -t %9") {
		t.Fatalf("expected respawn-pane for dead pane:\n%s", string(log4))
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func TestEnsureMainAgentTmuxToggleRestartMenu(t *testing.T) {
	home := t.TempDir()
	projRoot := filepath.Join(home, "proj")
	_ = os.MkdirAll(projRoot, 0755)
	binDir := filepath.Join(home, "bin")
	_ = os.MkdirAll(binDir, 0755)
	tmuxLog := filepath.Join(home, "tmux.log")
	panesFile := filepath.Join(home, "panes.txt")
	dispFile := filepath.Join(home, "disp.txt")

	fakeTmux := filepath.Join(binDir, "tmux")
	script := `#!/bin/sh
printf '%s\n' "$*" >> ` + shellQuote(tmuxLog) + `
for arg in "$@"; do
  case "$arg" in
    list-panes)
      cat ` + shellQuote(panesFile) + ` 2>/dev/null || true
      exit 0
      ;;
    display-message)
      cat ` + shellQuote(dispFile) + ` 2>/dev/null || true
      exit 0
      ;;
    new-window)
      printf '%%9\t@2\n'
      exit 0
      ;;
  esac
done
exit 0
`
	if err := os.WriteFile(fakeTmux, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	cfg := ctl.Env{Home: home, UID: os.Getuid(), ConfigDir: filepath.Join(home, ".config/ndi")}
	stateDir := projects.StateDir(cfg.Home, "demo")
	_ = saveAgentState(stateDir, projectAgentState{
		Agent:    "agy-freehand",
		Sessions: map[string]string{"agy-freehand": "20261219-200000-main01"},
	})

	// 1. --toggle while already on main agent window (1 pane, 2 windows) -> last-window
	_ = os.WriteFile(dispFile, []byte("1\t1\t2\n"), 0600)
	_ = os.Truncate(tmuxLog, 0)
	if err := ensureMainAgentTmux(cfg, "demo", projRoot, config.Policy{Agent: "agy-freehand"}, fakeTmux, "/tmp/s", agentTmuxToggle, "", "agent", nil); err != nil {
		t.Fatal(err)
	}
	log1, _ := os.ReadFile(tmuxLog)
	if !strings.Contains(string(log1), "last-window -t =demo:") || !strings.Contains(string(log1), "display-message -p -t =demo:") {
		t.Fatalf("expected last-window on toggle from main agent:\n%s", string(log1))
	}

	// 2. --restart on live tagged pane -> respawn-pane -k
	_ = os.WriteFile(panesFile, []byte("%9\t@2\t1\t0\n"), 0600)
	_ = os.WriteFile(dispFile, []byte("@2\n"), 0600)
	_ = os.Truncate(tmuxLog, 0)
	if err := ensureMainAgentTmux(cfg, "demo", projRoot, config.Policy{Agent: "agy-freehand"}, fakeTmux, "/tmp/s", agentTmuxRestart, "", "agent", nil); err != nil {
		t.Fatal(err)
	}
	log2, _ := os.ReadFile(tmuxLog)
	if !strings.Contains(string(log2), "respawn-pane -k -t %9") {
		t.Fatalf("expected respawn-pane on --restart:\n%s", string(log2))
	}

	// 3. --menu invokes display-menu with both registered agents calling ndi-agent directly
	_ = os.Truncate(tmuxLog, 0)
	if err := ensureMainAgentTmux(cfg, "demo", projRoot, config.Policy{Agent: "agy-freehand"}, fakeTmux, "/tmp/s", agentTmuxMenu, "", "agent", nil); err != nil {
		t.Fatal(err)
	}
	log3, _ := os.ReadFile(tmuxLog)
	s3 := string(log3)
	if !strings.Contains(s3, "display-menu -t =demo:") || !strings.Contains(s3, "Use agy-freehand") || !strings.Contains(s3, "Use freehand") || !strings.Contains(s3, " tmux --toggle") {
		t.Fatalf("unexpected display-menu args:\n%s", s3)
	}
}

func TestEnsureMainAgentTmuxWindowNamedLikeSession(t *testing.T) {
	tmuxBin, err := exec.LookPath("tmux")
	if err != nil {
		t.Skip("tmux not installed")
	}

	home := t.TempDir()
	projRoot := filepath.Join(home, "demo")
	_ = os.MkdirAll(projRoot, 0755)
	binDir := filepath.Join(home, "bin")
	_ = os.MkdirAll(binDir, 0755)

	// Fake ndi-agent binary so the spawned agent window stays alive cleanly.
	fakeAgent := filepath.Join(binDir, "ndi-agent")
	if err := os.WriteFile(fakeAgent, []byte("#!/bin/sh\nsleep 30\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	sock := filepath.Join(t.TempDir(), "tmux.sock")
	// Start isolated server with session "demo" and window 1 also named "demo"
	// (matching automatic-rename-format '#{b:pane_current_path}').
	cmd := exec.Command(tmuxBin, "-f", "/dev/null", "-S", sock, "new-session", "-d", "-s", "demo", "-n", "demo", "-c", projRoot, "sleep 30")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("start tmux server: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	t.Cleanup(func() {
		_ = exec.Command(tmuxBin, "-S", sock, "kill-server").Run()
	})
	_ = exec.Command(tmuxBin, "-S", sock, "set-option", "-g", "base-index", "1").Run()

	cfg := ctl.Env{Home: home, UID: os.Getuid(), ConfigDir: filepath.Join(home, ".config/ndi")}

	// 1. Toggle creates window "agent" without colliding with window "demo" at index 1.
	if err := ensureMainAgentTmux(cfg, "demo", projRoot, config.Policy{Agent: "agy-freehand"}, tmuxBin, sock, agentTmuxToggle, "", "agent", nil); err != nil {
		t.Fatalf("first toggle failed: %v", err)
	}
	activeWin := func() string {
		out, err := exec.Command(tmuxBin, "-S", sock, "display-message", "-p", "-t", "=demo:", "#{window_name}").Output()
		if err != nil {
			t.Fatalf("query active window: %v", err)
		}
		return strings.TrimSpace(string(out))
	}
	if got := activeWin(); got != "agent" {
		t.Fatalf("active window after first toggle = %q, want %q", got, "agent")
	}

	// 2. Second toggle switches back to window "demo" (not confused by window "demo" name).
	if err := ensureMainAgentTmux(cfg, "demo", projRoot, config.Policy{Agent: "agy-freehand"}, tmuxBin, sock, agentTmuxToggle, "", "agent", nil); err != nil {
		t.Fatalf("second toggle failed: %v", err)
	}
	if got := activeWin(); got != "demo" {
		t.Fatalf("active window after second toggle = %q, want %q", got, "demo")
	}
}

func TestEnsureMainAgentAlwaysWindowOne(t *testing.T) {
	tmuxBin, err := exec.LookPath("tmux")
	if err != nil {
		t.Skip("tmux not installed")
	}

	home := t.TempDir()
	projRoot := filepath.Join(home, "demo")
	_ = os.MkdirAll(projRoot, 0755)
	binDir := filepath.Join(home, "bin")
	_ = os.MkdirAll(binDir, 0755)

	fakeAgent := filepath.Join(binDir, "ndi-agent")
	if err := os.WriteFile(fakeAgent, []byte("#!/bin/sh\nsleep 30\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	sock := filepath.Join(t.TempDir(), "tmux.sock")
	// Start server with base-index 1 (matching user tmux.conf) and initial shell at window 1.
	cmd := exec.Command(tmuxBin, "-f", "/dev/null", "-S", sock, "start-server", ";", "set-option", "-g", "base-index", "1", ";", "new-session", "-d", "-s", "demo", "-n", "shell", "-c", projRoot, "sleep 30")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("start tmux server: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	t.Cleanup(func() {
		_ = exec.Command(tmuxBin, "-S", sock, "kill-server").Run()
	})

	listWins := func() string {
		out, err := exec.Command(tmuxBin, "-S", sock, "list-windows", "-t", "=demo:", "-F", "#{window_index}:#{window_name}:active=#{window_active}").Output()
		if err != nil {
			t.Fatalf("list-windows: %v", err)
		}
		return strings.TrimSpace(string(out))
	}

	cfg := ctl.Env{Home: home, UID: os.Getuid(), ConfigDir: filepath.Join(home, ".config/ndi")}

	// 1. Fresh project ensure: agent must be created at index 1 (detached), shifting shell to 2 (active).
	if err := ensureMainAgentTmux(cfg, "demo", projRoot, config.Policy{Agent: "agy-freehand"}, tmuxBin, sock, agentTmuxEnsure, "", "agent", nil); err != nil {
		t.Fatalf("ensure fresh: %v", err)
	}
	if got, want := listWins(), "1:agent:active=0\n2:shell:active=1"; got != want {
		t.Fatalf("after fresh ensure:\ngot:\n%s\nwant:\n%s", got, want)
	}

	// 2. Kill shell and move agent to index 2 (simulating stale 2:agent* alone); ensure moves it back to 1.
	if err := exec.Command(tmuxBin, "-S", sock, "kill-window", "-t", "=demo:2").Run(); err != nil {
		t.Fatalf("kill shell: %v", err)
	}
	if err := exec.Command(tmuxBin, "-S", sock, "move-window", "-s", "=demo:1", "-t", "=demo:2").Run(); err != nil {
		t.Fatalf("move agent to 2: %v", err)
	}
	if err := ensureMainAgentTmux(cfg, "demo", projRoot, config.Policy{Agent: "agy-freehand"}, tmuxBin, sock, agentTmuxEnsure, "", "agent", nil); err != nil {
		t.Fatalf("ensure lone 2:agent: %v", err)
	}
	if got, want := listWins(), "1:agent:active=1"; got != want {
		t.Fatalf("after healing lone 2:agent:\ngot:\n%s\nwant:\n%s", got, want)
	}

	// 3. 1:shell (active), 2:agent (inactive) -> ensure moves agent back to 1 while keeping shell active at 2.
	if err := exec.Command(tmuxBin, "-S", sock, "new-window", "-t", "=demo:2", "-n", "shell", "sleep 30").Run(); err != nil {
		t.Fatalf("new shell: %v", err)
	}
	if err := exec.Command(tmuxBin, "-S", sock, "swap-window", "-s", "=demo:1", "-t", "=demo:2").Run(); err != nil {
		t.Fatalf("swap to 1:shell 2:agent: %v", err)
	}
	if err := exec.Command(tmuxBin, "-S", sock, "select-window", "-t", "=demo:1").Run(); err != nil {
		t.Fatalf("select shell: %v", err)
	}
	if err := ensureMainAgentTmux(cfg, "demo", projRoot, config.Policy{Agent: "agy-freehand"}, tmuxBin, sock, agentTmuxEnsure, "", "agent", nil); err != nil {
		t.Fatalf("ensure 1:shell 2:agent: %v", err)
	}
	if got, want := listWins(), "1:agent:active=0\n2:shell:active=1"; got != want {
		t.Fatalf("after healing 1:shell(active) 2:agent:\ngot:\n%s\nwant:\n%s", got, want)
	}

	// 4. 1:shell (inactive), 2:agent (active) -> ensure moves agent back to 1 while keeping agent active.
	if err := exec.Command(tmuxBin, "-S", sock, "swap-window", "-s", "=demo:1", "-t", "=demo:2").Run(); err != nil {
		t.Fatalf("swap again: %v", err)
	}
	if err := exec.Command(tmuxBin, "-S", sock, "select-window", "-t", "=demo:2").Run(); err != nil {
		t.Fatalf("select agent at 2: %v", err)
	}
	if err := ensureMainAgentTmux(cfg, "demo", projRoot, config.Policy{Agent: "agy-freehand"}, tmuxBin, sock, agentTmuxEnsure, "", "agent", nil); err != nil {
		t.Fatalf("ensure 1:shell 2:agent(active): %v", err)
	}
	if got, want := listWins(), "1:agent:active=1\n2:shell:active=0"; got != want {
		t.Fatalf("after healing 1:shell 2:agent(active):\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestTmuxIfConfiguredNoopWhenNoAgent(t *testing.T) {
	home := t.TempDir()
	emptyBin := t.TempDir()
	t.Setenv("PATH", emptyBin)
	t.Setenv("NDI_AGENT", "")
	cfg := ctl.Env{
		Home:            home,
		UID:             os.Getuid(),
		ConfigDir:       filepath.Join(home, ".config/ndi"),
		ProjectDefaults: filepath.Join(home, "missing-defaults"),
	}
	rc := run(cfg, []string{"tmux", "--ensure", "--if-configured", "--project", "demo"})
	if rc != 0 {
		t.Fatalf("expected exit 0 for --if-configured when no agent available, got %d", rc)
	}
}

func TestAckSubcommand(t *testing.T) {
	proj := fmt.Sprintf("ack-test-%d", os.Getpid())
	rt := projects.RuntimeDir(proj)
	t.Cleanup(func() { _ = os.RemoveAll(rt) })
	if err := os.MkdirAll(rt, 0700); err != nil {
		t.Fatal(err)
	}
	now := float64(time.Now().Unix())
	statusJSON := fmt.Sprintf(`{"state":"done","updated_at":%f}`, now)
	if err := os.WriteFile(projects.AgentStatusPath(proj), []byte(statusJSON), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := ctl.Env{Home: t.TempDir(), UID: os.Getuid()}
	if rc := run(cfg, []string{"ack", "--project", proj}); rc != 0 {
		t.Fatalf("ack rc = %d, want 0", rc)
	}
	if _, err := os.Stat(projects.AgentAckPath(proj)); err != nil {
		t.Fatalf("expected ack file %s to exist: %v", projects.AgentAckPath(proj), err)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestKeepaliveHelperProcess(t *testing.T) {
	if os.Getenv("NDI_TEST_KEEPALIVE_HELPER") != "1" {
		return
	}
	home := os.Getenv("NDI_TEST_HOME")
	root := os.Getenv("NDI_TEST_ROOT")
	cfg := ctl.Env{
		Home:      home,
		UID:       os.Getuid(),
		ConfigDir: filepath.Join(home, ".config/ndi"),
	}
	os.Exit(runMainAgentKeepalive(cfg, "demo", root, config.Policy{Agent: "agy-freehand"}, "", nil))
}

func TestRunMainAgentKeepaliveSurvivesSignalsAndResumes(t *testing.T) {
	home := t.TempDir()
	projRoot := filepath.Join(home, "proj")
	_ = os.MkdirAll(projRoot, 0755)
	binDir := filepath.Join(home, "bin")
	_ = os.MkdirAll(binDir, 0755)
	countFile := filepath.Join(home, "runs.log")
	childPIDFile := filepath.Join(home, "child.pid")
	childIntFile := filepath.Join(home, "child.int")

	// Fake agent: on run 1 waits for SIGINT (proving child still receives SIGINT
	// normally across execve despite keepalive catching SIGINT); on run 2 exits immediately.
	script := fmt.Sprintf(`#!/bin/sh
echo run >> %s
if [ ! -f %s ]; then
  trap 'echo got-int > %s; exit 0' INT
  echo $$ > %s
  i=0
  while [ $i -lt 100 ]; do
    sleep 0.05
    i=$((i + 1))
  done
  exit 2
fi
exit 0
`, shellQuote(countFile), shellQuote(childIntFile), shellQuote(childIntFile), shellQuote(childPIDFile))
	if err := os.WriteFile(filepath.Join(binDir, "agy-freehand"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestKeepaliveHelperProcess$")
	cmd.Env = append(os.Environ(),
		"NDI_TEST_KEEPALIVE_HELPER=1",
		"NDI_TEST_HOME="+home,
		"NDI_TEST_ROOT="+projRoot,
		"PATH="+binDir+":"+os.Getenv("PATH"),
		"TMUX=",
		"TMUX_PANE=",
	)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderrBuf syncBuffer
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	waitCond := func(desc string, fn func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if fn() {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		_ = cmd.Process.Kill()
		t.Fatalf("timed out waiting for %s; stderr=%q", desc, stderrBuf.String())
	}

	// 1. Wait for child agent to start and send SIGINT to child -> must be delivered (not SIG_IGN).
	var childPID int
	waitCond("child pid file", func() bool {
		raw, err := os.ReadFile(childPIDFile)
		if err != nil {
			return false
		}
		_, err = fmt.Sscanf(strings.TrimSpace(string(raw)), "%d", &childPID)
		return err == nil && childPID > 0
	})
	if err := syscall.Kill(childPID, syscall.SIGINT); err != nil {
		t.Fatalf("kill child SIGINT: %v", err)
	}
	waitCond("first exit prompt", func() bool {
		return strings.Contains(stderrBuf.String(), "[ndi-agent] exited (code 0)")
	})
	if _, err := os.Stat(childIntFile); err != nil {
		t.Fatalf("expected child to receive SIGINT, missing %s", childIntFile)
	}

	// 2. Send SIGINT (twice) and SIGQUIT to the keepalive wrapper at the prompt: must NOT die!
	_ = cmd.Process.Signal(syscall.SIGINT)
	time.Sleep(50 * time.Millisecond)
	_ = cmd.Process.Signal(syscall.SIGINT)
	time.Sleep(50 * time.Millisecond)
	_ = cmd.Process.Signal(syscall.SIGQUIT)
	time.Sleep(100 * time.Millisecond)
	if err := syscall.Kill(cmd.Process.Pid, 0); err != nil {
		t.Fatalf("keepalive process died after SIGINT/SIGQUIT: %v", err)
	}

	// 3. Press Enter -> resumes agent for a 2nd run.
	if _, err := stdinPipe.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	waitCond("second agent run", func() bool {
		raw, err := os.ReadFile(countFile)
		if err != nil {
			return false
		}
		return strings.Count(string(raw), "run\n") >= 2
	})

	// 4. Close non-TTY stdin -> exits cleanly.
	_ = stdinPipe.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("keepalive Wait() failed: %v; stderr=%q", err, stderrBuf.String())
	}
}
