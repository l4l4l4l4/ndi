package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"ndi/internal/config"
)

const (
	agentStateFileName   = "ndi-agent.json"
	agentLockFileName    = "ndi-agent.lock"
	agentTmuxPaneOption  = "@ndi_main_agent"
	defaultAgentWinName  = "agent"
	defaultAgentWinIndex = 1
	agentWatchFastPeriod = 1 * time.Second
	agentWatchSlowPeriod = 3 * time.Second
	agentWatchFastWindow = 15 * time.Second
)

var errAgentLocked = errors.New("main agent session is already running")

// agentDriver abstracts how an agent CLI stores and resumes project sessions.
// Add new agents (claude, codex, omp, ...) by implementing this interface and
// registering them in agentDrivers.
type agentDriver interface {
	Name() string
	Binary() string
	ListSessions(home, stateDir, projectRoot string) ([]string, error)
	SessionExists(home, stateDir, projectRoot, sessionID string) bool
	StartArgs(extra []string) []string
	ResumeArgs(sessionID string, extra []string) []string
}

var agentDrivers = []agentDriver{
	agyFreehandDriver{},
	freehandDriver{},
}

func getAgentDriver(name string) (agentDriver, bool) {
	for _, d := range agentDrivers {
		if d.Name() == name {
			return d, true
		}
	}
	return nil, false
}

func supportedAgentNames() []string {
	names := make([]string, 0, len(agentDrivers))
	for _, d := range agentDrivers {
		names = append(names, d.Name())
	}
	return names
}

// --- agy-freehand driver ---

type agyFreehandDriver struct{}

func (agyFreehandDriver) Name() string   { return "agy-freehand" }
func (agyFreehandDriver) Binary() string { return "agy-freehand" }

func (agyFreehandDriver) sessionsRoot(stateDir string) string {
	if envDir := strings.TrimSpace(os.Getenv("AGY_FREEHAND_SESSIONS_DIR")); envDir != "" {
		return envDir
	}
	return filepath.Join(stateDir, "agy-freehand", "sessions")
}

func (d agyFreehandDriver) ListSessions(_ string, stateDir, projectRoot string) ([]string, error) {
	root := d.sessionsRoot(stateDir)
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	type item struct {
		id    string
		mtime time.Time
	}
	var items []item
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		dir := filepath.Join(root, ent.Name())
		metaPath := filepath.Join(dir, "meta.json")
		ctxPath := filepath.Join(dir, "context.md")
		metaStat, metaErr := os.Stat(metaPath)
		ctxStat, ctxErr := os.Stat(ctxPath)
		if metaErr != nil && ctxErr != nil {
			continue
		}
		if projectRoot != "" && metaErr == nil {
			if raw, rerr := os.ReadFile(metaPath); rerr == nil {
				var meta struct {
					CWD string `json:"cwd"`
				}
				if json.Unmarshal(raw, &meta) == nil && meta.CWD != "" && !samePathDir(meta.CWD, projectRoot) {
					continue
				}
			}
		}
		var mt time.Time
		if metaErr == nil {
			mt = metaStat.ModTime()
		}
		if ctxErr == nil && ctxStat.ModTime().After(mt) {
			mt = ctxStat.ModTime()
		}
		items = append(items, item{id: ent.Name(), mtime: mt})
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].mtime.Equal(items[j].mtime) {
			return items[i].mtime.After(items[j].mtime)
		}
		return items[i].id > items[j].id
	})
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.id
	}
	return out, nil
}

func (d agyFreehandDriver) SessionExists(_ string, stateDir, _ string, sessionID string) bool {
	if !validSessionID(sessionID) {
		return false
	}
	dir := filepath.Join(d.sessionsRoot(stateDir), sessionID)
	if _, err := os.Stat(filepath.Join(dir, "meta.json")); err == nil {
		return true
	}
	if _, err := os.Stat(filepath.Join(dir, "context.md")); err == nil {
		return true
	}
	return false
}

func (agyFreehandDriver) StartArgs(extra []string) []string {
	return append([]string(nil), extra...)
}

func (agyFreehandDriver) ResumeArgs(sessionID string, extra []string) []string {
	out := make([]string, 0, len(extra)+2)
	out = append(out, "-r", sessionID)
	out = append(out, extra...)
	return out
}

// --- freehand driver ---

type freehandDriver struct{}

func (freehandDriver) Name() string   { return "freehand" }
func (freehandDriver) Binary() string { return "freehand" }

func (freehandDriver) sessionsRoot(home string) string {
	base := strings.TrimSpace(os.Getenv("FREEHAND_HOME"))
	if base == "" {
		base = filepath.Join(home, ".freehand")
	}
	return filepath.Join(base, "sessions")
}

func (d freehandDriver) ListSessions(home, _ string, projectRoot string) ([]string, error) {
	root := d.sessionsRoot(home)
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		if os.IsPermission(err) {
			// Under TOMOYO, ~/.freehand may only be readable inside /prog/freehand.
			return d.listSessionsViaCLI(projectRoot)
		}
		return nil, err
	}
	type item struct {
		id    string
		mtime time.Time
	}
	var items []item
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		dir := filepath.Join(root, ent.Name())
		sjPath := filepath.Join(dir, "session.json")
		raw, rerr := os.ReadFile(sjPath)
		if rerr != nil {
			continue
		}
		var info struct {
			ID      string `json:"id"`
			CWD     string `json:"cwd"`
			Project string `json:"project"`
		}
		if json.Unmarshal(raw, &info) != nil {
			continue
		}
		if projectRoot != "" {
			matchDir := info.CWD
			if matchDir == "" {
				matchDir = info.Project
			}
			if matchDir == "" || !samePathDir(matchDir, projectRoot) {
				continue
			}
		}
		sid := info.ID
		if sid == "" {
			sid = ent.Name()
		}
		var mt time.Time
		if st, serr := os.Stat(filepath.Join(dir, ".state", "meta.json")); serr == nil {
			mt = st.ModTime()
		} else if st, serr := os.Stat(sjPath); serr == nil {
			mt = st.ModTime()
		}
		items = append(items, item{id: sid, mtime: mt})
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].mtime.Equal(items[j].mtime) {
			return items[i].mtime.After(items[j].mtime)
		}
		return items[i].id > items[j].id
	})
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.id
	}
	return out, nil
}

func (d freehandDriver) listSessionsViaCLI(projectRoot string) ([]string, error) {
	bin, err := exec.LookPath(d.Binary())
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "sessions", "list", "--limit", "200")
	if projectRoot != "" {
		cmd.Dir = projectRoot
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return parseFreehandSessionsOutput(string(out)), nil
}

func parseFreehandSessionsOutput(out string) []string {
	var ids []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "No sessions") {
			continue
		}
		fields := strings.Fields(line)
		// Expected: "<id>  YYYY-MM-DD HH:MM  ..."
		if len(fields) < 3 {
			continue
		}
		if !validSessionID(fields[0]) || !strings.Contains(fields[1], "-") || !strings.Contains(fields[2], ":") {
			continue
		}
		ids = append(ids, fields[0])
	}
	return ids
}

func (d freehandDriver) SessionExists(home, stateDir, projectRoot, sessionID string) bool {
	if !validSessionID(sessionID) {
		return false
	}
	sj := filepath.Join(d.sessionsRoot(home), sessionID, "session.json")
	_, err := os.Stat(sj)
	if err == nil {
		return true
	}
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if os.IsPermission(err) {
		ids, lerr := d.ListSessions(home, stateDir, projectRoot)
		if lerr != nil {
			return false
		}
		for _, id := range ids {
			if id == sessionID {
				return true
			}
		}
	}
	return false
}

func (freehandDriver) StartArgs(extra []string) []string {
	return append([]string(nil), extra...)
}

func (freehandDriver) ResumeArgs(sessionID string, extra []string) []string {
	out := make([]string, 0, len(extra)+2)
	out = append(out, "--resume", sessionID)
	out = append(out, extra...)
	return out
}

// --- State & locking ---

type projectAgentState struct {
	Agent    string            `json:"agent,omitempty"`
	Sessions map[string]string `json:"sessions,omitempty"`
}

type agentLockInfo struct {
	PID      int    `json:"pid"`
	Agent    string `json:"agent"`
	TmuxPane string `json:"tmux_pane,omitempty"`
	TmuxSock string `json:"tmux_sock,omitempty"`
}

func projectStateDir(cfg envCfg, project string) string {
	return filepath.Join(cfg.home, ".local/state/ndi/projects", project, "state")
}

func loadAgentState(stateDir string) (projectAgentState, error) {
	path := filepath.Join(stateDir, agentStateFileName)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return projectAgentState{Sessions: map[string]string{}}, nil
	}
	if err != nil {
		return projectAgentState{Sessions: map[string]string{}}, err
	}
	var st projectAgentState
	if err := json.Unmarshal(raw, &st); err != nil {
		return projectAgentState{Sessions: map[string]string{}}, err
	}
	if st.Sessions == nil {
		st.Sessions = map[string]string{}
	}
	return st, nil
}

func saveAgentState(stateDir string, st projectAgentState) error {
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return err
	}
	if st.Sessions == nil {
		st.Sessions = map[string]string{}
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	target := filepath.Join(stateDir, agentStateFileName)
	tmp, err := os.CreateTemp(stateDir, ".ndi-agent-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, target)
}

func acquireAgentLock(stateDir string, info agentLockInfo) (*os.File, *agentLockInfo, error) {
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return nil, nil, err
	}
	lockPath := filepath.Join(stateDir, agentLockFileName)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		var holder agentLockInfo
		if raw, rerr := os.ReadFile(lockPath); rerr == nil {
			_ = json.Unmarshal(raw, &holder)
		}
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, &holder, errAgentLocked
		}
		return nil, nil, err
	}
	data, _ := json.Marshal(info)
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = f.Write(append(data, '\n'))
	_ = f.Sync()
	return f, nil, nil
}

func releaseAgentLock(f *os.File) {
	if f == nil {
		return
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_ = f.Close()
}

func inspectAgentLock(stateDir string) (*agentLockInfo, bool) {
	lockPath := filepath.Join(stateDir, agentLockFileName)
	f, err := os.OpenFile(lockPath, os.O_RDWR, 0600)
	if err != nil {
		return nil, false
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		var holder agentLockInfo
		if raw, rerr := os.ReadFile(lockPath); rerr == nil {
			_ = json.Unmarshal(raw, &holder)
		}
		return &holder, true
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_ = f.Close()
	return nil, false
}

// --- Resolution helpers ---

func validSessionID(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > 256 {
		return false
	}
	return filepath.Base(s) == s && !strings.ContainsAny(s, "/\\\x00")
}

func samePathDir(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if ca == cb {
		return true
	}
	ra, errA := filepath.EvalSymlinks(ca)
	rb, errB := filepath.EvalSymlinks(cb)
	if errA == nil && errB == nil && ra == rb {
		return true
	}
	return false
}

func loadProjectPolicyBestEffort(cfg envCfg, project string) config.Policy {
	var pol config.Policy
	if projDef, err := config.ParseFile(cfg.projectDefaults, cfg.home); err == nil {
		pol = projDef
	}
	cfgFile := filepath.Join(cfg.configDir, "projects", project, "_project")
	if projPol, err := config.ParseFile(cfgFile, cfg.home); err == nil {
		pol = config.Merge(pol, projPol)
	}
	return pol
}

func resolveProjectRoot(project string, pol config.Policy) string {
	if pol.Root != "" {
		return pol.Root
	}
	if os.Getenv("NDI_PROJECT") == project {
		if r := strings.TrimSpace(os.Getenv("NDI_PROJECT_ROOT")); r != "" {
			return filepath.Clean(r)
		}
	}
	if wd, err := os.Getwd(); err == nil {
		return wd
	}
	return ""
}

func resolveAgentDriver(pol config.Policy, st projectAgentState, override string) (agentDriver, error) {
	tryName := func(name string) (agentDriver, bool, error) {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, false, nil
		}
		d, ok := getAgentDriver(name)
		if !ok {
			return nil, false, fmt.Errorf("unknown agent %q (supported: %s)", name, strings.Join(supportedAgentNames(), ", "))
		}
		return d, true, nil
	}

	if d, ok, err := tryName(override); ok || err != nil {
		return d, err
	}
	if d, ok, err := tryName(st.Agent); ok || err != nil {
		return d, err
	}
	if d, ok, err := tryName(pol.Agent); ok || err != nil {
		return d, err
	}
	if d, ok, err := tryName(os.Getenv("NDI_AGENT")); ok || err != nil {
		return d, err
	}
	for _, d := range agentDrivers {
		if _, err := exec.LookPath(d.Binary()); err == nil {
			return d, nil
		}
	}
	return nil, fmt.Errorf("no supported agent found in PATH (supported: %s)", strings.Join(supportedAgentNames(), ", "))
}

// --- Session runner with live ID capture ---

func findNewSessionID(before map[string]bool, current []string) string {
	for _, id := range current {
		if !before[id] {
			return id
		}
	}
	return ""
}

func getTermios(fd uintptr) (syscall.Termios, bool) {
	var t syscall.Termios
	_, _, errno := syscall.Syscall6(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(unsafe.Pointer(&t)), 0, 0, 0)
	return t, errno == 0
}

func setTermios(fd uintptr, t syscall.Termios) {
	_, _, _ = syscall.Syscall6(syscall.SYS_IOCTL, fd, syscall.TCSETS, uintptr(unsafe.Pointer(&t)), 0, 0, 0)
}

func runMainAgent(cfg envCfg, project, root string, pol config.Policy, agentOverride string, extraArgs []string) int {
	code, _ := runMainAgentOnce(cfg, project, root, pol, agentOverride, extraArgs)
	return code
}

func runMainAgentOnce(cfg envCfg, project, root string, pol config.Policy, agentOverride string, extraArgs []string) (int, bool) {
	stateDir := projectStateDir(cfg, project)
	st, err := loadAgentState(stateDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ndi agent: warning: read state: %v\n", err)
	}
	drv, err := resolveAgentDriver(pol, st, agentOverride)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ndi agent: %v\n", err)
		return 1, false
	}
	bin, err := exec.LookPath(drv.Binary())
	if err != nil {
		fmt.Fprintf(os.Stderr, "ndi agent: %s not found in PATH\n", drv.Binary())
		return 1, false
	}

	lockInfo := agentLockInfo{
		PID:      os.Getpid(),
		Agent:    drv.Name(),
		TmuxPane: os.Getenv("TMUX_PANE"),
		TmuxSock: currentTmuxSocket(),
	}
	lockFile, holder, err := acquireAgentLock(stateDir, lockInfo)
	if errors.Is(err, errAgentLocked) {
		// If already open in another pane of the same tmux server, jump straight to it.
		if holder != nil && holder.TmuxPane != "" && holder.TmuxSock != "" && holder.TmuxSock == currentTmuxSocket() {
			if tmuxBin, lerr := exec.LookPath("tmux"); lerr == nil {
				if ferr := focusTmuxPane(tmuxBin, holder.TmuxSock, holder.TmuxPane); ferr == nil {
					return 0, false
				}
			}
		}
		if holder != nil && holder.PID > 0 {
			fmt.Fprintf(os.Stderr, "ndi agent: main session for %s is already running (%s, pid %d", project, holder.Agent, holder.PID)
			if holder.TmuxPane != "" {
				fmt.Fprintf(os.Stderr, ", pane %s", holder.TmuxPane)
			}
			fmt.Fprintln(os.Stderr, ")")
		} else {
			fmt.Fprintf(os.Stderr, "ndi agent: main session for %s is already running\n", project)
		}
		return 1, false
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ndi agent: lock %s: %v\n", stateDir, err)
		return 1, false
	}
	defer releaseAgentLock(lockFile)

	savedID := st.Sessions[drv.Name()]
	resuming := savedID != "" && drv.SessionExists(cfg.home, stateDir, root, savedID)
	if savedID != "" && !resuming {
		fmt.Fprintf(os.Stderr, "ndi agent: saved %s session %s no longer exists; starting fresh main session\n", drv.Name(), savedID)
	}

	var beforeSet map[string]bool
	var argv []string
	if resuming {
		argv = drv.ResumeArgs(savedID, extraArgs)
		if st.Agent != drv.Name() {
			st.Agent = drv.Name()
			_ = saveAgentState(stateDir, st)
		}
	} else {
		beforeIDs, _ := drv.ListSessions(cfg.home, stateDir, root)
		beforeSet = make(map[string]bool, len(beforeIDs))
		for _, id := range beforeIDs {
			beforeSet[id] = true
		}
		argv = drv.StartArgs(extraArgs)
	}

	cmd := exec.Command(bin, argv...)
	if root != "" {
		cmd.Dir = root
	}
	rtDir := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR"))
	if rtDir == "" {
		rtDir = projectRuntimeDir(project)
	}
	childEnv := setEnv(os.Environ(), "AGY_MAIN_SOCK", filepath.Join(rtDir, "agy-main.sock"))
	childEnv = setEnv(childEnv, "AGY_STATUS_FILE", filepath.Join(rtDir, "agy-status.json"))
	cmd.Env = childEnv
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "ndi agent: start %s: %v\n", drv.Binary(), err)
		return 1, false
	}

	// Let the interactive child handle Ctrl-C (SIGINT); forward SIGTERM/SIGHUP so
	// closing or respawning a tmux pane cleanly terminates the agent.
	var terminated atomic.Bool
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	sigDone := make(chan struct{})
	go func() {
		defer close(sigDone)
		for sig := range sigCh {
			if sig == syscall.SIGINT {
				continue
			}
			terminated.Store(true)
			if cmd.Process != nil {
				_ = cmd.Process.Signal(sig)
			}
		}
	}()

	var capturedID string
	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	if !resuming {
		go func() {
			defer close(watchDone)
			started := time.Now()
			period := agentWatchFastPeriod
			timer := time.NewTimer(period)
			defer timer.Stop()
			for {
				select {
				case <-stopWatch:
					return
				case <-timer.C:
					ids, lerr := drv.ListSessions(cfg.home, stateDir, root)
					if lerr == nil {
						if newID := findNewSessionID(beforeSet, ids); newID != "" {
							capturedID = newID
							st.Agent = drv.Name()
							st.Sessions[drv.Name()] = newID
							_ = saveAgentState(stateDir, st)
							return
						}
					}
					if time.Since(started) >= agentWatchFastWindow {
						period = agentWatchSlowPeriod
					}
					timer.Reset(period)
				}
			}
		}()
	} else {
		close(watchDone)
	}

	waitErr := cmd.Wait()
	close(stopWatch)
	<-watchDone
	signal.Stop(sigCh)
	close(sigCh)
	<-sigDone

	if !resuming {
		if capturedID == "" {
			if ids, lerr := drv.ListSessions(cfg.home, stateDir, root); lerr == nil {
				capturedID = findNewSessionID(beforeSet, ids)
			}
		}
		if capturedID != "" {
			if drv.SessionExists(cfg.home, stateDir, root, capturedID) {
				st.Agent = drv.Name()
				st.Sessions[drv.Name()] = capturedID
				_ = saveAgentState(stateDir, st)
			} else if st.Sessions[drv.Name()] == capturedID {
				// Agent pruned an empty 0-turn session on exit; drop the stale pointer.
				delete(st.Sessions, drv.Name())
				_ = saveAgentState(stateDir, st)
			}
		}
	}

	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			return exitErr.ExitCode(), terminated.Load()
		}
		return 1, terminated.Load()
	}
	return 0, terminated.Load()
}

func readKeepaliveChoice(in *os.File, reader *bufio.Reader, isTTY bool) (string, bool) {
	var eofCount int
	var lastEOF time.Time
	for {
		line, err := reader.ReadString('\n')
		if err == nil {
			return strings.ToLower(strings.TrimSpace(line)), true
		}
		if errors.Is(err, io.EOF) {
			if line != "" {
				return strings.ToLower(strings.TrimSpace(line)), true
			}
			// On a live TTY, Ctrl-D emits EOF without closing the terminal.
			// Keep waiting unless the TTY is gone or EOF repeats in a tight loop.
			if isTTY {
				if _, ok := getTermios(in.Fd()); ok {
					now := time.Now()
					if !lastEOF.IsZero() && now.Sub(lastEOF) < 100*time.Millisecond {
						eofCount++
						if eofCount >= 5 {
							return "", false
						}
					} else {
						eofCount = 1
					}
					lastEOF = now
					continue
				}
			}
		}
		return "", false
	}
}

func runMainAgentKeepalive(cfg envCfg, project, root string, pol config.Policy, agentOverride string, extraArgs []string) int {
	stateDir := projectStateDir(cfg, project)
	savedTermios, isTTY := getTermios(os.Stdin.Fd())

	// Never let Ctrl-C / Ctrl-\ / Ctrl-Z kill or suspend the permanent keepalive
	// wrapper (which would leave a dead tmux pane). Using signal.Notify (instead
	// of signal.Ignore) installs a Go handler that execve resets to SIG_DFL in
	// child processes, so interactive agents still handle Ctrl-C normally.
	var atPrompt atomic.Bool
	keepSigCh := make(chan os.Signal, 4)
	signal.Notify(keepSigCh, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTSTP)
	keepSigDone := make(chan struct{})
	go func() {
		defer close(keepSigDone)
		for sig := range keepSigCh {
			if sig == syscall.SIGINT && atPrompt.Load() {
				_, _ = os.Stderr.WriteString("\n")
			}
		}
	}()
	defer func() {
		signal.Stop(keepSigCh)
		close(keepSigCh)
		<-keepSigDone
	}()

	reader := bufio.NewReader(os.Stdin)
	for {
		code, terminated := runMainAgentOnce(cfg, project, root, pol, agentOverride, extraArgs)
		if isTTY {
			setTermios(os.Stdin.Fd(), savedTermios)
		}
		if terminated {
			return code
		}
		fmt.Fprintf(os.Stderr, "\n[ndi agent] exited (code %d) — Enter: resume, n: new session\n", code)
		atPrompt.Store(true)
		choice, ok := readKeepaliveChoice(os.Stdin, reader, isTTY)
		atPrompt.Store(false)
		if !ok {
			return code
		}
		if choice == "n" || choice == "new" {
			st, _ := loadAgentState(stateDir)
			if drv, derr := resolveAgentDriver(pol, st, agentOverride); derr == nil {
				delete(st.Sessions, drv.Name())
				_ = saveAgentState(stateDir, st)
			}
		}
	}
}

func runSideAgent(cfg envCfg, project, root string, pol config.Policy, agentOverride string, extraArgs []string) int {
	stateDir := projectStateDir(cfg, project)
	st, _ := loadAgentState(stateDir)
	drv, err := resolveAgentDriver(pol, st, agentOverride)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ndi agent: %v\n", err)
		return 1
	}
	bin, err := exec.LookPath(drv.Binary())
	if err != nil {
		fmt.Fprintf(os.Stderr, "ndi agent: %s not found in PATH\n", drv.Binary())
		return 1
	}
	if root != "" {
		_ = os.Chdir(root)
	}
	argv := append([]string{bin}, drv.StartArgs(extraArgs)...)
	if err := syscall.Exec(bin, argv, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "ndi agent: exec %s: %v\n", bin, err)
		return 127
	}
	return 0
}

// --- Tmux integration ---

type agentTmuxMode int

const (
	agentTmuxFocus agentTmuxMode = iota
	agentTmuxToggle
	agentTmuxRestart
	agentTmuxMenu
	agentTmuxEnsure
	agentTmuxEnsureIfExists
)

type agentTmuxPane struct {
	PaneID      string
	WindowID    string
	WindowIndex int
	HasWinIndex bool
	IsMain      bool
	Dead        bool
}

func currentTmuxSocket() string {
	raw := strings.TrimSpace(os.Getenv("TMUX"))
	if raw == "" {
		return ""
	}
	if idx := strings.IndexByte(raw, ','); idx > 0 {
		return raw[:idx]
	}
	return ""
}

func projectTmuxSocket(cfg envCfg, project string) string {
	if os.Getenv("NDI_PROJECT") == project {
		if sock := currentTmuxSocket(); sock != "" {
			return sock
		}
	}
	return filepath.Join("/tmp/ndi", "project-"+project, fmt.Sprintf("tmux-%d", cfg.uid), "default")
}

// tmuxSessionTarget formats an exact tmux session target with a trailing colon
// so commands expecting target-window or target-pane (new-window, last-pane,
// display-message, display-menu) always resolve the session itself rather than
// matching a window whose automatic-rename title equals the project name.
func tmuxSessionTarget(session string) string {
	return "=" + session + ":"
}

func tmuxWindowTarget(session string, idx int) string {
	return fmt.Sprintf("=%s:%d", session, idx)
}

func parseAgentTmuxPanes(raw string) []agentTmuxPane {
	var panes []agentTmuxPane
	for _, line := range strings.Split(strings.TrimRight(raw, "\r\n"), "\n") {
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 4 {
			continue
		}
		p := agentTmuxPane{
			PaneID:   parts[0],
			WindowID: parts[1],
			IsMain:   parts[2] == "1",
			Dead:     parts[3] == "1",
		}
		if len(parts) >= 5 {
			if idx, err := strconv.Atoi(strings.TrimSpace(parts[4])); err == nil {
				p.WindowIndex = idx
				p.HasWinIndex = true
			}
		}
		panes = append(panes, p)
	}
	return panes
}

func listAgentTmuxPanes(tmuxBin, sock, session string) ([]agentTmuxPane, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(
		ctx, tmuxBin, "-S", sock, "list-panes", "-s", "-t", tmuxSessionTarget(session),
		"-F", fmt.Sprintf("#{pane_id}\t#{window_id}\t#{%s}\t#{pane_dead}\t#{window_index}", agentTmuxPaneOption),
	).Output()
	if err != nil {
		return nil, err
	}
	return parseAgentTmuxPanes(string(out)), nil
}

// pinAgentWindowToIndex moves the main agent window to index 1 if it is not
// already there, preserving the currently active window unless shouldFocus is true.
func pinAgentWindowToIndex(tmuxBin, sock, session, winID string, curIdx int, hasCurIdx, shouldFocus bool) {
	if winID == "" {
		return
	}
	if hasCurIdx && curIdx == defaultAgentWinIndex {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if !hasCurIdx {
		out, err := exec.CommandContext(ctx, tmuxBin, "-S", sock, "display-message", "-p", "-t", winID, "#{window_index}").Output()
		if err != nil {
			return
		}
		if idx, err := strconv.Atoi(strings.TrimSpace(string(out))); err == nil && idx == defaultAgentWinIndex {
			return
		}
	}

	detach := !shouldFocus
	if detach {
		if out, err := exec.CommandContext(ctx, tmuxBin, "-S", sock, "display-message", "-p", "-t", tmuxSessionTarget(session), "#{window_id}").Output(); err == nil {
			if strings.TrimSpace(string(out)) == winID {
				detach = false
			}
		}
	}

	target := tmuxWindowTarget(session, defaultAgentWinIndex)

	// 1. Direct move succeeds when index 1 is free (e.g. only 2:agent exists).
	directArgs := []string{"-S", sock, "move-window"}
	if detach {
		directArgs = append(directArgs, "-d")
	}
	directArgs = append(directArgs, "-s", winID, "-t", target)
	if exec.CommandContext(ctx, tmuxBin, directArgs...).Run() == nil {
		return
	}

	// 2. Index 1 is occupied: insert before index 1, shifting existing windows up.
	beforeArgs := []string{"-S", sock, "move-window", "-b"}
	if detach {
		beforeArgs = append(beforeArgs, "-d")
	}
	beforeArgs = append(beforeArgs, "-s", winID, "-t", target)
	_ = exec.CommandContext(ctx, tmuxBin, beforeArgs...).Run()
}

func focusTmuxPane(tmuxBin, sock, paneID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, tmuxBin, "-S", sock, "display-message", "-p", "-t", paneID, "#{window_id}").Output()
	if err != nil {
		return err
	}
	winID := strings.TrimSpace(string(out))
	if winID != "" {
		_ = exec.CommandContext(ctx, tmuxBin, "-S", sock, "select-window", "-t", winID).Run()
	}
	return exec.CommandContext(ctx, tmuxBin, "-S", sock, "select-pane", "-t", paneID).Run()
}

func ndiSelfCommand() string {
	if p, err := exec.LookPath("ndi"); err == nil && p != "" {
		return "ndi"
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		return exe
	}
	return "ndi"
}

func buildAgentRunCmd(project, agentOverride string, extraArgs []string) []string {
	cmd := []string{ndiSelfCommand(), "agent", "run", "--keepalive"}
	if project != "" {
		cmd = append(cmd, "--project", project)
	}
	if agentOverride != "" {
		cmd = append(cmd, "--agent", agentOverride)
	}
	if len(extraArgs) > 0 {
		cmd = append(cmd, "--")
		cmd = append(cmd, extraArgs...)
	}
	return cmd
}

func hasPinnedMainSession(cfg envCfg, stateDir, root string, pol config.Policy, agentOverride string) bool {
	st, err := loadAgentState(stateDir)
	if err != nil || len(st.Sessions) == 0 {
		return false
	}
	drv, err := resolveAgentDriver(pol, st, agentOverride)
	if err != nil {
		return false
	}
	sid := st.Sessions[drv.Name()]
	if sid == "" {
		return false
	}
	return drv.SessionExists(cfg.home, stateDir, root, sid)
}

func toggleBackFromMainAgent(tmuxBin, sock, session string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(
		ctx, tmuxBin, "-S", sock, "display-message", "-p", "-t", tmuxSessionTarget(session),
		fmt.Sprintf("#{%s}\t#{window_panes}\t#{session_windows}\t#{window_id}\t#{window_index}\t#{pane_dead}", agentTmuxPaneOption),
	).Output()
	if err != nil {
		return false
	}
	parts := strings.Split(strings.TrimRight(string(out), "\r\n"), "\t")
	if len(parts) < 3 || parts[0] != "1" {
		return false
	}
	// If the main agent pane is dead, do not toggle away — let ensureMainAgentTmux respawn it.
	if len(parts) >= 6 && parts[5] == "1" {
		return false
	}
	if parts[1] != "1" {
		_ = exec.CommandContext(ctx, tmuxBin, "-S", sock, "last-pane", "-t", tmuxSessionTarget(session)).Run()
	} else if parts[2] != "1" {
		_ = exec.CommandContext(ctx, tmuxBin, "-S", sock, "last-window", "-t", tmuxSessionTarget(session)).Run()
	}
	if len(parts) >= 5 && parts[3] != "" {
		if idx, perr := strconv.Atoi(strings.TrimSpace(parts[4])); perr == nil && idx != defaultAgentWinIndex {
			pinAgentWindowToIndex(tmuxBin, sock, session, parts[3], idx, true, false)
		}
	}
	return true
}

func showAgentTmuxMenu(cfg envCfg, project, root string, pol config.Policy, tmuxBin, sock, agentOverride, winName string) error {
	stateDir := projectStateDir(cfg, project)
	st, _ := loadAgentState(stateDir)
	activeName := ""
	if drv, err := resolveAgentDriver(pol, st, agentOverride); err == nil {
		activeName = drv.Name()
	}
	title := "agent: " + activeName
	if activeName == "" {
		title = "agent"
	} else if sid := st.Sessions[activeName]; sid != "" {
		short := sid
		if len(short) > 18 {
			short = short[len(short)-12:]
		}
		title += " (" + short + ")"
	} else {
		title += " (new)"
	}

	ndiBin := ndiSelfCommand()
	projArg := ""
	if project != "" {
		projArg = " --project " + project
	}
	winArg := ""
	if winName != "" && winName != defaultAgentWinName {
		winArg = " --window " + winName
	}

	args := []string{
		"-S", sock, "display-menu",
		"-t", tmuxSessionTarget(project),
		"-x", "C", "-y", "C",
		"-T", "#[align=centre] " + title + " ",
		"Toggle main agent", "g", fmt.Sprintf("run-shell -b '%s agent tmux --toggle%s%s'", ndiBin, projArg, winArg),
		"Side agent (split)", "s", fmt.Sprintf("split-window -h -c '#{pane_current_path}' %s agent spawn%s", ndiBin, projArg),
		"Side agent (window)", "w", fmt.Sprintf("new-window -c '#{pane_current_path}' %s agent spawn%s", ndiBin, projArg),
		"",
	}
	for i, d := range agentDrivers {
		mark := "  "
		if d.Name() == activeName {
			mark = "* "
		}
		key := fmt.Sprintf("%d", i+1)
		cmd := fmt.Sprintf("run-shell -b '%s agent use %s%s && %s agent tmux --restart%s%s'", ndiBin, d.Name(), projArg, ndiBin, projArg, winArg)
		args = append(args, mark+"Use "+d.Name(), key, cmd)
	}
	args = append(args,
		"",
		"New main session", "r", fmt.Sprintf("run-shell -b '%s agent reset%s && %s agent tmux --restart%s%s'", ndiBin, projArg, ndiBin, projArg, winArg),
		"Pin latest session", "p", fmt.Sprintf("run-shell -b '%s agent pin%s && %s agent tmux --restart%s%s'", ndiBin, projArg, ndiBin, projArg, winArg),
		"Restart main pane", "x", fmt.Sprintf("run-shell -b '%s agent tmux --restart%s%s'", ndiBin, projArg, winArg),
	)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, tmuxBin, args...).Run()
}

func ensureMainAgentTmux(cfg envCfg, project, root string, pol config.Policy, tmuxBin, sock string, mode agentTmuxMode, agentOverride, winName string, extraArgs []string) error {
	if winName == "" {
		winName = defaultAgentWinName
	}
	if mode == agentTmuxMenu {
		return showAgentTmuxMenu(cfg, project, root, pol, tmuxBin, sock, agentOverride, winName)
	}
	if mode == agentTmuxToggle && toggleBackFromMainAgent(tmuxBin, sock, project) {
		return nil
	}
	shouldFocus := mode == agentTmuxFocus || mode == agentTmuxToggle || mode == agentTmuxRestart

	stateDir := projectStateDir(cfg, project)
	panes, err := listAgentTmuxPanes(tmuxBin, sock, project)
	if err != nil {
		return fmt.Errorf("tmux session %q not reachable at %s: %w", project, sock, err)
	}

	runCmd := buildAgentRunCmd(project, agentOverride, extraArgs)

	// 1. Existing tagged main-agent pane?
	for _, p := range panes {
		if !p.IsMain {
			continue
		}
		pinAgentWindowToIndex(tmuxBin, sock, project, p.WindowID, p.WindowIndex, p.HasWinIndex, shouldFocus)
		if !p.Dead && mode != agentTmuxRestart {
			if shouldFocus {
				_ = focusTmuxPane(tmuxBin, sock, p.PaneID)
			}
			return nil
		}
		// Dead pane (or explicit --restart): respawn it.
		args := []string{"-S", sock, "respawn-pane", "-k", "-t", p.PaneID}
		if root != "" {
			args = append(args, "-c", root)
		}
		args = append(args, runCmd...)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		rerr := exec.CommandContext(ctx, tmuxBin, args...).Run()
		if rerr == nil {
			_ = exec.CommandContext(ctx, tmuxBin, "-S", sock, "set-option", "-p", "-t", p.PaneID, "remain-on-exit", "on").Run()
		}
		cancel()
		if rerr != nil {
			return fmt.Errorf("respawn main agent pane %s: %w", p.PaneID, rerr)
		}
		if shouldFocus {
			_ = focusTmuxPane(tmuxBin, sock, p.PaneID)
		}
		return nil
	}

	// 2. Running manually in another pane of this same tmux server?
	if holder, locked := inspectAgentLock(stateDir); locked && holder != nil && holder.TmuxPane != "" && holder.TmuxSock == sock {
		for _, p := range panes {
			if p.PaneID == holder.TmuxPane && !p.Dead {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = exec.CommandContext(ctx, tmuxBin, "-S", sock, "set-option", "-p", "-t", p.PaneID, agentTmuxPaneOption, "1").Run()
				_ = exec.CommandContext(ctx, tmuxBin, "-S", sock, "set-option", "-p", "-t", p.PaneID, "remain-on-exit", "on").Run()
				if mode == agentTmuxRestart {
					args := []string{"-S", sock, "respawn-pane", "-k", "-t", p.PaneID}
					if root != "" {
						args = append(args, "-c", root)
					}
					args = append(args, runCmd...)
					_ = exec.CommandContext(ctx, tmuxBin, args...).Run()
				}
				cancel()
				pinAgentWindowToIndex(tmuxBin, sock, project, p.WindowID, p.WindowIndex, p.HasWinIndex, shouldFocus)
				if shouldFocus {
					_ = focusTmuxPane(tmuxBin, sock, p.PaneID)
				}
				return nil
			}
		}
	}

	// 3. Lazy auto-restore mode: only spawn if a pinned main session exists.
	if mode == agentTmuxEnsureIfExists && !hasPinnedMainSession(cfg, stateDir, root, pol, agentOverride) {
		return nil
	}

	// 4. Create dedicated window at index 1 running `ndi agent run --keepalive`.
	args := []string{
		"-S", sock, "new-window", "-b",
		"-P", "-F", "#{pane_id}\t#{window_id}\t#{window_index}",
		"-t", tmuxWindowTarget(project, defaultAgentWinIndex),
		"-n", winName,
	}
	if !shouldFocus {
		args = append(args, "-d")
	}
	if root != "" {
		args = append(args, "-c", root)
	}
	args = append(args, runCmd...)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	var stderrBuf bytes.Buffer
	cmd := exec.CommandContext(ctx, tmuxBin, args...)
	cmd.Stderr = &stderrBuf
	out, err := cmd.Output()
	cancel()
	if err != nil {
		return fmt.Errorf("tmux new-window: %v (%s)", err, strings.TrimSpace(stderrBuf.String()))
	}
	parts := strings.Split(strings.TrimRight(string(out), "\r\n"), "\t")
	if len(parts) >= 2 {
		paneID, winID := parts[0], parts[1]
		ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel2()
		_ = exec.CommandContext(ctx2, tmuxBin, "-S", sock, "set-window-option", "-t", winID, "automatic-rename", "off").Run()
		_ = exec.CommandContext(ctx2, tmuxBin, "-S", sock, "set-option", "-p", "-t", paneID, agentTmuxPaneOption, "1").Run()
		_ = exec.CommandContext(ctx2, tmuxBin, "-S", sock, "set-option", "-p", "-t", paneID, "remain-on-exit", "on").Run()
		if len(parts) >= 3 {
			if idx, ierr := strconv.Atoi(strings.TrimSpace(parts[2])); ierr == nil && idx != defaultAgentWinIndex {
				pinAgentWindowToIndex(tmuxBin, sock, project, winID, idx, true, shouldFocus)
			}
		}
	}
	return nil
}

// ensureProjectMainAgent ensures the project's permanent `agent` window exists
// inside its tmux session whenever an agent driver is configured. When focus is
// true, it also switches the tmux session to the main agent window/pane.
func ensureProjectMainAgent(cfg envCfg, project, root string, pol config.Policy, tmuxBin, tmuxSock string, focus bool) {
	stateDir := projectStateDir(cfg, project)
	st, _ := loadAgentState(stateDir)
	if _, err := resolveAgentDriver(pol, st, ""); err != nil {
		return
	}
	mode := agentTmuxEnsure
	if focus {
		mode = agentTmuxFocus
	}
	_ = ensureMainAgentTmux(cfg, project, root, pol, tmuxBin, tmuxSock, mode, "", defaultAgentWinName, nil)
}

// --- CLI entrypoint ---

func agentUsage() {
	fmt.Printf(`usage:
  ndi agent [run] [--project <name>] [--agent <name>] [--new] [--keepalive] [-- <agent-args...>]
  ndi agent spawn [--project <name>] [--agent <name>] [-- <agent-args...>]
  ndi agent tmux [--toggle | --focus | --menu | --restart | --ensure | --ensure-if-exists] [--project <name>] [--agent <name>] [--window <name>] [-- <agent-args...>]
  ndi agent status [--project <name>]
  ndi agent use <agent> [--project <name>]
  ndi agent pin [session-id] [--project <name>] [--agent <name>]
  ndi agent reset [--project <name>] [--agent <name>]

Supported agents: %s
`, strings.Join(supportedAgentNames(), ", "))
}

func cmdAgent(cfg envCfg, args []string) int {
	project := os.Getenv("NDI_PROJECT")
	agentOverride := ""
	winName := defaultAgentWinName
	spawnNew := false
	keepalive := false
	mode := agentTmuxFocus
	modeSet := false

	var rest []string
	var extraArgs []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			extraArgs = append(extraArgs, args[i+1:]...)
			break
		}
		switch args[i] {
		case "-h", "--help":
			agentUsage()
			return 0
		case "--project", "-p":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "ndi agent: --project requires a value")
				return 2
			}
			i++
			project = args[i]
		case "--agent", "-a":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "ndi agent: --agent requires a value")
				return 2
			}
			i++
			agentOverride = args[i]
		case "--window", "-w":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "ndi agent: --window requires a value")
				return 2
			}
			i++
			winName = args[i]
		case "--new":
			spawnNew = true
		case "--keepalive":
			keepalive = true
		case "--focus":
			mode = agentTmuxFocus
			modeSet = true
		case "--toggle":
			mode = agentTmuxToggle
			modeSet = true
		case "--restart":
			mode = agentTmuxRestart
			modeSet = true
		case "--menu":
			mode = agentTmuxMenu
			modeSet = true
		case "--ensure":
			mode = agentTmuxEnsure
			modeSet = true
		case "--ensure-if-exists":
			mode = agentTmuxEnsureIfExists
			modeSet = true
		default:
			rest = append(rest, args[i])
		}
	}

	sub := "run"
	if len(rest) > 0 {
		switch rest[0] {
		case "help":
			agentUsage()
			return 0
		case "run", "spawn", "tmux", "status", "use", "pin", "reset":
			sub = rest[0]
			rest = rest[1:]
		default:
			fmt.Fprintf(os.Stderr, "ndi agent: unknown subcommand %q\n", rest[0])
			agentUsage()
			return 2
		}
	}
	_ = modeSet

	if project == "" || !config.ValidName(project) {
		fmt.Fprintln(os.Stderr, "ndi agent: specify --project <name> or run inside an ndi project")
		return 2
	}

	pol := loadProjectPolicyBestEffort(cfg, project)
	root := resolveProjectRoot(project, pol)
	stateDir := projectStateDir(cfg, project)

	switch sub {
	case "run":
		if spawnNew {
			return runSideAgent(cfg, project, root, pol, agentOverride, extraArgs)
		}
		if keepalive {
			return runMainAgentKeepalive(cfg, project, root, pol, agentOverride, extraArgs)
		}
		return runMainAgent(cfg, project, root, pol, agentOverride, extraArgs)

	case "spawn":
		return runSideAgent(cfg, project, root, pol, agentOverride, extraArgs)

	case "tmux":
		tmuxBin, err := exec.LookPath("tmux")
		if err != nil {
			fmt.Fprintln(os.Stderr, "ndi agent tmux: tmux not found in PATH")
			return 1
		}
		sock := projectTmuxSocket(cfg, project)
		if err := ensureMainAgentTmux(cfg, project, root, pol, tmuxBin, sock, mode, agentOverride, winName, extraArgs); err != nil {
			fmt.Fprintf(os.Stderr, "ndi agent tmux: %v\n", err)
			return 1
		}
		return 0

	case "status":
		st, err := loadAgentState(stateDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ndi agent status: %v\n", err)
			return 1
		}
		drv, derr := resolveAgentDriver(pol, st, agentOverride)
		fmt.Printf("project: %s\n", project)
		if root != "" {
			fmt.Printf("root: %s\n", root)
		}
		if derr == nil {
			fmt.Printf("active agent: %s\n", drv.Name())
		} else {
			fmt.Printf("active agent: (unresolved: %v)\n", derr)
		}
		if holder, locked := inspectAgentLock(stateDir); locked && holder != nil {
			fmt.Printf("running: yes (%s, pid %d", holder.Agent, holder.PID)
			if holder.TmuxPane != "" {
				fmt.Printf(", pane %s", holder.TmuxPane)
			}
			fmt.Println(")")
		} else {
			fmt.Println("running: no")
		}
		if len(st.Sessions) == 0 {
			fmt.Println("pinned sessions: (none)")
		} else {
			fmt.Println("pinned sessions:")
			for _, name := range config.SortedKeys(st.Sessions) {
				sid := st.Sessions[name]
				status := "missing"
				if d, ok := getAgentDriver(name); ok && d.SessionExists(cfg.home, stateDir, root, sid) {
					status = "ok"
				}
				fmt.Printf("  %s: %s [%s]\n", name, sid, status)
			}
		}
		return 0

	case "use":
		if len(rest) != 1 {
			fmt.Fprintln(os.Stderr, "usage: ndi agent use <agent>")
			return 2
		}
		drv, ok := getAgentDriver(rest[0])
		if !ok {
			fmt.Fprintf(os.Stderr, "ndi agent use: unknown agent %q (supported: %s)\n", rest[0], strings.Join(supportedAgentNames(), ", "))
			return 2
		}
		st, _ := loadAgentState(stateDir)
		st.Agent = drv.Name()
		if err := saveAgentState(stateDir, st); err != nil {
			fmt.Fprintf(os.Stderr, "ndi agent use: %v\n", err)
			return 1
		}
		fmt.Printf("project %s: main agent set to %s\n", project, drv.Name())
		return 0

	case "pin":
		if len(rest) > 1 || (len(rest) == 1 && !validSessionID(rest[0])) {
			fmt.Fprintln(os.Stderr, "usage: ndi agent pin [session-id] [--agent <name>]")
			return 2
		}
		st, _ := loadAgentState(stateDir)
		drv, err := resolveAgentDriver(pol, st, agentOverride)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ndi agent pin: %v\n", err)
			return 1
		}
		var sid string
		if len(rest) == 1 {
			sid = rest[0]
			if !drv.SessionExists(cfg.home, stateDir, root, sid) {
				fmt.Fprintf(os.Stderr, "ndi agent pin: %s session %q not found for project %s\n", drv.Name(), sid, project)
				return 1
			}
		} else {
			ids, lerr := drv.ListSessions(cfg.home, stateDir, root)
			if lerr != nil || len(ids) == 0 {
				fmt.Fprintf(os.Stderr, "ndi agent pin: no %s sessions found for project %s\n", drv.Name(), project)
				return 1
			}
			sid = ids[0]
		}
		st.Agent = drv.Name()
		st.Sessions[drv.Name()] = sid
		if err := saveAgentState(stateDir, st); err != nil {
			fmt.Fprintf(os.Stderr, "ndi agent pin: %v\n", err)
			return 1
		}
		fmt.Printf("project %s: pinned %s main session -> %s\n", project, drv.Name(), sid)
		return 0

	case "reset":
		st, _ := loadAgentState(stateDir)
		drv, err := resolveAgentDriver(pol, st, agentOverride)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ndi agent reset: %v\n", err)
			return 1
		}
		delete(st.Sessions, drv.Name())
		if err := saveAgentState(stateDir, st); err != nil {
			fmt.Fprintf(os.Stderr, "ndi agent reset: %v\n", err)
			return 1
		}
		fmt.Printf("project %s: unpinned %s main session (session files kept)\n", project, drv.Name())
		return 0
	}
	return 0
}
