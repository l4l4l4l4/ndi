package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"ndi/internal/config"
)

const (
	defaultAskTimeoutSec = 180
	defaultSendTimeout   = 35 * time.Second
	brokerStartupWait    = 25 * time.Second
)

func projectRuntimeDir(project string) string {
	return filepath.Join("/tmp/ndi", "project-"+project, "run")
}

func projectMainSockPath(project string) string {
	return filepath.Join(projectRuntimeDir(project), "agy-main.sock")
}

func projectStatusPath(project string) string {
	return filepath.Join(projectRuntimeDir(project), "agy-status.json")
}

func projectAckPath(project string) string {
	return filepath.Join(projectRuntimeDir(project), "agy-ack")
}

func brokerSocketPath(cfg envCfg) string {
	if p := strings.TrimSpace(os.Getenv("NDI_AGENT_BROKER")); p != "" {
		return p
	}
	return fmt.Sprintf("/run/user/%d/ndi-agent-broker.sock", cfg.uid)
}

// --- Live agent status (shared by `ndi pick` and broker `--list`) ---

type agentLiveStatus struct {
	PID            int     `json:"pid"`
	State          string  `json:"state"`
	Summary        string  `json:"summary"`
	Turns          int     `json:"turns"`
	CtxPct         int     `json:"ctx_pct"`
	SessionID      string  `json:"session_id"`
	UpdatedAt      float64 `json:"updated_at"`
	Alive          bool    `json:"-"`
	EffectiveState string  `json:"-"`
	LastInputAt    float64 `json:"-"`
	HasLastInput   bool    `json:"-"`
}

func readProjectAgentStatus(project string) agentLiveStatus {
	raw, err := os.ReadFile(projectStatusPath(project))
	if err != nil {
		return agentLiveStatus{}
	}
	var st agentLiveStatus
	if json.Unmarshal(raw, &st) != nil {
		return agentLiveStatus{}
	}
	if st.PID <= 0 || syscall.Kill(st.PID, 0) != nil {
		return agentLiveStatus{}
	}
	st.Alive = true
	st.EffectiveState = st.State
	if st.EffectiveState == "" {
		st.EffectiveState = "idle"
	}
	if st.EffectiveState == "done" || st.EffectiveState == "error" {
		if ackRaw, err := os.ReadFile(projectAckPath(project)); err == nil {
			if ackTS, perr := strconv.ParseFloat(strings.TrimSpace(string(ackRaw)), 64); perr == nil && ackTS >= st.UpdatedAt {
				st.EffectiveState = "idle"
			}
		}
	}
	return st
}

func ackProjectAgentStatus(project string) {
	p := projectAckPath(project)
	_ = os.MkdirAll(filepath.Dir(p), 0700)
	ts := fmt.Sprintf("%.6f\n", float64(time.Now().UnixNano())/1e9)
	_ = os.WriteFile(p, []byte(ts), 0600)
}

func formatShortAge(updatedAt float64) string {
	if updatedAt <= 0 {
		return ""
	}
	d := time.Since(time.Unix(int64(updatedAt), 0))
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

func formatHumanAge(ts float64) string {
	if ts <= 0 {
		return ""
	}
	d := time.Since(time.Unix(int64(ts), 0))
	if d < 0 {
		d = 0
	}
	switch {
	case d < 5*time.Second:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		h := int(d.Hours())
		m := int(d.Minutes()) % 60
		if h < 10 && m > 0 {
			return fmt.Sprintf("%dh %dm ago", h, m)
		}
		return fmt.Sprintf("%dh ago", h)
	case d < 30*24*time.Hour:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	case d < 365*24*time.Hour:
		return fmt.Sprintf("%dmo ago", int(d.Hours()/(24*30)))
	default:
		return fmt.Sprintf("%dy ago", int(d.Hours()/(24*365)))
	}
}

func statusLastInputTS(st agentLiveStatus) float64 {
	if st.HasLastInput {
		return st.LastInputAt
	}
	if st.LastInputAt > 0 {
		return st.LastInputAt
	}
	if st.Alive && st.UpdatedAt > 0 {
		return st.UpdatedAt
	}
	return 0
}

func projectHumanActivityPath(project string) string {
	return filepath.Join(projectRuntimeDir(project), "human-activity")
}

func readCachedHumanActivity(project string) float64 {
	raw, err := os.ReadFile(projectHumanActivityPath(project))
	if err != nil {
		return 0
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

func writeCachedHumanActivity(project string, ts float64) {
	if ts <= 0 {
		return
	}
	p := projectHumanActivityPath(project)
	_ = os.MkdirAll(filepath.Dir(p), 0700)
	_ = os.WriteFile(p, []byte(fmt.Sprintf("%d\n", int64(ts))), 0600)
}

func parseTmuxHumanActivity(raw string) float64 {
	parts := strings.Split(strings.TrimRight(raw, "\r\n"), "\t")
	if len(parts) < 3 {
		return 0
	}
	created, _ := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
	activity, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
	if err != nil || activity <= 0 {
		return 0
	}
	lastAttached := strings.TrimSpace(parts[2])
	if lastAttached == "" && activity <= created {
		return 0
	}
	return float64(activity)
}

func lastProjectTmuxInputActivity(cfg envCfg, tmuxBin, project string) float64 {
	projTmp := filepath.Join("/tmp/ndi", "project-"+project)
	cached := readCachedHumanActivity(project)
	if _, err := os.Stat(filepath.Join(projTmp, "frozen")); err == nil {
		return cached
	}
	if tmuxBin == "" {
		return cached
	}
	sock := filepath.Join(projTmp, fmt.Sprintf("tmux-%d", cfg.uid), "default")
	if _, err := os.Stat(sock); err != nil {
		return cached
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(
		ctx, tmuxBin, "-S", sock, "display-message", "-p", "-t", tmuxSessionTarget(project),
		"#{session_created}\t#{session_activity}\t#{session_last_attached}",
	).Output()
	if err != nil {
		return cached
	}
	if ts := parseTmuxHumanActivity(string(out)); ts > 0 {
		if ts > cached {
			writeCachedHumanActivity(project, ts)
			return ts
		}
	}
	return cached
}

func lastProjectAgentSessionActivity(cfg envCfg, project string) float64 {
	stateDir := projectStateDir(cfg, project)
	var best float64

	// 1. Check agy-freehand sessions (only sessions with turns > 0).
	sessRoot := filepath.Join(stateDir, "agy-freehand", "sessions")
	if entries, err := os.ReadDir(sessRoot); err == nil {
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			metaPath := filepath.Join(sessRoot, ent.Name(), "meta.json")
			st, serr := os.Stat(metaPath)
			if serr != nil {
				continue
			}
			mtime := float64(st.ModTime().Unix())
			if mtime+1 < best {
				continue
			}
			raw, rerr := os.ReadFile(metaPath)
			if rerr != nil {
				continue
			}
			var meta struct {
				Turns     int     `json:"turns"`
				UpdatedAt float64 `json:"updated_at"`
			}
			if json.Unmarshal(raw, &meta) != nil || meta.Turns <= 0 {
				continue
			}
			ts := meta.UpdatedAt
			if ts <= 0 {
				ts = mtime
			}
			if ts > best {
				best = ts
			}
		}
	}

	// 2. Check pinned freehand session if present.
	if st, err := loadAgentState(stateDir); err == nil {
		if sid := st.Sessions["freehand"]; validSessionID(sid) {
			fhRoot := freehandDriver{}.sessionsRoot(cfg.home)
			metaPath := filepath.Join(fhRoot, sid, ".state", "meta.json")
			if fi, serr := os.Stat(metaPath); serr == nil {
				if ts := float64(fi.ModTime().Unix()); ts > best {
					best = ts
				}
			}
		}
	}

	return best
}

func collectProjectPickStatuses(cfg envCfg, items []projItem) map[string]agentLiveStatus {
	tmuxBin, _ := exec.LookPath("tmux")
	statuses := make(map[string]agentLiveStatus, len(items))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, it := range items {
		wg.Add(1)
		go func(it projItem) {
			defer wg.Done()
			st := readProjectAgentStatus(it.name)
			var last float64
			if st.Alive && st.State != "" && st.State != "idle" && st.UpdatedAt > last {
				last = st.UpdatedAt
			}
			if ts := lastProjectAgentSessionActivity(cfg, it.name); ts > last {
				last = ts
			}
			if ts := lastProjectTmuxInputActivity(cfg, tmuxBin, it.name); ts > last {
				last = ts
			}
			st.LastInputAt = last
			st.HasLastInput = true
			mu.Lock()
			statuses[it.name] = st
			mu.Unlock()
		}(it)
	}
	wg.Wait()
	return statuses
}

func agentStatePriority(st agentLiveStatus) int {
	if !st.Alive {
		return 3
	}
	switch st.EffectiveState {
	case "error", "done":
		return 0
	case "busy":
		return 1
	default:
		return 2
	}
}

func sortProjectsForPick(items []projItem, statuses map[string]agentLiveStatus) {
	sort.SliceStable(items, func(i, j int) bool {
		si := statuses[items[i].name]
		sj := statuses[items[j].name]
		pi := agentStatePriority(si)
		pj := agentStatePriority(sj)
		if pi != pj {
			return pi < pj
		}
		ti := statusLastInputTS(si)
		tj := statusLastInputTS(sj)
		if ti != tj {
			return ti > tj
		}
		return items[i].name < items[j].name
	})
}

func clipOneLine(s string, maxRunes int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	if maxRunes <= 1 {
		return "…"
	}
	return strings.TrimSpace(string(r[:maxRunes-1])) + "…"
}

func shouldFocusAgentOnPick(st agentLiveStatus) bool {
	return st.Alive && (st.EffectiveState == "done" || st.EffectiveState == "error")
}

func delegatePickToBroker(cfg envCfg) int {
	resp, err := brokerRPC(cfg, brokerReq{Op: "pick"}, 10*time.Second)
	if err != nil {
		notifyError(fmt.Sprintf("ndi pick: cannot delegate from inside %s: %v", os.Getenv("NDI_SCOPE"), err))
		return 1
	}
	if !resp.OK {
		notifyError(fmt.Sprintf("ndi pick: broker rejected pick: %s", resp.Error))
		return 1
	}
	return 0
}

func formatPickProjectLine(it projItem, st agentLiveStatus, _ string) string {
	age := formatHumanAge(statusLastInputTS(st))
	withAge := func(prefix string) string {
		if age != "" {
			return prefix + "  " + age
		}
		return prefix
	}
	if !st.Alive {
		return withAge("  " + it.name)
	}
	switch st.EffectiveState {
	case "done":
		return withAge("● " + it.name + "  DONE")
	case "error":
		return withAge("✖ " + it.name + "  ERR")
	case "busy":
		return withAge("◐ " + it.name + "  BUSY")
	default:
		return withAge("○ " + it.name + "  IDLE")
	}
}

// --- Inter-project Agent Broker Server ---

type brokerReq struct {
	Op         string `json:"op"`
	Target     string `json:"target,omitempty"`
	Message    string `json:"message,omitempty"`
	TimeoutSec int    `json:"timeout_sec,omitempty"`
}

type brokerProjectInfo struct {
	Name      string  `json:"name"`
	Running   bool    `json:"running"`
	State     string  `json:"state"`
	Summary   string  `json:"summary,omitempty"`
	Turns     int     `json:"turns,omitempty"`
	CtxPct    int     `json:"ctx_pct,omitempty"`
	UpdatedAt float64 `json:"updated_at,omitempty"`
}

type brokerResp struct {
	OK       bool                `json:"ok"`
	Error    string              `json:"error,omitempty"`
	From     string              `json:"from,omitempty"`
	Target   string              `json:"target,omitempty"`
	Reply    string              `json:"reply,omitempty"`
	Queued   bool                `json:"queued,omitempty"`
	Projects []brokerProjectInfo `json:"projects,omitempty"`
}

type brokerAuthResult struct {
	Allow      bool   `json:"allow"`
	CallerKind string `json:"caller_kind"`
	CallerName string `json:"caller_name"`
	Unconfined bool   `json:"unconfined"`
}

type agentBroker struct {
	cfg      envCfg
	sockPath string
	ln       *net.UnixListener

	// Injectable hooks for deterministic unit tests
	authorizeFn  func(pid uint32, op, target, preview string) (brokerAuthResult, error)
	ensureFn     func(target string) error
	targetSock   func(target string) string
	launchPickFn func() error

	mu      sync.Mutex
	waiting map[string]string // caller -> target for active synchronous ask
	wg      sync.WaitGroup
	closed  chan struct{}
}

func startAgentBroker(cfg envCfg, sockPath string) (*agentBroker, error) {
	_ = os.MkdirAll(filepath.Dir(sockPath), 0700)
	_ = os.Remove(sockPath)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, err
	}
	b := &agentBroker{
		cfg:      cfg,
		sockPath: sockPath,
		ln:       ln,
		waiting:  make(map[string]string),
		closed:   make(chan struct{}),
	}
	b.authorizeFn = b.authorizeViaDaemon
	b.ensureFn = b.ensureTargetProject
	b.targetSock = projectMainSockPath
	b.launchPickFn = b.launchPick
	b.wg.Add(1)
	go b.acceptLoop()
	return b, nil
}

func (b *agentBroker) Close() error {
	select {
	case <-b.closed:
		return nil
	default:
		close(b.closed)
	}
	err := b.ln.Close()
	_ = os.Remove(b.sockPath)
	b.wg.Wait()
	return err
}

func (b *agentBroker) acceptLoop() {
	defer b.wg.Done()
	for {
		c, err := b.ln.AcceptUnix()
		if err != nil {
			select {
			case <-b.closed:
				return
			default:
				continue
			}
		}
		b.wg.Add(1)
		go func(conn *net.UnixConn) {
			defer b.wg.Done()
			defer conn.Close()
			b.serveConn(conn)
		}(c)
	}
}

func unixPeerCred(conn *net.UnixConn) (uid, pid uint32, ok bool) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, 0, false
	}
	var ucred *syscall.Ucred
	_ = raw.Control(func(fd uintptr) {
		ucred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if ucred == nil || ucred.Pid <= 0 {
		return 0, 0, false
	}
	return ucred.Uid, uint32(ucred.Pid), true
}

func writeBrokerResp(w io.Writer, resp brokerResp) {
	data, err := json.Marshal(resp)
	if err != nil {
		return
	}
	_, _ = w.Write(append(data, '\n'))
}

func (b *agentBroker) authorizeViaDaemon(pid uint32, op, target, preview string) (brokerAuthResult, error) {
	args := []string{target}
	if preview != "" {
		args = append(args, preview)
	}
	payload, err := json.Marshal(map[string]any{
		"type":      "agent",
		"operation": op,
		"args":      args,
		"pid":       pid,
	})
	if err != nil {
		return brokerAuthResult{}, err
	}
	data, err := ctlRequest(b.cfg.socket, "POST", "/query", payload, 130*time.Second)
	if err != nil {
		return brokerAuthResult{}, err
	}
	var res brokerAuthResult
	if err := json.Unmarshal(data, &res); err != nil {
		return brokerAuthResult{}, err
	}
	return res, nil
}

func (b *agentBroker) projectKnown(target string) bool {
	if !config.ValidName(target) {
		return false
	}
	if _, err := os.Stat(filepath.Join(b.cfg.configDir, "projects", target, "_project")); err == nil {
		return true
	}
	for _, it := range discoverProjects(b.cfg) {
		if it.name == target {
			return true
		}
	}
	return false
}

func mergeSystemdGraphicalEnv(env []string) []string {
	sc, err := exec.LookPath("systemctl")
	if err != nil {
		return env
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, sc, "--user", "show-environment").Output()
	if err != nil {
		return env
	}
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || v == "" {
			continue
		}
		switch k {
		case "WAYLAND_DISPLAY", "SWAYSOCK", "DISPLAY", "XDG_CURRENT_DESKTOP":
			env = setEnv(env, k, v)
		}
	}
	return env
}

func (b *agentBroker) launchPick() error {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		exe = ndiSelfCommand()
	}
	cmd := exec.Command(exe, "pick")
	env := mergeSystemdGraphicalEnv(os.Environ())
	env = unsetEnv(env, "NDI_SCOPE")
	env = unsetEnv(env, "NDI_PROJECT")
	env = unsetEnv(env, "NDI_PROJECT_ROOT")
	cmd.Env = env
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("launch ndi pick: %w", err)
	}
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}

func (b *agentBroker) ensureTargetProject(target string) error {
	// Ensure project config exists if it is a discovered project directory.
	for _, it := range discoverProjects(b.cfg) {
		if it.name == target {
			if _, _, err := ensureProjectConfig(b.cfg, it.name, it.root); err != nil {
				return err
			}
			break
		}
	}
	exe, err := os.Executable()
	if err != nil || exe == "" {
		exe = ndiSelfCommand()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "project", "--ensure", target)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("auto-start %s: %v (%s)", target, err, msg)
		}
		return fmt.Errorf("auto-start %s: %w", target, err)
	}
	return nil
}

func (b *agentBroker) registerWait(from, target string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	// Follow existing wait chain starting at target; if we reach from, it's a cycle.
	chain := []string{from, target}
	cur := target
	for i := 0; i < 32; i++ {
		next, ok := b.waiting[cur]
		if !ok {
			break
		}
		chain = append(chain, next)
		if next == from {
			return fmt.Errorf("deadlock cycle detected: %s", strings.Join(chain, " -> "))
		}
		cur = next
	}
	b.waiting[from] = target
	return nil
}

func (b *agentBroker) unregisterWait(from string) {
	b.mu.Lock()
	delete(b.waiting, from)
	b.mu.Unlock()
}

func pingMainAgentSock(sockPath string, timeout time.Duration) bool {
	c, err := net.DialTimeout("unix", sockPath, timeout)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write([]byte("{\"op\":\"ping\"}\n")); err != nil {
		return false
	}
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return false
	}
	var resp struct {
		OK bool `json:"ok"`
	}
	return json.Unmarshal(line, &resp) == nil && resp.OK
}

func sendToMainAgentSock(sockPath, from, message string, wait bool, timeout time.Duration) (brokerResp, error) {
	c, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		return brokerResp{}, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	payload, err := json.Marshal(map[string]any{
		"op":      "message",
		"from":    from,
		"message": message,
		"wait":    wait,
	})
	if err != nil {
		return brokerResp{}, err
	}
	if _, err := c.Write(append(payload, '\n')); err != nil {
		return brokerResp{}, err
	}
	line, err := bufio.NewReaderSize(c, 64*1024).ReadBytes('\n')
	if err != nil {
		return brokerResp{}, err
	}
	var resp brokerResp
	if err := json.Unmarshal(line, &resp); err != nil {
		return brokerResp{}, err
	}
	return resp, nil
}

func (b *agentBroker) serveConn(c *net.UnixConn) {
	uid, pid, ok := unixPeerCred(c)
	if !ok || uid != uint32(os.Getuid()) {
		writeBrokerResp(c, brokerResp{OK: false, Error: "unauthorized peer"})
		return
	}

	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := bufio.NewReader(io.LimitReader(c, 4<<20)).ReadBytes('\n')
	if err != nil {
		writeBrokerResp(c, brokerResp{OK: false, Error: "invalid request"})
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	var req brokerReq
	if err := json.Unmarshal(line, &req); err != nil {
		writeBrokerResp(c, brokerResp{OK: false, Error: "invalid json"})
		return
	}

	switch req.Op {
	case "pick":
		if err := b.launchPickFn(); err != nil {
			writeBrokerResp(c, brokerResp{OK: false, Error: err.Error()})
			return
		}
		writeBrokerResp(c, brokerResp{OK: true})
		return

	case "list":
		items := discoverProjects(b.cfg)
		statuses := make(map[string]agentLiveStatus, len(items))
		for _, it := range items {
			statuses[it.name] = readProjectAgentStatus(it.name)
		}
		sortProjectsForPick(items, statuses)
		out := make([]brokerProjectInfo, 0, len(items))
		for _, it := range items {
			st := statuses[it.name]
			info := brokerProjectInfo{
				Name:    it.name,
				Running: st.Alive,
				State:   "offline",
			}
			if st.Alive {
				info.State = st.EffectiveState
				info.Summary = st.Summary
				info.Turns = st.Turns
				info.CtxPct = st.CtxPct
				info.UpdatedAt = st.UpdatedAt
			}
			out = append(out, info)
		}
		writeBrokerResp(c, brokerResp{OK: true, Projects: out})
		return

	case "ask", "send":
		target := strings.TrimSpace(req.Target)
		msg := strings.TrimSpace(req.Message)
		if !config.ValidName(target) {
			writeBrokerResp(c, brokerResp{OK: false, Error: fmt.Sprintf("invalid target project %q", target)})
			return
		}
		if msg == "" {
			writeBrokerResp(c, brokerResp{OK: false, Error: "empty message"})
			return
		}
		if !b.projectKnown(target) {
			writeBrokerResp(c, brokerResp{OK: false, Error: fmt.Sprintf("unknown project %q", target)})
			return
		}

		auth, err := b.authorizeFn(pid, req.Op, target, clipOneLine(msg, 80))
		if err != nil {
			writeBrokerResp(c, brokerResp{OK: false, Error: fmt.Sprintf("authorization error: %v", err)})
			return
		}
		if !auth.Allow {
			writeBrokerResp(c, brokerResp{OK: false, Error: fmt.Sprintf("permission denied for %s -> %s", auth.CallerName, target)})
			return
		}

		from := "host"
		if !auth.Unconfined {
			if auth.CallerName == "" {
				writeBrokerResp(c, brokerResp{OK: false, Error: "could not identify caller project"})
				return
			}
			from = auth.CallerName
		}
		if from == target {
			writeBrokerResp(c, brokerResp{OK: false, Error: "cannot send broker message to own project"})
			return
		}

		wait := req.Op == "ask"
		if wait {
			if err := b.registerWait(from, target); err != nil {
				writeBrokerResp(c, brokerResp{OK: false, Error: err.Error()})
				return
			}
			defer b.unregisterWait(from)
		}

		sock := b.targetSock(target)
		if !pingMainAgentSock(sock, 1200*time.Millisecond) {
			if err := b.ensureFn(target); err != nil {
				writeBrokerResp(c, brokerResp{OK: false, Error: err.Error()})
				return
			}
			deadline := time.Now().Add(brokerStartupWait)
			ready := false
			for time.Now().Before(deadline) {
				if pingMainAgentSock(sock, time.Second) {
					ready = true
					break
				}
				time.Sleep(250 * time.Millisecond)
			}
			if !ready {
				writeBrokerResp(c, brokerResp{OK: false, Error: fmt.Sprintf("timed out waiting for %s main agent to start", target)})
				return
			}
		}

		timeout := defaultSendTimeout
		if wait {
			sec := req.TimeoutSec
			if sec <= 0 {
				sec = defaultAskTimeoutSec
			}
			timeout = time.Duration(sec) * time.Second
		}
		resp, err := sendToMainAgentSock(sock, from, msg, wait, timeout)
		if err != nil {
			writeBrokerResp(c, brokerResp{OK: false, Error: fmt.Sprintf("agent %s error: %v", target, err)})
			return
		}
		resp.From = from
		resp.Target = target
		writeBrokerResp(c, resp)
		return

	default:
		writeBrokerResp(c, brokerResp{OK: false, Error: fmt.Sprintf("unknown op %q", req.Op)})
	}
}

// --- CLI: `ndi ask` / `ndi send` ---

func brokerRPC(cfg envCfg, req brokerReq, timeout time.Duration) (brokerResp, error) {
	sock := brokerSocketPath(cfg)
	c, err := net.DialTimeout("unix", sock, 5*time.Second)
	if err != nil {
		return brokerResp{}, fmt.Errorf("connect to ndi agent broker (%s): %w (is ndi-prompt running?)", sock, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	payload, err := json.Marshal(req)
	if err != nil {
		return brokerResp{}, err
	}
	if _, err := c.Write(append(payload, '\n')); err != nil {
		return brokerResp{}, err
	}
	line, err := bufio.NewReaderSize(c, 64*1024).ReadBytes('\n')
	if err != nil {
		return brokerResp{}, err
	}
	var resp brokerResp
	if err := json.Unmarshal(line, &resp); err != nil {
		return brokerResp{}, err
	}
	return resp, nil
}

func cmdBrokerMessage(cfg envCfg, op string, args []string) int {
	listMode := false
	jsonMode := false
	timeoutSec := defaultAskTimeoutSec

	var pos []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-h", "--help":
			fmt.Printf(`usage:
  ndi %s <project> "<message>"    %s
  ndi %s <project> -              Read message from stdin
  ndi %s --list [--json]          List projects and live main-agent status

flags:
  --timeout <sec>   Wait timeout in seconds for ask (default %d)
  --json            Output raw JSON response
`, op, map[string]string{
				"ask":  "Ask another project's live main agent session and wait for its reply",
				"send": "Send a message to another project's live main agent session (fire-and-forget)",
			}[op], op, op, defaultAskTimeoutSec)
			return 0
		case "--list", "-l":
			listMode = true
		case "--json":
			jsonMode = true
		case "--timeout", "-t":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "ndi %s: --timeout requires a value\n", op)
				return 2
			}
			i++
			v, err := strconv.Atoi(args[i])
			if err != nil || v <= 0 {
				fmt.Fprintf(os.Stderr, "ndi %s: invalid timeout %q\n", op, args[i])
				return 2
			}
			timeoutSec = v
		case "--":
			pos = append(pos, args[i+1:]...)
			i = len(args)
		default:
			pos = append(pos, args[i])
		}
	}

	if listMode {
		resp, err := brokerRPC(cfg, brokerReq{Op: "list"}, 10*time.Second)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ndi %s: %v\n", op, err)
			return 1
		}
		if !resp.OK {
			fmt.Fprintf(os.Stderr, "ndi %s: %s\n", op, resp.Error)
			return 1
		}
		if jsonMode {
			_ = json.NewEncoder(os.Stdout).Encode(resp)
			return 0
		}
		for _, p := range resp.Projects {
			if p.Running {
				age := formatShortAge(p.UpdatedAt)
				if p.Summary != "" {
					fmt.Printf("%-18s %-6s %-4s %s\n", p.Name, strings.ToUpper(p.State), age, clipOneLine(p.Summary, 60))
				} else {
					fmt.Printf("%-18s %-6s %s\n", p.Name, strings.ToUpper(p.State), age)
				}
			} else {
				fmt.Printf("%-18s offline\n", p.Name)
			}
		}
		return 0
	}

	if len(pos) < 2 {
		fmt.Fprintf(os.Stderr, "usage: ndi %s <project> <message> (or --list)\n", op)
		return 2
	}
	target := pos[0]
	var message string
	if len(pos) == 2 && pos[1] == "-" {
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ndi %s: read stdin: %v\n", op, err)
			return 1
		}
		message = strings.TrimSpace(string(raw))
	} else {
		message = strings.TrimSpace(strings.Join(pos[1:], " "))
	}
	if message == "" {
		fmt.Fprintf(os.Stderr, "ndi %s: empty message\n", op)
		return 2
	}

	// Include extra headroom for interactive fuzzel prompt (120s) + agent startup (25s).
	rpcTimeout := time.Duration(timeoutSec)*time.Second + 150*time.Second
	if op == "send" {
		rpcTimeout = 160 * time.Second
	}
	resp, err := brokerRPC(cfg, brokerReq{
		Op:         op,
		Target:     target,
		Message:    message,
		TimeoutSec: timeoutSec,
	}, rpcTimeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ndi %s: %v\n", op, err)
		return 1
	}
	if jsonMode {
		_ = json.NewEncoder(os.Stdout).Encode(resp)
		if !resp.OK {
			return 1
		}
		return 0
	}
	if !resp.OK {
		fmt.Fprintf(os.Stderr, "ndi %s: %s\n", op, resp.Error)
		return 1
	}
	if op == "ask" {
		fmt.Println(resp.Reply)
	} else if resp.Queued {
		fmt.Printf("queued for %s\n", target)
	} else {
		fmt.Printf("sent to %s\n", target)
	}
	return 0
}

func cmdBroker(cfg envCfg) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	rt := hostRuntimeDir(cfg)
	brokerSock := filepath.Join(rt, "ndi-agent-broker.sock")
	srv, err := startAgentBroker(cfg, brokerSock)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ndi broker: %v\n", err)
		return 1
	}
	defer srv.Close()
	<-ctx.Done()
	return 0
}
