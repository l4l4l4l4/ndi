// ndi-broker runs the host-side inter-project agent communication broker daemon
// and provides the ask, send, and pick delegation CLI subcommands.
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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"ndi/internal/config"
	"ndi/internal/ctl"
	"ndi/internal/projects"
)

const (
	defaultAskTimeoutSec = 180
	defaultSendTimeout   = 35 * time.Second
	brokerStartupWait    = 25 * time.Second
)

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
	cfg      ctl.Env
	sockPath string
	ln       *net.UnixListener

	// Injectable hooks for deterministic unit tests.
	authorizeFn  func(pid uint32, op, target, preview string) (brokerAuthResult, error)
	ensureFn     func(target string) error
	targetSock   func(target string) string
	launchPickFn func() error

	mu      sync.Mutex
	waiting map[string]string // caller -> target for active synchronous ask
	wg      sync.WaitGroup
	closed  chan struct{}
}

func startAgentBroker(cfg ctl.Env, sockPath string) (*agentBroker, error) {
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
	b.targetSock = projects.MainAgentSockPath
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
	data, err := ctl.Request(b.cfg.Socket, "POST", "/query", payload, 130*time.Second)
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
	if _, err := os.Stat(filepath.Join(b.cfg.ConfigDir, "projects", target, "_project")); err == nil {
		return true
	}
	for _, it := range projects.Discover(b.cfg) {
		if it.Name == target {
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
			env = ctl.SetEnv(env, k, v)
		}
	}
	return env
}

func (b *agentBroker) launchPick() error {
	projBin, err := ctl.FindSiblingBin("ndi-project")
	if err != nil {
		projBin = "ndi-project"
	}
	cmd := exec.Command(projBin, "pick")
	env := mergeSystemdGraphicalEnv(os.Environ())
	env = ctl.UnsetEnv(env, "NDI_SCOPE")
	env = ctl.UnsetEnv(env, "NDI_PROJECT")
	env = ctl.UnsetEnv(env, "NDI_PROJECT_ROOT")
	cmd.Env = env
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("launch ndi-project pick: %w", err)
	}
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}

func (b *agentBroker) ensureTargetProject(target string) error {
	// Ensure project config exists if it is a discovered project directory.
	for _, it := range projects.Discover(b.cfg) {
		if it.Name == target {
			if _, _, err := projects.EnsureConfig(b.cfg, it.Name, it.Root); err != nil {
				return err
			}
			break
		}
	}
	projBin, err := ctl.FindSiblingBin("ndi-project")
	if err != nil {
		projBin = "ndi-project"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, projBin, "--ensure", target)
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
		items := projects.Discover(b.cfg)
		statuses := make(map[string]projects.LiveStatus, len(items))
		for _, it := range items {
			statuses[it.Name] = projects.ReadAgentStatus(it.Name)
		}
		projects.SortForPick(items, statuses)
		out := make([]brokerProjectInfo, 0, len(items))
		for _, it := range items {
			st := statuses[it.Name]
			info := brokerProjectInfo{
				Name:    it.Name,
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

		auth, err := b.authorizeFn(pid, req.Op, target, projects.ClipOneLine(msg, 80))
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

// --- Client RPC ---

func brokerRPC(cfg ctl.Env, req brokerReq, timeout time.Duration) (brokerResp, error) {
	sock := ctl.BrokerSocketPath(cfg.UID)
	c, err := net.DialTimeout("unix", sock, 5*time.Second)
	if err != nil {
		return brokerResp{}, fmt.Errorf("connect to ndi-broker (%s): %w (is ndi-broker running?)", sock, err)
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

func cmdBrokerMessage(cfg ctl.Env, op string, args []string) int {
	listMode := false
	jsonMode := false
	timeoutSec := defaultAskTimeoutSec

	var pos []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-h", "--help":
			fmt.Printf(`usage:
  ndi-broker %s <project> "<message>"    %s
  ndi-broker %s <project> -              Read message from stdin
  ndi-broker %s --list [--json]          List projects and live main-agent status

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
				fmt.Fprintf(os.Stderr, "ndi-broker %s: --timeout requires a value\n", op)
				return 2
			}
			i++
			v, err := strconv.Atoi(args[i])
			if err != nil || v <= 0 {
				fmt.Fprintf(os.Stderr, "ndi-broker %s: invalid timeout %q\n", op, args[i])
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
			fmt.Fprintf(os.Stderr, "ndi-broker %s: %v\n", op, err)
			return 1
		}
		if !resp.OK {
			fmt.Fprintf(os.Stderr, "ndi-broker %s: %s\n", op, resp.Error)
			return 1
		}
		if jsonMode {
			_ = json.NewEncoder(os.Stdout).Encode(resp)
			return 0
		}
		for _, p := range resp.Projects {
			if p.Running {
				age := projects.FormatShortAge(p.UpdatedAt)
				if p.Summary != "" {
					fmt.Printf("%-18s %-6s %-4s %s\n", p.Name, strings.ToUpper(p.State), age, projects.ClipOneLine(p.Summary, 60))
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
		fmt.Fprintf(os.Stderr, "usage: ndi-broker %s <project> <message> (or --list)\n", op)
		return 2
	}
	target := pos[0]
	var message string
	if len(pos) == 2 && pos[1] == "-" {
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ndi-broker %s: read stdin: %v\n", op, err)
			return 1
		}
		message = strings.TrimSpace(string(raw))
	} else {
		message = strings.TrimSpace(strings.Join(pos[1:], " "))
	}
	if message == "" {
		fmt.Fprintf(os.Stderr, "ndi-broker %s: empty message\n", op)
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
		fmt.Fprintf(os.Stderr, "ndi-broker %s: %v\n", op, err)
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
		fmt.Fprintf(os.Stderr, "ndi-broker %s: %s\n", op, resp.Error)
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

func cmdBrokerPick(cfg ctl.Env) int {
	resp, err := brokerRPC(cfg, brokerReq{Op: "pick"}, 10*time.Second)
	if err != nil {
		ctl.NotifyError(fmt.Sprintf("ndi-broker pick: cannot delegate from inside %s: %v", os.Getenv("NDI_SCOPE"), err))
		return 1
	}
	if !resp.OK {
		ctl.NotifyError(fmt.Sprintf("ndi-broker pick: broker rejected pick: %s", resp.Error))
		return 1
	}
	return 0
}

func cmdBrokerServe(cfg ctl.Env, sockOverride string) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	brokerSock := sockOverride
	if brokerSock == "" {
		rt := ctl.HostRuntimeDir(cfg.UID)
		brokerSock = filepath.Join(rt, "ndi-agent-broker.sock")
	}
	srv, err := startAgentBroker(cfg, brokerSock)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ndi-broker: %v\n", err)
		return 1
	}
	defer srv.Close()
	<-ctx.Done()
	return 0
}

func usage() {
	fmt.Print(`usage:
  ndi-broker [serve] [--sock <path>]       Run host-side inter-project agent broker daemon
  ndi-broker ask <project> "<message>"     Ask another project's live main agent session
  ndi-broker send <project> "<message>"    Send fire-and-forget message to another project's agent
  ndi-broker pick                          Delegate project picker launch to host broker daemon
`)
}

func run(cfg ctl.Env, args []string) int {
	if len(args) == 0 {
		return cmdBrokerServe(cfg, "")
	}
	switch args[0] {
	case "-h", "--help", "help":
		usage()
		return 0
	case "serve":
		sock := ""
		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "-h", "--help":
				usage()
				return 0
			case "--sock":
				if i+1 >= len(args) {
					fmt.Fprintln(os.Stderr, "ndi-broker serve: --sock requires a value")
					return 2
				}
				i++
				sock = args[i]
			default:
				fmt.Fprintf(os.Stderr, "ndi-broker serve: unknown arg %q\n", args[i])
				return 2
			}
		}
		return cmdBrokerServe(cfg, sock)
	case "--sock":
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "ndi-broker: --sock requires a value")
			return 2
		}
		return cmdBrokerServe(cfg, args[1])
	case "ask", "send":
		return cmdBrokerMessage(cfg, args[0], args[1:])
	case "pick":
		return cmdBrokerPick(cfg)
	default:
		fmt.Fprintf(os.Stderr, "ndi-broker: unknown subcommand %q\n", args[0])
		usage()
		return 2
	}
}

func main() {
	os.Exit(run(ctl.LoadEnv(), os.Args[1:]))
}
