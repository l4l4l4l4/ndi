// ndi (Nix Desktop Isolation) — single unified CLI for GUI app sandboxing,
// CLI project isolation, project picking, interactive TOMOYO prompts, and auditing.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ndi/internal/tomoyo"
)

const (
	defaultSocket = "/run/ndi/ctl.sock"
	wrapperBinDir = "/run/current-system/ndi/bin"
	seedsDir      = "/etc/ndi/seeds"
	tomoyoExecBin = "ndi-tomoyo-exec"
	pickPathBin   = "ndi-pick-path"
)

type envCfg struct {
	home            string
	uid             int
	configDir       string
	projectsDir     string
	projectDefaults string
	appDefaults     string
	hooksDir        string
	socket          string
	suspendTimeout  int
}

func loadEnv() envCfg {
	home, _ := os.UserHomeDir()
	cfgDir := os.Getenv("NDI_CONFIG_DIR")
	if cfgDir == "" {
		cfgDir = filepath.Join(home, ".config/ndi")
	}
	projDir := os.Getenv("NDI_PROJECTS_DIR")
	if projDir == "" {
		projDir = filepath.Join(home, "projects")
	}
	projDef := os.Getenv("NDI_PROJECT_DEFAULTS")
	if projDef == "" {
		projDef = "/etc/ndi/defaults/project"
	}
	appDef := os.Getenv("NDI_APP_DEFAULTS")
	if appDef == "" {
		appDef = "/etc/ndi/defaults/app"
	}
	hooksDir := os.Getenv("NDI_HOOKS_DIR")
	if hooksDir == "" {
		hooksDir = "/etc/ndi/hooks"
	}
	sock := os.Getenv("NDI_SOCKET")
	if sock == "" {
		sock = defaultSocket
	}
	suspendTimeout := 60
	if raw := strings.TrimSpace(os.Getenv("NDI_SUSPEND_TIMEOUT")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			suspendTimeout = n
		}
	}
	return envCfg{
		home:            home,
		uid:             os.Getuid(),
		configDir:       cfgDir,
		projectsDir:     projDir,
		projectDefaults: projDef,
		appDefaults:     appDef,
		hooksDir:        hooksDir,
		socket:          sock,
		suspendTimeout:  suspendTimeout,
	}
}

func notifyError(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	if os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("DISPLAY") != "" {
		if bin, err := exec.LookPath("notify-send"); err == nil {
			_ = exec.Command(bin, "--urgency=critical", "ndi", msg).Run()
		}
	}
}

func ctlTransport(sock string, keepAlive bool) *http.Transport {
	tr := &http.Transport{
		DisableKeepAlives: !keepAlive,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}
	if keepAlive {
		tr.IdleConnTimeout = 30 * time.Second
		tr.MaxIdleConns = 4
		tr.MaxIdleConnsPerHost = 4
	}
	return tr
}

func ctlClient(sock string, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: ctlTransport(sock, false),
	}
}

func ctlRequestWithClient(client *http.Client, method, path string, body []byte) ([]byte, error) {
	req, err := http.NewRequest(method, "http://ndi"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s", strings.TrimSpace(string(data)))
	}
	return data, nil
}

func ctlRequest(sock, method, path string, body []byte, timeout time.Duration) ([]byte, error) {
	client := ctlClient(sock, timeout)
	if tr, ok := client.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}
	return ctlRequestWithClient(client, method, path, body)
}

// requireDaemonReady checks that TOMOYO and ndi-daemon are active without forcing a full policy sync.
func requireDaemonReady(cfg envCfg) error {
	if _, err := os.Stat(tomoyo.SelfDomainPath); err != nil {
		msg := "ndi: TOMOYO kernel not active yet — reboot into the new NixOS generation."
		notifyError(msg)
		return errors.New(msg)
	}
	if _, err := ctlRequest(cfg.socket, "GET", "/status", nil, 5*time.Second); err != nil {
		msg := fmt.Sprintf("ndi: ndi-daemon is not ready (%v). If you just enabled services.ndi, reboot into the new NixOS generation.", err)
		notifyError(msg)
		return errors.New(msg)
	}
	return nil
}

// requireActive fails closed with a clear message if TOMOYO or ndi-daemon isn't active yet.
func requireActive(cfg envCfg) error {
	if _, err := os.Stat(tomoyo.SelfDomainPath); err != nil {
		msg := "ndi: TOMOYO kernel not active yet — reboot into the new NixOS generation."
		notifyError(msg)
		return errors.New(msg)
	}
	if _, err := ctlRequest(cfg.socket, "POST", "/sync", nil, 15*time.Second); err != nil {
		msg := fmt.Sprintf("ndi: ndi-daemon is not ready (%v). If you just enabled services.ndi, reboot into the new NixOS generation.", err)
		notifyError(msg)
		return errors.New(msg)
	}
	return nil
}

func stripWrapperPath(env []string) []string {
	var out []string
	for _, e := range env {
		if strings.HasPrefix(e, "PATH=") {
			parts := strings.Split(strings.TrimPrefix(e, "PATH="), ":")
			var kept []string
			for _, p := range parts {
				if p != wrapperBinDir && p != "" {
					kept = append(kept, p)
				}
			}
			out = append(out, "PATH="+strings.Join(kept, ":"))
		} else {
			out = append(out, e)
		}
	}
	return out
}

func setEnv(env []string, key, val string) []string {
	prefix := key + "="
	for i, e := range env {
		if strings.HasPrefix(e, prefix) {
			env[i] = prefix + val
			return env
		}
	}
	return append(env, prefix+val)
}

func setEnvIfUnset(env []string, key, val string) []string {
	prefix := key + "="
	for _, e := range env {
		if strings.HasPrefix(e, prefix) {
			return env
		}
	}
	return append(env, prefix+val)
}

func unsetEnv(env []string, key string) []string {
	prefix := key + "="
	out := env[:0]
	for _, e := range env {
		if !strings.HasPrefix(e, prefix) {
			out = append(out, e)
		}
	}
	return out
}

// runFuzzel runs fuzzel with a private XDG_RUNTIME_DIR lock namespace so
// ndi pick, ndi edit, and ndi prompt never block each other, while inheriting
// the user's existing ~/.config/fuzzel/fuzzel.ini theme.
var (
	errWaylandUnavailable = errors.New("wayland display unavailable")
	lastWaylandWarn       time.Time
)

func isWaylandUnavailableStderr(stderr string) bool {
	return strings.Contains(stderr, "no monitors") ||
		strings.Contains(stderr, "failed to connect to wayland")
}

func runFuzzel(ctx context.Context, lockName string, args []string, stdin string) (string, error) {
	fuzzelBin, err := exec.LookPath("fuzzel")
	if err != nil {
		return "", err
	}
	rt := os.Getenv("XDG_RUNTIME_DIR")
	if rt == "" {
		rt = fmt.Sprintf("/run/user/%d", os.Getuid())
	}
	privRT := filepath.Join(rt, "ndi-ui-"+lockName)
	_ = os.MkdirAll(privRT, 0700)
	// Symlink WAYLAND_DISPLAY socket into the private runtime dir so fuzzel connects to Sway.
	if wd := os.Getenv("WAYLAND_DISPLAY"); wd != "" && !filepath.IsAbs(wd) {
		ensureSymlink(filepath.Join(rt, wd), filepath.Join(privRT, wd))
	}
	cleanArgs := make([]string, len(args))
	for i, a := range args {
		cleanArgs[i] = strings.ReplaceAll(a, "\x00", "")
	}
	cmd := exec.CommandContext(ctx, fuzzelBin, cleanArgs...)
	cmd.Stdin = strings.NewReader(stdin)
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	cmd.Env = setEnv(os.Environ(), "XDG_RUNTIME_DIR", privRT)
	out, err := cmd.Output()
	if err != nil {
		errMsg := strings.TrimSpace(stderrBuf.String())
		if isWaylandUnavailableStderr(errMsg) {
			if time.Since(lastWaylandWarn) >= time.Minute {
				lastWaylandWarn = time.Now()
				fmt.Fprintf(os.Stderr, "ndi: fuzzel skipped (wayland display unavailable: %s)\n", errMsg)
			}
			return "", fmt.Errorf("%w: %v", errWaylandUnavailable, err)
		}
		if errMsg != "" {
			fmt.Fprintln(os.Stderr, errMsg)
		}
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "ndi: fuzzel exec error: %v\n", err)
		}
		return "", err
	}
	return strings.TrimRight(string(out), "\r\n"), nil
}

// -----------------------------------------------------------------------------
// ndi status (TOMOYO + daemon + systemd service hardening audit)
// -----------------------------------------------------------------------------

func cmdStatus(cfg envCfg) int {
	fmt.Println("=== ndi status ===")
	if ver, err := os.ReadFile("/sys/kernel/security/tomoyo/version"); err == nil {
		fmt.Printf("TOMOYO kernel: active (%s)\n", strings.TrimSpace(string(ver)))
	} else if _, err := os.Stat(tomoyo.SelfDomainPath); err == nil {
		fmt.Println("TOMOYO kernel: active")
	} else {
		fmt.Println("TOMOYO kernel: NOT ACTIVE (reboot into TOMOYO generation)")
	}
	if dom, err := os.ReadFile(tomoyo.SelfDomainPath); err == nil {
		fmt.Printf("Current domain: %s\n", strings.TrimSpace(string(dom)))
	}
	if out, err := ctlRequest(cfg.socket, "GET", "/status", nil, 3*time.Second); err == nil {
		fmt.Print(string(out))
	} else {
		fmt.Printf("ndi-daemon: unreachable (%v)\n", err)
	}

	fmt.Println("\n=== systemd service hardening audit ===")
	auditServices(cfg)
	return 0
}

func auditServices(_ envCfg) {
	out, err := exec.Command("systemd-analyze", "security", "--no-pager").Output()
	if err != nil {
		fmt.Printf("(unable to run systemd-analyze security: %v)\n", err)
		return
	}
	issues := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if strings.Contains(line, "UNSAFE") || strings.Contains(line, "EXPOSED") {
			fmt.Println(" ", line)
			issues++
		}
	}
	if issues == 0 {
		fmt.Println("  No UNSAFE/EXPOSED services reported by systemd-analyze security.")
	}
}

func lookPathInEnv(file string, env []string) (string, error) {
	for _, e := range env {
		if strings.HasPrefix(e, "PATH=") {
			for _, dir := range strings.Split(strings.TrimPrefix(e, "PATH="), ":") {
				p := filepath.Join(dir, file)
				if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0111 != 0 {
					return p, nil
				}
			}
		}
	}
	return "", exec.ErrNotFound
}

func cmdRaw(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ndi raw <command> [args...]")
		return 2
	}
	env := stripWrapperPath(os.Environ())
	bin := args[0]
	if !filepath.IsAbs(bin) {
		p, err := lookPathInEnv(bin, env)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ndi raw: %s not found\n", bin)
			return 127
		}
		bin = p
	}
	_ = syscall.Exec(bin, args, env)
	return 127
}

func usage() {
	fmt.Print(`ndi — Nix Desktop Isolation

Usage:
  ndi app <name> [-- cmd ...]       Run a GUI app in bubblewrap + TOMOYO
  ndi project <name> [-- cmd ...]   Open a project terminal (or run cmd) under TOMOYO
  ndi proxy [status|set|add|clear]  Manage rotating network proxies for a project
  ndi ask <project> "<question>"    Ask another project's live main agent session
  ndi send <project> "<message>"    Send a message to another project's live main agent session
  ndi agent [run|spawn|tmux|status|use|pin|reset]
                                    Manage a project's persistent main agent session
  ndi open <file|URL>              Open a file or URL through the desktop portal
  ndi pick                          Pick or create a project (bind to Win+Enter)
  ndi edit [policy-rel-path]        Edit or grant permissions in ~/.config/ndi (bind to Win+G)
  ndi grant --app <name> <ro|rw> <path>
                                    Grant a path rule and sync TOMOYO live
  ndi prompt                        Run interactive TOMOYO prompt listener (systemd user service)
  ndi broker                        Run inter-project agent & pick broker (systemd user service)
  ndi status                        Show TOMOYO/daemon status and audit systemd services
  ndi reload                        Sync ~/.config/ndi into kernel TOMOYO immediately
  ndi raw <cmd> [args...]           Run an auto-wrapped command unsandboxed
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cfg := loadEnv()
	switch os.Args[1] {
	case "app":
		os.Exit(cmdApp(cfg, os.Args[2:]))
	case "project":
		os.Exit(cmdProject(cfg, os.Args[2:]))
	case "proxy":
		os.Exit(cmdProxy(cfg, os.Args[2:]))
	case "agent":
		os.Exit(cmdAgent(cfg, os.Args[2:]))
	case "ask":
		os.Exit(cmdBrokerMessage(cfg, "ask", os.Args[2:]))
	case "send":
		os.Exit(cmdBrokerMessage(cfg, "send", os.Args[2:]))
	case "netproxy-daemon":
		os.Exit(cmdNetproxyDaemon(cfg, os.Args[2:]))
	case "netns-init":
		os.Exit(cmdNetnsInit(os.Args[2:]))
	case "netns-enter":
		os.Exit(cmdNetnsEnter(os.Args[2:]))
	case "open":
		os.Exit(cmdOpen(os.Args[2:]))
	case "pick":
		os.Exit(cmdPick(cfg))
	case "edit":
		os.Exit(cmdEdit(cfg, os.Args[2:]))
	case "grant":
		os.Exit(cmdGrant(cfg, os.Args[2:]))
	case "prompt":
		os.Exit(cmdPrompt(cfg))
	case "broker":
		os.Exit(cmdBroker(cfg))
	case "status":
		os.Exit(cmdStatus(cfg))
	case "reload":
		if _, err := ctlRequest(cfg.socket, "POST", "/sync", nil, 5*time.Second); err != nil {
			fmt.Fprintf(os.Stderr, "ndi reload: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("ok")
	case "raw":
		os.Exit(cmdRaw(os.Args[2:]))
	case "wrap-gui":
		os.Exit(cmdWrapGui(os.Args[2:]))
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "ndi: unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}
