// ndi-project manages TOMOYO-confined project workspaces, tmux sessions,
// systemd scope suspension/thawing, and the interactive fuzzel project picker.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"ndi/internal/config"
	"ndi/internal/ctl"
	"ndi/internal/dbusproxy"
	"ndi/internal/projects"
	"ndi/internal/tomoyo"
)

// -----------------------------------------------------------------------------
// Sibling CLI composition (ndi-proxy, ndi-agent, ndi-broker)
// -----------------------------------------------------------------------------

type proxyEnsureOutput struct {
	NetnsPID int    `json:"netns_pid"`
	StateDir string `json:"state_dir"`
}

func defaultNetproxyStateDir(cfg ctl.Env, name string) string {
	hostRT := fmt.Sprintf("/run/user/%d", cfg.UID)
	if st, err := os.Stat(hostRT); err == nil && st.IsDir() {
		return filepath.Join(hostRT, "ndi-netproxy", name)
	}
	return filepath.Join("/tmp/ndi", "netproxy-"+name)
}

func ensureProjectProxy(cfg ctl.Env, name, projTmp, tmuxSock string, checkTmux, cliProxyLocalhost bool, cliProxies, cliProxyLists []string) (int, string, error) {
	proxyBin, err := ctl.FindSiblingBin("ndi-proxy")
	if err != nil {
		return 0, "", fmt.Errorf("ndi-proxy not found: %w", err)
	}
	args := []string{
		"ensure",
		"--project", name,
		"--proj-tmp", projTmp,
		"--tmux-sock", tmuxSock,
	}
	if checkTmux {
		args = append(args, "--check-tmux")
	}
	if cliProxyLocalhost {
		args = append(args, "--proxy-localhost")
	}
	for _, p := range cliProxies {
		args = append(args, "--proxy", p)
	}
	for _, pl := range cliProxyLists {
		args = append(args, "--proxy-list", pl)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, proxyBin, args...)
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderrBuf.String())
		if msg != "" {
			return 0, "", errors.New(msg)
		}
		return 0, "", fmt.Errorf("ndi-proxy ensure: %w", err)
	}
	var out proxyEnsureOutput
	if err := json.Unmarshal(stdoutBuf.Bytes(), &out); err != nil {
		return 0, "", fmt.Errorf("parse ndi-proxy ensure output: %w", err)
	}
	return out.NetnsPID, out.StateDir, nil
}

func wrapWithNetns(stateDir string, inner []string) ([]string, error) {
	proxyBin, err := ctl.FindSiblingBin("ndi-proxy")
	if err != nil {
		return nil, fmt.Errorf("resolve ndi-proxy binary: %w", err)
	}
	out := make([]string, 0, len(inner)+4)
	out = append(out, proxyBin, "netns-enter", stateDir, "--")
	out = append(out, inner...)
	return out, nil
}

func ensureProjectMainAgent(project, tmuxSock string, focus bool) {
	agentBin, err := ctl.FindSiblingBin("ndi-agent")
	if err != nil {
		return
	}
	mode := "--ensure"
	if focus {
		mode = "--focus"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, agentBin, "tmux", mode, "--if-configured", "--tmux-sock", tmuxSock, "--project", project).Run()
}

func delegatePickToBroker() int {
	brokerBin, err := ctl.FindSiblingBin("ndi-broker")
	if err != nil {
		brokerBin = "ndi-broker"
	}
	cmd := exec.Command(brokerBin, "pick")
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		ctl.NotifyError(fmt.Sprintf("ndi-project pick: cannot delegate via ndi-broker: %v", err))
		return 1
	}
	return 0
}

// -----------------------------------------------------------------------------
// ndi-project <name> [-- cmd [args...]]
// -----------------------------------------------------------------------------

func cmdProject(cfg ctl.Env, args []string) int {
	gui := false
	ensureOnly := false
	focusAgent := false
	cliProxyLocalhost := false
	var cliProxies []string
	var cliProxyLists []string
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "-h", "--help":
			usage()
			return 0
		case "--gui":
			gui = true
			args = args[1:]
		case "--ensure":
			ensureOnly = true
			args = args[1:]
		case "--focus-agent":
			focusAgent = true
			args = args[1:]
		case "--proxy-localhost":
			cliProxyLocalhost = true
			args = args[1:]
		case "--proxy":
			if len(args) < 2 {
				fmt.Fprintln(os.Stderr, "ndi-project: --proxy requires a value")
				return 2
			}
			cliProxies = append(cliProxies, args[1])
			args = args[2:]
		case "--proxy-list":
			if len(args) < 2 {
				fmt.Fprintln(os.Stderr, "ndi-project: --proxy-list requires a file path")
				return 2
			}
			cliProxyLists = append(cliProxyLists, config.ExpandHome(args[1], cfg.Home))
			args = args[2:]
		default:
			goto doneFlags
		}
	}
doneFlags:
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: ndi-project [--gui] [--ensure] [--focus-agent] [--proxy-localhost] [--proxy <spec>] [--proxy-list <file>] <name> [-- command [args...]]")
		return 2
	}
	rawName := args[0]
	name := rawName
	rootOverride := ""
	if !config.ValidName(name) {
		if strings.Contains(rawName, "/") || strings.HasPrefix(rawName, "~") {
			var err error
			name, rootOverride, err = projects.ResolveNew(cfg, rawName)
			if err != nil {
				fmt.Fprintf(os.Stderr, "ndi-project: %v\n", err)
				return 2
			}
		} else {
			fmt.Fprintf(os.Stderr, "ndi-project: invalid project name %q\n", rawName)
			return 2
		}
	}
	var cmdArgs []string
	if len(args) > 1 {
		if args[1] == "--" {
			cmdArgs = args[2:]
		} else {
			cmdArgs = args[1:]
		}
	}

	if rootOverride == "" && !ctl.Exists(filepath.Join(cfg.ConfigDir, "projects", name, "_project")) {
		for _, it := range projects.Discover(cfg) {
			if it.Name == name {
				rootOverride = it.Root
				break
			}
		}
	}

	cfgFile, root, err := projects.EnsureConfig(cfg, name, rootOverride)
	if err != nil {
		ctl.NotifyError(fmt.Sprintf("ndi: project %s: %v", name, err))
		return 1
	}
	if err := ctl.RequireActive(cfg); err != nil {
		return 1
	}
	pol, err := config.ParseFile(cfgFile, cfg.Home)
	if err != nil {
		ctl.NotifyError(fmt.Sprintf("ndi: parse %s: %v", cfgFile, err))
		return 1
	}
	projDefPol, err := config.ParseFile(cfg.ProjectDefaults, cfg.Home)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		ctl.NotifyError(fmt.Sprintf("ndi: parse %s: %v", cfg.ProjectDefaults, err))
		return 1
	}
	pol = config.Merge(projDefPol, pol)

	projTmp := filepath.Join("/tmp/ndi", "project-"+name)
	projSubTmp := filepath.Join(projTmp, "tmp")
	projRT := filepath.Join(projTmp, "run")
	projState := filepath.Join(cfg.Home, ".local/state/ndi/projects", name)
	_ = os.MkdirAll(projSubTmp, 0700)
	_ = os.MkdirAll(projRT, 0700)
	_ = os.MkdirAll(filepath.Join(projState, "cache"), 0700)
	_ = os.MkdirAll(filepath.Join(projState, "state"), 0700)
	projects.TouchMRU(cfg.Home, name)

	tmuxSock := projects.TmuxSocketPath(cfg.UID, name)
	unlockLaunch := func() {}
	wasFrozen := false
	if len(cmdArgs) == 0 {
		u, lerr := acquireProjectLaunchLock(projTmp, 10*time.Second)
		if lerr != nil {
			ctl.NotifyError(fmt.Sprintf("ndi: project %s lock failed: %v", name, lerr))
			return 1
		}
		unlockLaunch = u
		defer unlockLaunch()
		if cfg.SuspendTimeout > 0 || ctl.Exists(filepath.Join(projTmp, "frozen")) {
			wasFrozen = thawProjectScope(name, projTmp)
		}
	}

	npDir := defaultNetproxyStateDir(cfg, name)
	nsPID := 0
	needsProxy := len(pol.Proxies) > 0 || len(pol.ProxyLists) > 0 ||
		len(cliProxies) > 0 || len(cliProxyLists) > 0 ||
		ctl.UnixSocketAlive(filepath.Join(npDir, "netproxy.sock"))
	if needsProxy {
		var perr error
		nsPID, npDir, perr = ensureProjectProxy(cfg, name, projTmp, tmuxSock, len(cmdArgs) == 0, cliProxyLocalhost, cliProxies, cliProxyLists)
		if perr != nil {
			ctl.NotifyError(fmt.Sprintf("ndi: project %s: %v", name, perr))
			return 1
		}
	}

	// Isolate XDG_RUNTIME_DIR per project so tools like nvim create their RPC
	// sockets inside projTmp/run instead of locking host /run/user/<uid>.
	// Symlink Wayland/audio sockets from host runtime dir so clipboard/audio work.
	hostRT := ctl.HostRuntimeDir(cfg.UID)
	ctl.SetupIsolatedRuntimeDir(projRT, hostRT, os.Getenv("WAYLAND_DISPLAY"), true, true)
	projGnupg := filepath.Join(projTmp, "gnupg")
	gpgExtraSock := filepath.Join(hostRT, "gnupg", "S.gpg-agent.extra")
	hasProjGnupg := ctl.SetupPublicGnupgHome(cfg.Home, projGnupg, hostRT, gpgExtraSock, true)

	env := ctl.StripWrapperPath(os.Environ())
	env = ctl.SetEnv(env, "NDI_SCOPE", "project:"+name)
	env = ctl.SetEnv(env, "BROWSER", ctl.PortalBrowser)
	env = ctl.SetEnv(env, "NDI_PROJECT", name)
	env = ctl.SetEnv(env, "NDI_PROJECT_ROOT", root)
	if pol.Agent != "" {
		env = ctl.SetEnv(env, "NDI_AGENT", pol.Agent)
	}
	env = ctl.SetEnv(env, "NDI_AGENT_BROKER", filepath.Join(hostRT, "ndi-agent-broker.sock"))
	env = ctl.SetEnv(env, "TMUX_TMPDIR", projTmp)
	env = ctl.SetEnv(env, "TMPDIR", projSubTmp)
	env = ctl.SetEnv(env, "TMPPREFIX", filepath.Join(projSubTmp, "zsh"))
	env = ctl.SetEnv(env, "XDG_RUNTIME_DIR", projRT)
	if hasProjGnupg {
		env = ctl.SetEnv(env, "GNUPGHOME", projGnupg)
	}
	env = ctl.SetEnv(env, "XDG_CACHE_HOME", filepath.Join(projState, "cache"))
	env = ctl.SetEnv(env, "XDG_STATE_HOME", filepath.Join(projState, "state"))
	env = ctl.SetEnv(env, "ZSH_COMPDUMP", filepath.Join(projState, "cache/zcompdump"))
	env = ctl.SetEnv(env, "CUDA_CACHE_PATH", filepath.Join(projState, "cache/nv"))
	env = ctl.UnsetEnv(env, "TMUX")

	var proxyClean func()
	hostBus := filepath.Join(hostRT, "bus")
	if _, err := os.Stat(hostBus); err == nil {
		outSock := filepath.Join(projTmp, "bus")
		if ctl.UnixSocketAlive(outSock) {
			env = ctl.SetEnv(env, "DBUS_SESSION_BUS_ADDRESS", "unix:path="+outSock)
			env = ctl.SetEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL", "1")
		} else if ensureOnly {
			env = ctl.UnsetEnv(env, "DBUS_SESSION_BUS_ADDRESS")
			env = ctl.UnsetEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL")
		} else {
			psrv, err := dbusproxy.Start(dbusproxy.Config{
				HostBus:        hostBus,
				ListenPath:     outSock,
				Decider:        dbusproxy.NewDaemonDecider(cfg.Socket, "project", name, nil),
				ResolveProgram: true,
				FileChooser: dbusproxy.FileChooserConfig{
					Kind:        "project",
					Name:        name,
					ContextFile: filepath.Join(hostRT, "ndi-picker-ctx"),
				},
			})
			if err != nil {
				ctl.NotifyError(fmt.Sprintf("ndi: project %s dbus proxy failed: %v", name, err))
				return 1
			}
			env = ctl.SetEnv(env, "DBUS_SESSION_BUS_ADDRESS", "unix:path="+outSock)
			env = ctl.SetEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL", "1")
			proxyClean = func() {
				_ = psrv.Close()
			}
		}
	} else {
		env = ctl.UnsetEnv(env, "DBUS_SESSION_BUS_ADDRESS")
		env = ctl.UnsetEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL")
	}
	if proxyClean != nil {
		defer proxyClean()
	}

	texecBin, err := exec.LookPath(ctl.TomoyoExecBin)
	if err != nil {
		ctl.NotifyError("ndi: ndi-tomoyo-exec not found in PATH")
		return 1
	}
	dom := tomoyo.ProjectDomain(name)
	if nsPID > 0 {
		dom = tomoyo.ProjectProxyDomain(name)
	}

	// Explicit command: exec directly in TOMOYO domain (and proxy netns if enabled).
	if len(cmdArgs) > 0 {
		_ = os.Chdir(root)
		argv := append([]string{texecBin, tomoyo.SelfDomainPath, dom, "--"}, cmdArgs...)
		if nsPID > 0 {
			var werr error
			argv, werr = wrapWithNetns(npDir, argv)
			if werr != nil {
				ctl.NotifyError(fmt.Sprintf("ndi: project %s: %v", name, werr))
				return 1
			}
		}
		if proxyClean == nil {
			_ = syscall.Exec(argv[0], argv, env)
			return 127
		}
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Env = env
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return 1
		}
		return 0
	}

	tmuxBin, err := exec.LookPath("tmux")
	if err != nil {
		ctl.NotifyError("ndi: tmux not found in PATH")
		return 1
	}

	if err := prepareProjectSession(cfg, name, root, dom, projTmp, npDir, env, texecBin, tmuxBin, tmuxSock, nsPID, ensureOnly, focusAgent, wasFrozen); err != nil {
		ctl.NotifyError(fmt.Sprintf("ndi: project %s: %v", name, err))
		return 1
	}
	unlockLaunch()
	if ensureOnly {
		return 0
	}
	tmuxArgs := []string{texecBin, tomoyo.SelfDomainPath, dom, "--", tmuxBin, "new-session", "-A", "-s", name, "-c", root}
	if nsPID > 0 {
		var werr error
		tmuxArgs, werr = wrapWithNetns(npDir, tmuxArgs)
		if werr != nil {
			ctl.NotifyError(fmt.Sprintf("ndi: project %s: %v", name, werr))
			return 1
		}
	}

	// Open host foot (fast, themed) running the TOMOYO-confined tmux session inside it.
	// If a Sway foot window for this project is already open, focus it instead of spawning a duplicate.
	isTTY := ctl.IsTerminal(os.Stdin.Fd()) && ctl.IsTerminal(os.Stdout.Fd())
	if (gui || !isTTY) && os.Getenv("WAYLAND_DISPLAY") != "" {
		if focusExistingProjectWindow(cfg, name) {
			return 0
		}
		footBin, err := exec.LookPath("foot")
		if err != nil {
			ctl.NotifyError("ndi: foot not found in PATH")
			return 1
		}
		retried := false
		for {
			footArgs := append([]string{
				"--working-directory=" + root,
				"--title=ndi: " + name,
				"-e",
			}, tmuxArgs...)
			cmd := exec.Command(footBin, footArgs...)
			cmd.Env = env
			if proxyClean == nil && cfg.SuspendTimeout <= 0 {
				if err := cmd.Start(); err != nil {
					ctl.NotifyError(fmt.Sprintf("ndi: launch foot: %v", err))
					return 1
				}
				return 0
			}
			started := time.Now()
			err = cmd.Run()
			if !retried && shouldRetryFastFootExit(time.Since(started), func() bool { return tmuxHasSession(tmuxBin, tmuxSock, name) }) {
				retried = true
				fmt.Fprintf(os.Stderr, "ndi: foot exited after %v with dead tmux session %q; recovering once\n", time.Since(started).Round(time.Millisecond), name)
				reUnlock, lerr := acquireProjectLaunchLock(projTmp, 10*time.Second)
				if lerr != nil {
					ctl.NotifyError(fmt.Sprintf("ndi: project %s recovery lock failed: %v", name, lerr))
					return 1
				}
				reFrozen := false
				if cfg.SuspendTimeout > 0 || ctl.Exists(filepath.Join(projTmp, "frozen")) {
					reFrozen = thawProjectScope(name, projTmp)
				}
				perr := prepareProjectSession(cfg, name, root, dom, projTmp, npDir, env, texecBin, tmuxBin, tmuxSock, nsPID, ensureOnly, focusAgent, reFrozen)
				reUnlock()
				if perr == nil {
					continue
				}
				ctl.NotifyError(fmt.Sprintf("ndi: project %s recovery failed: %v", name, perr))
				return 1
			}
			if cfg.SuspendTimeout > 0 {
				scheduleProjectFreeze(cfg, name, projTmp, tmuxBin)
			}
			if err != nil {
				return 1
			}
			return 0
		}
	}

	_ = os.Chdir(root)
	if proxyClean == nil && cfg.SuspendTimeout <= 0 {
		_ = syscall.Exec(tmuxArgs[0], tmuxArgs, env)
		return 127
	}
	cmd := exec.Command(tmuxArgs[0], tmuxArgs[1:]...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = cmd.Run()
	if cfg.SuspendTimeout > 0 {
		scheduleProjectFreeze(cfg, name, projTmp, tmuxBin)
	}
	if err != nil {
		return 1
	}
	return 0
}

// -----------------------------------------------------------------------------
// Systemd user scope lifecycle, locking, freeze & thaw
// -----------------------------------------------------------------------------

func projectScopeUnit(name string) string     { return "ndi-project-" + name + ".scope" }
func projectFreezeUnit(name string) string    { return "ndi-freeze-" + name }
func projectFreezeTimer(name string) string   { return projectFreezeUnit(name) + ".timer" }
func projectFreezeService(name string) string { return projectFreezeUnit(name) + ".service" }

func acquireProjectLaunchLock(projTmp string, timeout time.Duration) (func(), error) {
	if err := os.MkdirAll(projTmp, 0700); err != nil {
		return func() {}, err
	}
	lockPath := filepath.Join(projTmp, "launch.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return func() {}, err
	}
	deadline := time.Now().Add(timeout)
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			var once sync.Once
			return func() {
				once.Do(func() {
					_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
					_ = f.Close()
				})
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = f.Close()
			return func() {}, err
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return func() {}, fmt.Errorf("timed out waiting for launch lock %s", lockPath)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func shouldRetryFastFootExit(elapsed time.Duration, sessionAlive func() bool) bool {
	if elapsed >= time.Second {
		return false
	}
	return !sessionAlive()
}

func tmuxHasSession(tmuxBin, sock, name string) bool {
	if _, err := os.Stat(sock); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, tmuxBin, "-S", sock, "has-session", "-t", "="+name).Run() == nil
}

func tmuxServerAlive(tmuxBin, sock string) bool {
	if _, err := os.Stat(sock); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, tmuxBin, "-S", sock, "list-sessions").Run() == nil
}

func waitForTmuxSession(tmuxBin, sock, name string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if tmuxHasSession(tmuxBin, sock, name) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func systemctlUserProp(sc, unit, prop string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, sc, "--user", "show", "-p", prop, "--value", unit).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func waitScopeThawed(sc, scope string, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for {
		fs := systemctlUserProp(sc, scope, "FreezerState")
		if fs != "frozen" && fs != "freezing" && fs != "thawing" {
			return
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func prepareProjectSession(cfg ctl.Env, name, root, dom, projTmp, npDir string, env []string, texecBin, tmuxBin, tmuxSock string, nsPID int, ensureOnly, focusAgent, wasFrozen bool) error {
	if cfg.SuspendTimeout > 0 || ensureOnly {
		if _, err := ensureProjectScope(cfg, name, root, dom, projTmp, npDir, env, texecBin, tmuxBin, nsPID, wasFrozen); err != nil {
			return err
		}
	} else if !tmuxHasSession(tmuxBin, tmuxSock, name) {
		detachArgs := []string{texecBin, tomoyo.SelfDomainPath, dom, "--", tmuxBin, "new-session", "-d", "-s", name, "-c", root}
		if nsPID > 0 {
			var werr error
			detachArgs, werr = wrapWithNetns(npDir, detachArgs)
			if werr != nil {
				return werr
			}
		}
		dcmd := exec.Command(detachArgs[0], detachArgs[1:]...)
		dcmd.Dir = root
		dcmd.Env = env
		if err := dcmd.Run(); err != nil {
			return fmt.Errorf("start tmux session %q: %w", name, err)
		}
		if !waitForTmuxSession(tmuxBin, tmuxSock, name, 3*time.Second) {
			return fmt.Errorf("tmux session %q did not become ready", name)
		}
	}
	ensureProjectMainAgent(name, tmuxSock, focusAgent)
	if focusAgent {
		projects.AckAgentStatus(name)
	}
	return nil
}

func thawProjectScope(name, projTmp string) bool {
	if os.Getenv("NDI_SCOPE") != "" {
		return false
	}
	sc, err := exec.LookPath("systemctl")
	if err != nil {
		return false
	}
	marker := filepath.Join(projTmp, "frozen")
	scope := projectScopeUnit(name)
	wasFrozen := ctl.Exists(marker)
	if !wasFrozen {
		fs := systemctlUserProp(sc, scope, "FreezerState")
		wasFrozen = fs == "frozen" || fs == "freezing" || fs == "thawing"
	}
	_ = exec.Command(sc, "--user", "stop", projectFreezeTimer(name), projectFreezeService(name)).Run()
	_ = exec.Command(sc, "--user", "set-property", scope, "MemoryHigh=infinity").Run()
	_ = exec.Command(sc, "--user", "thaw", scope).Run()
	if wasFrozen {
		waitScopeThawed(sc, scope, 2*time.Second)
	}
	_ = os.Remove(marker)
	return wasFrozen
}

type projectScopeOps struct {
	hasSession      func(sock, name string) bool
	serverAlive     func(sock string) bool
	activeState     func(scope string) string
	stopScope       func(scope string)
	resetFailed     func(scope string)
	startScopedTmux func(scope string) (string, error)
	startDirectTmux func() error
	sleep           func(time.Duration)
	now             func() time.Time
	postThawSettle  time.Duration
	activeGraceWait time.Duration
	deactivateWait  time.Duration
	tmuxReadyWait   time.Duration
}

func waitUntilScope(ops projectScopeOps, timeout time.Duration, pred func() bool) bool {
	deadline := ops.now().Add(timeout)
	for {
		if pred() {
			return true
		}
		if !ops.now().Before(deadline) {
			return false
		}
		ops.sleep(25 * time.Millisecond)
	}
}

func ensureProjectScopeWithOps(ops projectScopeOps, name, sock string, wasFrozen bool) (bool, error) {
	if ops.sleep == nil {
		ops.sleep = time.Sleep
	}
	if ops.now == nil {
		ops.now = time.Now
	}
	if ops.postThawSettle <= 0 {
		ops.postThawSettle = 100 * time.Millisecond
	}
	if ops.activeGraceWait <= 0 {
		ops.activeGraceWait = 500 * time.Millisecond
	}
	if ops.deactivateWait <= 0 {
		ops.deactivateWait = 3 * time.Second
	}
	if ops.tmuxReadyWait <= 0 {
		ops.tmuxReadyWait = 3 * time.Second
	}

	if ops.hasSession(sock, name) {
		if !wasFrozen {
			return false, nil
		}
		// A freshly thawed tmux server can exit 10-50ms after thaw if its panes
		// died or a signal was queued while frozen. Verify it stays alive.
		ops.sleep(ops.postThawSettle)
		if ops.hasSession(sock, name) {
			return false, nil
		}
	}

	if ops.serverAlive != nil && ops.serverAlive(sock) && ops.startDirectTmux != nil {
		if err := ops.startDirectTmux(); err == nil && waitUntilScope(ops, ops.tmuxReadyWait, func() bool { return ops.hasSession(sock, name) }) {
			return false, nil
		}
	}

	scope := projectScopeUnit(name)
	var lastErr error
	var lastStderr string

	if ops.startScopedTmux != nil {
		const maxAttempts = 3
		for attempt := 0; attempt < maxAttempts; attempt++ {
			if ops.activeState != nil {
				state := ops.activeState(scope)
				if state == "deactivating" || state == "activating" {
					waitUntilScope(ops, ops.deactivateWait, func() bool {
						s := ops.activeState(scope)
						return s != "deactivating" && s != "activating"
					})
					state = ops.activeState(scope)
				}
				if state == "active" {
					// Scope is still active while tmux is unreachable: wait briefly
					// for either a dying scope to finish exiting or tmux to respond.
					settled := waitUntilScope(ops, ops.activeGraceWait, func() bool {
						if ops.hasSession(sock, name) {
							return true
						}
						s := ops.activeState(scope)
						return s != "active" && s != "deactivating" && s != "activating"
					})
					if ops.hasSession(sock, name) {
						return false, nil
					}
					state = ops.activeState(scope)
					if !settled && (state == "active" || state == "deactivating") && ops.stopScope != nil {
						ops.stopScope(scope)
						waitUntilScope(ops, ops.deactivateWait, func() bool {
							s := ops.activeState(scope)
							return s != "active" && s != "deactivating" && s != "activating"
						})
					}
				}
			}

			if ops.resetFailed != nil {
				ops.resetFailed(scope)
			}

			stderr, err := ops.startScopedTmux(scope)
			if err == nil {
				if waitUntilScope(ops, ops.tmuxReadyWait, func() bool { return ops.hasSession(sock, name) }) {
					return true, nil
				}
				lastErr = fmt.Errorf("tmux session %q did not become ready after starting %s", name, scope)
				lastStderr = stderr
			} else {
				lastErr = err
				lastStderr = stderr
			}

			if ops.hasSession(sock, name) {
				return false, nil
			}
			if attempt+1 < maxAttempts {
				ops.sleep(100 * time.Millisecond)
			}
		}
	}

	if lastErr == nil {
		return false, fmt.Errorf("failed to start tmux session %q", name)
	}
	if strings.TrimSpace(lastStderr) != "" {
		return false, fmt.Errorf("failed to start %s: %v (%s)", scope, lastErr, strings.TrimSpace(lastStderr))
	}
	return false, fmt.Errorf("failed to start %s: %v", scope, lastErr)
}

func ensureProjectScope(cfg ctl.Env, name, root, dom, projTmp, npDir string, projEnv []string, texecBin, tmuxBin string, nsPID int, wasFrozen bool) (bool, error) {
	if os.Getenv("NDI_SCOPE") != "" {
		return false, nil
	}
	sock := filepath.Join(projTmp, fmt.Sprintf("tmux-%d", cfg.UID), "default")
	innerCmd := []string{
		texecBin, tomoyo.SelfDomainPath, dom, "--",
		tmuxBin, "new-session", "-d", "-s", name, "-c", root,
	}
	if nsPID > 0 {
		wrapped, werr := wrapWithNetns(npDir, innerCmd)
		if werr != nil {
			return false, werr
		}
		innerCmd = wrapped
	}

	sc, err := exec.LookPath("systemctl")
	if err != nil {
		return false, fmt.Errorf("systemctl not found in PATH: %w", err)
	}
	srun, err := exec.LookPath("systemd-run")
	if err != nil {
		return false, fmt.Errorf("systemd-run not found in PATH: %w", err)
	}
	envBin, err := exec.LookPath("env")
	if err != nil {
		return false, fmt.Errorf("env not found in PATH: %w", err)
	}

	ops := projectScopeOps{
		hasSession:  func(s, n string) bool { return tmuxHasSession(tmuxBin, s, n) },
		serverAlive: func(s string) bool { return tmuxServerAlive(tmuxBin, s) },
		startDirectTmux: func() error {
			cmd := exec.Command(innerCmd[0], innerCmd[1:]...)
			cmd.Dir = root
			cmd.Env = projEnv
			return cmd.Run()
		},
		activeState: func(scope string) string { return systemctlUserProp(sc, scope, "ActiveState") },
		stopScope: func(scope string) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = exec.CommandContext(ctx, sc, "--user", "stop", scope).Run()
		},
		resetFailed: func(scope string) {
			_ = exec.Command(sc, "--user", "reset-failed", scope).Run()
		},
		startScopedTmux: func(scope string) (string, error) {
			args := []string{
				"--user", "--scope", "--collect", "--quiet",
				"--unit=" + strings.TrimSuffix(scope, ".scope"),
				"--property=MemoryAccounting=yes",
				"--description=ndi project: " + name,
				"--",
				envBin, "-i",
			}
			args = append(args, projEnv...)
			args = append(args, innerCmd...)
			cmd := exec.Command(srun, args...)
			cmd.Dir = root
			cmd.Env = os.Environ()
			var stderrBuf bytes.Buffer
			cmd.Stderr = &stderrBuf
			err := cmd.Run()
			return stderrBuf.String(), err
		},
	}
	return ensureProjectScopeWithOps(ops, name, sock, wasFrozen)
}

func scheduleProjectFreeze(cfg ctl.Env, name, projTmp, tmuxBin string) {
	if cfg.SuspendTimeout <= 0 || os.Getenv("NDI_SCOPE") != "" {
		return
	}
	srun, err := exec.LookPath("systemd-run")
	if err != nil {
		return
	}
	sc, err := exec.LookPath("systemctl")
	if err != nil {
		return
	}
	_ = exec.Command(sc, "--user", "stop", projectFreezeTimer(name), projectFreezeService(name)).Run()
	_ = exec.Command(sc, "--user", "reset-failed", projectFreezeTimer(name), projectFreezeService(name)).Run()
	sock := filepath.Join(projTmp, fmt.Sprintf("tmux-%d", cfg.UID), "default")
	marker := filepath.Join(projTmp, "frozen")
	humanAct := projects.HumanActivityPath(name)
	script := `"$1" -S "$2" list-sessions >/dev/null 2>&1 || exit 0
[ -z "$("$1" -S "$2" list-clients 2>/dev/null)" ] || exit 0
"$3" --user is-active --quiet "$4" || exit 0
if act=$("$1" -S "$2" display-message -p -t "=$6:" '#{session_created} #{session_activity} #{session_last_attached}' 2>/dev/null); then
  read -r sc sa sla <<EOF
$act
EOF
  if [ -n "$sa" ] && { [ -n "$sla" ] || [ "${sa:-0}" -gt "${sc:-0}" ]; }; then
    mkdir -p "$(dirname "$7")" 2>/dev/null && printf '%s\n' "$sa" > "$7" 2>/dev/null || true
  fi
fi
"$3" --user freeze "$4" && "$3" --user set-property "$4" MemoryHigh=1M && touch "$5"`
	_ = exec.Command(
		srun, "--user", "--collect", "--quiet",
		"--unit="+projectFreezeUnit(name),
		fmt.Sprintf("--on-active=%ds", cfg.SuspendTimeout),
		"--", "sh", "-c", script, "_",
		tmuxBin, sock, sc, projectScopeUnit(name), marker, name, humanAct,
	).Run()
}

// -----------------------------------------------------------------------------
// Sway window focusing
// -----------------------------------------------------------------------------

type swayNode struct {
	ID            int64      `json:"id"`
	PID           int        `json:"pid"`
	AppID         string     `json:"app_id"`
	Nodes         []swayNode `json:"nodes"`
	FloatingNodes []swayNode `json:"floating_nodes"`
}

func containsNullToken(raw []byte, want string) bool {
	for _, tok := range bytes.Split(raw, []byte{0}) {
		if string(tok) == want {
			return true
		}
	}
	return false
}

func footMatchesProject(pid int, name string) bool {
	if pid <= 0 || name == "" {
		return false
	}
	if cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil {
		if containsNullToken(cmdline, "--title=ndi: "+name) {
			return true
		}
	}
	if env, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid)); err == nil {
		if containsNullToken(env, "NDI_PROJECT="+name) {
			return true
		}
	}
	return false
}

func findExistingProjectConID(treeJSON []byte, name string, matchPID func(int, string) bool) (int64, bool) {
	var root swayNode
	if err := json.Unmarshal(treeJSON, &root); err != nil {
		return 0, false
	}
	var walk func(n *swayNode) (int64, bool)
	walk = func(n *swayNode) (int64, bool) {
		if n.ID > 0 && n.PID > 0 && n.AppID == "foot" && matchPID(n.PID, name) {
			return n.ID, true
		}
		for i := range n.Nodes {
			if id, ok := walk(&n.Nodes[i]); ok {
				return id, true
			}
		}
		for i := range n.FloatingNodes {
			if id, ok := walk(&n.FloatingNodes[i]); ok {
				return id, true
			}
		}
		return 0, false
	}
	return walk(&root)
}

func findSwaySock(cfg ctl.Env) string {
	if s := strings.TrimSpace(os.Getenv("SWAYSOCK")); s != "" {
		return s
	}
	rt := ctl.HostRuntimeDir(cfg.UID)
	matches, err := filepath.Glob(filepath.Join(rt, fmt.Sprintf("sway-ipc.%d.*.sock", cfg.UID)))
	if err != nil {
		return ""
	}
	for _, m := range matches {
		if ctl.UnixSocketAlive(m) {
			return m
		}
	}
	return ""
}

func parseSwayFocusSuccess(out []byte) bool {
	var results []struct {
		Success bool `json:"success"`
	}
	if err := json.Unmarshal(out, &results); err != nil || len(results) == 0 {
		return false
	}
	for _, r := range results {
		if !r.Success {
			return false
		}
	}
	return true
}

func focusExistingProjectWindow(cfg ctl.Env, name string) bool {
	swaySock := findSwaySock(cfg)
	if swaySock == "" {
		return false
	}
	swaymsgBin, err := exec.LookPath("swaymsg")
	if err != nil {
		return false
	}
	swayEnv := ctl.SetEnv(os.Environ(), "SWAYSOCK", swaySock)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	treeCmd := exec.CommandContext(ctx, swaymsgBin, "-t", "get_tree")
	treeCmd.Env = swayEnv
	out, err := treeCmd.Output()
	cancel()
	if err != nil {
		return false
	}
	conID, ok := findExistingProjectConID(out, name, footMatchesProject)
	if !ok {
		return false
	}
	fctx, fcancel := context.WithTimeout(context.Background(), 2*time.Second)
	focusCmd := exec.CommandContext(fctx, swaymsgBin, "-r", fmt.Sprintf("[con_id=%d] focus", conID))
	focusCmd.Env = swayEnv
	focusOut, err := focusCmd.Output()
	fcancel()
	if err != nil {
		return false
	}
	return parseSwayFocusSuccess(focusOut)
}

// -----------------------------------------------------------------------------
// Interactive picker (ndi-project pick) & list (ndi-project list)
// -----------------------------------------------------------------------------

func validSessionID(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

func lastProjectTmuxInputActivity(cfg ctl.Env, tmuxBin, project string) float64 {
	projTmp := filepath.Join("/tmp/ndi", "project-"+project)
	cached := projects.ReadCachedHumanActivity(project)
	if _, err := os.Stat(filepath.Join(projTmp, "frozen")); err == nil {
		return cached
	}
	if tmuxBin == "" {
		return cached
	}
	sock := projects.TmuxSocketPath(cfg.UID, project)
	if _, err := os.Stat(sock); err != nil {
		return cached
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(
		ctx, tmuxBin, "-S", sock, "display-message", "-p", "-t", "="+project+":",
		"#{session_created}\t#{session_activity}\t#{session_last_attached}",
	).Output()
	if err != nil {
		return cached
	}
	if ts := projects.ParseTmuxHumanActivity(string(out)); ts > 0 {
		if ts > cached {
			projects.WriteCachedHumanActivity(project, ts)
			return ts
		}
	}
	return cached
}

func lastProjectAgentSessionActivity(cfg ctl.Env, project string) float64 {
	stateDir := projects.StateDir(cfg.Home, project)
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
	if raw, err := os.ReadFile(filepath.Join(stateDir, "ndi-agent.json")); err == nil {
		var st struct {
			Sessions map[string]string `json:"sessions"`
		}
		if json.Unmarshal(raw, &st) == nil {
			if sid := st.Sessions["freehand"]; validSessionID(sid) {
				fhBase := strings.TrimSpace(os.Getenv("FREEHAND_HOME"))
				if fhBase == "" {
					fhBase = filepath.Join(cfg.Home, ".freehand")
				}
				metaPath := filepath.Join(fhBase, "sessions", sid, ".state", "meta.json")
				if fi, serr := os.Stat(metaPath); serr == nil {
					if ts := float64(fi.ModTime().Unix()); ts > best {
						best = ts
					}
				}
			}
		}
	}

	return best
}

func collectProjectPickStatuses(cfg ctl.Env, items []projects.Item) map[string]projects.LiveStatus {
	tmuxBin, _ := exec.LookPath("tmux")
	statuses := make(map[string]projects.LiveStatus, len(items))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, it := range items {
		wg.Add(1)
		go func(it projects.Item) {
			defer wg.Done()
			st := projects.ReadAgentStatus(it.Name)
			var last float64
			if st.Alive && st.State != "" && st.State != "idle" && st.UpdatedAt > last {
				last = st.UpdatedAt
			}
			if ts := lastProjectAgentSessionActivity(cfg, it.Name); ts > last {
				last = ts
			}
			if ts := lastProjectTmuxInputActivity(cfg, tmuxBin, it.Name); ts > last {
				last = ts
			}
			st.LastInputAt = last
			st.HasLastInput = true
			mu.Lock()
			statuses[it.Name] = st
			mu.Unlock()
		}(it)
	}
	wg.Wait()
	return statuses
}

func cmdPick(cfg ctl.Env) int {
	if os.Getenv("NDI_SCOPE") != "" {
		return delegatePickToBroker()
	}
	if err := ctl.RequireDaemonReady(cfg); err != nil {
		return 1
	}
	items := projects.Discover(cfg)
	statuses := collectProjectPickStatuses(cfg, items)
	projects.SortForPick(items, statuses)

	labels := make([]string, len(items))
	lines := make([]string, 0, len(items)+1)
	for i, it := range items {
		labels[i] = projects.FormatPickLine(it, statuses[it.Name])
		lines = append(lines, labels[i])
	}
	lines = append(lines, "+ New project")

	sel, err := ctl.RunFuzzel(context.Background(), "pick",
		[]string{"--dmenu", "--prompt", "project> "},
		strings.Join(lines, "\n")+"\n")
	if err != nil || strings.TrimSpace(sel) == "" {
		return 0
	}

	if sel == "+ New project" {
		_ = os.MkdirAll(cfg.ProjectsDir, 0755)
		raw, err := ctl.RunPathPicker(context.Background(), "new", cfg.ProjectsDir)
		if err != nil {
			ctl.NotifyError(fmt.Sprintf("ndi: picker failed: %v", err))
			return 1
		}
		if strings.TrimSpace(raw) == "" {
			return 0
		}
		name, root, err := projects.ResolveNew(cfg, raw)
		if err != nil {
			ctl.NotifyError(fmt.Sprintf("ndi: %v", err))
			return 1
		}
		if _, _, err := projects.EnsureConfig(cfg, name, root); err != nil {
			ctl.NotifyError(fmt.Sprintf("ndi: create project %s: %v", name, err))
			return 1
		}
		return cmdProject(cfg, []string{"--gui", name})
	}

	// Match existing entry or treat custom typed text as a new project name.
	for i, it := range items {
		if sel == labels[i] || sel == it.Name {
			if _, _, err := projects.EnsureConfig(cfg, it.Name, it.Root); err != nil {
				ctl.NotifyError(fmt.Sprintf("ndi: project %s: %v", it.Name, err))
				return 1
			}
			projArgs := []string{"--gui"}
			if projects.ShouldFocusAgentOnPick(statuses[it.Name]) {
				projArgs = append(projArgs, "--focus-agent")
			}
			projArgs = append(projArgs, it.Name)
			return cmdProject(cfg, projArgs)
		}
	}

	// User typed a brand-new project name or path directly into fuzzel.
	name, root, err := projects.ResolveNew(cfg, sel)
	if err != nil {
		ctl.NotifyError(fmt.Sprintf("ndi: %v", err))
		return 1
	}
	if _, _, err := projects.EnsureConfig(cfg, name, root); err != nil {
		ctl.NotifyError(fmt.Sprintf("ndi: create project %s: %v", name, err))
		return 1
	}
	return cmdProject(cfg, []string{"--gui", name})
}

func cmdList(cfg ctl.Env) int {
	for _, it := range projects.Discover(cfg) {
		fmt.Printf("%s\t%s\n", it.Name, it.Root)
	}
	return 0
}

func usage() {
	fmt.Print(`usage:
  ndi-project [--gui] [--ensure] [--focus-agent] [--proxy-localhost] [--proxy <spec>] [--proxy-list <file>] <name> [-- command [args...]]
  ndi-project pick        Pick or create a project interactively (bind to Win+Enter)
  ndi-project list        List discovered and registered projects
`)
}

func run(cfg ctl.Env, args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		usage()
		return 0
	case "pick":
		if len(args) == 1 {
			return cmdPick(cfg)
		}
		if len(args) == 2 && (args[1] == "-h" || args[1] == "--help") {
			usage()
			return 0
		}
	case "list":
		if len(args) == 1 {
			return cmdList(cfg)
		}
		if len(args) == 2 && (args[1] == "-h" || args[1] == "--help") {
			usage()
			return 0
		}
	}
	return cmdProject(cfg, args)
}

func main() {
	os.Exit(run(ctl.LoadEnv(), os.Args[1:]))
}
