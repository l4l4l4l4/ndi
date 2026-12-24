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
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"ndi/internal/config"
	"ndi/internal/dbusproxy"
	"ndi/internal/netproxy"
	"ndi/internal/tomoyo"
)

// -----------------------------------------------------------------------------
// ndi project <name> [-- cmd [args...]]
// -----------------------------------------------------------------------------

func initGitRepo(root string) {
	if gitBin, err := exec.LookPath("git"); err == nil {
		_ = exec.Command(gitBin, "init", "-q", root).Run()
	}
}

func ensureProjectConfig(cfg envCfg, name, rootOverride string) (string, string, error) {
	dir := filepath.Join(cfg.configDir, "projects", name)
	file := filepath.Join(dir, "_project")
	if _, err := os.Stat(file); err == nil {
		pol, err := config.ParseFile(file, cfg.home)
		if err != nil {
			return "", "", err
		}
		root := pol.Root
		if root == "" {
			root = filepath.Join(cfg.projectsDir, name)
		}
		if rootOverride == "" || filepath.Clean(root) == filepath.Clean(rootOverride) || dirExists(root) {
			created := !dirExists(root)
			_ = os.MkdirAll(root, 0755)
			if created && isUnderDir(root, cfg.projectsDir) && !isGitRepo(root) {
				initGitRepo(root)
			}
			return file, root, nil
		}
	}
	root := rootOverride
	if root == "" {
		root = filepath.Join(cfg.projectsDir, name)
	}
	created := !dirExists(root)
	if err := os.MkdirAll(root, 0755); err != nil {
		return "", "", err
	}
	if created && isUnderDir(root, cfg.projectsDir) && !isGitRepo(root) {
		initGitRepo(root)
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", "", err
	}
	content := fmt.Sprintf("# ndi policy for project: %s\nroot %s\n", name, config.ContractHome(root, cfg.home))
	if err := os.WriteFile(file, []byte(content), 0644); err != nil {
		return "", "", err
	}
	return file, root, nil
}

func cmdProject(cfg envCfg, args []string) int {
	gui := false
	ensureOnly := false
	focusAgent := false
	cliHostLocalhost := false
	var cliProxies []string
	var cliProxyLists []string
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "--gui":
			gui = true
			args = args[1:]
		case "--ensure":
			ensureOnly = true
			args = args[1:]
		case "--focus-agent":
			focusAgent = true
			args = args[1:]
		case "--host-localhost":
			cliHostLocalhost = true
			args = args[1:]
		case "--proxy":
			if len(args) < 2 {
				fmt.Fprintln(os.Stderr, "ndi project: --proxy requires a value")
				return 2
			}
			cliProxies = append(cliProxies, args[1])
			args = args[2:]
		case "--proxy-list":
			if len(args) < 2 {
				fmt.Fprintln(os.Stderr, "ndi project: --proxy-list requires a file path")
				return 2
			}
			cliProxyLists = append(cliProxyLists, config.ExpandHome(args[1], cfg.home))
			args = args[2:]
		default:
			goto doneFlags
		}
	}
doneFlags:
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: ndi project [--gui] [--ensure] [--focus-agent] [--host-localhost] [--proxy <spec>] [--proxy-list <file>] <name> [-- command [args...]]")
		return 2
	}
	rawName := args[0]
	name := rawName
	rootOverride := ""
	if !config.ValidName(name) {
		if strings.Contains(rawName, "/") || strings.HasPrefix(rawName, "~") {
			var err error
			name, rootOverride, err = resolveNewProject(cfg, rawName)
			if err != nil {
				fmt.Fprintf(os.Stderr, "ndi: %v\n", err)
				return 2
			}
		} else {
			fmt.Fprintf(os.Stderr, "ndi: invalid project name %q\n", rawName)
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

	if rootOverride == "" && !exists(filepath.Join(cfg.configDir, "projects", name, "_project")) {
		for _, it := range discoverProjects(cfg) {
			if it.name == name {
				rootOverride = it.root
				break
			}
		}
	}

	cfgFile, root, err := ensureProjectConfig(cfg, name, rootOverride)
	if err != nil {
		notifyError(fmt.Sprintf("ndi: project %s: %v", name, err))
		return 1
	}
	if err := requireActive(cfg); err != nil {
		return 1
	}
	pol, err := config.ParseFile(cfgFile, cfg.home)
	if err != nil {
		notifyError(fmt.Sprintf("ndi: parse %s: %v", cfgFile, err))
		return 1
	}
	projDefPol, err := config.ParseFile(cfg.projectDefaults, cfg.home)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		notifyError(fmt.Sprintf("ndi: parse %s: %v", cfg.projectDefaults, err))
		return 1
	}
	pol = config.Merge(projDefPol, pol)

	inlineProxies := append(append([]string(nil), pol.Proxies...), cliProxies...)
	proxyListFiles := append(append([]string(nil), pol.ProxyLists...), cliProxyLists...)
	proxies, err := netproxy.ResolveProxies(inlineProxies, proxyListFiles)
	if err != nil {
		notifyError(fmt.Sprintf("ndi: project %s proxy config: %v", name, err))
		return 1
	}

	projTmp := filepath.Join("/tmp/ndi", "project-"+name)
	projSubTmp := filepath.Join(projTmp, "tmp")
	projRT := filepath.Join(projTmp, "run")
	projState := filepath.Join(cfg.home, ".local/state/ndi/projects", name)
	_ = os.MkdirAll(projSubTmp, 0700)
	_ = os.MkdirAll(projRT, 0700)
	_ = os.MkdirAll(filepath.Join(projState, "cache"), 0700)
	_ = os.MkdirAll(filepath.Join(projState, "state"), 0700)
	touchMRU(cfg, name)

	tmuxSock := filepath.Join(projTmp, fmt.Sprintf("tmux-%d", cfg.uid), "default")
	unlockLaunch := func() {}
	wasFrozen := false
	if len(cmdArgs) == 0 {
		u, lerr := acquireProjectLaunchLock(projTmp, 10*time.Second)
		if lerr != nil {
			notifyError(fmt.Sprintf("ndi: project %s lock failed: %v", name, lerr))
			return 1
		}
		unlockLaunch = u
		defer unlockLaunch()
		if cfg.suspendTimeout > 0 || exists(filepath.Join(projTmp, "frozen")) {
			wasFrozen = thawProjectScope(name, projTmp)
		}
	}

	hostLocalhost := pol.HostLocalhost || cliHostLocalhost
	npDir := netproxyStateDir(cfg, name)
	nsPID := 0
	if len(proxies) > 0 {
		// If no netproxy daemon is running yet, check for a pre-existing tmux
		// server BEFORE spawning a new netproxy-daemon so a fail-closed abort
		// never leaks an orphaned netproxy-daemon/netns-init pair.
		if len(cmdArgs) == 0 && !unixSocketAlive(netproxy.SocketPath(npDir)) {
			if tmuxBin, lerr := exec.LookPath("tmux"); lerr == nil {
				if srvPID := runningTmuxServerPID(tmuxBin, tmuxSock); srvPID > 0 {
					notifyError(fmt.Sprintf("ndi: project %s: existing tmux server (pid %d) is running outside the proxy netns — stop it first (tmux -S %s kill-server) so traffic cannot bypass the proxy", name, srvPID, tmuxSock))
					return 1
				}
			}
		}
		pushLive := len(cliProxies) > 0 || len(cliProxyLists) > 0
		nsPID, err = ensureProjectNetproxy(cfg, name, projTmp, npDir, proxies, hostLocalhost, pushLive)
		if err != nil {
			notifyError(fmt.Sprintf("ndi: project %s proxy setup failed: %v", name, err))
			return 1
		}
	} else if existingNS := netproxy.ReadNetnsPID(npDir); existingNS > 0 && unixSocketAlive(netproxy.SocketPath(npDir)) {
		nsPID = existingNS
		if hostLocalhost {
			_ = netproxy.CtlSetHostLocalhost(npDir, true)
		}
	}

	// Isolate XDG_RUNTIME_DIR per project so tools like nvim create their RPC
	// sockets inside projTmp/run instead of locking host /run/user/<uid>.
	// Symlink Wayland/audio sockets from host runtime dir so clipboard/audio work.
	hostRT := hostRuntimeDir(cfg)
	setupIsolatedRuntimeDir(projRT, hostRT, os.Getenv("WAYLAND_DISPLAY"), true, true)
	projGnupg := filepath.Join(projTmp, "gnupg")
	gpgExtraSock := filepath.Join(hostRT, "gnupg", "S.gpg-agent.extra")
	hasProjGnupg := setupPublicGnupgHome(cfg.home, projGnupg, hostRT, gpgExtraSock, true)

	env := stripWrapperPath(os.Environ())
	env = setEnv(env, "NDI_SCOPE", "project:"+name)
	env = setEnv(env, "BROWSER", portalBrowser)
	env = setEnv(env, "NDI_PROJECT", name)
	env = setEnv(env, "NDI_PROJECT_ROOT", root)
	if pol.Agent != "" {
		env = setEnv(env, "NDI_AGENT", pol.Agent)
	}
	env = setEnv(env, "NDI_AGENT_BROKER", filepath.Join(hostRT, "ndi-agent-broker.sock"))
	env = setEnv(env, "TMUX_TMPDIR", projTmp)
	env = setEnv(env, "TMPDIR", projSubTmp)
	env = setEnv(env, "TMPPREFIX", filepath.Join(projSubTmp, "zsh"))
	env = setEnv(env, "XDG_RUNTIME_DIR", projRT)
	if hasProjGnupg {
		env = setEnv(env, "GNUPGHOME", projGnupg)
	}
	env = setEnv(env, "XDG_CACHE_HOME", filepath.Join(projState, "cache"))
	env = setEnv(env, "XDG_STATE_HOME", filepath.Join(projState, "state"))
	env = setEnv(env, "ZSH_COMPDUMP", filepath.Join(projState, "cache/zcompdump"))
	env = setEnv(env, "CUDA_CACHE_PATH", filepath.Join(projState, "cache/nv"))
	env = unsetEnv(env, "TMUX")

	var proxyClean func()
	hostBus := filepath.Join(hostRT, "bus")
	if _, err := os.Stat(hostBus); err == nil {
		outSock := filepath.Join(projTmp, "bus")
		if unixSocketAlive(outSock) {
			env = setEnv(env, "DBUS_SESSION_BUS_ADDRESS", "unix:path="+outSock)
			env = setEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL", "1")
		} else if ensureOnly {
			env = unsetEnv(env, "DBUS_SESSION_BUS_ADDRESS")
			env = unsetEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL")
		} else {
			psrv, err := startDBusProxy(hostBus, outSock, cfg, "project", name, nil, dbusproxy.FileChooserConfig{
				Kind:        "project",
				Name:        name,
				ContextFile: filepath.Join(hostRT, "ndi-picker-ctx"),
			}, nil, nil)
			if err != nil {
				notifyError(fmt.Sprintf("ndi: project %s dbus proxy failed: %v", name, err))
				return 1
			}
			env = setEnv(env, "DBUS_SESSION_BUS_ADDRESS", "unix:path="+outSock)
			env = setEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL", "1")
			proxyClean = func() {
				_ = psrv.Close()
			}
		}
	} else {
		env = unsetEnv(env, "DBUS_SESSION_BUS_ADDRESS")
		env = unsetEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL")
	}
	if proxyClean != nil {
		defer proxyClean()
	}

	texecBin, err := exec.LookPath(tomoyoExecBin)
	if err != nil {
		notifyError("ndi: ndi-tomoyo-exec not found in PATH")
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
			argv, werr = wrapWithNetns(npDir, nsPID, argv)
			if werr != nil {
				notifyError(fmt.Sprintf("ndi: project %s: %v", name, werr))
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
		notifyError("ndi: tmux not found in PATH")
		return 1
	}

	if nsPID > 0 {
		if err := verifyTmuxServerNetns(tmuxBin, tmuxSock, nsPID); err != nil {
			notifyError(fmt.Sprintf("ndi: project %s: %v", name, err))
			return 1
		}
	}
	if err := prepareProjectSession(cfg, name, root, dom, projTmp, npDir, pol, env, texecBin, tmuxBin, tmuxSock, nsPID, ensureOnly, focusAgent, wasFrozen); err != nil {
		notifyError(fmt.Sprintf("ndi: project %s: %v", name, err))
		return 1
	}
	unlockLaunch()
	if ensureOnly {
		return 0
	}
	tmuxArgs := []string{texecBin, tomoyo.SelfDomainPath, dom, "--", tmuxBin, "new-session", "-A", "-s", name, "-c", root}
	if nsPID > 0 {
		var werr error
		tmuxArgs, werr = wrapWithNetns(npDir, nsPID, tmuxArgs)
		if werr != nil {
			notifyError(fmt.Sprintf("ndi: project %s: %v", name, werr))
			return 1
		}
	}

	// Open host foot (fast, themed) running the TOMOYO-confined tmux session inside it.
	// If a Sway foot window for this project is already open, focus it instead of spawning a duplicate.
	isTTY := isTerminal(os.Stdin.Fd()) && isTerminal(os.Stdout.Fd())
	if (gui || !isTTY) && os.Getenv("WAYLAND_DISPLAY") != "" {
		if focusExistingProjectWindow(cfg, name) {
			return 0
		}
		footBin, err := exec.LookPath("foot")
		if err != nil {
			notifyError("ndi: foot not found in PATH")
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
			if proxyClean == nil && cfg.suspendTimeout <= 0 {
				if err := cmd.Start(); err != nil {
					notifyError(fmt.Sprintf("ndi: launch foot: %v", err))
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
					notifyError(fmt.Sprintf("ndi: project %s recovery lock failed: %v", name, lerr))
					return 1
				}
				reFrozen := false
				if cfg.suspendTimeout > 0 || exists(filepath.Join(projTmp, "frozen")) {
					reFrozen = thawProjectScope(name, projTmp)
				}
				perr := prepareProjectSession(cfg, name, root, dom, projTmp, npDir, pol, env, texecBin, tmuxBin, tmuxSock, nsPID, ensureOnly, focusAgent, reFrozen)
				reUnlock()
				if perr == nil {
					continue
				}
				notifyError(fmt.Sprintf("ndi: project %s recovery failed: %v", name, perr))
				return 1
			}
			if cfg.suspendTimeout > 0 {
				scheduleProjectFreeze(cfg, name, projTmp, tmuxBin)
			}
			if err != nil {
				return 1
			}
			return 0
		}
	}

	_ = os.Chdir(root)
	if proxyClean == nil && cfg.suspendTimeout <= 0 {
		_ = syscall.Exec(tmuxArgs[0], tmuxArgs, env)
		return 127
	}
	cmd := exec.Command(tmuxArgs[0], tmuxArgs[1:]...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = cmd.Run()
	if cfg.suspendTimeout > 0 {
		scheduleProjectFreeze(cfg, name, projTmp, tmuxBin)
	}
	if err != nil {
		return 1
	}
	return 0
}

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

func prepareProjectSession(cfg envCfg, name, root, dom, projTmp, npDir string, pol config.Policy, env []string, texecBin, tmuxBin, tmuxSock string, nsPID int, ensureOnly, focusAgent, wasFrozen bool) error {
	if cfg.suspendTimeout > 0 || ensureOnly {
		if _, err := ensureProjectScope(cfg, name, root, dom, projTmp, npDir, env, texecBin, tmuxBin, nsPID, wasFrozen); err != nil {
			return err
		}
	} else if !tmuxHasSession(tmuxBin, tmuxSock, name) {
		detachArgs := []string{texecBin, tomoyo.SelfDomainPath, dom, "--", tmuxBin, "new-session", "-d", "-s", name, "-c", root}
		if nsPID > 0 {
			var werr error
			detachArgs, werr = wrapWithNetns(npDir, nsPID, detachArgs)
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
	ensureProjectMainAgent(cfg, name, root, pol, tmuxBin, tmuxSock, focusAgent)
	if focusAgent {
		ackProjectAgentStatus(name)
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
	wasFrozen := exists(marker)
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

func ensureProjectScope(cfg envCfg, name, root, dom, projTmp, npDir string, projEnv []string, texecBin, tmuxBin string, nsPID int, wasFrozen bool) (bool, error) {
	if os.Getenv("NDI_SCOPE") != "" {
		return false, nil
	}
	sock := filepath.Join(projTmp, fmt.Sprintf("tmux-%d", cfg.uid), "default")
	innerCmd := []string{
		texecBin, tomoyo.SelfDomainPath, dom, "--",
		tmuxBin, "new-session", "-d", "-s", name, "-c", root,
	}
	if nsPID > 0 {
		wrapped, werr := wrapWithNetns(npDir, nsPID, innerCmd)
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

func scheduleProjectFreeze(cfg envCfg, name, projTmp, tmuxBin string) {
	if cfg.suspendTimeout <= 0 || os.Getenv("NDI_SCOPE") != "" {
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
	sock := filepath.Join(projTmp, fmt.Sprintf("tmux-%d", cfg.uid), "default")
	marker := filepath.Join(projTmp, "frozen")
	humanAct := projectHumanActivityPath(name)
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
		fmt.Sprintf("--on-active=%ds", cfg.suspendTimeout),
		"--", "sh", "-c", script, "_",
		tmuxBin, sock, sc, projectScopeUnit(name), marker, name, humanAct,
	).Run()
}

func isTerminal(fd uintptr) bool {
	var termios syscall.Termios
	_, _, errno := syscall.Syscall6(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(0), 0, 0, 0)
	_ = termios
	return errno != syscall.ENOTTY
}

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

func findSwaySock(cfg envCfg) string {
	if s := strings.TrimSpace(os.Getenv("SWAYSOCK")); s != "" {
		return s
	}
	rt := hostRuntimeDir(cfg)
	matches, err := filepath.Glob(filepath.Join(rt, fmt.Sprintf("sway-ipc.%d.*.sock", cfg.uid)))
	if err != nil {
		return ""
	}
	for _, m := range matches {
		if unixSocketAlive(m) {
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

func focusExistingProjectWindow(cfg envCfg, name string) bool {
	swaySock := findSwaySock(cfg)
	if swaySock == "" {
		return false
	}
	swaymsgBin, err := exec.LookPath("swaymsg")
	if err != nil {
		return false
	}
	swayEnv := setEnv(os.Environ(), "SWAYSOCK", swaySock)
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
// ndi pick (Win+Enter project picker + create new project)
// -----------------------------------------------------------------------------

type projItem struct {
	name string
	root string
	mru  int64
}

func mruDir(cfg envCfg) string {
	return filepath.Join(cfg.home, ".local/state/ndi/mru")
}

func touchMRU(cfg envCfg, name string) {
	dir := mruDir(cfg)
	_ = os.MkdirAll(dir, 0700)
	p := filepath.Join(dir, name)
	now := time.Now()
	if _, err := os.Stat(p); err != nil {
		_ = os.WriteFile(p, nil, 0600)
	}
	_ = os.Chtimes(p, now, now)
}

func dirExists(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func isUnderDir(path, base string) bool {
	if path == "" || base == "" {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(base), filepath.Clean(path))
	return err == nil && rel != "." && filepath.IsLocal(rel)
}

// pruneMissingProjects removes stale project registrations whose root folder
// under cfg.projectsDir has been deleted. Projects outside cfg.projectsDir
// (e.g. removable mounts) are left intact on disk and merely hidden while absent.
func pruneMissingProjects(cfg envCfg) bool {
	if !dirExists(cfg.projectsDir) {
		return false
	}
	st, err := config.LoadStore(cfg.configDir, cfg.home, cfg.projectsDir)
	if err != nil {
		return false
	}
	pruned := false
	for name, p := range st.Projects {
		if p.Base.Root == "" || dirExists(p.Base.Root) {
			continue
		}
		if !isUnderDir(p.Base.Root, cfg.projectsDir) {
			continue
		}
		_ = os.RemoveAll(filepath.Join(cfg.configDir, "projects", name))
		_ = os.Remove(filepath.Join(mruDir(cfg), name))
		pruned = true
	}
	return pruned
}

func isGitRepo(dir string) bool {
	return exists(filepath.Join(dir, ".git"))
}

func discoverGitRepos(projectsDir string) []string {
	cleanRoot := filepath.Clean(projectsDir)
	if !dirExists(cleanRoot) {
		return nil
	}
	var repos []string
	_ = filepath.WalkDir(cleanRoot, func(path string, de os.DirEntry, err error) error {
		if err != nil || !de.IsDir() || path == cleanRoot {
			return nil
		}
		if strings.HasPrefix(de.Name(), ".") {
			return filepath.SkipDir
		}
		if isGitRepo(path) {
			repos = append(repos, path)
			return filepath.SkipDir
		}
		return nil
	})
	return repos
}

func discoverProjects(cfg envCfg) []projItem {
	if pruneMissingProjects(cfg) && cfg.socket != "" {
		_, _ = ctlRequest(cfg.socket, "POST", "/sync", nil, 5*time.Second)
	}
	byName := make(map[string]projItem)
	byRoot := make(map[string]bool)
	mruTime := func(name string) int64 {
		if st, err := os.Stat(filepath.Join(mruDir(cfg), name)); err == nil {
			return st.ModTime().Unix()
		}
		return 0
	}

	// 1. Registered projects in ~/.config/ndi/projects/*
	if st, err := config.LoadStore(cfg.configDir, cfg.home, cfg.projectsDir); err == nil {
		for _, name := range config.SortedKeys(st.Projects) {
			p := st.Projects[name]
			root := p.Base.Root
			if root != "" {
				root = filepath.Clean(root)
				if !dirExists(root) {
					continue
				}
				if isUnderDir(root, cfg.projectsDir) && !isGitRepo(root) {
					continue
				}
				byRoot[root] = true
			}
			byName[name] = projItem{name: name, root: root, mru: mruTime(name)}
		}
	}

	// 2. Every git repo under ~/projects (recursively) is a project.
	cleanProjects := filepath.Clean(cfg.projectsDir)
	var unregistered []string
	baseCounts := make(map[string]int)
	for _, repo := range discoverGitRepos(cleanProjects) {
		cleanRepo := filepath.Clean(repo)
		if byRoot[cleanRepo] {
			continue
		}
		unregistered = append(unregistered, cleanRepo)
		if base := sanitizeName(filepath.Base(cleanRepo)); config.ValidName(base) {
			baseCounts[base]++
		}
	}
	for _, repo := range unregistered {
		base := sanitizeName(filepath.Base(repo))
		pname := ""
		if config.ValidName(base) && baseCounts[base] == 1 {
			if _, dup := byName[base]; !dup {
				pname = base
			}
		}
		if pname == "" {
			if rel, err := filepath.Rel(cleanProjects, repo); err == nil && filepath.IsLocal(rel) {
				if alt := sanitizeName(rel); config.ValidName(alt) {
					if _, dup := byName[alt]; !dup {
						pname = alt
					}
				}
			}
		}
		if pname == "" {
			continue
		}
		byName[pname] = projItem{name: pname, root: repo, mru: mruTime(pname)}
		byRoot[repo] = true
	}

	var list []projItem
	for _, it := range byName {
		list = append(list, it)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].mru != list[j].mru {
			return list[i].mru > list[j].mru
		}
		return list[i].name < list[j].name
	})
	return list
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func cmdPick(cfg envCfg) int {
	if os.Getenv("NDI_SCOPE") != "" {
		return delegatePickToBroker(cfg)
	}
	if err := requireDaemonReady(cfg); err != nil {
		return 1
	}
	items := discoverProjects(cfg)
	statuses := collectProjectPickStatuses(cfg, items)
	sortProjectsForPick(items, statuses)

	labels := make([]string, len(items))
	lines := make([]string, 0, len(items)+1)
	for i, it := range items {
		labels[i] = formatPickProjectLine(it, statuses[it.name], cfg.home)
		lines = append(lines, labels[i])
	}
	lines = append(lines, "+ New project")

	sel, err := runFuzzel(context.Background(), "pick",
		[]string{"--dmenu", "--prompt", "project> "},
		strings.Join(lines, "\n")+"\n")
	if err != nil || strings.TrimSpace(sel) == "" {
		return 0
	}

	if sel == "+ New project" {
		_ = os.MkdirAll(cfg.projectsDir, 0755)
		raw, err := runPicker(context.Background(), "new", cfg.projectsDir)
		if err != nil {
			notifyError(fmt.Sprintf("ndi: picker failed: %v", err))
			return 1
		}
		if strings.TrimSpace(raw) == "" {
			return 0
		}
		name, root, err := resolveNewProject(cfg, raw)
		if err != nil {
			notifyError(fmt.Sprintf("ndi: %v", err))
			return 1
		}
		if _, _, err := ensureProjectConfig(cfg, name, root); err != nil {
			notifyError(fmt.Sprintf("ndi: create project %s: %v", name, err))
			return 1
		}
		return cmdProject(cfg, []string{"--gui", name})
	}

	// Match existing entry or treat custom typed text as a new project name!
	for i, it := range items {
		if sel == labels[i] || sel == it.name {
			if _, _, err := ensureProjectConfig(cfg, it.name, it.root); err != nil {
				notifyError(fmt.Sprintf("ndi: project %s: %v", it.name, err))
				return 1
			}
			projArgs := []string{"--gui"}
			if shouldFocusAgentOnPick(statuses[it.name]) {
				projArgs = append(projArgs, "--focus-agent")
			}
			projArgs = append(projArgs, it.name)
			return cmdProject(cfg, projArgs)
		}
	}

	// User typed a brand-new project name or path directly into fuzzel!
	name, root, err := resolveNewProject(cfg, sel)
	if err != nil {
		notifyError(fmt.Sprintf("ndi: %v", err))
		return 1
	}
	if _, _, err := ensureProjectConfig(cfg, name, root); err != nil {
		notifyError(fmt.Sprintf("ndi: create project %s: %v", name, err))
		return 1
	}
	return cmdProject(cfg, []string{"--gui", name})
}

func resolveNewProject(cfg envCfg, raw string) (string, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", fmt.Errorf("invalid project name %q", raw)
	}
	expanded := config.ExpandHome(s, cfg.home)
	var root string
	if filepath.IsAbs(expanded) {
		root = filepath.Clean(expanded)
	} else {
		clean := filepath.Clean(expanded)
		if !filepath.IsLocal(clean) || clean == "." {
			return "", "", fmt.Errorf("invalid project path %q", raw)
		}
		root = filepath.Join(cfg.projectsDir, clean)
	}
	cleanProjects := filepath.Clean(cfg.projectsDir)
	cleanHome := filepath.Clean(cfg.home)
	if root == "/" || root == cleanHome || root == cleanProjects {
		return "", "", fmt.Errorf("invalid project path %q", raw)
	}
	if st, err := os.Stat(root); err == nil && !st.IsDir() {
		return "", "", fmt.Errorf("project path %q is not a directory", root)
	}

	base := sanitizeName(filepath.Base(root))
	if !config.ValidName(base) {
		return "", "", fmt.Errorf("invalid project name %q", raw)
	}

	if !projectNameCollides(cfg, base, root) {
		return base, root, nil
	}
	var altRaw string
	if rel, err := filepath.Rel(cleanProjects, root); err == nil && filepath.IsLocal(rel) {
		altRaw = rel
	} else {
		altRaw = filepath.Base(filepath.Dir(root)) + "-" + filepath.Base(root)
	}
	alt := sanitizeName(altRaw)
	if config.ValidName(alt) && !projectNameCollides(cfg, alt, root) {
		return alt, root, nil
	}
	return "", "", fmt.Errorf("project name %q already exists with a different root", base)
}

func projectNameCollides(cfg envCfg, name, root string) bool {
	file := filepath.Join(cfg.configDir, "projects", name, "_project")
	if _, err := os.Stat(file); err != nil {
		return false
	}
	pol, err := config.ParseFile(file, cfg.home)
	if err != nil {
		return true
	}
	existingRoot := pol.Root
	if existingRoot == "" {
		existingRoot = filepath.Join(cfg.projectsDir, name)
	}
	if !dirExists(existingRoot) {
		return false
	}
	return filepath.Clean(existingRoot) != filepath.Clean(root)
}

func sanitizeName(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else if r == ' ' || r == '/' {
			b.WriteByte('-')
		}
	}
	return b.String()
}
