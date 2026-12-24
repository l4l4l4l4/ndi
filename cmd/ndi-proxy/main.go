// ndi-proxy manages per-project fail-closed rotating SOCKS5/HTTP proxy
// network namespaces and provides the netns-init/netns-enter helpers.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ndi/internal/config"
	"ndi/internal/ctl"
	"ndi/internal/netproxy"
)

// netproxyStateDir returns the host-only state directory for a project's
// netproxy sockets and netns.pid. Keeping these under /run/user/<uid>/ndi-netproxy
// (outside /tmp/ndi/project-<name>, which is RW+unix-allowed for confined
// project processes) prevents confined processes from mutating the proxy pool,
// toggling proxy-localhost, or connecting directly to hostfwd.sock.
func netproxyStateDir(cfg ctl.Env, name string) string {
	hostRT := fmt.Sprintf("/run/user/%d", cfg.UID)
	if st, err := os.Stat(hostRT); err == nil && st.IsDir() {
		return filepath.Join(hostRT, "ndi-netproxy", name)
	}
	return filepath.Join("/tmp/ndi", "netproxy-"+name)
}

func runningTmuxServerPID(tmuxBin, tmuxSock string) int {
	if tmuxBin == "" || tmuxSock == "" {
		return 0
	}
	if _, err := os.Stat(tmuxSock); err != nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	out, err := exec.CommandContext(ctx, tmuxBin, "-S", tmuxSock, "display-message", "-p", "#{pid}").Output()
	cancel()
	if err != nil {
		return 0
	}
	serverPID, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || serverPID <= 0 {
		return 0
	}
	return serverPID
}

func verifyTmuxServerNetns(tmuxBin, tmuxSock string, nsPID int) error {
	if nsPID <= 0 {
		return nil
	}
	serverPID := runningTmuxServerPID(tmuxBin, tmuxSock)
	if serverPID <= 0 {
		return nil
	}
	return compareProcessNetns(serverPID, nsPID, tmuxSock)
}

func compareProcessNetns(serverPID, nsPID int, tmuxSock string) error {
	srvNS, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", serverPID))
	if err != nil {
		return fmt.Errorf("cannot verify netns of existing tmux server (pid %d): %w — stop it first (tmux -S %s kill-server)", serverPID, err, tmuxSock)
	}
	wantNS, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", nsPID))
	if err != nil {
		return fmt.Errorf("cannot read proxy netns (pid %d): %w", nsPID, err)
	}
	if srvNS != wantNS {
		return fmt.Errorf("existing tmux server (pid %d) is running outside the proxy netns — stop it first (tmux -S %s kill-server) so traffic cannot bypass the proxy", serverPID, tmuxSock)
	}
	return nil
}

func ensureProjectNetproxy(cfg ctl.Env, name, projTmp, stateDir, tmuxSock string, proxies []netproxy.Proxy, proxyLocalhost, pushLive bool) (int, error) {
	if err := os.MkdirAll(filepath.Dir(stateDir), 0700); err != nil {
		return 0, fmt.Errorf("mkdir netproxy base: %w", err)
	}
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return 0, fmt.Errorf("mkdir netproxy state: %w", err)
	}
	ctlSock := netproxy.SocketPath(stateDir)
	if ctl.UnixSocketAlive(ctlSock) {
		if nsPID := netproxy.ReadNetnsPID(stateDir); nsPID > 0 {
			if pushLive {
				raws := make([]string, 0, len(proxies))
				for _, p := range proxies {
					raws = append(raws, p.Raw)
				}
				_ = netproxy.CtlSet(stateDir, raws)
			}
			_ = netproxy.CtlSetProxyLocalhost(stateDir, proxyLocalhost)
			return nsPID, nil
		}
	}

	selfBin, err := os.Executable()
	if err != nil {
		return 0, fmt.Errorf("resolve ndi-proxy executable: %w", err)
	}
	if tmuxSock == "" {
		tmuxSock = filepath.Join(projTmp, fmt.Sprintf("tmux-%d", cfg.UID), "default")
	}
	args := []string{
		"daemon",
		"--project", name,
		"--proj-tmp", stateDir,
		"--tmux-sock", tmuxSock,
	}
	if proxyLocalhost {
		args = append(args, "--proxy-localhost")
	}
	for _, p := range proxies {
		args = append(args, "--proxy", p.Raw)
	}

	logPath := filepath.Join(stateDir, "netproxy.log")
	logFile, _ := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)

	cmd := exec.Command(selfBin, args...)
	cmd.Env = os.Environ()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if logFile != nil {
		cmd.Stdout = logFile
		cmd.Stderr = logFile
	}
	if err := cmd.Start(); err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		return 0, fmt.Errorf("start ndi-proxy daemon: %w", err)
	}
	if logFile != nil {
		_ = logFile.Close()
	}

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-exited:
			detail := ""
			if b, rerr := os.ReadFile(logPath); rerr == nil {
				detail = strings.TrimSpace(string(b))
			}
			if detail != "" {
				return 0, fmt.Errorf("ndi-proxy daemon exited: %v (%s)", err, detail)
			}
			return 0, fmt.Errorf("ndi-proxy daemon exited: %v", err)
		default:
		}
		if ctl.UnixSocketAlive(ctlSock) {
			if nsPID := netproxy.ReadNetnsPID(stateDir); nsPID > 0 {
				return nsPID, nil
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return 0, fmt.Errorf("timed out waiting for project netproxy (see %s)", logPath)
}

type ensureOutput struct {
	NetnsPID int    `json:"netns_pid"`
	StateDir string `json:"state_dir"`
}

func cmdEnsure(cfg ctl.Env, args []string) int {
	var project, projTmp, tmuxSock string
	var cliProxies, cliProxyLists []string
	var cliProxyLocalhost, checkTmux bool

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--project", "-p":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "ndi-proxy ensure: --project requires a value")
				return 2
			}
			i++
			project = args[i]
		case "--proj-tmp":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "ndi-proxy ensure: --proj-tmp requires a value")
				return 2
			}
			i++
			projTmp = args[i]
		case "--tmux-sock":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "ndi-proxy ensure: --tmux-sock requires a value")
				return 2
			}
			i++
			tmuxSock = args[i]
		case "--check-tmux":
			checkTmux = true
		case "--proxy-localhost":
			cliProxyLocalhost = true
		case "--proxy":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "ndi-proxy ensure: --proxy requires a value")
				return 2
			}
			i++
			cliProxies = append(cliProxies, args[i])
		case "--proxy-list":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "ndi-proxy ensure: --proxy-list requires a value")
				return 2
			}
			i++
			cliProxyLists = append(cliProxyLists, config.ExpandHome(args[i], cfg.Home))
		default:
			fmt.Fprintf(os.Stderr, "ndi-proxy ensure: unknown argument %q\n", args[i])
			return 2
		}
	}
	if project == "" || !config.ValidName(project) {
		fmt.Fprintln(os.Stderr, "ndi-proxy ensure: --project <name> is required")
		return 2
	}
	if projTmp == "" {
		projTmp = filepath.Join("/tmp/ndi", "project-"+project)
	}
	if tmuxSock == "" {
		tmuxSock = filepath.Join(projTmp, fmt.Sprintf("tmux-%d", cfg.UID), "default")
	}

	cfgFile := filepath.Join(cfg.ConfigDir, "projects", project, "_project")
	pol, err := config.ParseFile(cfgFile, cfg.Home)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ndi-proxy ensure: parse %s: %v\n", cfgFile, err)
		return 1
	}
	projDefPol, err := config.ParseFile(cfg.ProjectDefaults, cfg.Home)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "ndi-proxy ensure: parse %s: %v\n", cfg.ProjectDefaults, err)
		return 1
	}
	pol = config.Merge(projDefPol, pol)

	inlineProxies := append(append([]string(nil), pol.Proxies...), cliProxies...)
	proxyListFiles := append(append([]string(nil), pol.ProxyLists...), cliProxyLists...)
	proxies, err := netproxy.ResolveProxies(inlineProxies, proxyListFiles)
	if err != nil {
		fmt.Fprintf(os.Stderr, "proxy config: %v\n", err)
		return 1
	}

	proxyLocalhost := pol.ProxyLocalhost || cliProxyLocalhost
	stateDir := netproxyStateDir(cfg, project)
	nsPID := 0
	if len(proxies) > 0 {
		if checkTmux && !ctl.UnixSocketAlive(netproxy.SocketPath(stateDir)) {
			if tmuxBin, lerr := exec.LookPath("tmux"); lerr == nil {
				if srvPID := runningTmuxServerPID(tmuxBin, tmuxSock); srvPID > 0 {
					fmt.Fprintf(os.Stderr, "existing tmux server (pid %d) is running outside the proxy netns — stop it first (tmux -S %s kill-server) so traffic cannot bypass the proxy\n", srvPID, tmuxSock)
					return 1
				}
			}
		}
		pushLive := len(cliProxies) > 0 || len(cliProxyLists) > 0
		nsPID, err = ensureProjectNetproxy(cfg, project, projTmp, stateDir, tmuxSock, proxies, proxyLocalhost, pushLive)
		if err != nil {
			fmt.Fprintf(os.Stderr, "proxy setup failed: %v\n", err)
			return 1
		}
	} else if existingNS := netproxy.ReadNetnsPID(stateDir); existingNS > 0 && ctl.UnixSocketAlive(netproxy.SocketPath(stateDir)) {
		nsPID = existingNS
		if proxyLocalhost {
			_ = netproxy.CtlSetProxyLocalhost(stateDir, true)
		}
	}

	if nsPID > 0 && checkTmux {
		if tmuxBin, lerr := exec.LookPath("tmux"); lerr == nil {
			if err := verifyTmuxServerNetns(tmuxBin, tmuxSock, nsPID); err != nil {
				fmt.Fprintf(os.Stderr, "%v\n", err)
				return 1
			}
		}
	}

	_ = json.NewEncoder(os.Stdout).Encode(ensureOutput{
		NetnsPID: nsPID,
		StateDir: stateDir,
	})
	return 0
}

func cmdNetnsEnter(args []string) int {
	if len(args) < 3 || args[1] != "--" {
		fmt.Fprintln(os.Stderr, "usage: ndi-proxy netns-enter <state-dir> -- <cmd> [args...]")
		return 2
	}
	stateDir := args[0]
	cmdArgs := args[2:]
	nsenterBin, err := exec.LookPath("nsenter")
	if err != nil {
		fmt.Fprintln(os.Stderr, "ndi-proxy netns-enter: nsenter not found in PATH")
		return 1
	}
	userFD, netFD, mntFD, err := netproxy.FetchNamespaceFDs(stateDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ndi-proxy netns-enter: fetch namespace fds: %v\n", err)
		return 1
	}
	// Clear FD_CLOEXEC so nsenter inherits the 3 namespace FDs across exec.
	for _, fd := range []int{userFD, netFD, mntFD} {
		_, _, _ = syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, 0)
	}
	argv := []string{
		nsenterBin,
		fmt.Sprintf("--user=/proc/self/fd/%d", userFD),
		fmt.Sprintf("--net=/proc/self/fd/%d", netFD),
		fmt.Sprintf("--mount=/proc/self/fd/%d", mntFD),
		"--preserve-credentials",
		"--",
	}
	argv = append(argv, cmdArgs...)
	if err := syscall.Exec(nsenterBin, argv, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "ndi-proxy netns-enter: exec nsenter: %v\n", err)
		return 127
	}
	return 127
}

func cmdDaemon(args []string) int {
	var project, projTmp, tmuxSock string
	var proxySpecs []string
	var proxyLocalhost bool
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--project":
			if i+1 < len(args) {
				i++
				project = args[i]
			}
		case "--proj-tmp":
			if i+1 < len(args) {
				i++
				projTmp = args[i]
			}
		case "--tmux-sock":
			if i+1 < len(args) {
				i++
				tmuxSock = args[i]
			}
		case "--proxy":
			if i+1 < len(args) {
				i++
				proxySpecs = append(proxySpecs, args[i])
			}
		case "--proxy-localhost":
			proxyLocalhost = true
		}
	}
	if project == "" || projTmp == "" {
		fmt.Fprintln(os.Stderr, "usage: ndi-proxy daemon --project <name> --proj-tmp <dir> [--tmux-sock <sock>] [--proxy-localhost] [--proxy <spec>...]")
		return 2
	}
	proxies, err := netproxy.ResolveProxies(proxySpecs, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ndi-proxy daemon: %v\n", err)
		return 1
	}
	selfBin, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ndi-proxy daemon: %v\n", err)
		return 1
	}
	tmuxBin, _ := exec.LookPath("tmux")
	err = netproxy.RunDaemon(netproxy.DaemonConfig{
		Project:       project,
		ProjTmp:       projTmp,
		TmuxSock:      tmuxSock,
		UID:           os.Getuid(),
		GID:           os.Getgid(),
		SelfBin:       selfBin,
		TmuxBin:       tmuxBin,
		Initial:       proxies,
		ProxyLocalhost: proxyLocalhost,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "ndi-proxy daemon: %v\n", err)
		return 1
	}
	return 0
}

func cmdNetnsInit(args []string) int {
	var projTmp, tunSock, dnsSock, hostFwdSock string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--proj-tmp":
			if i+1 < len(args) {
				i++
				projTmp = args[i]
			}
		case "--tun-sock":
			if i+1 < len(args) {
				i++
				tunSock = args[i]
			}
		case "--dns-sock":
			if i+1 < len(args) {
				i++
				dnsSock = args[i]
			}
		case "--hostfwd-sock":
			if i+1 < len(args) {
				i++
				hostFwdSock = args[i]
			}
		}
	}
	if projTmp == "" || tunSock == "" || dnsSock == "" {
		fmt.Fprintln(os.Stderr, "usage: ndi-proxy netns-init --proj-tmp <dir> --tun-sock <path> --dns-sock <path> [--hostfwd-sock <path>]")
		return 2
	}
	if err := netproxy.RunNetnsInit(projTmp, tunSock, dnsSock, hostFwdSock); err != nil {
		fmt.Fprintf(os.Stderr, "ndi-proxy netns-init: %v\n", err)
		return 1
	}
	return 0
}

func proxyUsage() {
	fmt.Fprint(os.Stderr, `usage:
  ndi-proxy [--project <name>] [status|list]
  ndi-proxy [--project <name>] set [--temp] [--file <path>] [proxy1 proxy2 ...]
  ndi-proxy [--project <name>] add [--temp] [--file <path>] [proxy1 proxy2 ...]
  ndi-proxy [--project <name>] clear [--temp]
  ndi-proxy [--project <name>] proxy-localhost [on|off] [--temp]

Proxy formats:
  socks5h://[user:pass@]host:port[#label]
  socks5://[user:pass@]host:port[#label]   (always resolves DNS on proxy like socks5h)
  http://[user:pass@]host:port[#label]
  https://[user:pass@]host:port[#label]
  host:port  |  host:port:user:pass
`)
}

func run(cfg ctl.Env, args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "ensure":
			return cmdEnsure(cfg, args[1:])
		case "daemon":
			return cmdDaemon(args[1:])
		case "netns-init":
			return cmdNetnsInit(args[1:])
		case "netns-enter":
			return cmdNetnsEnter(args[1:])
		}
	}

	project := os.Getenv("NDI_PROJECT")
	var rest []string
	for i := 0; i < len(args); i++ {
		if (args[i] == "--project" || args[i] == "-p") && i+1 < len(args) {
			i++
			project = args[i]
		} else {
			rest = append(rest, args[i])
		}
	}
	if len(rest) > 0 && (rest[0] == "-h" || rest[0] == "--help" || rest[0] == "help") {
		proxyUsage()
		return 0
	}
	if project == "" || !config.ValidName(project) {
		fmt.Fprintln(os.Stderr, "ndi-proxy: specify --project <name> or run inside an ndi project")
		proxyUsage()
		return 2
	}

	sub := "status"
	if len(rest) > 0 {
		sub = rest[0]
		rest = rest[1:]
	}

	stateDir := netproxyStateDir(cfg, project)
	cfgFile := filepath.Join(cfg.ConfigDir, "projects", project, "_project")
	running := ctl.UnixSocketAlive(netproxy.SocketPath(stateDir))

	switch sub {
	case "status", "list":
		if running {
			st, err := netproxy.CtlStatus(stateDir)
			if err != nil {
				fmt.Fprintf(os.Stderr, "ndi-proxy: %v\n", err)
				return 1
			}
			fmt.Printf("project: %s (netns active, pid %d)\n", st.Project, st.NetnsPID)
			hlState := "disabled"
			if st.ProxyLocalhost {
				hlState = "enabled"
			}
			fmt.Printf("proxy-localhost: %s\n", hlState)
			if len(st.Proxies) == 0 {
				fmt.Println("proxies: (empty)")
			} else {
				fmt.Printf("proxies (%d, rotating per connection):\n", len(st.Proxies))
				for i, p := range st.Proxies {
					auth := ""
					if p.HasAuth {
						auth = " [auth]"
					}
					fmt.Printf("  %d. %s://%s (%s)%s\n", i+1, p.Scheme, p.Addr, p.Label, auth)
				}
			}
			if len(st.Panes) > 0 {
				fmt.Println("panes:")
				for _, pn := range st.Panes {
					state := "idle"
					if pn.Active > 0 {
						state = fmt.Sprintf("active (%d conns)", pn.Active)
					}
					fmt.Printf("  %s: %s [%s]\n", pn.PaneID, pn.Label, state)
				}
			}
			return 0
		}
		pol, _ := config.ParseFile(cfgFile, cfg.Home)
		ps, err := netproxy.ResolveProxies(pol.Proxies, pol.ProxyLists)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ndi-proxy: %v\n", err)
			return 1
		}
		fmt.Printf("project: %s (netproxy not running)\n", project)
		if pol.ProxyLocalhost {
			fmt.Println("proxy-localhost: enabled (configured)")
		} else {
			fmt.Println("proxy-localhost: disabled")
		}
		if len(ps) == 0 {
			fmt.Println("proxies: (none configured)")
		} else {
			fmt.Printf("configured proxies (%d — restart project tmux to activate netns):\n", len(ps))
			for i, p := range ps {
				fmt.Printf("  %d. %s://%s (%s)\n", i+1, p.Scheme, p.Addr, p.Label)
			}
		}
		return 0

	case "set", "add":
		tempOnly := false
		var files []string
		var specs []string
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "--temp":
				tempOnly = true
			case "--file", "-f":
				if i+1 < len(rest) {
					i++
					files = append(files, config.ExpandHome(rest[i], cfg.Home))
				}
			default:
				specs = append(specs, rest[i])
			}
		}
		resolved, err := netproxy.ResolveProxies(specs, files)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ndi-proxy %s: %v\n", sub, err)
			return 1
		}
		if len(resolved) == 0 {
			fmt.Fprintf(os.Stderr, "ndi-proxy %s: provide at least one proxy or --file <path>\n", sub)
			return 2
		}
		raws := make([]string, 0, len(resolved))
		for _, p := range resolved {
			raws = append(raws, p.Raw)
		}

		if running {
			if sub == "set" {
				err = netproxy.CtlSet(stateDir, raws)
			} else {
				err = netproxy.CtlAdd(stateDir, raws)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "ndi-proxy %s: %v\n", sub, err)
				return 1
			}
		}

		if !tempOnly {
			pol, _ := config.ParseFile(cfgFile, cfg.Home)
			var newProxies, newLists []string
			if sub == "add" {
				newProxies = append(newProxies, pol.Proxies...)
				newLists = append(newLists, pol.ProxyLists...)
			}
			for _, s := range specs {
				for _, part := range strings.Split(s, ",") {
					part = strings.TrimSpace(part)
					if part != "" {
						newProxies = append(newProxies, part)
					}
				}
			}
			newLists = append(newLists, files...)
			if err := config.ReplaceProxyDirectives(cfgFile, cfg.Home, newProxies, newLists); err != nil {
				fmt.Fprintf(os.Stderr, "ndi-proxy %s: save %s: %v\n", sub, cfgFile, err)
				return 1
			}
		}

		if running {
			fmt.Printf("updated %d proxy(ies) live for project %s\n", len(resolved), project)
		} else {
			fmt.Printf("saved %d proxy(ies) to %s (restart project tmux session to activate proxy netns)\n", len(resolved), cfgFile)
		}
		return 0

	case "clear":
		tempOnly := len(rest) > 0 && rest[0] == "--temp"
		if running {
			if err := netproxy.CtlClear(stateDir); err != nil {
				fmt.Fprintf(os.Stderr, "ndi-proxy clear: %v\n", err)
				return 1
			}
		}
		if !tempOnly {
			if err := config.ReplaceProxyDirectives(cfgFile, cfg.Home, nil, nil); err != nil {
				fmt.Fprintf(os.Stderr, "ndi-proxy clear: %v\n", err)
				return 1
			}
		}
		fmt.Printf("cleared proxies for project %s\n", project)
		return 0

	case "proxy-localhost":
		tempOnly := false
		var mode string
		for _, a := range rest {
			switch a {
			case "--temp":
				tempOnly = true
			case "on", "true", "1", "enable":
				mode = "on"
			case "off", "false", "0", "disable":
				mode = "off"
			default:
				fmt.Fprintf(os.Stderr, "ndi-proxy proxy-localhost: unexpected argument %q (use on|off)\n", a)
				return 2
			}
		}
		if mode == "" {
			mode = "on"
		}
		enabled := mode == "on"
		if running {
			if err := netproxy.CtlSetProxyLocalhost(stateDir, enabled); err != nil {
				fmt.Fprintf(os.Stderr, "ndi-proxy proxy-localhost: %v\n", err)
				return 1
			}
		}
		if !tempOnly {
			if err := config.SetProxyLocalhostDirective(cfgFile, enabled); err != nil {
				fmt.Fprintf(os.Stderr, "ndi-proxy proxy-localhost: save %s: %v\n", cfgFile, err)
				return 1
			}
		}
		state := "disabled"
		if enabled {
			state = "enabled"
		}
		if running {
			fmt.Printf("proxy-localhost %s live for project %s\n", state, project)
		} else {
			fmt.Printf("proxy-localhost %s in %s\n", state, cfgFile)
		}
		return 0

	default:
		fmt.Fprintf(os.Stderr, "ndi-proxy: unknown subcommand %q\n", sub)
		proxyUsage()
		return 2
	}
}

func main() {
	os.Exit(run(ctl.LoadEnv(), os.Args[1:]))
}
