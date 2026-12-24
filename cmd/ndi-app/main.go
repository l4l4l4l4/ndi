// ndi-app launches a GUI application inside a bubblewrap + TOMOYO +
// way-secure + xdg-dbus-proxy sandbox with an isolated per-app HOME.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ndi/internal/config"
	"ndi/internal/ctl"
	"ndi/internal/dbusproxy"
	"ndi/internal/tomoyo"
)

const (
	portalBrowser       = "/run/current-system/sw/bin/xdg-open"
	desktopTargetsStart = "--ndi-open-targets"
	desktopTargetsEnd   = "--ndi-open-targets-end"
	tomoyoExecBin       = "ndi-tomoyo-exec"
)

// takeDesktopTargets strips the markers around the expanded desktop field.
// The returned targets share storage with cmdArgs so they can be replaced.
func takeDesktopTargets(args []string) (cmdArgs, targets []string) {
	start := slices.Index(args, desktopTargetsStart)
	if start < 1 {
		return args, nil
	}
	count := slices.Index(args[start+1:], desktopTargetsEnd)
	if count < 0 {
		return args, nil
	}
	cmdArgs = slices.Delete(slices.Clone(args), start, start+1)
	cmdArgs = slices.Delete(cmdArgs, start+count, start+count+1)
	return cmdArgs, cmdArgs[start : start+count]
}

// extractPortalTarget recognizes a GUI open request while preserving flags
// and subcommands meant for the executable itself.
func extractPortalTarget(cmdArgs []string) string {
	if len(cmdArgs) < 2 {
		return ""
	}
	args := cmdArgs[1:]
	if len(args) == 2 && args[0] == "--new-tab" && dbusproxy.HasURIScheme(args[1]) {
		return args[1]
	}
	if len(args) == 2 && args[0] == "--" {
		args = args[1:]
	} else if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return ""
	}
	target := args[0]
	if dbusproxy.HasURIScheme(target) || strings.ContainsRune(target, '/') {
		return target
	}
	// A bare name may be a subcommand. Explicit paths go straight to open.
	if st, err := os.Stat(target); err == nil && (st.Mode().IsRegular() || st.IsDir()) {
		return target
	}
	return ""
}

func delegatePortalOpen(target string) int {
	openBin, err := ctl.FindSiblingBin("ndi-open")
	if err != nil {
		openBin = "ndi-open"
	}
	cmd := exec.Command(openBin, "--", target)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "ndi-app: delegate ndi-open: %v\n", err)
		return 1
	}
	return 0
}

func prepareDesktopTargets(cfg ctl.Env, app string, targets []string, hostBus, docRoot string, ro, rw []string, ownBwrap bool) error {
	if ownBwrap {
		return nil
	}
	mounts := append([]string{"/nix/store", "/etc"}, ro...)
	mounts = append(mounts, rw...)
	mounted := func(path string) bool {
		// /tmp/ndi is hidden even in sandboxes that share the rest of /tmp.
		if path == "/tmp/ndi" || ctl.IsUnderDir(path, "/tmp/ndi") {
			return false
		}
		return slices.ContainsFunc(mounts, func(root string) bool {
			return path == root || ctl.IsUnderDir(path, root)
		})
	}
	for i, target := range targets {
		path, _, err := dbusproxy.ParseOpenTarget(target)
		if err != nil || !filepath.IsAbs(path) {
			continue
		}
		realPath, err := filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
		if mounted(path) && mounted(realPath) {
			continue
		}
		if docRoot == "" {
			return fmt.Errorf("the document portal is unavailable for %q", path)
		}
		exported, err := grantDesktopFile(cfg, app, realPath, hostBus, docRoot)
		if err != nil {
			return err
		}
		if dbusproxy.HasURIScheme(target) {
			u, _ := url.Parse(target) // ParseOpenTarget already validated the file URI.
			u.Host, u.Path, u.RawPath = "", exported, ""
			exported = u.String()
		}
		targets[i] = exported
	}
	return nil
}

func grantDesktopFile(cfg ctl.Env, app, path, hostBus, docRoot string) (string, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	defer file.Close()
	if actual, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", file.Fd())); err != nil || actual != path {
		return "", fmt.Errorf("file changed while opening %q", path)
	}
	query, err := json.Marshal(map[string]any{
		"type": "file", "kind": "app", "name": app, "operation": "read", "args": []string{path},
	})
	if err != nil {
		return "", err
	}
	data, err := ctl.Request(cfg.Socket, "POST", "/query", query, 130*time.Second)
	if err != nil {
		return "", err
	}
	var decision struct{ Allow bool }
	if err := json.Unmarshal(data, &decision); err != nil {
		return "", err
	}
	if !decision.Allow {
		return "", fmt.Errorf("read access denied for %q", path)
	}
	if actual, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", file.Fd())); err != nil || actual != path {
		return "", fmt.Errorf("file changed while opening %q", path)
	}
	return dbusproxy.ExportReadOnlyDocument(hostBus, file, config.DocAppID(app), docRoot)
}

func loadAutoDBusOwn(app string) []string {
	dir := os.Getenv("NDI_DBUS_OWN_DIR")
	if dir == "" {
		dir = "/run/current-system/ndi/share/ndi/dbus-own"
	}
	raw, err := os.ReadFile(filepath.Join(dir, app))
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		name := strings.TrimSpace(line)
		if name == "" {
			continue
		}
		out = append(out, name, name+".*")
	}
	return out
}

func startDBusProxy(hostBus, outSock string, cfg ctl.Env, app string, autoOwn []string, fc dbusproxy.FileChooserConfig, openURIRoots []string, openURIPrefixMaps []dbusproxy.PathRewrite) (*dbusproxy.Server, error) {
	dec := dbusproxy.NewDaemonDecider(cfg.Socket, "app", app, autoOwn)
	return dbusproxy.Start(dbusproxy.Config{
		HostBus:           hostBus,
		ListenPath:        outSock,
		Decider:           dec,
		ResolveProgram:    false,
		FileChooser:       fc,
		OpenURIRoots:      openURIRoots,
		OpenURIPrefixMaps: openURIPrefixMaps,
	})
}

// collectDirectSandboxPaths returns the host RO/RW paths actually accessible
// inside the app sandbox at their canonical host paths, so FileChooser only
// exports out-of-sandbox paths through xdg-document-portal.
func collectDirectSandboxPaths(pol config.Policy, home, appHome, runUser string, ownBwrap bool) (ro, rw []string) {
	rw = append(rw, appHome)
	if !ownBwrap && appSharesHostTmp(pol) {
		rw = append(rw, "/tmp")
	}
	collect := func(list []string) []string {
		var out []string
		for _, raw := range list {
			if strings.ContainsAny(raw, "*?") {
				continue
			}
			p := filepath.Clean(raw)
			if !filepath.IsAbs(p) {
				continue
			}
			if !ownBwrap && (isProtectedSandboxRoot(p, home, appHome, runUser) || isManagedDevPath(p)) {
				continue
			}
			if _, err := os.Stat(p); err == nil {
				out = append(out, p)
			}
		}
		return out
	}
	ro = append(ro, collect(pol.RO)...)
	rw = append(rw, collect(pol.RW)...)
	return ro, rw
}

// policyAllowsUnix reports whether pol explicitly grants access to Unix socket target.
func policyAllowsUnix(pol config.Policy, target string) bool {
	if target == "" {
		return false
	}
	cleanTarget := filepath.Clean(target)
	for _, pat := range pol.Unix {
		if strings.ContainsAny(pat, "*?") {
			if config.MatchDBusName(pat, cleanTarget) {
				return true
			}
		} else if filepath.Clean(pat) == cleanTarget {
			return true
		}
	}
	return false
}

func startWaySecure(app, outSock, rt, waylandDisplay string) (io.Closer, error) {
	bin, err := exec.LookPath("way-secure")
	if err != nil {
		return nil, err
	}
	closeR, closeW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin,
		"-e", "ndi",
		"-a", config.DocAppID(app),
		"-i", strconv.Itoa(os.Getpid()),
		"-c", "3",
		"--socket-path", outSock,
	)
	cmd.ExtraFiles = []*os.File{closeR}
	env := os.Environ()
	if rt != "" {
		env = ctl.SetEnv(env, "XDG_RUNTIME_DIR", rt)
	}
	if waylandDisplay != "" {
		env = ctl.SetEnv(env, "WAYLAND_DISPLAY", waylandDisplay)
	}
	cmd.Env = env
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	_ = closeR.Close()
	if runErr != nil {
		_ = closeW.Close()
		_ = os.Remove(outSock)
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("%w: %s", runErr, msg)
		}
		return nil, runErr
	}
	if st, err := os.Stat(outSock); err != nil || st.Mode()&os.ModeSocket == 0 {
		_ = closeW.Close()
		_ = os.Remove(outSock)
		return nil, errors.New("way-secure did not create listener socket")
	}
	return closeW, nil
}

// isProtectedSandboxRoot returns true for mount roots managed by ndi's base
// bwrap setup (--dev /dev, --proc /proc, --tmpfs /run, --tmpfs /tmp, --bind appHome, etc.).
// Overwriting them (or any ancestor of appHome) with --bind/--ro-bind destroys
// private mounts, applies MS_NODEV over /dev, or shadows appHome read-only.
func isProtectedSandboxRoot(p, home, appHome, runUser string) bool {
	switch p {
	case "", "/", home, "/dev", "/proc", "/run", "/run/user", runUser, "/tmp":
		return true
	}
	if appHome != "" {
		ah := filepath.Clean(appHome)
		if p == ah || strings.HasPrefix(ah, p+"/") {
			return true
		}
	}
	return false
}

// isManagedDevPath returns true for standard device nodes and virtual subtrees
// already provisioned by bwrap's --dev /dev and --tmpfs /dev/shm.
func isManagedDevPath(p string) bool {
	switch p {
	case "/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom",
		"/dev/tty", "/dev/ptmx", "/dev/pts", "/dev/shm",
		"/dev/fd", "/dev/stdin", "/dev/stdout", "/dev/stderr":
		return true
	}
	return strings.HasPrefix(p, "/dev/pts/")
}

func appendPolicyBinds(bargs []string, pol config.Policy, home, appHome, runUser string) []string {
	bound := map[string]bool{}
	for i := 0; i+2 < len(bargs); i++ {
		switch bargs[i] {
		case "--bind", "--ro-bind", "--dev-bind":
			bound[bargs[i]+":"+filepath.Clean(bargs[i+2])] = true
			i += 2
		}
	}
	bindOne := func(p, flag string) {
		p = filepath.Clean(p)
		if !filepath.IsAbs(p) || isProtectedSandboxRoot(p, home, appHome, runUser) || isManagedDevPath(p) {
			return
		}
		if _, err := os.Stat(p); err != nil {
			return
		}
		// Avoid "bwrap: Can't mount on symlink destination" (e.g. /dev/log -> /run/systemd/journal/dev-log).
		// Keep Nix store symlinks (e.g. HM-managed configs) at their original path.
		if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			if real, err := filepath.EvalSymlinks(p); err == nil && !strings.HasPrefix(real, "/nix/") {
				p = real
			}
		}
		if isProtectedSandboxRoot(p, home, appHome, runUser) || isManagedDevPath(p) {
			return
		}
		// Device nodes cannot be opened on MS_NODEV mounts (--bind / --ro-bind).
		// Use --dev-bind for paths under /dev/ and let TOMOYO enforce RO vs RW.
		if strings.HasPrefix(p, "/dev/") {
			flag = "--dev-bind"
		}
		key := flag + ":" + p
		if bound[key] {
			return
		}
		bound[key] = true
		bargs = append(bargs, flag, p, p)
	}
	bindPattern := func(raw, flag string) {
		if strings.ContainsAny(raw, "*?") {
			anc := raw
			for strings.ContainsAny(anc, "*?") && anc != "/" {
				anc = filepath.Dir(anc)
			}
			if isProtectedSandboxRoot(anc, home, appHome, runUser) {
				base := filepath.Base(raw)
				if base == "*" || base == "**" {
					return
				}
				if matches, err := filepath.Glob(raw); err == nil {
					for _, m := range matches {
						bindOne(m, flag)
					}
				}
				return
			}
			bindOne(anc, flag)
			return
		}
		bindOne(raw, flag)
	}
	for _, p := range pol.RO {
		bindPattern(p, "--ro-bind")
	}
	for _, p := range pol.RW {
		bindPattern(p, "--bind")
	}
	for _, u := range pol.Unix {
		bindPattern(u, "--bind")
	}
	return bargs
}

// homeMirrorPairs computes top-level non-hidden RW home directories mirrored into
// appHome/<name> (e.g. ~/Downloads -> appHome/Downloads) as PathRewrite mappings.
func homeMirrorPairs(pol config.Policy, home, appHome string) []dbusproxy.PathRewrite {
	prefix := filepath.Clean(home) + "/"
	seen := map[string]bool{}
	var out []dbusproxy.PathRewrite
	for _, raw := range pol.RW {
		if strings.ContainsAny(raw, "*?") {
			continue
		}
		src := filepath.Clean(raw)
		if !strings.HasPrefix(src, prefix) {
			continue
		}
		rel := strings.TrimPrefix(src, prefix)
		if rel == "" || strings.HasPrefix(rel, ".") || strings.Contains(rel, "/") {
			continue
		}
		if seen[rel] {
			continue
		}
		st, err := os.Stat(src)
		if err != nil || !st.IsDir() {
			continue
		}
		dst := filepath.Join(appHome, rel)
		if fi, err := os.Lstat(dst); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		seen[rel] = true
		out = append(out, dbusproxy.PathRewrite{From: dst, To: src})
	}
	return out
}

// appendHomeMirrorBinds mirrors top-level non-hidden RW home directories (e.g.
// ~/Downloads, ~/Pictures, ~/Documents) into appHome/<name> so apps that default
// to $HOME/Downloads write directly to the host's ~/Downloads.
func appendHomeMirrorBinds(bargs []string, pol config.Policy, home, appHome string) []string {
	for _, m := range homeMirrorPairs(pol, home, appHome) {
		bargs = append(bargs, "--bind", m.To, m.From)
	}
	return bargs
}

// cleanupStaleAppWorkDirs removes orphaned /run/user/<uid>/ndi-app-<app>-*
// directories left behind by SIGKILLed/crashed launcher processes.
func cleanupStaleAppWorkDirs(rt, app string) {
	entries, err := os.ReadDir(rt)
	if err != nil {
		return
	}
	prefix := "ndi-app-" + app + "-"
	cutoff := time.Now().Add(-time.Minute)
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), prefix) {
			continue
		}
		info, err := e.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		dir := filepath.Join(rt, e.Name())
		busSock := filepath.Join(dir, "bus")
		if ctl.UnixSocketAlive(busSock) {
			continue
		}
		wlSock := filepath.Join(dir, "wayland-0")
		if ctl.UnixSocketAlive(wlSock) {
			continue
		}
		_ = os.RemoveAll(dir)
	}
}

func runAppHook(cfg ctl.Env, app, appHome, phase string) {
	if cfg.HooksDir == "" {
		return
	}
	hook := filepath.Join(cfg.HooksDir, app, phase)
	st, err := os.Stat(hook)
	if err != nil || st.IsDir() || st.Mode()&0111 == 0 {
		return
	}
	cmd := exec.Command(hook, phase)
	env := ctl.StripWrapperPath(os.Environ())
	env = ctl.SetEnv(env, "HOME", cfg.Home)
	env = ctl.SetEnv(env, "NDI_APP", app)
	env = ctl.SetEnv(env, "NDI_APP_HOME", appHome)
	env = ctl.SetEnv(env, "NDI_HOOK_PHASE", phase)
	cmd.Env = env
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "ndi-app: hook %s/%s: %v\n", app, phase, err)
	}
}

func hasPortalTalk(talk []string) bool {
	for _, t := range talk {
		if t == "org.freedesktop.portal.*" || t == "org.freedesktop.portal.Desktop" {
			return true
		}
	}
	return false
}

func hasDconfTalk(talk []string) bool {
	for _, t := range talk {
		if t == "ca.desrt.dconf" || t == "ca.desrt.dconf.*" || t == "ca.desrt.*" {
			return true
		}
	}
	return false
}

func appSharesHostTmp(pol config.Policy) bool {
	for _, p := range pol.RW {
		if filepath.Clean(p) == "/tmp" {
			return true
		}
	}
	return false
}

func flockRetry(fd int, how int) error {
	for {
		err := syscall.Flock(fd, how)
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

func clearDirContents(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if err := os.RemoveAll(p); err != nil {
			_ = filepath.WalkDir(p, func(path string, d fs.DirEntry, werr error) error {
				if werr == nil && d.IsDir() {
					_ = os.Chmod(path, 0700)
				}
				return nil
			})
			_ = os.RemoveAll(p)
		}
	}
}

// acquireAppTmp prepares a private per-app /tmp directory guarded by a host
// flock at appTmp+".lock" (outside the bind-mounted directory so the sandbox
// cannot tamper with it). Because bwrap runs with --unshare-pid, crashed apps
// leave behind lockfiles/sockets whose low PID (e.g. PID 3) collides with the
// next launch's own PID. When no other instance holds the lock, stale entries
// are wiped before downgrading to a shared lock; while another instance runs,
// existing entries are preserved for single-instance IPC.
func acquireAppTmp(appTmp string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(appTmp), 0700); err != nil {
		return nil, err
	}
	lockPath := appTmp + ".lock"
	fd, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	if err := flockRetry(fd, syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
		if err := os.MkdirAll(appTmp, 0700); err != nil {
			_ = syscall.Close(fd)
			return nil, err
		}
		clearDirContents(appTmp)
		if err := flockRetry(fd, syscall.LOCK_SH); err != nil {
			_ = syscall.Close(fd)
			return nil, err
		}
	} else if errors.Is(err, syscall.EWOULDBLOCK) {
		if err := flockRetry(fd, syscall.LOCK_SH); err != nil {
			_ = syscall.Close(fd)
			return nil, err
		}
		if err := os.MkdirAll(appTmp, 0700); err != nil {
			_ = syscall.Close(fd)
			return nil, err
		}
	} else {
		_ = syscall.Close(fd)
		return nil, err
	}
	return func() {
		if err := flockRetry(fd, syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			clearDirContents(appTmp)
		}
		_ = syscall.Close(fd)
	}, nil
}

func run(cfg ctl.Env, args []string) int {
	if len(args) < 1 || args[0] == "-h" || args[0] == "--help" {
		if len(args) >= 1 && (args[0] == "-h" || args[0] == "--help") {
			fmt.Println("usage: ndi-app <name> [-- command [args...]]")
			return 0
		}
		fmt.Fprintln(os.Stderr, "usage: ndi-app <name> [-- command [args...]]")
		return 2
	}
	app := args[0]
	if !config.ValidName(app) {
		fmt.Fprintf(os.Stderr, "ndi-app: invalid app name %q\n", app)
		return 2
	}
	var cmdArgs []string
	if len(args) > 1 {
		if args[1] == "--" {
			cmdArgs = args[2:]
		} else {
			cmdArgs = args[1:]
		}
	}
	if len(cmdArgs) == 0 {
		cmdArgs = []string{app}
	}
	cmdArgs, desktopTargets := takeDesktopTargets(cmdArgs)
	// If already inside an ndi sandbox:
	// - Cross-app URI or local-file launches (e.g. ayugram -> chromium, or
	//   project -> pcbnew/kicad board.kicad_pcb) delegate to ndi-open
	//   (xdg-desktop-portal) instead of spawning the target GUI app inside the
	//   caller's sandbox & TOMOYO domain.
	// - Same-app launches (or CLI flag invocations like --headless) exec directly.
	if scope := os.Getenv("NDI_SCOPE"); scope != "" {
		env := ctl.StripWrapperPath(os.Environ())
		if scope != "app:"+app {
			if len(desktopTargets) > 0 {
				for _, target := range desktopTargets {
					if rc := delegatePortalOpen(target); rc != 0 {
						return rc
					}
				}
				return 0
			}
			if target := extractPortalTarget(cmdArgs); target != "" {
				return delegatePortalOpen(target)
			}
		}
		bin := cmdArgs[0]
		if !filepath.IsAbs(bin) {
			if p, err := ctl.LookPathInEnv(bin, env); err == nil {
				bin = p
			}
		}
		_ = syscall.Exec(bin, cmdArgs, env)
		fmt.Fprintf(os.Stderr, "ndi-app: exec %s failed\n", bin)
		return 127
	}

	cfgPath := ctl.EnsureAppConfig(cfg, app)
	if err := ctl.RequireActive(cfg); err != nil {
		return 1
	}
	pol, err := config.ParseFile(cfgPath, cfg.Home)
	if err != nil {
		ctl.NotifyError(fmt.Sprintf("ndi-app: parse %s: %v", cfgPath, err))
		return 1
	}
	appDefPol, err := config.ParseFile(cfg.AppDefaults, cfg.Home)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		ctl.NotifyError(fmt.Sprintf("ndi-app: parse %s: %v", cfg.AppDefaults, err))
		return 1
	}
	pol = config.Merge(appDefPol, pol)

	appHome := filepath.Join(cfg.Home, ".local/share/ndi/homes", app)
	if err := os.MkdirAll(appHome, 0700); err != nil {
		ctl.NotifyError(fmt.Sprintf("ndi-app: mkdir %s: %v", appHome, err))
		return 1
	}

	runAppHook(cfg, app, appHome, "pre-start")
	defer runAppHook(cfg, app, appHome, "post-stop")

	rt := os.Getenv("XDG_RUNTIME_DIR")
	if rt == "" {
		rt = fmt.Sprintf("/run/user/%d", cfg.UID)
	}
	cleanupStaleAppWorkDirs(rt, app)
	tmpWork, err := os.MkdirTemp(rt, "ndi-app-"+app+"-")
	if err != nil {
		ctl.NotifyError(fmt.Sprintf("ndi-app: temp dir in %s: %v", rt, err))
		return 1
	}
	defer os.RemoveAll(tmpWork)

	var cleanups []func()
	defer func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}()

	cleanEnv := ctl.StripWrapperPath(os.Environ())
	ownBwrap := pol.OwnBwrap
	uidStr := strconv.Itoa(cfg.UID)
	runUser := "/run/user/" + uidStr
	docAppID := config.DocAppID(app)
	docHostDir := filepath.Join(rt, "doc", "by-app", docAppID)
	docMountRoot := runUser + "/doc/by-app/" + docAppID
	if ownBwrap {
		docMountRoot = docHostDir
	}
	docAvailable := false
	if st, err := os.Stat(docHostDir); err == nil && st.IsDir() {
		docAvailable = true
	} else {
		docMountRoot = ""
	}

	// Filtered interactive D-Bus proxy (prompts via ndi-daemon on undecided names).
	autoOwn := loadAutoDBusOwn(app)
	dbusSock := ""
	hostBus := filepath.Join(rt, "bus")
	directRO, directRW := collectDirectSandboxPaths(pol, cfg.Home, appHome, runUser, ownBwrap)
	if err := prepareDesktopTargets(cfg, app, desktopTargets, hostBus, docMountRoot, directRO, directRW, ownBwrap); err != nil {
		ctl.NotifyError(fmt.Sprintf("ndi-app: open in %s: %v", app, err))
		return 1
	}
	if _, err := os.Stat(hostBus); err == nil {
		outSock := filepath.Join(tmpWork, "bus")
		fcCfg := dbusproxy.FileChooserConfig{
			Kind:        "app",
			Name:        app,
			ContextFile: filepath.Join(rt, "ndi-picker-ctx"),
			DirectRO:    directRO,
			DirectRW:    directRW,
		}
		if docAvailable {
			fcCfg.DocAppID = docAppID
			fcCfg.DocMountRoot = docMountRoot
		}
		var openURIRoots []string
		var openURIPrefixMaps []dbusproxy.PathRewrite
		if !ownBwrap {
			if !appSharesHostTmp(pol) {
				openURIRoots = append(openURIRoots, filepath.Join("/tmp/ndi", "app-"+app))
			}
			openURIPrefixMaps = homeMirrorPairs(pol, cfg.Home, appHome)
		}
		psrv, err := startDBusProxy(hostBus, outSock, cfg, app, autoOwn, fcCfg, openURIRoots, openURIPrefixMaps)
		if err != nil {
			ctl.NotifyError(fmt.Sprintf("ndi-app: dbus proxy failed for %s: %v", app, err))
			return 1
		}
		dbusSock = outSock
		cleanups = append(cleanups, func() {
			_ = psrv.Close()
		})
	}

	// Wayland socket: mandatory wp-security-context-v1 via way-secure (fail closed).
	waylandSock := ""
	if wd := os.Getenv("WAYLAND_DISPLAY"); wd != "" {
		hostWL := wd
		if !filepath.IsAbs(hostWL) {
			hostWL = filepath.Join(rt, wd)
		}
		if _, err := os.Stat(hostWL); err != nil {
			ctl.NotifyError(fmt.Sprintf("ndi-app: Wayland socket %s unavailable: %v", hostWL, err))
			return 1
		}
		secSock := filepath.Join(tmpWork, "wayland-0")
		wlCloser, err := startWaySecure(app, secSock, rt, wd)
		if err != nil {
			ctl.NotifyError(fmt.Sprintf("ndi-app: way-secure failed for %s: %v", app, err))
			return 1
		}
		waylandSock = secSock
		cleanups = append(cleanups, func() {
			_ = wlCloser.Close()
		})
	}

	texecBin, err := ctl.FindSiblingBin(tomoyoExecBin)
	if err != nil {
		ctl.NotifyError("ndi-app: ndi-tomoyo-exec not found in PATH")
		return 1
	}

	// If the policy declares `own-bwrap` (e.g. NixOS buildFHSEnv/bwrap wrappers
	// such as Steam, Bottles, osu!, AppImages), skip outer bwrap to avoid
	// double-bwrap failures while keeping TOMOYO MAC, isolated HOME, isolated
	// XDG_RUNTIME_DIR, way-secure, and xdg-dbus-proxy.
	if ownBwrap {
		appRT := filepath.Join("/tmp/ndi", "app-"+app, "run")
		ctl.SetupIsolatedRuntimeDir(appRT, rt, "", pol.Audio || pol.Camera, pol.Audio)
		gpgExtraSock := filepath.Join(rt, "gnupg", "S.gpg-agent.extra")
		appGnupg := filepath.Join(appHome, ".gnupg")
		useGPGExtra := false
		if policyAllowsUnix(pol, gpgExtraSock) {
			if _, err := os.Stat(filepath.Join(appGnupg, "private-keys-v1.d")); err != nil {
				if _, err := os.Stat(gpgExtraSock); err == nil {
					useGPGExtra = ctl.SetupPublicGnupgHome(cfg.Home, appGnupg, rt, gpgExtraSock, true)
				}
			}
		}

		env := cleanEnv
		env = ctl.SetEnv(env, "HOME", appHome)
		env = ctl.SetEnv(env, "XDG_RUNTIME_DIR", appRT)
		env = ctl.SetEnv(env, "NDI_SCOPE", "app:"+app)
		env = ctl.SetEnv(env, "BROWSER", portalBrowser)
		if useGPGExtra {
			env = ctl.SetEnv(env, "GNUPGHOME", appGnupg)
		} else {
			env = ctl.UnsetEnv(env, "GNUPGHOME")
		}
		if sshSock := os.Getenv("SSH_AUTH_SOCK"); sshSock == "" || !policyAllowsUnix(pol, sshSock) {
			env = ctl.UnsetEnv(env, "SSH_AUTH_SOCK")
		}
		env = ctl.UnsetEnv(env, "XDG_CONFIG_HOME")
		env = ctl.UnsetEnv(env, "XDG_CACHE_HOME")
		env = ctl.UnsetEnv(env, "XDG_DATA_HOME")
		env = ctl.UnsetEnv(env, "XDG_STATE_HOME")
		if waylandSock != "" {
			env = ctl.SetEnv(env, "WAYLAND_DISPLAY", waylandSock)
		}
		if dbusSock != "" {
			env = ctl.SetEnv(env, "DBUS_SESSION_BUS_ADDRESS", "unix:path="+dbusSock)
			if hasPortalTalk(pol.DBusTalk) {
				env = ctl.SetEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL", "1")
				env = ctl.SetEnvIfUnset(env, "GTK_USE_PORTAL", "1")
				env = ctl.SetEnvIfUnset(env, "GDK_DEBUG", "portals")
			}
		} else {
			env = ctl.UnsetEnv(env, "DBUS_SESSION_BUS_ADDRESS")
			env = ctl.UnsetEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL")
		}
		if dbusSock == "" || !hasDconfTalk(pol.DBusTalk) {
			env = ctl.SetEnv(env, "GSETTINGS_BACKEND", "keyfile")
		}
		targs := append([]string{tomoyo.SelfDomainPath, tomoyo.AppDomain(app), "--"}, cmdArgs...)
		cmd := exec.Command(texecBin, targs...)
		cmd.Dir = appHome
		cmd.Env = env
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			ctl.NotifyError(fmt.Sprintf("ndi-app: launch %s: %v", app, err))
			return 1
		}
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
		go func() {
			for s := range sigCh {
				_ = cmd.Process.Signal(s)
			}
		}()
		err = cmd.Wait()
		signal.Stop(sigCh)
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				return ee.ExitCode()
			}
			return 1
		}
		return 0
	}

	bwrapBin, err := exec.LookPath("bwrap")
	if err != nil {
		ctl.NotifyError("ndi-app: bwrap not found in PATH")
		return 1
	}
	domainFD, err := os.OpenFile(tomoyo.SelfDomainPath, os.O_RDWR, 0)
	if err != nil {
		ctl.NotifyError(fmt.Sprintf("ndi-app: open self_domain: %v", err))
		return 1
	}
	defer domainFD.Close()

	sysTarget, _ := filepath.EvalSymlinks("/run/current-system")
	shTarget := ""
	if p, err := ctl.LookPathInEnv("sh", cleanEnv); err == nil {
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			shTarget = resolved
		} else {
			shTarget = p
		}
	}
	if shTarget == "" {
		shTarget, _ = filepath.EvalSymlinks("/bin/sh")
	}

	bargs := []string{
		"--die-with-parent",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--unshare-cgroup",
		"--cap-drop", "ALL",
	}
	const bwrapRT = "/run/ndi-rt"
	bargs = append(bargs,
		"--ro-bind", "/nix/store", "/nix/store",
		"--ro-bind", "/etc", "/etc",
		"--tmpfs", "/run",
		"--dir", bwrapRT, "--chmod", "0700", bwrapRT,
		"--dir", "/run/user",
		"--dir", runUser,
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/dev/shm", "--chmod", "1777", "/dev/shm",
		"--ro-bind", "/sys", "/sys",
	)
	if appSharesHostTmp(pol) {
		bargs = append(bargs, "--bind", "/tmp", "/tmp")
		if _, err := os.Stat("/tmp/ndi"); err == nil {
			bargs = append(bargs, "--tmpfs", "/tmp/ndi", "--chmod", "0700", "/tmp/ndi")
		}
	} else {
		appTmp := filepath.Join("/tmp/ndi", "app-"+app)
		releaseAppTmp, err := acquireAppTmp(appTmp)
		if err != nil {
			ctl.NotifyError(fmt.Sprintf("ndi-app: prepare private /tmp for %s: %v", app, err))
			return 1
		}
		cleanups = append(cleanups, releaseAppTmp)
		bargs = append(bargs, "--bind", appTmp, "/tmp")
	}
	if sysTarget != "" {
		bargs = append(bargs, "--symlink", sysTarget, "/run/current-system")
	}
	if shTarget != "" {
		bargs = append(bargs, "--dir", "/bin", "--symlink", shTarget, "/bin/sh")
	}
	bargs = append(bargs, "--dir", "/usr", "--dir", "/usr/bin", "--symlink", "/run/current-system/sw/bin/env", "/usr/bin/env")

	for _, p := range []string{"/run/systemd/resolve", "/run/udev"} {
		if _, err := os.Stat(p); err == nil {
			bargs = append(bargs, "--ro-bind", p, p)
		}
	}
	if pol.GPU && !pol.DenyGPU {
		if _, err := os.Stat("/dev/dri"); err == nil {
			bargs = append(bargs, "--dev-bind", "/dev/dri", "/dev/dri")
		}
		if matches, _ := filepath.Glob("/dev/nvidia*"); len(matches) > 0 {
			for _, m := range matches {
				bargs = append(bargs, "--dev-bind", m, m)
			}
		}
		for _, p := range []string{"/run/opengl-driver", "/run/opengl-driver-32"} {
			if _, err := os.Stat(p); err == nil {
				bargs = append(bargs, "--ro-bind", p, p)
			}
		}
	}
	if pol.Camera {
		for _, pat := range []string{"/dev/video*", "/dev/media*"} {
			if matches, _ := filepath.Glob(pat); len(matches) > 0 {
				for _, m := range matches {
					bargs = append(bargs, "--dev-bind", m, m)
				}
			}
		}
		if _, err := os.Stat("/dev/v4l"); err == nil {
			bargs = append(bargs, "--ro-bind", "/dev/v4l", "/dev/v4l")
		}
	}
	if pol.Audio || pol.Camera {
		pw := filepath.Join(rt, "pipewire-0")
		if _, err := os.Stat(pw); err == nil {
			bargs = append(bargs,
				"--ro-bind", pw, bwrapRT+"/pipewire-0",
				"--symlink", bwrapRT+"/pipewire-0", runUser+"/pipewire-0",
			)
		}
	}
	if pol.Audio {
		pulseDir := filepath.Join(rt, "pulse")
		if _, err := os.Stat(filepath.Join(pulseDir, "native")); err == nil {
			bargs = append(bargs,
				"--ro-bind", pulseDir, bwrapRT+"/pulse",
				"--symlink", bwrapRT+"/pulse", runUser+"/pulse",
			)
		}
	}
	if waylandSock != "" {
		bargs = append(bargs,
			"--ro-bind", waylandSock, bwrapRT+"/wayland-0",
			"--symlink", bwrapRT+"/wayland-0", runUser+"/wayland-0",
		)
	}
	if dbusSock != "" {
		bargs = append(bargs,
			"--ro-bind", dbusSock, bwrapRT+"/bus",
			"--symlink", bwrapRT+"/bus", runUser+"/bus",
		)
	}
	if docAvailable {
		bargs = append(bargs,
			"--dir", runUser+"/doc",
			"--dir", runUser+"/doc/by-app",
			"--bind", docHostDir, docMountRoot,
			"--symlink", runUser+"/doc", bwrapRT+"/doc",
		)
	}
	gpgExtraSock := filepath.Join(rt, "gnupg", "S.gpg-agent.extra")
	appGnupg := filepath.Join(appHome, ".gnupg")
	useGPGExtra := false
	if policyAllowsUnix(pol, gpgExtraSock) {
		if _, err := os.Stat(filepath.Join(appGnupg, "private-keys-v1.d")); err != nil {
			if _, err := os.Stat(gpgExtraSock); err == nil {
				useGPGExtra = ctl.SetupPublicGnupgHome(cfg.Home, appGnupg, rt, gpgExtraSock, false)
				if useGPGExtra {
					bargs = append(bargs,
						"--dir", bwrapRT+"/gnupg",
						"--ro-bind", gpgExtraSock, bwrapRT+"/gnupg/S.gpg-agent",
					)
				}
			}
		}
	}
	bindSSHSock := ""
	if sshSock := os.Getenv("SSH_AUTH_SOCK"); sshSock != "" && policyAllowsUnix(pol, sshSock) {
		if _, err := os.Stat(sshSock); err == nil {
			bindSSHSock = bwrapRT + "/ssh-agent.sock"
			bargs = append(bargs, "--ro-bind", sshSock, bindSSHSock)
		}
	}

	// Mount isolated app home at its canonical path so host == sandbox == TOMOYO path.
	bargs = append(bargs, "--bind", appHome, appHome)

	// Read-only default home paths (e.g. theme/font configs from services.ndi.defaults.app.ro)
	// are mirrored inside appHome so GTK/Qt/fontconfig find them under HOME=appHome.
	for _, src := range appDefPol.RO {
		if strings.HasPrefix(src, cfg.Home+"/") && !strings.ContainsAny(src, "*?") {
			if _, err := os.Stat(src); err == nil {
				rel := strings.TrimPrefix(src, cfg.Home+"/")
				bargs = append(bargs, "--ro-bind", src, filepath.Join(appHome, rel))
			}
		}
	}

	// Bind declared ro / rw / unix paths.
	bargs = appendPolicyBinds(bargs, pol, cfg.Home, appHome, runUser)
	bargs = appendHomeMirrorBinds(bargs, pol, cfg.Home, appHome)

	bargs = append(bargs, "--chdir", appHome, "--", texecBin, "--wait", "3", tomoyo.AppDomain(app), "--")
	bargs = append(bargs, cmdArgs...)

	env := ctl.StripWrapperPath(os.Environ())
	env = ctl.SetEnv(env, "HOME", appHome)
	env = ctl.SetEnv(env, "XDG_RUNTIME_DIR", bwrapRT)
	env = ctl.SetEnv(env, "NDI_SCOPE", "app:"+app)
	env = ctl.SetEnv(env, "BROWSER", portalBrowser)
	env = ctl.UnsetEnv(env, "XDG_CONFIG_HOME")
	env = ctl.UnsetEnv(env, "XDG_CACHE_HOME")
	env = ctl.UnsetEnv(env, "XDG_DATA_HOME")
	env = ctl.UnsetEnv(env, "XDG_STATE_HOME")
	if useGPGExtra {
		env = ctl.SetEnv(env, "GNUPGHOME", appGnupg)
	} else {
		env = ctl.UnsetEnv(env, "GNUPGHOME")
	}
	if bindSSHSock != "" {
		env = ctl.SetEnv(env, "SSH_AUTH_SOCK", bindSSHSock)
	} else {
		env = ctl.UnsetEnv(env, "SSH_AUTH_SOCK")
	}
	if waylandSock != "" {
		env = ctl.SetEnv(env, "WAYLAND_DISPLAY", "wayland-0")
	}
	if dbusSock != "" {
		env = ctl.SetEnv(env, "DBUS_SESSION_BUS_ADDRESS", "unix:path="+bwrapRT+"/bus")
		if hasPortalTalk(pol.DBusTalk) {
			env = ctl.SetEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL", "1")
			env = ctl.SetEnvIfUnset(env, "GTK_USE_PORTAL", "1")
			env = ctl.SetEnvIfUnset(env, "GDK_DEBUG", "portals")
		}
	} else {
		env = ctl.UnsetEnv(env, "DBUS_SESSION_BUS_ADDRESS")
		env = ctl.UnsetEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL")
	}
	if dbusSock == "" || !hasDconfTalk(pol.DBusTalk) {
		env = ctl.SetEnv(env, "GSETTINGS_BACKEND", "keyfile")
	}

	cmd := exec.Command(bwrapBin, bargs...)
	cmd.Env = env
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.ExtraFiles = []*os.File{domainFD}

	if err := cmd.Start(); err != nil {
		ctl.NotifyError(fmt.Sprintf("ndi-app: launch %s: %v", app, err))
		return 1
	}
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for s := range sigCh {
			_ = cmd.Process.Signal(s)
		}
	}()
	err = cmd.Wait()
	signal.Stop(sigCh)
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(ctl.LoadEnv(), os.Args[1:]))
}
