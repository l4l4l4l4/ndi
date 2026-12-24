package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ndi/internal/config"
	"ndi/internal/dbusproxy"
	"ndi/internal/tomoyo"
)

// -----------------------------------------------------------------------------
// ndi app <name> [-- cmd [args...]]
// -----------------------------------------------------------------------------

func ensureAppConfig(cfg envCfg, app string) string {
	path := filepath.Join(cfg.configDir, "apps", app)
	if _, err := os.Stat(path); err == nil {
		return path
	}
	_ = os.MkdirAll(filepath.Dir(path), 0755)
	// Check for optional Nix-provided starter template first.
	seed := filepath.Join(seedsDir, app)
	if data, err := os.ReadFile(seed); err == nil {
		_ = os.WriteFile(path, data, 0644)
		return path
	}
	starter := fmt.Sprintf(`# ndi policy for GUI app: %s
# Inherits Nix defaults from /etc/ndi/defaults/app
# Directives: ro <path>, rw <path>, internet, unix <sock>, dbus talk|own <name>, gpu, audio, camera
`, app)
	_ = os.WriteFile(path, []byte(starter), 0644)
	return path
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

func startDBusProxy(hostBus, outSock string, cfg envCfg, kind, name string, autoOwn []string, fc dbusproxy.FileChooserConfig, openURIRoots []string, openURIPrefixMaps []dbusproxy.PathRewrite) (*dbusproxy.Server, error) {
	dec := dbusproxy.NewDaemonDecider(cfg.socket, kind, name, autoOwn)
	return dbusproxy.Start(dbusproxy.Config{
		HostBus:           hostBus,
		ListenPath:        outSock,
		Decider:           dec,
		ResolveProgram:    kind == "project",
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

func unixSocketAlive(path string) bool {
	c, err := net.DialTimeout("unix", path, 100*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// setupIsolatedRuntimeDir prepares a per-project or per-app XDG_RUNTIME_DIR
// under /tmp/ndi so tools (nvim, gamescope, xkbcomp) never create files in host
// /run/user/<uid>, while symlinking requested host Wayland/PipeWire/Pulse sockets.
func ensureSymlink(target, link string) {
	if cur, err := os.Readlink(link); err == nil && cur == target {
		return
	}
	_ = os.Remove(link)
	_ = os.Symlink(target, link)
}

func hostRuntimeDir(cfg envCfg) string {
	rt := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR"))
	if rt == "" || isUnderDir(rt, "/tmp/ndi") || filepath.Clean(rt) == "/tmp/ndi" {
		return fmt.Sprintf("/run/user/%d", cfg.uid)
	}
	return rt
}

func setupIsolatedRuntimeDir(rtDir, hostRT, waylandDisplay string, pipewire, pulse bool) {
	_ = os.MkdirAll(rtDir, 0700)
	if waylandDisplay != "" && !filepath.IsAbs(waylandDisplay) {
		ensureSymlink(filepath.Join(hostRT, waylandDisplay), filepath.Join(rtDir, waylandDisplay))
	}
	if pipewire {
		if src := filepath.Join(hostRT, "pipewire-0"); func() bool { _, err := os.Stat(src); return err == nil }() {
			ensureSymlink(src, filepath.Join(rtDir, "pipewire-0"))
		}
	}
	// libpulse calls pa_make_secure_dir(XDG_RUNTIME_DIR/pulse) with O_NOFOLLOW,
	// so pulse itself must be a real 0700 dir with only its native socket symlinked.
	if pulse {
		if src := filepath.Join(hostRT, "pulse", "native"); func() bool { _, err := os.Stat(src); return err == nil }() {
			pulseDir := filepath.Join(rtDir, "pulse")
			if fi, err := os.Lstat(pulseDir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				_ = os.Remove(pulseDir)
			}
			_ = os.MkdirAll(pulseDir, 0700)
			ensureSymlink(src, filepath.Join(pulseDir, "native"))
		}
	}
}

func copyFileIfNewer(src, dst string, mode os.FileMode) {
	sinfo, err := os.Stat(src)
	if err != nil || !sinfo.Mode().IsRegular() {
		return
	}
	if dinfo, err := os.Stat(dst); err == nil &&
		dinfo.Size() == sinfo.Size() &&
		!sinfo.ModTime().After(dinfo.ModTime()) {
		return
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return
	}
	_ = os.WriteFile(dst, data, mode)
	_ = os.Chtimes(dst, sinfo.ModTime(), sinfo.ModTime())
}

// gpgSocketDirHash returns GnuPG's exact per-homedir runtime subdir name
// ("d.<24-char-zbase32(sha1(dir)[:15])>"), matching `gpgconf --homedir <dir> --list-dirs socketdir`.
func gpgSocketDirHash(gnupgHome string) string {
	const alphabet = "ybndrfg8ejkmcpqxot1uwisza345h769"
	sum := sha1.Sum([]byte(filepath.Clean(gnupgHome)))
	var out [24]byte
	for i := 0; i < 24; i++ {
		bitPos := i * 5
		byteIdx := bitPos / 8
		bitOff := bitPos % 8
		v := uint16(sum[byteIdx]) << 8
		if byteIdx+1 < 15 {
			v |= uint16(sum[byteIdx+1])
		}
		out[i] = alphabet[(v>>(11-bitOff))&0x1f]
	}
	return "d." + string(out[:])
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

// setupPublicGnupgHome prepares a public-only GNUPGHOME in dstDir containing
// only non-secret metadata from ~/.gnupg (never private-keys-v1.d or
// openpgp-revocs.d), ensures no-autostart in gpg.conf, and optionally symlinks
// GnuPG's per-homedir runtime S.gpg-agent to GnuPG's restricted extra socket
// (S.gpg-agent.extra, gated fail-closed by TOMOYO).
func setupPublicGnupgHome(hostHome, dstDir, hostRT, extraSock string, linkSocketDir bool) bool {
	if extraSock == "" {
		return false
	}
	hostGnupg := filepath.Join(hostHome, ".gnupg")
	_, hasGnupg := os.Stat(hostGnupg)
	_, hasExtra := os.Stat(extraSock)
	if hasGnupg != nil && hasExtra != nil {
		return false
	}
	if err := os.MkdirAll(dstDir, 0700); err != nil {
		return false
	}
	_ = os.Chmod(dstDir, 0700)

	for _, name := range []string{"pubring.kbx", "pubring.gpg", "trustdb.gpg", "common.conf"} {
		copyFileIfNewer(filepath.Join(hostGnupg, name), filepath.Join(dstDir, name), 0600)
	}

	// Copy host gpg.conf (if any) and ensure no-autostart so sandboxed gpg/gpg-sq
	// connects to the restricted extra socket instead of spawning a local gpg-agent.
	var confBuf strings.Builder
	if raw, err := os.ReadFile(filepath.Join(hostGnupg, "gpg.conf")); err == nil {
		confBuf.Write(raw)
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			confBuf.WriteByte('\n')
		}
	}
	hasNoAutostart := false
	for _, line := range strings.Split(confBuf.String(), "\n") {
		if strings.TrimSpace(line) == "no-autostart" {
			hasNoAutostart = true
			break
		}
	}
	if !hasNoAutostart {
		confBuf.WriteString("no-autostart\n")
	}
	_ = os.WriteFile(filepath.Join(dstDir, "gpg.conf"), []byte(confBuf.String()), 0600)

	if linkSocketDir && hostRT != "" {
		sockDir := filepath.Join(hostRT, "gnupg", gpgSocketDirHash(dstDir))
		if err := os.MkdirAll(sockDir, 0700); err == nil {
			_ = os.Chmod(sockDir, 0700)
			link := filepath.Join(sockDir, "S.gpg-agent")
			_ = os.Remove(link)
			_ = os.Symlink(extraSock, link)
		}
	}
	return true
}

// usesOwnBwrap reports whether cmdArgs invokes a NixOS buildFHSEnv / bubblewrap
// wrapper script so ndi can skip outer bwrap nesting while keeping TOMOYO MAC,
// isolated HOME, way-secure, and xdg-dbus-proxy.
func usesOwnBwrap(cmdArgs, env []string) bool {
	if len(cmdArgs) == 0 {
		return false
	}
	idx := 0
	if filepath.Base(cmdArgs[0]) == "env" {
		idx++
		for idx < len(cmdArgs) && (strings.Contains(cmdArgs[idx], "=") || strings.HasPrefix(cmdArgs[idx], "-")) {
			idx++
		}
	}
	if idx >= len(cmdArgs) {
		return false
	}
	bin := cmdArgs[idx]
	if !filepath.IsAbs(bin) {
		p, err := lookPathInEnv(bin, env)
		if err != nil {
			return false
		}
		bin = p
	}
	checkScript := func(path string) (bool, string) {
		f, err := os.Open(path)
		if err != nil {
			return false, ""
		}
		defer f.Close()
		buf := make([]byte, 16384)
		n, _ := f.Read(buf)
		data := string(buf[:n])
		if !strings.HasPrefix(data, "#!") {
			return false, ""
		}
		if strings.Contains(data, "/bin/bwrap") || strings.Contains(data, "bubblewrap-") {
			return true, ""
		}
		wrapped := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+"-wrapped")
		if strings.Contains(data, wrapped) {
			return false, wrapped
		}
		return false, ""
	}
	if ok, next := checkScript(bin); ok {
		return true
	} else if next != "" {
		ok2, _ := checkScript(next)
		return ok2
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
		env = setEnv(env, "XDG_RUNTIME_DIR", rt)
	}
	if waylandDisplay != "" {
		env = setEnv(env, "WAYLAND_DISPLAY", waylandDisplay)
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
		if unixSocketAlive(busSock) {
			continue
		}
		wlSock := filepath.Join(dir, "wayland-0")
		if unixSocketAlive(wlSock) {
			continue
		}
		_ = os.RemoveAll(dir)
	}
}

func runAppHook(cfg envCfg, app, appHome, phase string) {
	if cfg.hooksDir == "" {
		return
	}
	hook := filepath.Join(cfg.hooksDir, app, phase)
	st, err := os.Stat(hook)
	if err != nil || st.IsDir() || st.Mode()&0111 == 0 {
		return
	}
	cmd := exec.Command(hook, phase)
	env := stripWrapperPath(os.Environ())
	env = setEnv(env, "HOME", cfg.home)
	env = setEnv(env, "NDI_APP", app)
	env = setEnv(env, "NDI_APP_HOME", appHome)
	env = setEnv(env, "NDI_HOOK_PHASE", phase)
	cmd.Env = env
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "ndi: hook %s/%s: %v\n", app, phase, err)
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

func cmdApp(cfg envCfg, args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: ndi app <name> [-- command [args...]]")
		return 2
	}
	app := args[0]
	if !config.ValidName(app) {
		fmt.Fprintf(os.Stderr, "ndi: invalid app name %q\n", app)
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
	//   project -> pcbnew/kicad board.kicad_pcb) delegate to the host's
	//   xdg-desktop-portal instead of spawning the target GUI app inside the
	//   caller's sandbox & TOMOYO domain.
	// - Same-app launches (or CLI flag invocations like --headless) exec directly.
	if scope := os.Getenv("NDI_SCOPE"); scope != "" {
		env := stripWrapperPath(os.Environ())
		if scope != "app:"+app {
			if len(desktopTargets) > 0 {
				for _, target := range desktopTargets {
					if rc := cmdOpen([]string{"--", target}); rc != 0 {
						return rc
					}
				}
				return 0
			}
			if target := extractPortalTarget(cmdArgs); target != "" {
				return cmdOpen([]string{"--", target})
			}
		}
		bin := cmdArgs[0]
		if !filepath.IsAbs(bin) {
			if p, err := lookPathInEnv(bin, env); err == nil {
				bin = p
			}
		}
		_ = syscall.Exec(bin, cmdArgs, env)
		fmt.Fprintf(os.Stderr, "ndi: exec %s failed\n", bin)
		return 127
	}

	cfgPath := ensureAppConfig(cfg, app)
	if err := requireActive(cfg); err != nil {
		return 1
	}
	pol, err := config.ParseFile(cfgPath, cfg.home)
	if err != nil {
		notifyError(fmt.Sprintf("ndi: parse %s: %v", cfgPath, err))
		return 1
	}
	appDefPol, err := config.ParseFile(cfg.appDefaults, cfg.home)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		notifyError(fmt.Sprintf("ndi: parse %s: %v", cfg.appDefaults, err))
		return 1
	}
	pol = config.Merge(appDefPol, pol)

	appHome := filepath.Join(cfg.home, ".local/share/ndi/homes", app)
	if err := os.MkdirAll(appHome, 0700); err != nil {
		notifyError(fmt.Sprintf("ndi: mkdir %s: %v", appHome, err))
		return 1
	}

	runAppHook(cfg, app, appHome, "pre-start")
	defer runAppHook(cfg, app, appHome, "post-stop")

	rt := os.Getenv("XDG_RUNTIME_DIR")
	if rt == "" {
		rt = fmt.Sprintf("/run/user/%d", cfg.uid)
	}
	cleanupStaleAppWorkDirs(rt, app)
	tmpWork, err := os.MkdirTemp(rt, "ndi-app-"+app+"-")
	if err != nil {
		notifyError(fmt.Sprintf("ndi: temp dir in %s: %v", rt, err))
		return 1
	}
	defer os.RemoveAll(tmpWork)

	var cleanups []func()
	defer func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}()

	cleanEnv := stripWrapperPath(os.Environ())
	ownBwrap := usesOwnBwrap(cmdArgs, cleanEnv)
	uidStr := strconv.Itoa(cfg.uid)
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
	directRO, directRW := collectDirectSandboxPaths(pol, cfg.home, appHome, runUser, ownBwrap)
	if err := prepareDesktopTargets(cfg, app, desktopTargets, hostBus, docMountRoot, directRO, directRW, ownBwrap); err != nil {
		notifyError(fmt.Sprintf("ndi: open in %s: %v", app, err))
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
			openURIPrefixMaps = homeMirrorPairs(pol, cfg.home, appHome)
		}
		psrv, err := startDBusProxy(hostBus, outSock, cfg, "app", app, autoOwn, fcCfg, openURIRoots, openURIPrefixMaps)
		if err != nil {
			notifyError(fmt.Sprintf("ndi: dbus proxy failed for %s: %v", app, err))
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
			notifyError(fmt.Sprintf("ndi: Wayland socket %s unavailable: %v", hostWL, err))
			return 1
		}
		secSock := filepath.Join(tmpWork, "wayland-0")
		wlCloser, err := startWaySecure(app, secSock, rt, wd)
		if err != nil {
			notifyError(fmt.Sprintf("ndi: way-secure failed for %s: %v", app, err))
			return 1
		}
		waylandSock = secSock
		cleanups = append(cleanups, func() {
			_ = wlCloser.Close()
		})
	}

	texecBin, err := exec.LookPath(tomoyoExecBin)
	if err != nil {
		notifyError("ndi: ndi-tomoyo-exec not found in PATH")
		return 1
	}

	// If the target is already a NixOS buildFHSEnv/bwrap wrapper (e.g. osu!,
	// Steam, Bottles, AppImages), skip outer bwrap to avoid double-bwrap
	// failures while keeping TOMOYO MAC, isolated HOME, isolated
	// XDG_RUNTIME_DIR, way-secure, and xdg-dbus-proxy.
	if ownBwrap {
		appRT := filepath.Join("/tmp/ndi", "app-"+app, "run")
		setupIsolatedRuntimeDir(appRT, rt, "", pol.Audio || pol.Camera, pol.Audio)
		gpgExtraSock := filepath.Join(rt, "gnupg", "S.gpg-agent.extra")
		appGnupg := filepath.Join(appHome, ".gnupg")
		useGPGExtra := false
		if policyAllowsUnix(pol, gpgExtraSock) {
			if _, err := os.Stat(filepath.Join(appGnupg, "private-keys-v1.d")); err != nil {
				if _, err := os.Stat(gpgExtraSock); err == nil {
					useGPGExtra = setupPublicGnupgHome(cfg.home, appGnupg, rt, gpgExtraSock, true)
				}
			}
		}

		env := cleanEnv
		env = setEnv(env, "HOME", appHome)
		env = setEnv(env, "XDG_RUNTIME_DIR", appRT)
		env = setEnv(env, "NDI_SCOPE", "app:"+app)
		env = setEnv(env, "BROWSER", portalBrowser)
		if useGPGExtra {
			env = setEnv(env, "GNUPGHOME", appGnupg)
		} else {
			env = unsetEnv(env, "GNUPGHOME")
		}
		if sshSock := os.Getenv("SSH_AUTH_SOCK"); sshSock == "" || !policyAllowsUnix(pol, sshSock) {
			env = unsetEnv(env, "SSH_AUTH_SOCK")
		}
		env = unsetEnv(env, "XDG_CONFIG_HOME")
		env = unsetEnv(env, "XDG_CACHE_HOME")
		env = unsetEnv(env, "XDG_DATA_HOME")
		env = unsetEnv(env, "XDG_STATE_HOME")
		if waylandSock != "" {
			env = setEnv(env, "WAYLAND_DISPLAY", waylandSock)
		}
		if dbusSock != "" {
			env = setEnv(env, "DBUS_SESSION_BUS_ADDRESS", "unix:path="+dbusSock)
			if hasPortalTalk(pol.DBusTalk) {
				env = setEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL", "1")
				env = setEnvIfUnset(env, "GTK_USE_PORTAL", "1")
				env = setEnvIfUnset(env, "GDK_DEBUG", "portals")
			}
		} else {
			env = unsetEnv(env, "DBUS_SESSION_BUS_ADDRESS")
			env = unsetEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL")
		}
		if dbusSock == "" || !hasDconfTalk(pol.DBusTalk) {
			env = setEnv(env, "GSETTINGS_BACKEND", "keyfile")
		}
		targs := append([]string{tomoyo.SelfDomainPath, tomoyo.AppDomain(app), "--"}, cmdArgs...)
		cmd := exec.Command(texecBin, targs...)
		cmd.Dir = appHome
		cmd.Env = env
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			notifyError(fmt.Sprintf("ndi: launch %s: %v", app, err))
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
		notifyError("ndi: bwrap not found in PATH")
		return 1
	}
	domainFD, err := os.OpenFile(tomoyo.SelfDomainPath, os.O_RDWR, 0)
	if err != nil {
		notifyError(fmt.Sprintf("ndi: open self_domain: %v", err))
		return 1
	}
	defer domainFD.Close()

	sysTarget, _ := filepath.EvalSymlinks("/run/current-system")
	shTarget := ""
	if p, err := lookPathInEnv("sh", cleanEnv); err == nil {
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
			notifyError(fmt.Sprintf("ndi: prepare private /tmp for %s: %v", app, err))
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
				useGPGExtra = setupPublicGnupgHome(cfg.home, appGnupg, rt, gpgExtraSock, false)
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
		if strings.HasPrefix(src, cfg.home+"/") && !strings.ContainsAny(src, "*?") {
			if _, err := os.Stat(src); err == nil {
				rel := strings.TrimPrefix(src, cfg.home+"/")
				bargs = append(bargs, "--ro-bind", src, filepath.Join(appHome, rel))
			}
		}
	}

	// Bind declared ro / rw / unix paths.
	bargs = appendPolicyBinds(bargs, pol, cfg.home, appHome, runUser)
	bargs = appendHomeMirrorBinds(bargs, pol, cfg.home, appHome)

	bargs = append(bargs, "--chdir", appHome, "--", texecBin, "--wait", "3", tomoyo.AppDomain(app), "--")
	bargs = append(bargs, cmdArgs...)

	env := stripWrapperPath(os.Environ())
	env = setEnv(env, "HOME", appHome)
	env = setEnv(env, "XDG_RUNTIME_DIR", bwrapRT)
	env = setEnv(env, "NDI_SCOPE", "app:"+app)
	env = setEnv(env, "BROWSER", portalBrowser)
	env = unsetEnv(env, "XDG_CONFIG_HOME")
	env = unsetEnv(env, "XDG_CACHE_HOME")
	env = unsetEnv(env, "XDG_DATA_HOME")
	env = unsetEnv(env, "XDG_STATE_HOME")
	if useGPGExtra {
		env = setEnv(env, "GNUPGHOME", appGnupg)
	} else {
		env = unsetEnv(env, "GNUPGHOME")
	}
	if bindSSHSock != "" {
		env = setEnv(env, "SSH_AUTH_SOCK", bindSSHSock)
	} else {
		env = unsetEnv(env, "SSH_AUTH_SOCK")
	}
	if waylandSock != "" {
		env = setEnv(env, "WAYLAND_DISPLAY", "wayland-0")
	}
	if dbusSock != "" {
		env = setEnv(env, "DBUS_SESSION_BUS_ADDRESS", "unix:path="+bwrapRT+"/bus")
		if hasPortalTalk(pol.DBusTalk) {
			env = setEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL", "1")
			env = setEnvIfUnset(env, "GTK_USE_PORTAL", "1")
			env = setEnvIfUnset(env, "GDK_DEBUG", "portals")
		}
	} else {
		env = unsetEnv(env, "DBUS_SESSION_BUS_ADDRESS")
		env = unsetEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL")
	}
	if dbusSock == "" || !hasDconfTalk(pol.DBusTalk) {
		env = setEnv(env, "GSETTINGS_BACKEND", "keyfile")
	}

	cmd := exec.Command(bwrapBin, bargs...)
	cmd.Env = env
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.ExtraFiles = []*os.File{domainFD}

	if err := cmd.Start(); err != nil {
		notifyError(fmt.Sprintf("ndi: launch %s: %v", app, err))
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
