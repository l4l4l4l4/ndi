// ndi (Nix Desktop Isolation) — single unified CLI for GUI app sandboxing,
// CLI project isolation, project picking, interactive TOMOYO prompts, and auditing.
package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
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
	"ndi/internal/dbusproxy"
	"ndi/internal/livemount"
	"ndi/internal/netproxy"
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
	liveMountsDir   string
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
	liveMountsDir := os.Getenv("NDI_LIVE_MOUNTS_DIR")
	if liveMountsDir == "" {
		liveMountsDir = livemount.DefaultBaseDir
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
		liveMountsDir:   liveMountsDir,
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

func startDBusProxy(hostBus, outSock string, cfg envCfg, kind, name string, autoOwn []string, fallback config.Policy, fc dbusproxy.FileChooserConfig, openURIRoots []string, openURIPrefixMaps []dbusproxy.PathRewrite, liveMountRoot string) (*dbusproxy.Server, error) {
	dec := dbusproxy.NewDaemonDecider(cfg.socket, kind, name, autoOwn, fallback)
	return dbusproxy.Start(dbusproxy.Config{
		HostBus:           hostBus,
		ListenPath:        outSock,
		Decider:           dec,
		ResolveProgram:    kind == "project",
		FileChooser:       fc,
		OpenURIRoots:      openURIRoots,
		OpenURIPrefixMaps: openURIPrefixMaps,
		LiveMountRoot:     liveMountRoot,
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

func isProtectedSandboxRoot(p, home, appHome, runUser string) bool {
	return livemount.IsProtectedSandboxRoot(p, home, appHome, runUser)
}

func isManagedDevPath(p string) bool {
	return livemount.IsManagedDevPath(p)
}

func appendPolicyBinds(bargs []string, pol config.Policy, home, appHome, runUser string) []string {
	return appendPolicyBindsFiltered(bargs, pol, home, appHome, runUser, false)
}

func appendPolicyBindsFiltered(bargs []string, pol config.Policy, home, appHome, runUser string, onlyBwrapManaged bool) []string {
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
		if onlyBwrapManaged && !(livemount.IsBwrapManagedPath(p) && !isUnderDir(p, home)) {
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
	appDefPol, _ := config.ParseFile(cfg.appDefaults, cfg.home)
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
		tmpWork, err = os.MkdirTemp("", "ndi-app-"+app+"-")
		if err != nil {
			notifyError(fmt.Sprintf("ndi: temp dir: %v", err))
			return 1
		}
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
		liveMountRoot := ""
		if !ownBwrap {
			liveMountRoot = livemount.AppRoot(cfg.liveMountsDir, app)
			if !appSharesHostTmp(pol) {
				openURIRoots = append(openURIRoots, filepath.Join("/tmp/ndi", "app-"+app))
			}
			openURIPrefixMaps = homeMirrorPairs(pol, cfg.home, appHome)
		}
		psrv, err := startDBusProxy(hostBus, outSock, cfg, "app", app, autoOwn, pol, fcCfg, openURIRoots, openURIPrefixMaps, liveMountRoot)
		if err == nil {
			dbusSock = outSock
			cleanups = append(cleanups, func() {
				_ = psrv.Close()
			})
		} else {
			fmt.Fprintf(os.Stderr, "ndi: warning: dbus proxy failed: %v\n", err)
		}
	}

	// Wayland socket (prefer way-secure if available, fall back to host socket).
	waylandSock := ""
	if wd := os.Getenv("WAYLAND_DISPLAY"); wd != "" {
		hostWL := wd
		if !filepath.IsAbs(hostWL) {
			hostWL = filepath.Join(rt, wd)
		}
		if _, err := os.Stat(hostWL); err == nil {
			secSock := filepath.Join(tmpWork, "wayland-0")
			if wlCloser, err := startWaySecure(app, secSock, rt, wd); err == nil {
				waylandSock = secSock
				cleanups = append(cleanups, func() {
					_ = wlCloser.Close()
				})
			} else {
				if !errors.Is(err, exec.ErrNotFound) {
					fmt.Fprintf(os.Stderr, "ndi: warning: way-secure failed (%v), falling back to host Wayland socket\n", err)
				}
				waylandSock = hostWL
			}
		}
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

	liveRoot := livemount.AppRoot(cfg.liveMountsDir, app)
	useLiveRoot := livemount.IsMountedRoot(liveRoot)

	bargs := []string{
		"--die-with-parent",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--unshare-cgroup",
		"--cap-drop", "ALL",
	}
	if useLiveRoot {
		// Use ndi-daemon's per-app MS_SHARED tmpfs as / so future policy
		// ro/rw grants and revocations propagate live into this sandbox.
		bargs = append(bargs, "--bind", liveRoot, "/")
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
		if releaseAppTmp, err := acquireAppTmp(appTmp); err == nil {
			cleanups = append(cleanups, releaseAppTmp)
			bargs = append(bargs, "--bind", appTmp, "/tmp")
		} else if err := os.MkdirAll(appTmp, 0700); err == nil {
			bargs = append(bargs, "--bind", appTmp, "/tmp")
		} else {
			bargs = append(bargs, "--tmpfs", "/tmp", "--chmod", "1777", "/tmp")
		}
	}
	if sysTarget != "" {
		bargs = append(bargs, "--symlink", sysTarget, "/run/current-system")
	}
	if useLiveRoot {
		if shTarget != "" {
			bargs = append(bargs, "--tmpfs", "/bin", "--symlink", shTarget, "/bin/sh")
		}
		bargs = append(bargs, "--tmpfs", "/usr", "--dir", "/usr/bin", "--symlink", "/run/current-system/sw/bin/env", "/usr/bin/env")
	} else {
		if shTarget != "" {
			bargs = append(bargs, "--dir", "/bin", "--symlink", shTarget, "/bin/sh")
		}
		bargs = append(bargs, "--dir", "/usr", "--dir", "/usr/bin", "--symlink", "/run/current-system/sw/bin/env", "/usr/bin/env")
	}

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

	// Bind declared ro / rw / unix paths. When useLiveRoot is active, paths
	// outside bwrap-managed roots are already mounted (and live-updated) via
	// liveRoot, so only /run/*, /dev/*, etc. need static bwrap binds.
	bargs = appendPolicyBindsFiltered(bargs, pol, cfg.home, appHome, runUser, useLiveRoot)
	bargs = appendHomeMirrorBinds(bargs, pol, cfg.home, appHome)
	if useLiveRoot {
		// Remount only / read-only (non-recursively) so the app cannot write to
		// the live tmpfs root while keeping rw policy mounts writable.
		bargs = append(bargs, "--remount-ro", "/")
	}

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
	pol, _ := config.ParseFile(cfgFile, cfg.home)
	if projDefPol, err := config.ParseFile(cfg.projectDefaults, cfg.home); err == nil {
		pol = config.Merge(projDefPol, pol)
	}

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
		if u, lerr := acquireProjectLaunchLock(projTmp, 10*time.Second); lerr == nil {
			unlockLaunch = u
		}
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
		} else if psrv, err := startDBusProxy(hostBus, outSock, cfg, "project", name, nil, pol, dbusproxy.FileChooserConfig{
			Kind:        "project",
			Name:        name,
			ContextFile: filepath.Join(hostRT, "ndi-picker-ctx"),
		}, nil, nil, ""); err == nil {
			env = setEnv(env, "DBUS_SESSION_BUS_ADDRESS", "unix:path="+outSock)
			env = setEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL", "1")
			proxyClean = func() {
				_ = psrv.Close()
			}
		} else {
			env = unsetEnv(env, "DBUS_SESSION_BUS_ADDRESS")
			env = unsetEnv(env, "NIXOS_XDG_OPEN_USE_PORTAL")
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
				reUnlock := func() {}
				if u, lerr := acquireProjectLaunchLock(projTmp, 10*time.Second); lerr == nil {
					reUnlock = u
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

	// Fallback to starting a detached tmux session directly so the project still opens cleanly.
	if ops.startDirectTmux != nil {
		if derr := ops.startDirectTmux(); derr == nil && waitUntilScope(ops, ops.tmuxReadyWait, func() bool { return ops.hasSession(sock, name) }) {
			if lastErr != nil {
				fmt.Fprintf(os.Stderr, "ndi: warning: failed to start %s (%v: %s); fell back to direct tmux session\n", scope, lastErr, strings.TrimSpace(lastStderr))
			}
			return false, nil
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

	sc, _ := exec.LookPath("systemctl")
	srun, srunErr := exec.LookPath("systemd-run")
	envBin, envErr := exec.LookPath("env")

	ops := projectScopeOps{
		hasSession:  func(s, n string) bool { return tmuxHasSession(tmuxBin, s, n) },
		serverAlive: func(s string) bool { return tmuxServerAlive(tmuxBin, s) },
		startDirectTmux: func() error {
			cmd := exec.Command(innerCmd[0], innerCmd[1:]...)
			cmd.Dir = root
			cmd.Env = projEnv
			return cmd.Run()
		},
	}
	if sc != "" {
		ops.activeState = func(scope string) string { return systemctlUserProp(sc, scope, "ActiveState") }
		ops.stopScope = func(scope string) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = exec.CommandContext(ctx, sc, "--user", "stop", scope).Run()
		}
		ops.resetFailed = func(scope string) {
			_ = exec.Command(sc, "--user", "reset-failed", scope).Run()
		}
	}
	if srunErr == nil && envErr == nil {
		ops.startScopedTmux = func(scope string) (string, error) {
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
		}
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
			raw, err = runFuzzel(context.Background(), "pick",
				[]string{"--dmenu", "--lines=0", "--prompt", "new project> "}, "")
		}
		if err != nil || strings.TrimSpace(raw) == "" {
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

// -----------------------------------------------------------------------------
// ndi edit / ndi grant (Win+G quick permission manager)
// -----------------------------------------------------------------------------

func cmdEdit(cfg envCfg, args []string) int {
	if pruneMissingProjects(cfg) && cfg.socket != "" {
		_, _ = ctlRequest(cfg.socket, "POST", "/sync", nil, 5*time.Second)
	}
	var files []string
	_ = filepath.WalkDir(cfg.configDir, func(path string, de os.DirEntry, err error) error {
		if err != nil || de.IsDir() || strings.HasPrefix(de.Name(), ".") {
			return nil
		}
		rel, _ := filepath.Rel(cfg.configDir, path)
		files = append(files, rel)
		return nil
	})
	sort.Strings(files)
	if len(files) == 0 {
		notifyError("ndi: no policy files in " + cfg.configDir + " yet")
		return 0
	}

	var rel string
	if len(args) > 0 {
		rel = args[0]
	} else {
		sel, err := runFuzzel(context.Background(), "edit",
			[]string{"--dmenu", "--prompt", "ndi policy> "},
			strings.Join(files, "\n")+"\n")
		if err != nil || sel == "" {
			return 0
		}
		rel = sel
	}
	target := filepath.Join(cfg.configDir, rel)

	// Quick action menu: open in editor, add folder, or toggle internet/gpu/camera.
	act, err := runFuzzel(context.Background(), "edit",
		[]string{"--dmenu", "--lines=6", "--prompt", rel + "> "},
		"Edit file\nAdd folder (ro)\nAdd folder (rw)\nAllow internet\nAllow GPU\nAllow camera\n")
	if err != nil || act == "" {
		return 0
	}
	switch act {
	case "Edit file":
		editor := os.Getenv("EDITOR")
		if editor == "" {
			editor = "nvim"
		}
		if os.Getenv("WAYLAND_DISPLAY") != "" && !isTerminal(os.Stdin.Fd()) {
			cmd := exec.Command("foot", "-e", editor, target)
			_ = cmd.Run()
		} else {
			cmd := exec.Command(editor, target)
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
			_ = cmd.Run()
		}
	case "Add folder (ro)", "Add folder (rw)":
		p, err := runPicker(context.Background(), "path", cfg.home)
		if err != nil || p == "" {
			return 0
		}
		verb := "ro"
		if act == "Add folder (rw)" {
			verb = "rw"
		}
		if err := config.AppendRule(target, verb+" "+config.ContractHome(p, cfg.home), -1, -1); err != nil {
			notifyError(fmt.Sprintf("ndi: write %s: %v", target, err))
			return 1
		}
	case "Allow internet":
		_ = config.AppendRule(target, "internet", -1, -1)
	case "Allow GPU":
		_ = config.AppendRule(target, "gpu", -1, -1)
	case "Allow camera":
		_ = config.AppendRule(target, "camera", -1, -1)
	}
	_, _ = ctlRequest(cfg.socket, "POST", "/sync", nil, 5*time.Second)
	return 0
}

func cmdGrant(cfg envCfg, args []string) int {
	if len(args) == 0 {
		return cmdEdit(cfg, nil)
	}
	var kind, name, prog string
	var pos []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--app":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "ndi grant: --app requires a name")
				return 2
			}
			kind = "app"
			i++
			name = args[i]
		case "--project":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "ndi grant: --project requires a name")
				return 2
			}
			kind = "project"
			i++
			name = args[i]
		case "--program":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "ndi grant: --program requires a name")
				return 2
			}
			i++
			prog = args[i]
		default:
			pos = append(pos, args[i])
		}
	}
	if kind == "" {
		// Backward-compatible: `ndi grant <policy-rel-path>` opens interactive edit.
		return cmdEdit(cfg, args)
	}
	if !config.ValidName(name) {
		fmt.Fprintf(os.Stderr, "ndi grant: invalid %s name %q\n", kind, name)
		return 2
	}
	if prog != "" && !config.ValidName(prog) {
		fmt.Fprintf(os.Stderr, "ndi grant: invalid program name %q\n", prog)
		return 2
	}
	if len(pos) != 2 || (pos[0] != "ro" && pos[0] != "rw") {
		fmt.Fprintln(os.Stderr, "usage: ndi grant (--app <name> | --project <name> [--program <prog>]) <ro|rw> <path>")
		return 2
	}
	mode := pos[0]
	rawPath := config.ExpandHome(pos[1], cfg.home)
	var absPath string
	if _, _, isVFS := tomoyo.SplitVirtualFSPath(rawPath); isVFS {
		if strings.ContainsAny(rawPath, "*?") {
			absPath = rawPath
		} else {
			absPath = filepath.Clean(rawPath)
		}
	} else if strings.ContainsAny(rawPath, "*?") && filepath.IsAbs(rawPath) {
		absPath = rawPath
	} else {
		var err error
		absPath, err = filepath.Abs(rawPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ndi grant: resolve %s: %v\n", pos[1], err)
			return 1
		}
		if !strings.ContainsAny(absPath, "*?") {
			absPath = filepath.Clean(absPath)
		}
	}

	var target, scope string
	if kind == "app" {
		target = ensureAppConfig(cfg, name)
		scope = "app:" + name
	} else {
		dir := filepath.Join(cfg.configDir, "projects", name)
		if err := os.MkdirAll(dir, 0755); err != nil {
			fmt.Fprintf(os.Stderr, "ndi grant: mkdir %s: %v\n", dir, err)
			return 1
		}
		if prog != "" {
			target = filepath.Join(dir, prog)
			scope = "project:" + name + "/" + prog
		} else {
			target = filepath.Join(dir, "_project")
			scope = "project:" + name
		}
	}

	contracted := config.ContractHome(absPath, cfg.home)
	if err := config.AppendRule(target, mode+" "+contracted, -1, -1); err != nil {
		fmt.Fprintf(os.Stderr, "ndi grant: write %s: %v\n", target, err)
		return 1
	}
	if cfg.socket != "" {
		_, _ = ctlRequest(cfg.socket, "POST", "/sync", nil, 5*time.Second)
	}
	fmt.Printf("granted %s %s -> %s\n", mode, contracted, scope)
	return 0
}

// -----------------------------------------------------------------------------
// ndi prompt (interactive TOMOYO query UI daemon)
// -----------------------------------------------------------------------------

type promptEvent struct {
	Token     string    `json:"token"`
	Expires   time.Time `json:"expires"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Program   string    `json:"program"`
	Type      string    `json:"type"`
	Operation string    `json:"operation"`
	Args      []string  `json:"args"`
}

func runPicker(ctx context.Context, mode, startOrInit string) (string, error) {
	bin, err := exec.LookPath(pickPathBin)
	if err != nil {
		return "", err
	}
	var args []string
	switch mode {
	case "text":
		args = []string{"--text", startOrInit}
	case "new":
		args = []string{"--new", startOrInit}
	default:
		args = []string{startOrInit}
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", nil
	}
	return strings.TrimRight(string(out), "\r\n"), nil
}

func formatPromptHeader(ev promptEvent, home string) string {
	who := fmt.Sprintf("app: %s", ev.Name)
	if ev.Kind == "project" {
		if ev.Program != "" {
			who = fmt.Sprintf("project: %s · %s", ev.Name, ev.Program)
		} else {
			who = fmt.Sprintf("project: %s", ev.Name)
		}
	}
	what := ev.Operation + ": " + strings.Join(ev.Args, " ")
	if tomoyo.IsGPURequest(ev.Type, ev.Operation, ev.Args) {
		if ev.Type == "network" && len(ev.Args) >= 3 {
			what = fmt.Sprintf("gpu: unix %s", config.ContractHome(ev.Args[2], home))
		} else if ev.Type == "file" {
			paths := tomoyo.FilePathArgs(ev.Operation, ev.Args)
			if len(paths) >= 1 {
				what = fmt.Sprintf("gpu: %s %s", ev.Operation, paths[0])
			}
		}
	} else if ev.Type == "network" && len(ev.Args) >= 4 && ev.Args[0] == "inet" {
		what = fmt.Sprintf("internet: %s:%s (%s)", ev.Args[2], ev.Args[3], ev.Args[1])
	} else if ev.Type == "network" && len(ev.Args) >= 3 && ev.Args[0] == "unix" {
		what = fmt.Sprintf("unix socket: %s", config.ContractHome(ev.Args[2], home))
	} else if ev.Type == "dbus" && len(ev.Args) >= 1 {
		what = fmt.Sprintf("dbus %s: %s", ev.Operation, ev.Args[0])

	} else if ev.Type == "agent" && len(ev.Args) >= 1 {
		what = fmt.Sprintf("agent %s -> %s", ev.Operation, ev.Args[0])
		if len(ev.Args) >= 2 && ev.Args[1] != "" {
			what += "\n\"" + ev.Args[1] + "\""
		}
	} else if ev.Type == "file" {
		paths := tomoyo.FilePathArgs(ev.Operation, ev.Args)
		if len(paths) >= 2 {
			what = fmt.Sprintf("%s: %s -> %s", ev.Operation, config.ContractHome(paths[0], home), config.ContractHome(paths[1], home))
		} else if len(paths) == 1 {
			what = fmt.Sprintf("%s: %s", ev.Operation, config.ContractHome(paths[0], home))
		}
	}
	return who + "\n" + what
}

func handlePrompt(cfg envCfg, client *http.Client, ev promptEvent) (waylandUnavailable bool) {
	send := func(action, scope, mode, value string) {
		body, _ := json.Marshal(map[string]string{
			"token":  ev.Token,
			"action": action,
			"scope":  scope,
			"mode":   mode,
			"value":  value,
		})
		if _, err := ctlRequestWithClient(client, "POST", "/decide", body); err != nil && action != "deny" {
			notifyError(fmt.Sprintf("ndi: failed to apply %s: %v", action, err))
		}
	}

	hasProg := ev.Kind == "project" && ev.Program != ""
	pickModeAndScope := func(needMode bool) (scope, mode string, ok bool) {
		ctx, cancel := context.WithDeadline(context.Background(), ev.Expires)
		defer cancel()
		if needMode {
			if hasProg {
				opts := []string{
					fmt.Sprintf("ro (%s/%s)", ev.Name, ev.Program),
					fmt.Sprintf("rw (%s/%s)", ev.Name, ev.Program),
					fmt.Sprintf("ro (%s in all projects)", ev.Program),
					fmt.Sprintf("rw (%s in all projects)", ev.Program),
					fmt.Sprintf("ro (project: %s)", ev.Name),
					fmt.Sprintf("rw (project: %s)", ev.Name),
				}
				sel, err := runFuzzel(ctx, "prompt",
					[]string{"--dmenu", "--index", "--lines=6", "--prompt", "mode> "},
					strings.Join(opts, "\n")+"\n")
				if err != nil {
					return "", "", false
				}
				switch strings.TrimSpace(sel) {
				case "0":
					return "program", "ro", true
				case "1":
					return "program", "rw", true
				case "2":
					return "global", "ro", true
				case "3":
					return "global", "rw", true
				case "4":
					return "project", "ro", true
				case "5":
					return "project", "rw", true
				default:
					return "", "", false
				}
			}
			m, err := runFuzzel(ctx, "prompt",
				[]string{"--dmenu", "--lines=2", "--prompt", "mode> "}, "ro\nrw\n")
			if err != nil || (m != "ro" && m != "rw") {
				return "", "", false
			}
			if ev.Kind == "project" {
				return "project", m, true
			}
			return "program", m, true
		}
		if hasProg {
			opts := []string{
				fmt.Sprintf("%s/%s", ev.Name, ev.Program),
				fmt.Sprintf("%s in all projects", ev.Program),
				fmt.Sprintf("project: %s", ev.Name),
			}
			sel, err := runFuzzel(ctx, "prompt",
				[]string{"--dmenu", "--index", "--lines=3", "--prompt", "scope> "},
				strings.Join(opts, "\n")+"\n")
			if err != nil {
				return "", "", false
			}
			switch strings.TrimSpace(sel) {
			case "0":
				return "program", "", true
			case "1":
				return "global", "", true
			case "2":
				return "project", "", true
			default:
				return "", "", false
			}
		}
		if ev.Kind == "project" {
			return "project", "", true
		}
		return "program", "", true
	}

	var choices []string
	if ev.Type == "agent" && len(ev.Args) >= 1 {
		choices = []string{
			"Deny",
			"Allow once",
			fmt.Sprintf("Allow always (%s -> %s)", ev.Name, ev.Args[0]),
			"Deny always",
		}
	} else {
		choices = append(choices, "Deny")
		if hasProg {
			choices = append(choices, fmt.Sprintf("Allow (%s/%s)", ev.Name, ev.Program))
			choices = append(choices, fmt.Sprintf("Allow (%s in all projects)", ev.Program))
			choices = append(choices, fmt.Sprintf("Allow (project: %s)", ev.Name))
		} else if ev.Kind == "project" {
			choices = append(choices, fmt.Sprintf("Allow (project: %s)", ev.Name))
		} else {
			choices = append(choices, fmt.Sprintf("Allow (%s)", ev.Name))
		}
		if ev.Type == "file" && !tomoyo.IsGPURequest(ev.Type, ev.Operation, ev.Args) {
			choices = append(choices, "Folder…")
		}
		choices = append(choices, "Pattern…")
		if hasProg {
			choices = append(choices, "Deny always…")
		} else {
			choices = append(choices, "Deny always")
		}
	}

	ctx, cancel := context.WithDeadline(context.Background(), ev.Expires)
	sel, err := runFuzzel(ctx, "prompt",
		[]string{
			"--dmenu",
			"--index",
			"--no-exit-on-keyboard-focus-loss",
			"--prompt", "ndi> ",
			"--mesg", formatPromptHeader(ev, cfg.home),
			"--lines=" + strconv.Itoa(len(choices)),
		},
		strings.Join(choices, "\n")+"\n")
	cancel()
	if err != nil {
		send("deny", "", "", "")
		return errors.Is(err, errWaylandUnavailable)
	}
	idx, err := strconv.Atoi(strings.TrimSpace(sel))
	if err != nil || idx <= 0 || idx >= len(choices) {
		send("deny", "", "", "")
		return false
	}

	picked := choices[idx]
	switch {
	case picked == "Allow once":
		send("allow-once", "", "", "")
	case strings.HasPrefix(picked, "Allow always ("):
		send("allow", "project", "", "")
	case strings.HasSuffix(picked, " in all projects)"):
		send("allow", "global", "", "")
	case strings.HasPrefix(picked, "Allow (project: "):
		send("allow", "project", "", "")
	case strings.HasPrefix(picked, "Allow ("):
		send("allow", "program", "", "")
	case picked == "Folder…":
		start := cfg.home
		if len(ev.Args) > 0 {
			arg := ev.Args[0]
			if filepath.IsAbs(arg) {
				start = filepath.Dir(arg)
			} else if prefix, inner, ok := tomoyo.SplitVirtualFSPath(arg); ok {
				start = prefix + filepath.Dir(inner)
			}
		}
		pctx, pcancel := context.WithDeadline(context.Background(), ev.Expires)
		folder, _ := runPicker(pctx, "path", start)
		pcancel()
		if folder == "" {
			send("deny", "", "", "")
			return false
		}
		scope, mode, ok := pickModeAndScope(true)
		if !ok {
			send("deny", "", "", "")
			return false
		}
		send("folder", scope, mode, folder)
	case picked == "Pattern…":
		initial := "*"
		if ev.Type == "file" && len(ev.Args) > 0 {
			initial = config.ContractHome(ev.Args[0], cfg.home)
		} else if ev.Type == "network" && len(ev.Args) >= 3 && ev.Args[0] == "unix" {
			initial = config.ContractHome(ev.Args[2], cfg.home)
		} else if ev.Type == "dbus" && len(ev.Args) >= 1 {
			initial = ev.Args[0]

		}
		pctx, pcancel := context.WithDeadline(context.Background(), ev.Expires)
		pat, _ := editPatternInEditor(pctx, formatPromptHeader(ev, cfg.home), initial)
		pcancel()
		if pat == "" {
			send("deny", "", "", "")
			return false
		}
		scope, mode, ok := pickModeAndScope(ev.Type == "file")
		if !ok {
			send("deny", "", "", "")
			return false
		}
		send("pattern", scope, mode, pat)
	case picked == "Deny always…", picked == "Deny always":
		scope, _, ok := pickModeAndScope(false)
		if !ok {
			send("deny", "", "", "")
			return false
		}
		send("deny-always", scope, "", "")
	default:
		send("deny", "", "", "")
	}
	return false
}

// editPatternInEditor opens the initial pattern in nvim (inside foot) so the
// user can edit wildcards comfortably with normal Vim motions. The first
// non-empty, non-comment line is returned on save & quit; an empty file or
// non-zero exit (e.g. :cq) cancels.
func editPatternInEditor(ctx context.Context, header, initial string) (string, error) {
	f, err := os.CreateTemp("", "ndi-pattern-*.txt")
	if err != nil {
		return "", err
	}
	tmpPath := f.Name()
	defer os.Remove(tmpPath)

	var buf strings.Builder
	buf.WriteString(initial)
	buf.WriteString("\n# Edit the pattern on line 1, then save & quit (:wq). Delete line or :cq to cancel.\n")
	buf.WriteString("# Wildcards: * (single segment), ** (recursive), trailing / (folder subtree).\n")
	for _, line := range strings.Split(header, "\n") {
		if strings.TrimSpace(line) != "" {
			buf.WriteString("# ")
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	if _, err := f.WriteString(buf.String()); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}

	editor := os.Getenv("EDITOR")
	if editor == "" {
		editor = "nvim"
	}
	var cmd *exec.Cmd
	if os.Getenv("WAYLAND_DISPLAY") != "" && !isTerminal(os.Stdin.Fd()) {
		cmd = exec.CommandContext(ctx, "foot", "--app-id=ndi-pattern", "--title=ndi: edit pattern", "-e", editor, tmpPath)
	} else {
		cmd = exec.CommandContext(ctx, editor, tmpPath)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	}
	if err := cmd.Run(); err != nil {
		return "", err
	}
	data, err := os.ReadFile(tmpPath)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		return line, nil
	}
	return "", nil
}

func cmdPrompt(cfg envCfg) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if os.Getenv("NDI_AGENT_BROKER") != "0" {
		rt := os.Getenv("XDG_RUNTIME_DIR")
		if rt == "" {
			rt = fmt.Sprintf("/run/user/%d", cfg.uid)
		}
		brokerSock := filepath.Join(rt, "ndi-agent-broker.sock")
		if bsrv, err := startAgentBroker(cfg, brokerSock); err != nil {
			fmt.Fprintf(os.Stderr, "ndi prompt: agent broker warning: %v\n", err)
		} else {
			defer bsrv.Close()
		}
	}

	pollClient := &http.Client{
		Timeout:   15 * time.Second,
		Transport: ctlTransport(cfg.socket, true),
	}
	if tr, ok := pollClient.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}

	for {
		if ctx.Err() != nil {
			return 0
		}
		data, err := ctlRequestWithClient(pollClient, "GET", "/pending?wait=1", nil)
		if err != nil {
			select {
			case <-ctx.Done():
				return 0
			case <-time.After(time.Second):
			}
			continue
		}
		var evs []promptEvent
		if json.Unmarshal(data, &evs) != nil || len(evs) == 0 {
			continue
		}
		if handlePrompt(cfg, pollClient, evs[0]) {
			select {
			case <-ctx.Done():
				return 0
			case <-time.After(time.Second):
			}
		}
	}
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
