// Package ctl provides shared lightweight helpers for ndi-* CLI utilities:
// environment loading, ndi-daemon control socket HTTP client, process/env
// manipulation, runtime directory isolation, and fuzzel/path-picker wrappers.
package ctl

import (
	"bytes"
	"context"
	"crypto/sha1"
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
	DefaultSocket       = "/run/ndi/ctl.sock"
	WrapperBinDir       = "/run/current-system/ndi/bin"
	SeedsDir            = "/etc/ndi/seeds"
	TomoyoExecBin       = "ndi-tomoyo-exec"
	PickPathBin         = "ndi-pick-path"
	PortalBrowser       = "/run/current-system/sw/bin/xdg-open"
	DesktopTargetsStart = "--ndi-open-targets"
	DesktopTargetsEnd   = "--ndi-open-targets-end"
)

// Env holds resolved runtime configuration from NDI_* environment variables.
type Env struct {
	Home            string
	UID             int
	ConfigDir       string
	ProjectsDir     string
	ProjectDefaults string
	AppDefaults     string
	HooksDir        string
	Socket          string
	SuspendTimeout  int
}

// LoadEnv loads ndi runtime paths and settings from the environment.
func LoadEnv() Env {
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
		sock = DefaultSocket
	}
	suspendTimeout := 60
	if raw := strings.TrimSpace(os.Getenv("NDI_SUSPEND_TIMEOUT")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			suspendTimeout = n
		}
	}
	return Env{
		Home:            home,
		UID:             os.Getuid(),
		ConfigDir:       cfgDir,
		ProjectsDir:     projDir,
		ProjectDefaults: projDef,
		AppDefaults:     appDef,
		HooksDir:        hooksDir,
		Socket:          sock,
		SuspendTimeout:  suspendTimeout,
	}
}

// NotifyError prints msg to stderr and sends a desktop notification when a display is active.
func NotifyError(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	if os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("DISPLAY") != "" {
		if bin, err := exec.LookPath("notify-send"); err == nil {
			_ = exec.Command(bin, "--urgency=critical", "ndi", msg).Run()
		}
	}
}

// Transport builds an HTTP transport dialed over Unix domain socket sock.
func Transport(sock string, keepAlive bool) *http.Transport {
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

// Client builds an HTTP client bound to Unix domain socket sock.
func Client(sock string, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: Transport(sock, false),
	}
}

// RequestWithClient executes an HTTP request against ndi-daemon using an existing client.
func RequestWithClient(client *http.Client, method, path string, body []byte) ([]byte, error) {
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

// Request sends a one-shot HTTP request to ndi-daemon over Unix socket sock.
func Request(sock, method, path string, body []byte, timeout time.Duration) ([]byte, error) {
	client := Client(sock, timeout)
	if tr, ok := client.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}
	return RequestWithClient(client, method, path, body)
}

// RequireDaemonReady checks that TOMOYO and ndi-daemon are active without forcing a policy sync.
func RequireDaemonReady(cfg Env) error {
	if _, err := os.Stat(tomoyo.SelfDomainPath); err != nil {
		msg := "ndi: TOMOYO kernel not active yet — reboot into the new NixOS generation."
		NotifyError(msg)
		return errors.New(msg)
	}
	if _, err := Request(cfg.Socket, "GET", "/status", nil, 5*time.Second); err != nil {
		msg := fmt.Sprintf("ndi: ndi-daemon is not ready (%v). If you just enabled services.ndi, reboot into the new NixOS generation.", err)
		NotifyError(msg)
		return errors.New(msg)
	}
	return nil
}

// RequireActive fails closed if TOMOYO or ndi-daemon isn't active and syncs policies.
func RequireActive(cfg Env) error {
	if _, err := os.Stat(tomoyo.SelfDomainPath); err != nil {
		msg := "ndi: TOMOYO kernel not active yet — reboot into the new NixOS generation."
		NotifyError(msg)
		return errors.New(msg)
	}
	if _, err := Request(cfg.Socket, "POST", "/sync", nil, 15*time.Second); err != nil {
		msg := fmt.Sprintf("ndi: ndi-daemon is not ready (%v). If you just enabled services.ndi, reboot into the new NixOS generation.", err)
		NotifyError(msg)
		return errors.New(msg)
	}
	return nil
}

// StripWrapperPath removes WrapperBinDir from PATH in env.
func StripWrapperPath(env []string) []string {
	var out []string
	for _, e := range env {
		if strings.HasPrefix(e, "PATH=") {
			parts := strings.Split(strings.TrimPrefix(e, "PATH="), ":")
			var kept []string
			for _, p := range parts {
				if p != WrapperBinDir && p != "" {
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

// SetEnv sets or replaces key=val in env.
func SetEnv(env []string, key, val string) []string {
	prefix := key + "="
	for i, e := range env {
		if strings.HasPrefix(e, prefix) {
			env[i] = prefix + val
			return env
		}
	}
	return append(env, prefix+val)
}

// SetEnvIfUnset appends key=val only if key is not already present in env.
func SetEnvIfUnset(env []string, key, val string) []string {
	prefix := key + "="
	for _, e := range env {
		if strings.HasPrefix(e, prefix) {
			return env
		}
	}
	return append(env, prefix+val)
}

// UnsetEnv removes all entries for key from env.
func UnsetEnv(env []string, key string) []string {
	prefix := key + "="
	out := env[:0]
	for _, e := range env {
		if !strings.HasPrefix(e, prefix) {
			out = append(out, e)
		}
	}
	return out
}

// LookPathInEnv searches PATH inside env for an executable file.
func LookPathInEnv(file string, env []string) (string, error) {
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

// FindSiblingBin resolves a sibling ndi-* binary in the same directory as the
// running executable first, falling back to PATH lookup.
func FindSiblingBin(name string) (string, error) {
	if exe, err := os.Executable(); err == nil && exe != "" {
		cand := filepath.Join(filepath.Dir(exe), name)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() && st.Mode()&0111 != 0 {
			return cand, nil
		}
	}
	return exec.LookPath(name)
}

// HostRuntimeDir returns the host user's XDG_RUNTIME_DIR, ignoring isolated /tmp/ndi dirs.
func HostRuntimeDir(uid int) string {
	rt := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR"))
	if rt == "" || IsUnderDir(rt, "/tmp/ndi") || filepath.Clean(rt) == "/tmp/ndi" {
		return fmt.Sprintf("/run/user/%d", uid)
	}
	return rt
}

// BrokerSocketPath returns the path to the inter-project agent broker Unix socket.
func BrokerSocketPath(uid int) string {
	if p := strings.TrimSpace(os.Getenv("NDI_AGENT_BROKER")); p != "" {
		return p
	}
	return fmt.Sprintf("/run/user/%d/ndi-agent-broker.sock", uid)
}

// UnixSocketAlive reports whether path accepts a quick Unix domain socket connect.
func UnixSocketAlive(path string) bool {
	c, err := net.DialTimeout("unix", path, 100*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// Exists reports whether p exists on disk.
func Exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// DirExists reports whether p exists and is a directory.
func DirExists(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// IsUnderDir reports whether path is strictly inside base.
func IsUnderDir(path, base string) bool {
	if path == "" || base == "" {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(base), filepath.Clean(path))
	return err == nil && rel != "." && filepath.IsLocal(rel)
}

// EnsureSymlink ensures link is a symlink pointing to target.
func EnsureSymlink(target, link string) {
	if cur, err := os.Readlink(link); err == nil && cur == target {
		return
	}
	_ = os.Remove(link)
	_ = os.Symlink(target, link)
}

// SetupIsolatedRuntimeDir prepares a per-project or per-app XDG_RUNTIME_DIR
// under /tmp/ndi while symlinking requested host Wayland/PipeWire/Pulse sockets.
func SetupIsolatedRuntimeDir(rtDir, hostRT, waylandDisplay string, pipewire, pulse bool) {
	_ = os.MkdirAll(rtDir, 0700)
	if waylandDisplay != "" && !filepath.IsAbs(waylandDisplay) {
		EnsureSymlink(filepath.Join(hostRT, waylandDisplay), filepath.Join(rtDir, waylandDisplay))
	}
	if pipewire {
		if src := filepath.Join(hostRT, "pipewire-0"); Exists(src) {
			EnsureSymlink(src, filepath.Join(rtDir, "pipewire-0"))
		}
	}
	// libpulse calls pa_make_secure_dir(XDG_RUNTIME_DIR/pulse) with O_NOFOLLOW,
	// so pulse itself must be a real 0700 dir with only its native socket symlinked.
	if pulse {
		if src := filepath.Join(hostRT, "pulse", "native"); Exists(src) {
			pulseDir := filepath.Join(rtDir, "pulse")
			if fi, err := os.Lstat(pulseDir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				_ = os.Remove(pulseDir)
			}
			_ = os.MkdirAll(pulseDir, 0700)
			EnsureSymlink(src, filepath.Join(pulseDir, "native"))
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

// GpgSocketDirHash returns GnuPG's exact per-homedir runtime subdir name
// ("d.<24-char-zbase32(sha1(dir)[:15])>"), matching `gpgconf --homedir <dir> --list-dirs socketdir`.
func GpgSocketDirHash(gnupgHome string) string {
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

// SetupPublicGnupgHome prepares a public-only GNUPGHOME in dstDir containing
// only non-secret metadata from ~/.gnupg (never private-keys-v1.d or
// openpgp-revocs.d), ensures no-autostart in gpg.conf, and optionally symlinks
// GnuPG's per-homedir runtime S.gpg-agent to GnuPG's restricted extra socket.
func SetupPublicGnupgHome(hostHome, dstDir, hostRT, extraSock string, linkSocketDir bool) bool {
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
		sockDir := filepath.Join(hostRT, "gnupg", GpgSocketDirHash(dstDir))
		if err := os.MkdirAll(sockDir, 0700); err == nil {
			_ = os.Chmod(sockDir, 0700)
			link := filepath.Join(sockDir, "S.gpg-agent")
			_ = os.Remove(link)
			_ = os.Symlink(extraSock, link)
		}
	}
	return true
}

// EnsureAppConfig creates ~/.config/ndi/apps/<app> from a Nix seed or starter template if absent.
func EnsureAppConfig(cfg Env, app string) string {
	path := filepath.Join(cfg.ConfigDir, "apps", app)
	if _, err := os.Stat(path); err == nil {
		return path
	}
	_ = os.MkdirAll(filepath.Dir(path), 0755)
	seed := filepath.Join(SeedsDir, app)
	if data, err := os.ReadFile(seed); err == nil {
		_ = os.WriteFile(path, data, 0644)
		return path
	}
	starter := fmt.Sprintf(`# ndi policy for GUI app: %s
# Inherits Nix defaults from /etc/ndi/defaults/app
# Directives: ro <path>, rw <path>, internet, unix <sock>, dbus talk|own <name>, gpu, audio, camera, own-bwrap
`, app)
	_ = os.WriteFile(path, []byte(starter), 0644)
	return path
}

// IsTerminal reports whether fd is attached to a TTY.
func IsTerminal(fd uintptr) bool {
	var termios syscall.Termios
	_, _, errno := syscall.Syscall6(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(0), 0, 0, 0)
	_ = termios
	return errno != syscall.ENOTTY
}

var (
	// ErrWaylandUnavailable is returned by RunFuzzel when no Wayland compositor/output is reachable.
	ErrWaylandUnavailable = errors.New("wayland display unavailable")
	lastWaylandWarn       time.Time
)

func isWaylandUnavailableStderr(stderr string) bool {
	return strings.Contains(stderr, "no monitors") ||
		strings.Contains(stderr, "failed to connect to wayland")
}

// RunFuzzel runs fuzzel with a private XDG_RUNTIME_DIR lock namespace so
// concurrent ndi UIs never block each other while preserving the user's theme.
func RunFuzzel(ctx context.Context, lockName string, args []string, stdin string) (string, error) {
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
	if wd := os.Getenv("WAYLAND_DISPLAY"); wd != "" && !filepath.IsAbs(wd) {
		EnsureSymlink(filepath.Join(rt, wd), filepath.Join(privRT, wd))
	}
	cleanArgs := make([]string, len(args))
	for i, a := range args {
		cleanArgs[i] = strings.ReplaceAll(a, "\x00", "")
	}
	cmd := exec.CommandContext(ctx, fuzzelBin, cleanArgs...)
	cmd.Stdin = strings.NewReader(stdin)
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	cmd.Env = SetEnv(os.Environ(), "XDG_RUNTIME_DIR", privRT)
	out, err := cmd.Output()
	if err != nil {
		errMsg := strings.TrimSpace(stderrBuf.String())
		if isWaylandUnavailableStderr(errMsg) {
			if time.Since(lastWaylandWarn) >= time.Minute {
				lastWaylandWarn = time.Now()
				fmt.Fprintf(os.Stderr, "ndi: fuzzel skipped (wayland display unavailable: %s)\n", errMsg)
			}
			return "", fmt.Errorf("%w: %v", ErrWaylandUnavailable, err)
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

// RunPathPicker launches ndi-pick-path in "path" or "new" mode.
func RunPathPicker(ctx context.Context, mode, startOrInit string) (string, error) {
	bin, err := FindSiblingBin(PickPathBin)
	if err != nil {
		return "", err
	}
	var args []string
	switch mode {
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
