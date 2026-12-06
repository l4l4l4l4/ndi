// Package gpgproxy implements a filtering Assuan proxy for gpg-agent.
// It blocks all administrative/key-export commands and gates PKDECRYPT, PKSIGN,
// and PKAUTH per-keygrip via ndi-daemon (which verifies the peer's kernel TOMOYO
// domain using SO_PEERCRED).
package gpgproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxAssuanLine       = 64 * 1024
	oneTimeDenyCooldown = 5 * time.Second
	daemonQueryTimeout  = 130 * time.Second
	keyLabelCacheTTL    = 5 * time.Minute
	zbase32Alphabet     = "ybndrfg8ejkmcpqxot1uwisza345h769"
)

// Decider authorizes a GPG cryptographic operation ("decrypt", "sign", or "auth")
// on keygrip for the peer process peerPID.
type Decider interface {
	Decide(ctx context.Context, peerPID uint32, op, keygrip, label string) (bool, error)
}

// Config configures a filtering gpg-agent Assuan proxy server.
type Config struct {
	HostAgent  string // host gpg-agent socket path (e.g. /run/user/1000/gnupg/S.gpg-agent)
	ListenPath string // proxy unix socket path (e.g. /run/user/1000/ndi-gpg-agent.sock)
	Decider    Decider
	KeyLabels  func(keygrip string) string // optional human-readable hint for keygrip
}

// Server listens on a Unix socket and proxies filtered Assuan sessions to HostAgent.
type Server struct {
	cfg        Config
	ln         *net.UnixListener
	sockIno    uint64
	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	mu         sync.Mutex
	conns      map[*net.UnixConn]struct{}
	closedOnce sync.Once
	labels     *keyLabelCache
}

// SocketDirHash returns GnuPG's exact per-homedir runtime subdir name
// ("d.<24-char-zbase32(sha1(dir)[:15])>"), matching `gpgconf --homedir <dir> --list-dirs socketdir`.
func SocketDirHash(gnupgHome string) string {
	clean := filepath.Clean(gnupgHome)
	sum := sha1.Sum([]byte(clean))
	var out [24]byte
	// Encode 15 bytes (120 bits) into 24 5-bit z-base-32 symbols, MSB first.
	for i := 0; i < 24; i++ {
		bitPos := i * 5
		byteIdx := bitPos / 8
		bitOff := bitPos % 8
		var v uint16
		v = uint16(sum[byteIdx]) << 8
		if byteIdx+1 < 15 {
			v |= uint16(sum[byteIdx+1])
		}
		sym := (v >> (11 - bitOff)) & 0x1f
		out[i] = zbase32Alphabet[sym]
	}
	return "d." + string(out[:])
}

// Start creates and starts a gpg-agent filtering proxy listening on cfg.ListenPath.
func Start(cfg Config) (*Server, error) {
	if cfg.HostAgent == "" || cfg.ListenPath == "" || cfg.Decider == nil {
		return nil, errors.New("gpgproxy: HostAgent, ListenPath, and Decider are required")
	}
	if err := os.MkdirAll(filepath.Dir(cfg.ListenPath), 0700); err != nil {
		return nil, err
	}
	_ = os.Remove(cfg.ListenPath)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: cfg.ListenPath, Net: "unix"})
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(cfg.ListenPath, 0600)
	ln.SetUnlinkOnClose(false)

	var ino uint64
	if st, err := os.Stat(cfg.ListenPath); err == nil {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			ino = sys.Ino
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:     cfg,
		ln:      ln,
		sockIno: ino,
		ctx:     ctx,
		cancel:  cancel,
		conns:   make(map[*net.UnixConn]struct{}),
		labels:  &keyLabelCache{},
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// Close stops the proxy, closes active connections, and removes its socket if still owned.
func (s *Server) Close() error {
	s.closedOnce.Do(func() {
		s.cancel()
		_ = s.ln.Close()
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
		if s.sockIno != 0 {
			if st, err := os.Stat(s.cfg.ListenPath); err == nil {
				if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Ino == s.sockIno {
					_ = os.Remove(s.cfg.ListenPath)
				}
			}
		} else {
			_ = os.Remove(s.cfg.ListenPath)
		}
	})
	return nil
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ln.AcceptUnix()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.ctx.Err() != nil {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		s.conns[c] = struct{}{}
		s.mu.Unlock()

		s.wg.Add(1)
		go func(client *net.UnixConn) {
			defer s.wg.Done()
			defer func() {
				s.mu.Lock()
				delete(s.conns, client)
				s.mu.Unlock()
				_ = client.Close()
			}()
			s.serveConn(client)
		}(c)
	}
}

func peerCred(conn *net.UnixConn) (uid, pid uint32, ok bool) {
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

func (s *Server) keyLabel(keygrip string) string {
	if s.cfg.KeyLabels != nil {
		return s.cfg.KeyLabels(keygrip)
	}
	return s.labels.Lookup(keygrip)
}

type denyKey struct {
	op  string
	key string
}

func (s *Server) serveConn(client *net.UnixConn) {
	uid, pid, ok := peerCred(client)
	if !ok || uid != uint32(os.Getuid()) {
		return
	}

	host, err := net.DialTimeout("unix", s.cfg.HostAgent, 5*time.Second)
	if err != nil {
		_ = writeAssuanLine(client, "ERR 67108939 Host gpg-agent unavailable")
		return
	}
	defer host.Close()

	clientR := bufio.NewReaderSize(client, 8192)
	hostR := bufio.NewReaderSize(host, 8192)

	// Relay initial greeting from host gpg-agent.
	if err := relayResponse(client, clientR, host, hostR); err != nil {
		return
	}

	var currentKey string
	denyCooldown := make(map[denyKey]time.Time)

	for {
		line, err := readAssuanLine(clientR)
		if err != nil {
			return
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		cmd, rest := splitAssuanCmd(trimmed)
		switch cmd {
		case "NOP", "GETINFO", "UPDATESTARTUPTTY", "SETKEYDESC", "SETHASH", "HAVEKEY", "KEYINFO", "AGENT_ID", "HELP":
			if err := writeAssuanLine(host, trimmed); err != nil {
				return
			}
			if err := relayResponse(client, clientR, host, hostR); err != nil {
				return
			}

		case "BYE":
			_ = writeAssuanLine(host, trimmed)
			_ = relayResponse(client, clientR, host, hostR)
			return

		case "RESET":
			currentKey = ""
			if err := writeAssuanLine(host, trimmed); err != nil {
				return
			}
			if err := relayResponse(client, clientR, host, hostR); err != nil {
				return
			}

		case "SETKEY", "SIGKEY":
			grip := extractKeygrip(rest)
			if grip == "" {
				if err := writeAssuanLine(client, "ERR 67108919 Invalid keygrip"); err != nil {
					return
				}
				continue
			}
			if err := writeAssuanLine(host, trimmed); err != nil {
				return
			}
			okResp, err := relayResponseOK(client, clientR, host, hostR)
			if err != nil {
				return
			}
			if okResp {
				currentKey = grip
			}

		case "OPTION":
			switch classifyOption(rest) {
			case optForbid:
				if err := writeAssuanLine(client, "ERR 67109139 Forbidden option by ndi gpg proxy"); err != nil {
					return
				}
				continue
			case optSwallowOK:
				if err := writeAssuanLine(client, "OK"); err != nil {
					return
				}
				continue
			}
			if err := writeAssuanLine(host, trimmed); err != nil {
				return
			}
			if err := relayResponse(client, clientR, host, hostR); err != nil {
				return
			}

		case "PKDECRYPT", "PKSIGN", "PKAUTH":
			if currentKey == "" {
				if err := writeAssuanLine(client, "ERR 67108933 No key selected"); err != nil {
					return
				}
				continue
			}
			op := "decrypt"
			switch cmd {
			case "PKSIGN":
				op = "sign"
			case "PKAUTH":
				op = "auth"
			}
			dk := denyKey{op: op, key: currentKey}
			if exp, has := denyCooldown[dk]; has && time.Now().Before(exp) {
				if err := writeAssuanLine(client, "ERR 67108963 Operation cancelled by ndi policy"); err != nil {
					return
				}
				continue
			}
			allow, derr := s.cfg.Decider.Decide(s.ctx, pid, op, currentKey, s.keyLabel(currentKey))
			if derr != nil || !allow {
				denyCooldown[dk] = time.Now().Add(oneTimeDenyCooldown)
				if err := writeAssuanLine(client, "ERR 67108963 Operation cancelled by ndi policy"); err != nil {
					return
				}
				continue
			}
			if err := writeAssuanLine(host, trimmed); err != nil {
				return
			}
			if err := relayResponse(client, clientR, host, hostR); err != nil {
				return
			}

		default:
			// Strict default-deny allowlist: blocks EXPORT_KEY, DELETE_KEY, PASSWD,
			// PRESET_PASSWD, GET_PASSPHRASE, KILLAGENT, RELOADAGENT, SCD, GENKEY, etc.
			if err := writeAssuanLine(client, "ERR 67109139 Forbidden by ndi gpg proxy"); err != nil {
				return
			}
		}
	}
}

func readAssuanLine(r *bufio.Reader) (string, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			return "", err
		}
		buf = append(buf, chunk...)
		if len(buf) > maxAssuanLine {
			return "", errors.New("assuan line too long")
		}
		if !isPrefix {
			return string(buf), nil
		}
	}
}

func writeAssuanLine(w io.Writer, line string) error {
	_, err := io.WriteString(w, line+"\n")
	return err
}

func relayResponse(client io.Writer, clientR *bufio.Reader, host io.Writer, hostR *bufio.Reader) error {
	_, err := relayResponseOK(client, clientR, host, hostR)
	return err
}

func relayResponseOK(client io.Writer, clientR *bufio.Reader, host io.Writer, hostR *bufio.Reader) (bool, error) {
	for {
		line, err := readAssuanLine(hostR)
		if err != nil {
			return false, err
		}
		if err := writeAssuanLine(client, line); err != nil {
			return false, err
		}
		switch {
		case line == "OK" || strings.HasPrefix(line, "OK "):
			return true, nil
		case line == "ERR" || strings.HasPrefix(line, "ERR "):
			return false, nil
		case line == "INQUIRE" || strings.HasPrefix(line, "INQUIRE "):
			for {
				cl, err := readAssuanLine(clientR)
				if err != nil {
					return false, err
				}
				if err := writeAssuanLine(host, cl); err != nil {
					return false, err
				}
				if cl == "END" || cl == "CAN" || strings.HasPrefix(cl, "CAN ") {
					break
				}
			}
		}
	}
}

func splitAssuanCmd(line string) (cmd, rest string) {
	c, r, _ := strings.Cut(line, " ")
	return strings.ToUpper(strings.TrimSpace(c)), strings.TrimSpace(r)
}

func extractKeygrip(rest string) string {
	for _, f := range strings.Fields(rest) {
		if strings.HasPrefix(f, "--") {
			continue
		}
		g := strings.ToUpper(strings.TrimSpace(f))
		if isHexKeygrip(g) {
			return g
		}
		return ""
	}
	return ""
}

func isHexKeygrip(s string) bool {
	if len(s) < 8 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

type optionAction int

const (
	optForbid optionAction = iota
	optForward
	optSwallowOK
)

func classifyOption(rest string) optionAction {
	if rest == "" {
		return optForbid
	}
	name, val, _ := strings.Cut(rest, "=")
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case "ttyname", "ttytype", "display", "xauthority", "lc-ctype", "lc-messages",
		"allow-pinentry-notify", "agent-awareness", "pinentry-mode",
		"use-cache-for-signing", "allow-external-cache", "s2k-count":
		return optForward
	case "pinentry-user-data":
		return optSwallowOK
	case "putenv":
		envName, _, _ := strings.Cut(val, "=")
		switch strings.TrimSpace(envName) {
		case "DISPLAY", "WAYLAND_DISPLAY", "XDG_SESSION_TYPE",
			"TERM", "GPG_TTY", "XAUTHORITY", "COLORTERM", "PINENTRY_GEOM_HINT", "INSIDE_EMACS":
			return optForward
		case "DBUS_SESSION_BUS_ADDRESS", "QT_QPA_PLATFORM", "GTK_IM_MODULE", "QT_IM_MODULE", "XMODIFIERS", "PINENTRY_USER_DATA":
			// Standard GnuPG 2.4 session-env variables: accept so gpg/gpg-connect-agent
			// succeed without letting sandboxes override host pinentry UI modules or
			// redirect host pinentry-gnome3 onto a sandboxed D-Bus proxy.
			return optSwallowOK
		}
		return optForbid
	}
	return optForbid
}

// -----------------------------------------------------------------------------
// Key label cache (best-effort human hint for fuzzel prompts)
// -----------------------------------------------------------------------------

type keyLabelCache struct {
	mu      sync.Mutex
	fetched time.Time
	labels  map[string]string
}

func (c *keyLabelCache) Lookup(keygrip string) string {
	keygrip = strings.ToUpper(strings.TrimSpace(keygrip))
	if keygrip == "" {
		return ""
	}
	c.mu.Lock()
	if c.labels != nil && time.Since(c.fetched) < keyLabelCacheTTL {
		v := c.labels[keygrip]
		c.mu.Unlock()
		return v
	}
	c.mu.Unlock()

	fresh := loadGPGKeyLabels()
	c.mu.Lock()
	c.labels = fresh
	c.fetched = time.Now()
	v := c.labels[keygrip]
	c.mu.Unlock()
	return v
}

func loadGPGKeyLabels() map[string]string {
	out := make(map[string]string)
	gpgBin, err := exec.LookPath("gpg")
	if err != nil {
		return out
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, gpgBin, "--batch", "--no-tty", "--with-colons", "--with-keygrip", "--list-keys").Output()
	if err != nil {
		return out
	}
	return parseColonsKeyLabels(string(raw))
}

func parseColonsKeyLabels(raw string) map[string]string {
	out := make(map[string]string)
	var curUID string
	var curCaps string
	var pendingGrips []string

	assignUID := func() {
		if curUID == "" {
			return
		}
		for _, g := range pendingGrips {
			if existing, ok := out[g]; ok && !strings.Contains(existing, curUID) {
				out[g] = curUID + " " + existing
			} else if !ok {
				out[g] = curUID
			}
		}
		pendingGrips = nil
	}

	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 10 {
			continue
		}
		switch fields[0] {
		case "pub":
			assignUID()
			curUID = ""
			curCaps = ""
			if len(fields) > 11 {
				curCaps = strings.ToUpper(fields[11])
			}
		case "sub":
			curCaps = ""
			if len(fields) > 11 {
				curCaps = strings.ToUpper(fields[11])
			}
		case "uid":
			if curUID == "" && fields[9] != "" {
				curUID = fields[9]
				if len(curUID) > 48 {
					curUID = curUID[:48] + "…"
				}
				assignUID()
			}
		case "grp":
			g := strings.ToUpper(strings.TrimSpace(fields[9]))
			if g == "" {
				continue
			}
			tag := ""
			if curCaps != "" {
				tag = "[" + curCaps + "]"
			}
			if curUID != "" {
				if tag != "" {
					out[g] = curUID + " " + tag
				} else {
					out[g] = curUID
				}
			} else {
				if tag != "" {
					out[g] = tag
				}
				pendingGrips = append(pendingGrips, g)
			}
		}
	}
	assignUID()
	return out
}

// -----------------------------------------------------------------------------
// DaemonDecider: connects gpgproxy to ndi-daemon (/query)
// -----------------------------------------------------------------------------

// DaemonDecider asks ndi-daemon to verify peerPID's TOMOYO domain and check/prompt GPG policy.
type DaemonDecider struct {
	Socket string
	client *http.Client
}

// NewDaemonDecider creates a Decider talking to ndi-daemon over socketPath.
func NewDaemonDecider(socketPath string) *DaemonDecider {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &DaemonDecider{
		Socket: socketPath,
		client: &http.Client{Transport: tr},
	}
}

func (d *DaemonDecider) Decide(ctx context.Context, peerPID uint32, op, keygrip, label string) (bool, error) {
	if d.Socket == "" {
		return false, errors.New("ndi-daemon socket not configured")
	}
	args := []string{strings.ToUpper(strings.TrimSpace(keygrip))}
	if strings.TrimSpace(label) != "" {
		args = append(args, strings.TrimSpace(label))
	}
	body, err := json.Marshal(map[string]any{
		"pid":       peerPID,
		"type":      "gpg",
		"operation": op,
		"args":      args,
	})
	if err != nil {
		return false, err
	}
	qctx, cancel := context.WithTimeout(ctx, daemonQueryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(qctx, "POST", "http://unix/query", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("ndi-daemon /query: status %d", resp.StatusCode)
	}
	var res struct {
		Allow bool `json:"allow"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&res); err != nil {
		return false, err
	}
	return res.Allow, nil
}
