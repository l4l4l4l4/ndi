package netproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	// Linux TUN ioctl constants (generic across x86_64/arm64).
	ioctlTUNSETIFF = 0x400454ca
	iffTUN         = 0x0001
	iffNoPI        = 0x1000
)

type ifReq struct {
	Name  [16]byte
	Flags uint16
	_     [22]byte
}

// DaemonConfig configures the host-side netproxy supervisor for one project.
type DaemonConfig struct {
	Project      string
	ProjTmp      string
	TmuxSock     string
	UID          int
	GID          int
	SelfBin      string
	Tun2SocksBin string
	UnshareBin   string
	TmuxBin      string
	Initial      []Proxy
}

// StatusResponse is returned by GET /status on netproxy.sock.
type StatusResponse struct {
	Project  string       `json:"project"`
	NetnsPID int          `json:"netns_pid"`
	Proxies  []ProxyInfo  `json:"proxies"`
	Panes    []PaneStatus `json:"panes"`
}

// ProxyInfo is the credential-safe summary of a configured proxy.
type ProxyInfo struct {
	Scheme string `json:"scheme"`
	Addr   string `json:"addr"`
	Label  string `json:"label"`
	HasAuth bool  `json:"has_auth"`
}

type mutateRequest struct {
	Proxies []string `json:"proxies"`
}

// SocketPath returns the control Unix socket path for a project's netproxy daemon.
func SocketPath(projTmp string) string {
	return filepath.Join(projTmp, "netproxy.sock")
}

// NetnsPIDPath returns the file storing the PID of the project's netns holder.
func NetnsPIDPath(projTmp string) string {
	return filepath.Join(projTmp, "netns.pid")
}

// ReadNetnsPID returns the live netns holder PID for a project, or 0 if not running.
func ReadNetnsPID(projTmp string) int {
	raw, err := os.ReadFile(NetnsPIDPath(projTmp))
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return 0
	}
	if err := syscall.Kill(pid, 0); err != nil {
		return 0
	}
	return pid
}

// RunNetnsInit runs inside the rootless userns+netns (launched via unshare).
// It creates tun0, brings up lo & tun0 + default route, binds local stub DNS
// (127.0.0.53:53) relaying over dnsSockPath, sends tun0 FD over tunSockPath,
// and blocks until terminated so the netns stays alive.
func RunNetnsInit(projTmp, tunSockPath, dnsSockPath string) error {
	tunFD, err := createTunDevice("tun0")
	if err != nil {
		return fmt.Errorf("create tun0: %w", err)
	}
	defer syscall.Close(tunFD)

	ipBin := os.Getenv("NDI_IP_BIN")
	if ipBin == "" {
		ipBin, err = exec.LookPath("ip")
		if err != nil {
			return fmt.Errorf("ip binary not found: %w", err)
		}
	}
	ipCmds := [][]string{
		{"link", "set", "lo", "up"},
		{"addr", "add", "10.200.0.2/24", "dev", "tun0"},
		{"link", "set", "tun0", "up"},
		{"route", "add", "default", "dev", "tun0"},
	}
	for _, args := range ipCmds {
		if out, err := exec.Command(ipBin, args...).CombinedOutput(); err != nil {
			return fmt.Errorf("ip %s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}

	// Start local DNS stub listeners inside the netns (127.0.0.53:53 + any other
	// loopback nameservers from /etc/resolv.conf).
	dnsAddrs := collectLoopbackDNSAddrs()
	var dnsClosers []io.Closer
	for _, ip := range dnsAddrs {
		addr := net.JoinHostPort(ip, "53")
		if udp, err := startNetnsUDPDNS(addr, dnsSockPath); err == nil {
			dnsClosers = append(dnsClosers, udp)
		}
		if tcp, err := startNetnsTCPDNS(addr, dnsSockPath); err == nil {
			dnsClosers = append(dnsClosers, tcp)
		}
	}
	defer func() {
		for _, c := range dnsClosers {
			_ = c.Close()
		}
	}()

	// Write netns PID before handing off tun0 FD so the host daemon can read it immediately.
	pidPath := NetnsPIDPath(projTmp)
	_ = os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0600)
	defer os.Remove(pidPath)

	if err := sendFD(tunSockPath, tunFD, os.Getpid()); err != nil {
		return fmt.Errorf("send tun0 fd: %w", err)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	<-sigCh
	return nil
}

func createTunDevice(name string) (int, error) {
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var ifr ifReq
	copy(ifr.Name[:], name)
	ifr.Flags = iffTUN | iffNoPI
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(ioctlTUNSETIFF), uintptr(unsafe.Pointer(&ifr)))
	if errno != 0 {
		_ = syscall.Close(fd)
		return -1, errno
	}
	return fd, nil
}

func collectLoopbackDNSAddrs() []string {
	seen := map[string]struct{}{"127.0.0.53": {}}
	out := []string{"127.0.0.53"}
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(strings.TrimSpace(sc.Text()))
		if len(fields) >= 2 && fields[0] == "nameserver" {
			ip := net.ParseIP(fields[1])
			if ip != nil && ip.IsLoopback() && ip.To4() != nil {
				s := ip.String()
				if _, ok := seen[s]; !ok {
					seen[s] = struct{}{}
					out = append(out, s)
				}
			}
		}
	}
	return out
}

func startNetnsUDPDNS(listenAddr, dnsSockPath string) (io.Closer, error) {
	pc, err := net.ListenPacket("udp4", listenAddr)
	if err != nil {
		return nil, err
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			go func(pkt []byte, dst net.Addr) {
				resp, err := QueryUnixDNS(dnsSockPath, pkt)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo(resp, dst)
			}(q, addr)
		}
	}()
	return pc, nil
}

func startNetnsTCPDNS(listenAddr, dnsSockPath string) (io.Closer, error) {
	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lenBuf [2]byte
				for {
					if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
						return
					}
					n := int(binary.BigEndian.Uint16(lenBuf[:]))
					if n == 0 || n > 4096 {
						return
					}
					req := make([]byte, n)
					if _, err := io.ReadFull(conn, req); err != nil {
						return
					}
					resp, err := QueryUnixDNS(dnsSockPath, req)
					if err != nil || len(resp) > 4096 {
						return
					}
					binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
					if _, err := conn.Write(lenBuf[:]); err != nil {
						return
					}
					if _, err := conn.Write(resp); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln, nil
}

func sendFD(sockPath string, fd int, pid int) error {
	addr, err := net.ResolveUnixAddr("unix", sockPath)
	if err != nil {
		return err
	}
	conn, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	rights := syscall.UnixRights(fd)
	payload := []byte(strconv.Itoa(pid))
	_, _, err = conn.WriteMsgUnix(payload, rights, nil)
	return err
}

func recvFD(ln *net.UnixListener, timeout time.Duration) (int, int, error) {
	_ = ln.SetDeadline(time.Now().Add(timeout))
	conn, err := ln.AcceptUnix()
	if err != nil {
		return -1, 0, err
	}
	defer conn.Close()

	buf := make([]byte, 64)
	oob := make([]byte, syscall.CmsgSpace(4))
	n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return -1, 0, err
	}
	scms, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return -1, 0, err
	}
	for _, scm := range scms {
		fds, err := syscall.ParseUnixRights(&scm)
		if err == nil && len(fds) > 0 {
			pid, _ := strconv.Atoi(strings.TrimSpace(string(buf[:n])))
			return fds[0], pid, nil
		}
	}
	return -1, 0, errors.New("no file descriptor received")
}

// RunDaemon starts the host-side netproxy supervisor for a project:
// FakeDNS + SOCKS5 rotating router + rootless netns (tun0) + tun2socks + control API.
func RunDaemon(cfg DaemonConfig) error {
	if err := os.MkdirAll(cfg.ProjTmp, 0700); err != nil {
		return err
	}
	if cfg.Tun2SocksBin == "" {
		cfg.Tun2SocksBin = os.Getenv("NDI_TUN2SOCKS_BIN")
	}
	if cfg.Tun2SocksBin == "" {
		var err error
		cfg.Tun2SocksBin, err = exec.LookPath("tun2socks")
		if err != nil {
			return errors.New("tun2socks not found in PATH (rebuild NixOS with updated ndi module)")
		}
	}
	if cfg.UnshareBin == "" {
		var err error
		cfg.UnshareBin, err = exec.LookPath("unshare")
		if err != nil {
			return errors.New("unshare not found in PATH")
		}
	}

	pool := NewPool(cfg.Initial)
	dns := NewFakeDNS()
	tracker := NewPaneTracker(cfg.TmuxBin, cfg.TmuxSock, cfg.Project)

	// 1. Start FakeDNS Unix listener
	dnsSock := filepath.Join(cfg.ProjTmp, "dns.sock")
	_ = os.Remove(dnsSock)
	dnsLn, err := net.Listen("unix", dnsSock)
	if err != nil {
		return fmt.Errorf("listen dns.sock: %w", err)
	}
	defer func() {
		_ = dnsLn.Close()
		_ = os.Remove(dnsSock)
	}()
	go dns.ServeUnixDNS(dnsLn)

	// 2. Start local SOCKS5 rotating server
	socksSrv, err := StartSOCKS5Server(pool, dns, tracker)
	if err != nil {
		return fmt.Errorf("start socks5: %w", err)
	}
	defer socksSrv.Close()

	// 3. Spawn rootless userns+netns holder to create tun0 and hand back its FD
	tunSock := filepath.Join(cfg.ProjTmp, "tun-handoff.sock")
	_ = os.Remove(tunSock)
	tunAddr, err := net.ResolveUnixAddr("unix", tunSock)
	if err != nil {
		return err
	}
	tunLn, err := net.ListenUnix("unix", tunAddr)
	if err != nil {
		return fmt.Errorf("listen tun-handoff.sock: %w", err)
	}

	netnsCmd := exec.Command(cfg.UnshareBin,
		"--user", "--net",
		fmt.Sprintf("--map-user=%d", cfg.UID),
		fmt.Sprintf("--map-group=%d", cfg.GID),
		"--keep-caps",
		"--",
		cfg.SelfBin, "netns-init",
		"--proj-tmp", cfg.ProjTmp,
		"--tun-sock", tunSock,
		"--dns-sock", dnsSock,
	)
	var netnsStderr bytes.Buffer
	netnsCmd.Stderr = &netnsStderr
	if err := netnsCmd.Start(); err != nil {
		_ = tunLn.Close()
		_ = os.Remove(tunSock)
		return fmt.Errorf("start netns-init: %w", err)
	}
	defer func() {
		if netnsCmd.Process != nil {
			_ = netnsCmd.Process.Signal(syscall.SIGTERM)
		}
		_ = netnsCmd.Wait()
	}()

	tunFD, nsPID, err := recvFD(tunLn, 8*time.Second)
	_ = tunLn.Close()
	_ = os.Remove(tunSock)
	if err != nil {
		return fmt.Errorf("receive tun0 fd: %w (stderr: %s)", err, strings.TrimSpace(netnsStderr.String()))
	}
	if nsPID <= 0 {
		nsPID = netnsCmd.Process.Pid
	}
	tracker.SetNetnsPID(nsPID)
	tunFile := os.NewFile(uintptr(tunFD), "tun0")
	defer tunFile.Close()

	// 4. Start tun2socks on host netns reading packets from tun0 FD -> local SOCKS5
	t2sCmd := exec.Command(cfg.Tun2SocksBin,
		"-device", "fd://3",
		"-proxy", "socks5://"+socksSrv.Addr(),
		"-loglevel", "error",
	)
	t2sCmd.ExtraFiles = []*os.File{tunFile}
	t2sCmd.Stderr = os.Stderr
	if err := t2sCmd.Start(); err != nil {
		return fmt.Errorf("start tun2socks: %w", err)
	}
	defer func() {
		if t2sCmd.Process != nil {
			_ = t2sCmd.Process.Signal(syscall.SIGTERM)
		}
		_ = t2sCmd.Wait()
	}()

	// 5. Start HTTP-over-Unix control server for live `ndi proxy` commands
	ctlSock := SocketPath(cfg.ProjTmp)
	_ = os.Remove(ctlSock)
	ctlLn, err := net.Listen("unix", ctlSock)
	if err != nil {
		return fmt.Errorf("listen netproxy.sock: %w", err)
	}
	_ = os.Chmod(ctlSock, 0600)
	defer func() {
		_ = ctlLn.Close()
		_ = os.Remove(ctlSock)
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		list := pool.List()
		infos := make([]ProxyInfo, 0, len(list))
		for _, p := range list {
			infos = append(infos, ProxyInfo{
				Scheme:  p.Scheme,
				Addr:    p.Addr,
				Label:   p.Label,
				HasAuth: p.User != "" || p.Pass != "",
			})
		}
		resp := StatusResponse{
			Project:  cfg.Project,
			NetnsPID: nsPID,
			Proxies:  infos,
			Panes:    tracker.Snapshot(),
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/set", func(w http.ResponseWriter, r *http.Request) {
		var req mutateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ps, err := ResolveProxies(req.Proxies, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		pool.Set(ps)
		tracker.SyncSessionDefault(pool.FirstLabel())
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/add", func(w http.ResponseWriter, r *http.Request) {
		var req mutateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ps, err := ResolveProxies(req.Proxies, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		wasEmpty := pool.Len() == 0
		pool.Add(ps)
		if wasEmpty {
			tracker.SyncSessionDefault(pool.FirstLabel())
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/clear", func(w http.ResponseWriter, r *http.Request) {
		pool.Set(nil)
		tracker.SyncSessionDefault("")
		w.WriteHeader(http.StatusOK)
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ctlLn) }()
	defer srv.Close()

	// 6. Watchdog: sync initial tmux session badge once tmux starts, and exit
	// cleanly if tmux server terminates or child exits.
	stopCh := make(chan struct{})
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)

	go func() {
		_ = t2sCmd.Wait()
		select {
		case <-stopCh:
		default:
			close(stopCh)
		}
	}()

	go func() {
		sawTmux := false
		deadSince := time.Time{}
		start := time.Now()
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				alive := tmuxAlive(cfg.TmuxBin, cfg.TmuxSock)
				if alive {
					if !sawTmux {
						sawTmux = true
						tracker.SyncSessionDefault(pool.FirstLabel())
					}
					deadSince = time.Time{}
					continue
				}
				if sawTmux {
					if deadSince.IsZero() {
						deadSince = time.Now()
					} else if time.Since(deadSince) > 10*time.Second {
						select {
						case <-stopCh:
						default:
							close(stopCh)
						}
						return
					}
				} else if time.Since(start) > 60*time.Second {
					// Tmux never started within 60s.
					select {
					case <-stopCh:
					default:
						close(stopCh)
					}
					return
				}
			}
		}
	}()

	select {
	case <-sigCh:
	case <-stopCh:
	}
	return nil
}

func tmuxAlive(tmuxBin, tmuxSock string) bool {
	if tmuxBin == "" || tmuxSock == "" {
		return false
	}
	if _, err := os.Stat(tmuxSock); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	return exec.CommandContext(ctx, tmuxBin, "-S", tmuxSock, "list-sessions").Run() == nil
}

// Control socket client helpers for `ndi proxy` and `cmdProject`.

func ctlHTTPClient(sock string) *http.Client {
	return &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sock)
			},
		},
	}
}

// CtlStatus queries GET /status on a project's netproxy.sock.
func CtlStatus(projTmp string) (StatusResponse, error) {
	resp, err := ctlHTTPClient(SocketPath(projTmp)).Get("http://netproxy/status")
	if err != nil {
		return StatusResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return StatusResponse{}, fmt.Errorf("%s", strings.TrimSpace(string(b)))
	}
	var out StatusResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return StatusResponse{}, err
	}
	return out, nil
}

// CtlSet replaces the live proxy list on a running project netproxy daemon.
func CtlSet(projTmp string, proxies []string) error {
	return ctlMutate(projTmp, "/set", proxies)
}

// CtlAdd appends proxies to a running project netproxy daemon.
func CtlAdd(projTmp string, proxies []string) error {
	return ctlMutate(projTmp, "/add", proxies)
}

// CtlClear empties the live proxy list on a running project netproxy daemon.
func CtlClear(projTmp string) error {
	return ctlMutate(projTmp, "/clear", nil)
}

func ctlMutate(projTmp, path string, proxies []string) error {
	body, _ := json.Marshal(mutateRequest{Proxies: proxies})
	resp, err := ctlHTTPClient(SocketPath(projTmp)).Post("http://netproxy"+path, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("%s", strings.TrimSpace(string(b)))
	}
	return nil
}
