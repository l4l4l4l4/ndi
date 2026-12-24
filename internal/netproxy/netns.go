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
	"sync"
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
	UnshareBin    string
	TmuxBin       string
	Initial       []Proxy
	ProxyLocalhost bool
}

// StatusResponse is returned by GET /status on netproxy.sock.
type StatusResponse struct {
	Project       string       `json:"project"`
	NetnsPID      int          `json:"netns_pid"`
	ProxyLocalhost bool         `json:"proxy_localhost"`
	Proxies       []ProxyInfo  `json:"proxies"`
	Panes         []PaneStatus `json:"panes"`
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

type proxyLocalhostRequest struct {
	Enabled bool `json:"enabled"`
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

// NSEnterSocketPath returns the Unix socket serving namespace FDs (user, net, mnt).
func NSEnterSocketPath(projTmp string) string {
	return filepath.Join(projTmp, "ns-enter.sock")
}

// RunNetnsInit runs inside the rootless userns+netns+mntns (launched via unshare).
// It creates tun0, brings up lo & tun0 + default route, masks host resolver Unix
// sockets and bind-mounts a clean FakeDNS-only /etc/resolv.conf, binds local stub
// DNS (127.0.0.53:53) relaying over dnsSockPath, optionally mirrors host loopback
// TCP ports over hostFwdSockPath, sends (tun0, userns, netns, mntns) FDs over
// tunSockPath, and blocks until terminated.
func RunNetnsInit(stateDir, tunSockPath, dnsSockPath, hostFwdSockPath string) error {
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

	// Collect any loopback nameservers from host /etc/resolv.conf before
	// replacing it with a clean FakeDNS-only resolv.conf.
	dnsAddrs := collectLoopbackDNSAddrs()

	// Mask host resolver Unix sockets (nscd, systemd-resolved varlink, avahi)
	// inside the project's mount namespace so glibc and NSS modules never leak
	// DNS queries to the host. Fail closed if any present socket cannot be masked.
	for _, resolveSock := range []string{
		"/run/nscd/socket",
		"/run/systemd/resolve/io.systemd.Resolve",
		"/run/systemd/resolve/io.systemd.Resolve.Monitor",
		"/run/avahi-daemon/socket",
	} {
		if _, err := os.Stat(resolveSock); err == nil {
			if err := syscall.Mount("/dev/null", resolveSock, "", syscall.MS_BIND, ""); err != nil {
				return fmt.Errorf("mask host resolver socket %s: %w", resolveSock, err)
			}
		}
	}

	// Replace /etc/resolv.conf (and systemd-resolved's upstream resolv.conf if
	// present) with a clean read-only file pointing exclusively at our local
	// FakeDNS stub (127.0.0.53), stripping host upstream DNS IPs and search domains.
	// Keep the backing file linked until netns-init exits: unlinking a bind-mounted
	// tmpfs file causes Linux d_absolute_path() to return -EINVAL (d_unlinked),
	// making TOMOYO fall back to "tmpfs:/ndi-netproxy/..." which is outside NDI_BASE_RO.
	resolvPath, err := mountFakeResolvConf(stateDir)
	if err != nil {
		return fmt.Errorf("mount netns resolv.conf: %w", err)
	}
	defer os.Remove(resolvPath)

	// Start local DNS stub listeners inside the netns (127.0.0.53:53 is mandatory;
	// fail closed if it cannot bind).
	var dnsClosers []io.Closer
	for _, ip := range dnsAddrs {
		addr := net.JoinHostPort(ip, "53")
		udp, uerr := startNetnsUDPDNS(addr, dnsSockPath)
		if uerr != nil {
			if ip == "127.0.0.53" {
				return fmt.Errorf("bind netns UDP DNS %s: %w", addr, uerr)
			}
		} else {
			dnsClosers = append(dnsClosers, udp)
		}
		tcp, terr := startNetnsTCPDNS(addr, dnsSockPath)
		if terr != nil {
			if ip == "127.0.0.53" {
				return fmt.Errorf("bind netns TCP DNS %s: %w", addr, terr)
			}
		} else {
			dnsClosers = append(dnsClosers, tcp)
		}
	}
	defer func() {
		for _, c := range dnsClosers {
			_ = c.Close()
		}
	}()

	// Start host loopback port forwarder if configured. Do an initial sync
	// before handing off FDs so host services are immediately reachable.
	if hostFwdSockPath != "" {
		fwd := NewNetnsHostForwarder(hostFwdSockPath)
		fwd.SyncOnce()
		fwdStop := make(chan struct{})
		go fwd.Run(fwdStop)
		defer close(fwdStop)
	}

	// Open our own namespace FDs so the host daemon can hand them to sibling
	// processes (e.g. systemd-run scopes) via SCM_RIGHTS without hitting Yama ptrace_scope.
	userFD, err := syscall.Open("/proc/self/ns/user", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open userns: %w", err)
	}
	defer syscall.Close(userFD)
	netFD, err := syscall.Open("/proc/self/ns/net", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open netns: %w", err)
	}
	defer syscall.Close(netFD)
	mntFD, err := syscall.Open("/proc/self/ns/mnt", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open mntns: %w", err)
	}
	defer syscall.Close(mntFD)

	// Write netns PID before handing off FDs so the host daemon can read it immediately.
	pidPath := NetnsPIDPath(stateDir)
	_ = os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0600)
	defer os.Remove(pidPath)

	if err := sendFDs(tunSockPath, []int{tunFD, userFD, netFD, mntFD}, os.Getpid()); err != nil {
		return fmt.Errorf("send tun0+ns fds: %w", err)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	<-sigCh
	return nil
}

func mountFakeResolvConf(stateDir string) (string, error) {
	resolvPath := filepath.Join(stateDir, "resolv.conf")
	_ = os.Remove(resolvPath)
	if err := os.WriteFile(resolvPath, []byte("nameserver 127.0.0.53\n"), 0444); err != nil {
		return "", err
	}
	_ = os.Chmod(resolvPath, 0444)

	targets := []string{"/etc/resolv.conf"}
	if st, err := os.Stat("/run/systemd/resolve/resolv.conf"); err == nil && !st.IsDir() {
		targets = append(targets, "/run/systemd/resolve/resolv.conf")
	}
	for _, target := range targets {
		if _, err := os.Stat(target); err != nil {
			if target == "/etc/resolv.conf" {
				_ = os.Remove(resolvPath)
				return "", err
			}
			continue
		}
		if err := syscall.Mount(resolvPath, target, "", syscall.MS_BIND, ""); err != nil {
			_ = os.Remove(resolvPath)
			return "", fmt.Errorf("bind %s: %w", target, err)
		}
		_ = syscall.Mount("", target, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "")
	}
	return resolvPath, nil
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
	seen := map[string]struct{}{"127.0.0.53": {}, "127.0.0.1": {}}
	out := []string{"127.0.0.53", "127.0.0.1"}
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

func sendFDs(sockPath string, fds []int, pid int) error {
	addr, err := net.ResolveUnixAddr("unix", sockPath)
	if err != nil {
		return err
	}
	conn, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	rights := syscall.UnixRights(fds...)
	payload := []byte(strconv.Itoa(pid))
	_, _, err = conn.WriteMsgUnix(payload, rights, nil)
	return err
}

func recvFDs(ln *net.UnixListener, want int, timeout time.Duration) ([]int, int, error) {
	_ = ln.SetDeadline(time.Now().Add(timeout))
	conn, err := ln.AcceptUnix()
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()

	buf := make([]byte, 64)
	oob := make([]byte, syscall.CmsgSpace(4*want))
	n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, 0, err
	}
	scms, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, 0, err
	}
	var all []int
	for _, scm := range scms {
		fds, err := syscall.ParseUnixRights(&scm)
		if err == nil {
			all = append(all, fds...)
		}
	}
	if len(all) < want {
		for _, fd := range all {
			_ = syscall.Close(fd)
		}
		return nil, 0, fmt.Errorf("expected %d fds, received %d", want, len(all))
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(buf[:n])))
	return all, pid, nil
}

// FetchNamespaceFDs connects to a project's ns-enter.sock and returns open
// (userNS, netNS, mntNS) file descriptors via SCM_RIGHTS.
func FetchNamespaceFDs(projTmp string) (userFD, netFD, mntFD int, err error) {
	addr, err := net.ResolveUnixAddr("unix", NSEnterSocketPath(projTmp))
	if err != nil {
		return -1, -1, -1, err
	}
	conn, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		return -1, -1, -1, err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	buf := make([]byte, 16)
	oob := make([]byte, syscall.CmsgSpace(4*3))
	_, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return -1, -1, -1, err
	}
	scms, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return -1, -1, -1, err
	}
	var all []int
	for _, scm := range scms {
		fds, err := syscall.ParseUnixRights(&scm)
		if err == nil {
			all = append(all, fds...)
		}
	}
	if len(all) < 3 {
		for _, fd := range all {
			_ = syscall.Close(fd)
		}
		return -1, -1, -1, fmt.Errorf("expected 3 namespace fds, got %d", len(all))
	}
	return all[0], all[1], all[2], nil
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
	_ = os.Chmod(dnsSock, 0600)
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

	var socksPort uint16
	if _, ps, err := net.SplitHostPort(socksSrv.Addr()); err == nil {
		if v, err := strconv.Atoi(ps); err == nil && v > 0 && v <= 65535 {
			socksPort = uint16(v)
		}
	}

	// 2b. Start host loopback port forwarder Unix listener (active when proxy-localhost is enabled)
	hostFwd := NewHostForwarder(cfg.ProxyLocalhost, socksPort)
	hostFwdSock := filepath.Join(cfg.ProjTmp, "hostfwd.sock")
	_ = os.Remove(hostFwdSock)
	hostFwdLn, err := net.Listen("unix", hostFwdSock)
	if err != nil {
		return fmt.Errorf("listen hostfwd.sock: %w", err)
	}
	_ = os.Chmod(hostFwdSock, 0600)
	defer func() {
		_ = hostFwdLn.Close()
		_ = os.Remove(hostFwdSock)
	}()
	go hostFwd.ServeUnix(hostFwdLn)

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
	_ = os.Chmod(tunSock, 0600)

	netnsCmd := exec.Command(cfg.UnshareBin,
		"--user", "--net", "--mount",
		fmt.Sprintf("--map-user=%d", cfg.UID),
		fmt.Sprintf("--map-group=%d", cfg.GID),
		"--keep-caps",
		"--",
		cfg.SelfBin, "netns-init",
		"--proj-tmp", cfg.ProjTmp,
		"--tun-sock", tunSock,
		"--dns-sock", dnsSock,
		"--hostfwd-sock", hostFwdSock,
	)
	netnsCmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	var netnsStderr bytes.Buffer
	netnsCmd.Stderr = &netnsStderr
	if err := netnsCmd.Start(); err != nil {
		_ = tunLn.Close()
		_ = os.Remove(tunSock)
		return fmt.Errorf("start netns-init: %w", err)
	}
	netnsDone := make(chan struct{})
	go func() {
		_ = netnsCmd.Wait()
		close(netnsDone)
	}()
	defer func() {
		if netnsCmd.Process != nil {
			_ = netnsCmd.Process.Signal(syscall.SIGTERM)
		}
		select {
		case <-netnsDone:
		case <-time.After(2 * time.Second):
			if netnsCmd.Process != nil {
				_ = netnsCmd.Process.Kill()
			}
			<-netnsDone
		}
	}()

	fds, nsPID, err := recvFDs(tunLn, 4, 8*time.Second)
	_ = tunLn.Close()
	_ = os.Remove(tunSock)
	if err != nil {
		return fmt.Errorf("receive tun0+ns fds: %w (stderr: %s)", err, strings.TrimSpace(netnsStderr.String()))
	}
	tunFD, userNSFD, netNSFD, mntNSFD := fds[0], fds[1], fds[2], fds[3]
	defer syscall.Close(userNSFD)
	defer syscall.Close(netNSFD)
	defer syscall.Close(mntNSFD)

	if nsPID <= 0 {
		nsPID = netnsCmd.Process.Pid
	}
	tracker.SetNetnsPID(nsPID)
	tunFile := os.NewFile(uintptr(tunFD), "tun0")
	defer tunFile.Close()

	// 3b. Serve (userNS, netNS, mntNS) FDs over ns-enter.sock so `ndi netns-enter`
	// can join the project's namespaces from any same-UID process (including
	// systemd-run scopes) without Yama ptrace_scope restrictions.
	nsSockPath := NSEnterSocketPath(cfg.ProjTmp)
	_ = os.Remove(nsSockPath)
	nsAddr, err := net.ResolveUnixAddr("unix", nsSockPath)
	if err != nil {
		return err
	}
	nsLn, err := net.ListenUnix("unix", nsAddr)
	if err != nil {
		return fmt.Errorf("listen ns-enter.sock: %w", err)
	}
	_ = os.Chmod(nsSockPath, 0600)
	defer func() {
		_ = nsLn.Close()
		_ = os.Remove(nsSockPath)
	}()
	go func() {
		rights := syscall.UnixRights(userNSFD, netNSFD, mntNSFD)
		for {
			c, err := nsLn.AcceptUnix()
			if err != nil {
				return
			}
			_, _, _ = c.WriteMsgUnix([]byte("ok"), rights, nil)
			_ = c.Close()
		}
	}()

	// 4. Start tun2socks on host netns reading packets from tun0 FD -> local SOCKS5
	t2sCmd := exec.Command(cfg.Tun2SocksBin,
		"--device", "fd://3",
		"--proxy", "socks5://"+socksSrv.Addr(),
		"--loglevel", "error",
	)
	t2sCmd.ExtraFiles = []*os.File{tunFile}
	t2sCmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	t2sCmd.Stderr = os.Stderr
	if err := t2sCmd.Start(); err != nil {
		return fmt.Errorf("start tun2socks: %w", err)
	}
	// Use a close-broadcast channel so both the exit watchdog goroutine and the
	// shutdown defer observe tun2socks termination without stealing a single-send
	// value and deadlocking RunDaemon's cleanup.
	t2sDone := make(chan struct{})
	var t2sErr error
	go func() {
		t2sErr = t2sCmd.Wait()
		close(t2sDone)
	}()
	defer func() {
		if t2sCmd.Process != nil {
			_ = t2sCmd.Process.Signal(syscall.SIGTERM)
		}
		select {
		case <-t2sDone:
		case <-time.After(2 * time.Second):
			if t2sCmd.Process != nil {
				_ = t2sCmd.Process.Kill()
			}
			<-t2sDone
		}
	}()
	// Fail fast if tun2socks exits immediately (e.g. bad flags or device error).
	select {
	case <-t2sDone:
		return fmt.Errorf("tun2socks exited immediately: %v", t2sErr)
	case <-time.After(150 * time.Millisecond):
	}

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
			Project:       cfg.Project,
			NetnsPID:      nsPID,
			ProxyLocalhost: hostFwd.Enabled(),
			Proxies:       infos,
			Panes:         tracker.Snapshot(),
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
	mux.HandleFunc("/proxy-localhost", func(w http.ResponseWriter, r *http.Request) {
		var req proxyLocalhostRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		hostFwd.SetEnabled(req.Enabled)
		w.WriteHeader(http.StatusOK)
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ctlLn) }()
	defer srv.Close()

	// 6. Watchdog: sync initial tmux session badge once tmux starts, and exit
	// cleanly if tmux server terminates or child exits.
	stopCh := make(chan struct{})
	var stopOnce sync.Once
	triggerStop := func() { stopOnce.Do(func() { close(stopCh) }) }
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)

	go func() {
		<-t2sDone
		triggerStop()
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
				// Frozen project cgroups cannot reply to tmux list-sessions; keep the
				// netproxy alive while frozen so thawing resumes inside the same netns.
				if isProjectFrozen(cfg.Project, cfg.UID, cfg.TmuxSock) {
					sawTmux = true
					deadSince = time.Time{}
					continue
				}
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
						triggerStop()
						return
					}
				} else if time.Since(start) > 60*time.Second {
					// Tmux never started within 60s.
					triggerStop()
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

func isCgroupFrozen(scopeDir string) bool {
	events, err := os.ReadFile(filepath.Join(scopeDir, "cgroup.events"))
	if err != nil {
		return false
	}
	populated := false
	frozen := false
	for _, line := range strings.Split(string(events), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		if fields[0] == "populated" && fields[1] == "1" {
			populated = true
		} else if fields[0] == "frozen" && fields[1] == "1" {
			frozen = true
		}
	}
	if !populated {
		return false
	}
	if frozen {
		return true
	}
	if raw, err := os.ReadFile(filepath.Join(scopeDir, "cgroup.freeze")); err == nil && strings.TrimSpace(string(raw)) == "1" {
		return true
	}
	return false
}

func isProjectFrozen(project string, uid int, tmuxSock string) bool {
	if tmuxSock != "" {
		// tmuxSock is <projTmp>/tmux-<uid>/default; frozen marker sits at <projTmp>/frozen.
		marker := filepath.Join(filepath.Dir(filepath.Dir(tmuxSock)), "frozen")
		if _, err := os.Stat(marker); err == nil {
			if _, serr := os.Stat(tmuxSock); serr == nil {
				return true
			}
		}
	}
	if project != "" && uid > 0 {
		scopeDir := fmt.Sprintf("/sys/fs/cgroup/user.slice/user-%d.slice/user@%d.service/app.slice/ndi-project-%s.scope", uid, uid, project)
		if isCgroupFrozen(scopeDir) {
			return true
		}
	}
	return false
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
			DisableKeepAlives: true,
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

// CtlSetProxyLocalhost toggles host loopback forwarding on a running project netproxy daemon.
func CtlSetProxyLocalhost(projTmp string, enabled bool) error {
	body, _ := json.Marshal(proxyLocalhostRequest{Enabled: enabled})
	resp, err := ctlHTTPClient(SocketPath(projTmp)).Post("http://netproxy/proxy-localhost", "application/json", bytes.NewReader(body))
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
