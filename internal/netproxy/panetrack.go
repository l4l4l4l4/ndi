package netproxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const minGreenFlash = 250 * time.Millisecond

type paneState struct {
	active      int
	label       string
	activeSince time.Time
	idleTimer   *time.Timer
	pushedLabel string
	pushedOn    bool
	pushed      bool
}

// PaneStatus is exported for `ndi proxy status`.
type PaneStatus struct {
	PaneID string `json:"pane_id"`
	Label  string `json:"label"`
	Active int    `json:"active"`
}

// PaneTracker attributes network connections inside a project netns back to
// their originating tmux pane and updates tmux pane options for the status bar.
type PaneTracker struct {
	tmuxBin  string
	tmuxSock string
	session  string

	nsPIDMu sync.RWMutex
	nsPID   int

	mu     sync.Mutex
	panes  map[string]*paneState
	tmuxMu sync.Mutex // serializes tmux option updates
}

// NewPaneTracker creates a PaneTracker for a project's tmux server.
func NewPaneTracker(tmuxBin, tmuxSock, session string) *PaneTracker {
	if tmuxBin == "" {
		tmuxBin, _ = exec.LookPath("tmux")
	}
	return &PaneTracker{
		tmuxBin:  tmuxBin,
		tmuxSock: tmuxSock,
		session:  session,
		panes:    make(map[string]*paneState),
	}
}

// SetNetnsPID records the PID of a process living in the project's netns so
// /proc/<pid>/net/tcp can be inspected.
func (pt *PaneTracker) SetNetnsPID(pid int) {
	pt.nsPIDMu.Lock()
	pt.nsPID = pid
	pt.nsPIDMu.Unlock()
}

func (pt *PaneTracker) getNetnsPID() int {
	pt.nsPIDMu.RLock()
	defer pt.nsPIDMu.RUnlock()
	return pt.nsPID
}

// SyncSessionDefault updates the session-level fallback @ndi_proxy_label so
// newly opened panes immediately show the pool's proxy in gray (or clear it
// when the pool becomes empty).
func (pt *PaneTracker) SyncSessionDefault(label string) {
	if pt.tmuxBin == "" || pt.tmuxSock == "" {
		return
	}
	pt.tmuxMu.Lock()
	defer pt.tmuxMu.Unlock()
	if _, err := os.Stat(pt.tmuxSock); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if label == "" {
		_ = exec.CommandContext(ctx, pt.tmuxBin, "-S", pt.tmuxSock,
			"set-option", "-gu", "@ndi_proxy_label", ";",
			"set-option", "-gu", "@ndi_proxy_active", ";",
			"refresh-client", "-S",
		).Run()
		return
	}
	_ = exec.CommandContext(ctx, pt.tmuxBin, "-S", pt.tmuxSock,
		"set-option", "-g", "@ndi_proxy_label", label, ";",
		"set-option", "-g", "@ndi_proxy_active", "0", ";",
		"refresh-client", "-S",
	).Run()
}

// ConnStart marks a connection as active for paneID using proxy label.
func (pt *PaneTracker) ConnStart(paneID, label string) {
	if paneID == "" || label == "" {
		return
	}
	pt.mu.Lock()
	st, ok := pt.panes[paneID]
	if !ok {
		st = &paneState{}
		pt.panes[paneID] = st
	}
	if st.idleTimer != nil {
		st.idleTimer.Stop()
		st.idleTimer = nil
	}
	st.active++
	st.label = label
	if st.active == 1 {
		st.activeSince = time.Now()
	}
	needPush := !st.pushed || !st.pushedOn || st.pushedLabel != label
	if needPush {
		st.pushed = true
		st.pushedOn = true
		st.pushedLabel = label
	}
	pt.mu.Unlock()

	if needPush {
		go pt.pushPaneOption(paneID, label, true)
	}
}

// ConnEnd decrements the active connection count for paneID and transitions
// its badge from green back to gray once idle.
func (pt *PaneTracker) ConnEnd(paneID string) {
	if paneID == "" {
		return
	}
	pt.mu.Lock()
	st, ok := pt.panes[paneID]
	if !ok {
		pt.mu.Unlock()
		return
	}
	if st.active > 0 {
		st.active--
	}
	if st.active > 0 {
		pt.mu.Unlock()
		return
	}
	elapsed := time.Since(st.activeSince)
	label := st.label
	if elapsed < minGreenFlash {
		wait := minGreenFlash - elapsed
		st.idleTimer = time.AfterFunc(wait, func() {
			pt.mu.Lock()
			cur, ok := pt.panes[paneID]
			if !ok || cur.active > 0 {
				pt.mu.Unlock()
				return
			}
			cur.idleTimer = nil
			cur.pushed = true
			cur.pushedOn = false
			lbl := cur.label
			pt.mu.Unlock()
			pt.pushPaneOption(paneID, lbl, false)
		})
		pt.mu.Unlock()
		return
	}
	st.pushed = true
	st.pushedOn = false
	pt.mu.Unlock()

	go pt.pushPaneOption(paneID, label, false)
}

// Snapshot returns current per-pane proxy states.
func (pt *PaneTracker) Snapshot() []PaneStatus {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	out := make([]PaneStatus, 0, len(pt.panes))
	for id, st := range pt.panes {
		out = append(out, PaneStatus{
			PaneID: id,
			Label:  st.label,
			Active: st.active,
		})
	}
	return out
}

func (pt *PaneTracker) pushPaneOption(paneID, label string, active bool) {
	if pt.tmuxBin == "" || pt.tmuxSock == "" || paneID == "" {
		return
	}
	activeVal := "0"
	if active {
		activeVal = "1"
	}
	pt.tmuxMu.Lock()
	defer pt.tmuxMu.Unlock()
	if _, err := os.Stat(pt.tmuxSock); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, pt.tmuxBin, "-S", pt.tmuxSock,
		"set-option", "-pt", paneID, "@ndi_proxy_label", label, ";",
		"set-option", "-pt", paneID, "@ndi_proxy_active", activeVal, ";",
		"refresh-client", "-S",
	).Run()
}

type tmuxPaneInfo struct {
	id           string
	pid          int
	active       bool
	windowActive bool
}

func (pt *PaneTracker) listTmuxPanes() []tmuxPaneInfo {
	if pt.tmuxBin == "" || pt.tmuxSock == "" {
		return nil
	}
	if _, err := os.Stat(pt.tmuxSock); err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, pt.tmuxBin, "-S", pt.tmuxSock,
		"list-panes", "-a", "-F", "#{pane_id} #{pane_pid} #{pane_active} #{window_active}",
	).Output()
	if err != nil {
		return nil
	}
	var panes []tmuxPaneInfo
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		pid, err := strconv.Atoi(fields[1])
		if err != nil || pid <= 0 {
			continue
		}
		panes = append(panes, tmuxPaneInfo{
			id:           fields[0],
			pid:          pid,
			active:       fields[2] == "1",
			windowActive: fields[3] == "1",
		})
	}
	return panes
}

// FindPane identifies which tmux pane initiated a TCP connection to dstIP:dstPort
// inside the project's network namespace. Falls back to the focused pane if
// the socket closed before attribution completed.
func (pt *PaneTracker) FindPane(dstIP netip.Addr, dstPort uint16) string {
	panes := pt.listTmuxPanes()
	if len(panes) == 0 {
		return ""
	}
	if len(panes) == 1 {
		return panes[0].id
	}

	fallback := panes[0].id
	for _, p := range panes {
		if p.windowActive && p.active {
			fallback = p.id
			break
		}
	}

	nsPID := pt.getNetnsPID()
	if nsPID <= 0 {
		return fallback
	}
	inodes := findMatchingTCPSocketInodes(nsPID, dstIP, dstPort)
	if len(inodes) == 0 {
		return fallback
	}

	pidToPane := buildPaneProcessMap(panes)
	for pid, paneID := range pidToPane {
		fdDir := fmt.Sprintf("/proc/%d/fd", pid)
		entries, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			target, err := os.Readlink(filepath.Join(fdDir, e.Name()))
			if err != nil {
				continue
			}
			if !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			ino := target[len("socket:[") : len(target)-1]
			if _, ok := inodes[ino]; ok {
				return paneID
			}
		}
	}
	return fallback
}

func findMatchingTCPSocketInodes(nsPID int, dstIP netip.Addr, dstPort uint16) map[string]struct{} {
	var procFile string
	var wantHex string
	if dstIP.Is4() {
		procFile = fmt.Sprintf("/proc/%d/net/tcp", nsPID)
		b := dstIP.As4()
		// /proc/net/tcp encodes IPv4 as host-order (little-endian on x86_64/arm64) 32-bit hex.
		wantHex = fmt.Sprintf("%02X%02X%02X%02X:%04X", b[3], b[2], b[1], b[0], dstPort)
	} else {
		procFile = fmt.Sprintf("/proc/%d/net/tcp6", nsPID)
		b := dstIP.As16()
		var v [16]byte
		for i := 0; i < 16; i += 4 {
			w := binary.BigEndian.Uint32(b[i : i+4])
			binary.LittleEndian.PutUint32(v[i:i+4], w)
		}
		wantHex = fmt.Sprintf("%s:%04X", strings.ToUpper(hex.EncodeToString(v[:])), dstPort)
	}

	f, err := os.Open(procFile)
	if err != nil {
		return nil
	}
	defer f.Close()

	inodes := make(map[string]struct{})
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		if !strings.EqualFold(fields[2], wantHex) {
			continue
		}
		// Prefer SYN_SENT (02), ESTABLISHED (01), SYN_RECV (03).
		if fields[3] != "01" && fields[3] != "02" && fields[3] != "03" {
			continue
		}
		if fields[9] != "" && fields[9] != "0" {
			inodes[fields[9]] = struct{}{}
		}
	}
	return inodes
}

func buildPaneProcessMap(panes []tmuxPaneInfo) map[int]string {
	paneByPID := make(map[int]string, len(panes))
	for _, p := range panes {
		paneByPID[p.pid] = p.id
	}

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return paneByPID
	}
	ppidOf := make(map[int]int, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		s := string(raw)
		rparen := strings.LastIndexByte(s, ')')
		if rparen < 0 || rparen+2 >= len(s) {
			continue
		}
		rest := strings.Fields(s[rparen+2:])
		if len(rest) < 2 {
			continue
		}
		if ppid, err := strconv.Atoi(rest[1]); err == nil {
			ppidOf[pid] = ppid
		}
	}

	out := make(map[int]string, len(panes)*4)
	for pid := range ppidOf {
		cur := pid
		for depth := 0; depth < 64 && cur > 1; depth++ {
			if paneID, ok := paneByPID[cur]; ok {
				out[pid] = paneID
				break
			}
			next, ok := ppidOf[cur]
			if !ok || next == cur {
				break
			}
			cur = next
		}
	}
	return out
}

// ParseTargetAddr parses "host:port" into (netip.Addr, port) if host is an IP literal.
func ParseTargetAddr(addr string) (netip.Addr, uint16, bool) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 0 || p > 65535 {
		return netip.Addr{}, 0, false
	}
	return ip, uint16(p), true
}
