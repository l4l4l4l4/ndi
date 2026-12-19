package dbusproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"ndi/internal/config"
)

const (
	policyCacheTTL       = 2 * time.Second
	activatableCacheTTL  = 10 * time.Second
	oneTimeDenyCooldown  = 5 * time.Second
	daemonQueryTimeout   = 130 * time.Second
	daemonSnapshotTimeout = 3 * time.Second
)

// Decider checks and interactively prompts for D-Bus talk/own permissions.
type Decider interface {
	// Check evaluates the current policy without prompting.
	// Returns (allowed, denied). (false, false) means undecided.
	Check(op, busName, program string) (allowed, denied bool)
	// Decide evaluates policy and prompts interactively via ndi-daemon if undecided.
	Decide(ctx context.Context, op, busName, program string) (bool, error)
}

// Config configures a D-Bus filtering proxy server.
type Config struct {
	HostBus        string
	ListenPath     string
	Decider        Decider
	ResolveProgram bool // resolve peer executable basename via SO_PEERCRED (projects)
	FileChooser    FileChooserConfig
	// OpenURIRoots lists additional host mount roots (besides FileChooser's
	// DirectRO/DirectRW/DocMountRoot) used to remap detached-namespace FDs in
	// org.freedesktop.portal.OpenURI.{OpenFile,OpenDirectory} back to host FDs.
	OpenURIRoots []string
	// OpenURIPrefixMaps maps sandbox bind-mount destinations (e.g. appHome/Downloads)
	// to their backing host directories (e.g. ~/Downloads) when remapping OpenURI FDs.
	OpenURIPrefixMaps []PathRewrite
	// LiveMountRoot is the per-app livemount root (e.g. /run/ndi/mounts/<app>)
	// whose active mounts in /proc/self/mountinfo are checked when remapping
	// detached-namespace OpenURI FDs.
	LiveMountRoot string
}

// Server listens on a Unix socket and proxies filtered D-Bus connections to HostBus.
type Server struct {
	cfg        Config
	ln         *net.UnixListener
	sockIno    uint64
	prober     *hostProber
	docClient  *docPortalClient
	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	mu         sync.Mutex
	conns      map[*net.UnixConn]struct{}
	closedOnce sync.Once
}

// Start creates and starts a D-Bus filtering proxy listening on cfg.ListenPath.
func Start(cfg Config) (*Server, error) {
	if cfg.HostBus == "" || cfg.ListenPath == "" || cfg.Decider == nil {
		return nil, errors.New("dbusproxy: HostBus, ListenPath, and Decider are required")
	}
	_ = os.MkdirAll(filepath.Dir(cfg.ListenPath), 0700)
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
	var docClient *docPortalClient
	if cfg.FileChooser.DocAppID != "" && cfg.FileChooser.Exporter == nil {
		docClient = newDocPortalClient(cfg.HostBus)
	}
	s := &Server{
		cfg:       cfg,
		ln:        ln,
		sockIno:   ino,
		prober:    newHostProber(cfg.HostBus),
		docClient: docClient,
		ctx:       ctx,
		cancel:    cancel,
		conns:     make(map[*net.UnixConn]struct{}),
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
		s.prober.Close()
		if s.docClient != nil {
			s.docClient.Close()
		}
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

func peerProgram(conn *net.UnixConn) string {
	raw, err := conn.SyscallConn()
	if err != nil {
		return ""
	}
	var pid int32
	_ = raw.Control(func(fd uintptr) {
		if ucred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil && ucred != nil {
			pid = ucred.Pid
		}
	})
	if pid <= 0 {
		return ""
	}
	p, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return ""
	}
	p = strings.TrimSuffix(p, " (deleted)")
	base := filepath.Base(p)
	if strings.HasPrefix(base, ".") && strings.HasSuffix(base, "-wrapped") {
		base = strings.TrimSuffix(strings.TrimPrefix(base, "."), "-wrapped")
	}
	if !config.ValidName(base) {
		return ""
	}
	return base
}

type callKind int

const (
	callNormal callKind = iota
	callHello
	callGetNameOwner
	callListNames
	callFileChooser
)

type pendingCall struct {
	kind    callKind
	target  string
	fileReq *fileChooserReq
}

type promptKey struct {
	op   string
	name string
}

type inflightDecision struct {
	done  chan struct{}
	allow bool
	mu    sync.Mutex // ensures the triggering message forwards before waiters
}

type session struct {
	srv     *Server
	client  *net.UnixConn
	host    *net.UnixConn
	program string

	ctx    context.Context
	cancel context.CancelFunc

	clientWriteMu sync.Mutex
	hostWriteMu   sync.Mutex
	synthSerial   atomic.Uint32

	mu              sync.Mutex
	myUniqueName    string
	pendingCalls    map[uint32]pendingCall
	uniqueOwners    map[string]map[string]bool
	incomingCalls   map[uint32]string
	denyCooldown    map[promptKey]time.Time
	inflight        map[promptKey]*inflightDecision
	pendingFileReqs map[string]*fileChooserReq
	activeCtxTokens map[string]struct{}
}

func (s *Server) serveConn(client *net.UnixConn) {
	prog := ""
	if s.cfg.ResolveProgram {
		prog = peerProgram(client)
	}

	host, hostReader, guid, hostUnixFD, err := DialHostBus(s.cfg.HostBus)
	if err != nil {
		return
	}
	defer func() {
		hostReader.CloseFDs()
		_ = host.Close()
	}()

	clientReader, _, err := AcceptClientSASL(client, guid, hostUnixFD)
	if err != nil {
		return
	}
	defer clientReader.CloseFDs()

	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()

	sess := &session{
		srv:             s,
		client:          client,
		host:            host,
		program:         prog,
		ctx:             ctx,
		cancel:          cancel,
		pendingCalls:    make(map[uint32]pendingCall),
		uniqueOwners:    make(map[string]map[string]bool),
		incomingCalls:   make(map[uint32]string),
		denyCooldown:    make(map[promptKey]time.Time),
		inflight:        make(map[promptKey]*inflightDecision),
		pendingFileReqs: make(map[string]*fileChooserReq),
		activeCtxTokens: make(map[string]struct{}),
	}
	sess.synthSerial.Store(0x70000000)
	defer sess.cleanupPickerContexts()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer func() {
			cancel()
			_ = host.Close()
			_ = client.Close()
		}()
		sess.clientToHost(clientReader)
	}()
	go func() {
		defer wg.Done()
		defer func() {
			cancel()
			_ = client.Close()
			_ = host.Close()
		}()
		sess.hostToClient(hostReader)
	}()
	wg.Wait()
}

func (sess *session) nextSerial() uint32 {
	return sess.synthSerial.Add(1)
}

func (sess *session) writeHost(raw []byte, fds []int) error {
	sess.hostWriteMu.Lock()
	defer sess.hostWriteMu.Unlock()
	return WriteMessage(sess.host, raw, fds)
}

func (sess *session) writeClient(raw []byte, fds []int) error {
	sess.clientWriteMu.Lock()
	defer sess.clientWriteMu.Unlock()
	return WriteMessage(sess.client, raw, fds)
}

func (sess *session) sendError(msg *Message, errName, errText string) {
	if msg.Flags&FlagNoReplyExpected != 0 || msg.Serial == 0 {
		return
	}
	sess.mu.Lock()
	dest := sess.myUniqueName
	sess.mu.Unlock()
	raw := BuildErrorReply(sess.nextSerial(), msg.Serial, dest, errName, errText)
	_ = sess.writeClient(raw, nil)
}

func (sess *session) sendBool(msg *Message, val bool) {
	if msg.Flags&FlagNoReplyExpected != 0 || msg.Serial == 0 {
		return
	}
	sess.mu.Lock()
	dest := sess.myUniqueName
	sess.mu.Unlock()
	raw := BuildBoolReply(sess.nextSerial(), msg.Serial, dest, val)
	_ = sess.writeClient(raw, nil)
}

func (sess *session) recordOwner(unique, wellKnown string) {
	if !strings.HasPrefix(unique, ":") || !isWellKnownName(wellKnown) {
		return
	}
	sess.mu.Lock()
	m := sess.uniqueOwners[unique]
	if m == nil {
		m = make(map[string]bool)
		sess.uniqueOwners[unique] = m
	}
	m[wellKnown] = true
	sess.mu.Unlock()
}

func (sess *session) updateOwnerChange(name, oldOwner, newOwner string) {
	if !isWellKnownName(name) {
		return
	}
	sess.mu.Lock()
	if strings.HasPrefix(oldOwner, ":") {
		if m := sess.uniqueOwners[oldOwner]; m != nil {
			delete(m, name)
			if len(m) == 0 {
				delete(sess.uniqueOwners, oldOwner)
			}
		}
	}
	if strings.HasPrefix(newOwner, ":") {
		m := sess.uniqueOwners[newOwner]
		if m == nil {
			m = make(map[string]bool)
			sess.uniqueOwners[newOwner] = m
		}
		m[name] = true
	}
	sess.mu.Unlock()
}

func (sess *session) uniqueIsAllowed(unique string) bool {
	sess.mu.Lock()
	if unique != "" && unique == sess.myUniqueName {
		sess.mu.Unlock()
		return true
	}
	m := sess.uniqueOwners[unique]
	if len(m) == 0 {
		sess.mu.Unlock()
		return false
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sess.mu.Unlock()
	for _, n := range names {
		if allowed, _ := sess.srv.cfg.Decider.Check("talk", n, sess.program); allowed {
			return true
		}
	}
	return false
}

func (sess *session) inDenyCooldown(op, name string) bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	exp, ok := sess.denyCooldown[promptKey{op: op, name: name}]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(sess.denyCooldown, promptKey{op: op, name: name})
		return false
	}
	return true
}

func (sess *session) setDenyCooldown(op, name string) {
	sess.mu.Lock()
	sess.denyCooldown[promptKey{op: op, name: name}] = time.Now().Add(oneTimeDenyCooldown)
	sess.mu.Unlock()
}

func (sess *session) recordPending(serial uint32, pc pendingCall) {
	if serial == 0 {
		return
	}
	sess.mu.Lock()
	sess.pendingCalls[serial] = pc
	sess.mu.Unlock()
}

func (sess *session) cleanupPickerContexts() {
	sess.mu.Lock()
	tokens := make([]string, 0, len(sess.activeCtxTokens))
	for tok := range sess.activeCtxTokens {
		tokens = append(tokens, tok)
	}
	sess.activeCtxTokens = make(map[string]struct{})
	sess.pendingFileReqs = make(map[string]*fileChooserReq)
	sess.mu.Unlock()
	for _, tok := range tokens {
		sess.srv.cfg.FileChooser.clearPickerContext(tok)
	}
}

func (sess *session) clearFileChooserReq(req *fileChooserReq) {
	if req == nil {
		return
	}
	sess.mu.Lock()
	for p, r := range sess.pendingFileReqs {
		if r == req {
			delete(sess.pendingFileReqs, p)
		}
	}
	delete(sess.activeCtxTokens, req.ctxToken)
	sess.mu.Unlock()
	sess.srv.cfg.FileChooser.clearPickerContext(req.ctxToken)
}

func (sess *session) prepareFileChooserCall(msg *Message) *fileChooserReq {
	fc := sess.srv.cfg.FileChooser
	if fc.ContextFile == "" && fc.DocAppID == "" && fc.Exporter == nil {
		return nil
	}
	handleToken, directory := parseFileChooserOptions(msg)
	req := &fileChooserReq{
		mode:      fileChooserMode(msg.Member),
		directory: directory,
		ctxToken:  newCtxToken(),
	}
	sess.mu.Lock()
	sess.activeCtxTokens[req.ctxToken] = struct{}{}
	if handleToken != "" && sess.myUniqueName != "" {
		sender := strings.ReplaceAll(strings.TrimPrefix(sess.myUniqueName, ":"), ".", "_")
		predicted := "/org/freedesktop/portal/desktop/request/" + sender + "/" + handleToken
		sess.pendingFileReqs[predicted] = req
	}
	sess.mu.Unlock()
	fc.writePickerContext(req.mode, req.ctxToken)
	return req
}

func (sess *session) rewriteFileChooserSignal(msg *Message, req *fileChooserReq) []byte {
	fc := sess.srv.cfg.FileChooser
	if fc.DocAppID == "" && fc.Exporter == nil {
		return nil
	}
	needWrite := req.mode == "save" || req.mode == "savefiles"
	rewritten, ok := rewriteFileChooserResponse(msg, func(rawURI string) string {
		hostPath, ok := fileURIToPath(rawURI)
		if !ok {
			return rawURI
		}
		if fc.isDirectlyAccessible(hostPath, needWrite) {
			return rawURI
		}
		var exported string
		var err error
		if fc.Exporter != nil {
			exported, err = fc.Exporter(hostPath, needWrite)
		} else if sess.srv.docClient != nil {
			exported, err = sess.srv.docClient.Export(hostPath, fc.DocAppID, fc.DocMountRoot, needWrite)
		}
		if err != nil || exported == "" {
			return rawURI
		}
		return pathToFileURI(exported)
	})
	if !ok {
		return nil
	}
	return rewritten
}

func (sess *session) remapOpenURIFD(msg *Message) {
	fc := sess.srv.cfg.FileChooser
	roots := make([]string, 0, len(fc.DirectRW)+len(fc.DirectRO)+len(sess.srv.cfg.OpenURIRoots)+3)
	roots = append(roots, fc.DirectRW...)
	roots = append(roots, fc.DirectRO...)
	if fc.DocMountRoot != "" {
		roots = append(roots, fc.DocMountRoot)
	}
	roots = append(roots, sess.srv.cfg.OpenURIRoots...)
	roots = append(roots, "/nix/store", "/etc")

	hostFD, ok := remapOpenURIFD(msg.FDs[0], roots, sess.srv.cfg.OpenURIPrefixMaps, fc.DocMountRoot, sess.srv.cfg.LiveMountRoot)
	if !ok {
		if rawPath, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", msg.FDs[0])); err == nil && rawPath != "" {
			var st syscall.Stat_t
			if syscall.Fstat(msg.FDs[0], &st) == nil && !sameInodePath(rawPath, st) {
				fmt.Fprintf(os.Stderr, "ndi: dbusproxy: OpenURI fd not remapped (raw=%q)\n", rawPath)
			}
		}
		return
	}
	_ = syscall.Close(msg.FDs[0])
	msg.FDs[0] = hostFD
}

func (sess *session) forwardNormal(msg *Message, kind callKind, target string) {
	defer msg.CloseFDs()
	var freq *fileChooserReq
	if kind == callNormal && isFileChooserCall(msg) {
		if freq = sess.prepareFileChooserCall(msg); freq != nil {
			kind = callFileChooser
		}
	}
	if kind == callNormal && isOpenURIFDCall(msg) {
		sess.remapOpenURIFD(msg)
	}
	if msg.Type == MsgMethodCall && msg.Flags&FlagNoReplyExpected == 0 {
		sess.recordPending(msg.Serial, pendingCall{kind: kind, target: target, fileReq: freq})
	}
	_ = sess.writeHost(msg.Raw, msg.FDs)
}

func (sess *session) promptAndHandle(msg *Message, op, target string, kind callKind, onDeny func()) {
	key := promptKey{op: op, name: target}
	sess.mu.Lock()
	existing := sess.inflight[key]
	if existing == nil {
		inf := &inflightDecision{done: make(chan struct{})}
		inf.mu.Lock()
		sess.inflight[key] = inf
		sess.mu.Unlock()

		go func() {
			// Use the proxy server context (not the transient client session context)
			// so short-lived D-Bus clients timing out while the user answers fuzzel
			// don't abort the pending prompt and cause "prompt expired".
			allow, _ := sess.srv.cfg.Decider.Decide(sess.srv.ctx, op, target, sess.program)
			if !allow && sess.ctx.Err() == nil {
				sess.setDenyCooldown(op, target)
			}
			inf.allow = allow
			if sess.ctx.Err() != nil {
				msg.CloseFDs()
			} else if allow {
				sess.forwardNormal(msg, kind, target)
			} else {
				msg.CloseFDs()
				onDeny()
			}
			sess.mu.Lock()
			if sess.inflight[key] == inf {
				delete(sess.inflight, key)
			}
			sess.mu.Unlock()
			inf.mu.Unlock()
			close(inf.done)
		}()
		return
	}
	sess.mu.Unlock()

	go func() {
		select {
		case <-existing.done:
		case <-sess.ctx.Done():
			msg.CloseFDs()
			return
		}
		existing.mu.Lock()
		allow := existing.allow
		existing.mu.Unlock()
		if allow {
			sess.forwardNormal(msg, kind, target)
		} else {
			msg.CloseFDs()
			onDeny()
		}
	}()
}

func (sess *session) clientToHost(r *ConnReader) {
	for {
		msg, err := r.ReadMessage()
		if err != nil {
			return
		}
		sess.handleClientMessage(msg)
	}
}

func (sess *session) handleClientMessage(msg *Message) {
	switch msg.Type {
	case MsgMethodReturn, MsgError:
		// Allow only replies to incoming METHOD_CALLs delivered to this client.
		sess.mu.Lock()
		expectedDest, ok := sess.incomingCalls[msg.ReplySerial]
		if ok && (msg.Destination == "" || msg.Destination == expectedDest) {
			delete(sess.incomingCalls, msg.ReplySerial)
			sess.mu.Unlock()
			defer msg.CloseFDs()
			_ = sess.writeHost(msg.Raw, msg.FDs)
			return
		}
		sess.mu.Unlock()
		msg.CloseFDs()
		return

	case MsgSignal:
		// Broadcast signals (no destination) are allowed from the client's own objects.
		if msg.Destination == "" {
			defer msg.CloseFDs()
			_ = sess.writeHost(msg.Raw, msg.FDs)
			return
		}
		// Unicast signal to a specific destination follows talk rules.
		sess.handleTargetedMessage(msg)
		return

	case MsgMethodCall:
		if msg.Destination == "org.freedesktop.DBus" || msg.Destination == "" {
			sess.handleBusDaemonCall(msg)
			return
		}
		sess.handleTargetedMessage(msg)
		return

	default:
		msg.CloseFDs()
	}
}

func (sess *session) handleBusDaemonCall(msg *Message) {
	// Standard introspection/peer/properties calls on the bus daemon itself are safe.
	if msg.Interface == "org.freedesktop.DBus.Peer" ||
		msg.Interface == "org.freedesktop.DBus.Properties" ||
		msg.Interface == "org.freedesktop.DBus.Introspectable" {
		sess.forwardNormal(msg, callNormal, "")
		return
	}
	if msg.Interface != "" && msg.Interface != "org.freedesktop.DBus" {
		msg.CloseFDs()
		sess.sendError(msg, "org.freedesktop.DBus.Error.AccessDenied", "Blocked by ndi policy")
		return
	}

	switch msg.Member {
	case "Hello":
		sess.forwardNormal(msg, callHello, "")

	case "GetId":
		sess.forwardNormal(msg, callNormal, "")

	case "ListNames", "ListActivatableNames":
		sess.forwardNormal(msg, callListNames, "")

	case "AddMatch":
		rule, ok := msg.BodyFirstString()
		if !ok {
			msg.CloseFDs()
			sess.sendError(msg, "org.freedesktop.DBus.Error.InvalidArgs", "Invalid match rule")
			return
		}
		kv := parseMatchRule(rule)
		if strings.EqualFold(kv["eavesdrop"], "true") {
			msg.CloseFDs()
			sess.sendError(msg, "org.freedesktop.DBus.Error.AccessDenied", "Eavesdropping blocked by ndi")
			return
		}
		if sender := kv["sender"]; isWellKnownName(sender) && sender != "org.freedesktop.DBus" {
			if allowed, _ := sess.srv.cfg.Decider.Check("talk", sender, sess.program); allowed {
				if owner, ok := sess.srv.prober.GetOwner(sender); ok {
					sess.recordOwner(owner, sender)
				}
			}
		}
		sess.forwardNormal(msg, callNormal, "")

	case "RemoveMatch":
		sess.forwardNormal(msg, callNormal, "")

	case "NameHasOwner":
		target, ok := msg.BodyFirstString()
		if !ok {
			msg.CloseFDs()
			sess.sendError(msg, "org.freedesktop.DBus.Error.InvalidArgs", "Missing bus name")
			return
		}
		if target == "org.freedesktop.DBus" {
			sess.forwardNormal(msg, callNormal, "")
			return
		}
		if strings.HasPrefix(target, ":") {
			if sess.uniqueIsAllowed(target) {
				sess.forwardNormal(msg, callNormal, "")
				return
			}
			msg.CloseFDs()
			sess.sendBool(msg, false)
			return
		}
		allowed, denied := sess.srv.cfg.Decider.Check("talk", target, sess.program)
		if allowed {
			sess.forwardNormal(msg, callNormal, "")
			return
		}
		if denied || sess.inDenyCooldown("talk", target) || !sess.srv.prober.HasOwner(target) {
			msg.CloseFDs()
			sess.sendBool(msg, false)
			return
		}
		sess.promptAndHandle(msg, "talk", target, callNormal, func() {
			sess.sendBool(msg, false)
		})

	case "GetNameOwner":
		target, ok := msg.BodyFirstString()
		if !ok {
			msg.CloseFDs()
			sess.sendError(msg, "org.freedesktop.DBus.Error.InvalidArgs", "Missing bus name")
			return
		}
		if target == "org.freedesktop.DBus" {
			sess.forwardNormal(msg, callNormal, "")
			return
		}
		if strings.HasPrefix(target, ":") {
			if sess.uniqueIsAllowed(target) {
				sess.forwardNormal(msg, callNormal, "")
				return
			}
			msg.CloseFDs()
			sess.sendError(msg, "org.freedesktop.DBus.Error.NameHasNoOwner", "Could not get owner of name '"+target+"'")
			return
		}
		allowed, denied := sess.srv.cfg.Decider.Check("talk", target, sess.program)
		if allowed {
			sess.forwardNormal(msg, callGetNameOwner, target)
			return
		}
		if denied || sess.inDenyCooldown("talk", target) || !sess.srv.prober.HasOwner(target) {
			msg.CloseFDs()
			sess.sendError(msg, "org.freedesktop.DBus.Error.NameHasNoOwner", "Could not get owner of name '"+target+"'")
			return
		}
		sess.promptAndHandle(msg, "talk", target, callGetNameOwner, func() {
			sess.sendError(msg, "org.freedesktop.DBus.Error.NameHasNoOwner", "Could not get owner of name '"+target+"'")
		})

	case "StartServiceByName":
		target, ok := msg.BodyFirstString()
		if !ok {
			msg.CloseFDs()
			sess.sendError(msg, "org.freedesktop.DBus.Error.InvalidArgs", "Missing service name")
			return
		}
		allowed, denied := sess.srv.cfg.Decider.Check("talk", target, sess.program)
		if allowed {
			sess.forwardNormal(msg, callNormal, target)
			return
		}
		if denied || sess.inDenyCooldown("talk", target) || !sess.srv.prober.Exists(target) {
			msg.CloseFDs()
			sess.sendError(msg, "org.freedesktop.DBus.Error.ServiceUnknown", "The name "+target+" is not provided by any .service files")
			return
		}
		sess.promptAndHandle(msg, "talk", target, callNormal, func() {
			sess.sendError(msg, "org.freedesktop.DBus.Error.ServiceUnknown", "Blocked by ndi policy: "+target)
		})

	case "RequestName":
		target, ok := msg.BodyFirstString()
		if !ok || !isWellKnownName(target) {
			msg.CloseFDs()
			sess.sendError(msg, "org.freedesktop.DBus.Error.InvalidArgs", "Invalid bus name")
			return
		}
		allowed, denied := sess.srv.cfg.Decider.Check("own", target, sess.program)
		if allowed {
			sess.forwardNormal(msg, callNormal, "")
			return
		}
		if denied || sess.inDenyCooldown("own", target) {
			msg.CloseFDs()
			sess.sendError(msg, "org.freedesktop.DBus.Error.AccessDenied", "Own blocked by ndi policy: "+target)
			return
		}
		sess.promptAndHandle(msg, "own", target, callNormal, func() {
			sess.sendError(msg, "org.freedesktop.DBus.Error.AccessDenied", "Own blocked by ndi policy: "+target)
		})

	case "ReleaseName":
		target, ok := msg.BodyFirstString()
		if !ok {
			msg.CloseFDs()
			sess.sendError(msg, "org.freedesktop.DBus.Error.InvalidArgs", "Missing bus name")
			return
		}
		if allowed, _ := sess.srv.cfg.Decider.Check("own", target, sess.program); allowed {
			sess.forwardNormal(msg, callNormal, "")
			return
		}
		msg.CloseFDs()
		sess.sendError(msg, "org.freedesktop.DBus.Error.AccessDenied", "ReleaseName blocked by ndi policy")

	case "ListQueuedOwners":
		target, ok := msg.BodyFirstString()
		if ok {
			if allowed, _ := sess.srv.cfg.Decider.Check("talk", target, sess.program); allowed {
				sess.forwardNormal(msg, callNormal, "")
				return
			}
		}
		msg.CloseFDs()
		sess.sendError(msg, "org.freedesktop.DBus.Error.NameHasNoOwner", "Blocked by ndi policy")

	case "GetConnectionUnixUser", "GetConnectionUnixProcessID", "GetConnectionCredentials",
		"GetConnectionSELinuxSecurityContext", "GetAdtAuditSessionData":
		target, ok := msg.BodyFirstString()
		if ok && sess.canInspectPeer(target) {
			sess.forwardNormal(msg, callNormal, "")
			return
		}
		msg.CloseFDs()
		sess.sendError(msg, "org.freedesktop.DBus.Error.AccessDenied", "Blocked by ndi policy")

	default:
		// Blocks UpdateActivationEnvironment, ReloadConfig, BecomeMonitor, etc.
		msg.CloseFDs()
		sess.sendError(msg, "org.freedesktop.DBus.Error.AccessDenied", "Blocked by ndi policy")
	}
}

func (sess *session) canInspectPeer(target string) bool {
	if target == "org.freedesktop.DBus" {
		return true
	}
	if strings.HasPrefix(target, ":") {
		return sess.uniqueIsAllowed(target)
	}
	allowed, _ := sess.srv.cfg.Decider.Check("talk", target, sess.program)
	return allowed
}

func (sess *session) handleTargetedMessage(msg *Message) {
	dest := msg.Destination
	if strings.HasPrefix(dest, ":") {
		if sess.uniqueIsAllowed(dest) {
			sess.forwardNormal(msg, callNormal, "")
			return
		}
		msg.CloseFDs()
		sess.sendError(msg, "org.freedesktop.DBus.Error.ServiceUnknown", "The name "+dest+" is not accessible")
		return
	}
	if !isWellKnownName(dest) {
		msg.CloseFDs()
		sess.sendError(msg, "org.freedesktop.DBus.Error.InvalidArgs", "Invalid destination")
		return
	}

	allowed, denied := sess.srv.cfg.Decider.Check("talk", dest, sess.program)
	if allowed {
		sess.forwardNormal(msg, callNormal, dest)
		return
	}
	if denied || sess.inDenyCooldown("talk", dest) || !sess.srv.prober.Exists(dest) {
		msg.CloseFDs()
		sess.sendError(msg, "org.freedesktop.DBus.Error.ServiceUnknown", "The name "+dest+" is not provided by any .service files")
		return
	}
	sess.promptAndHandle(msg, "talk", dest, callNormal, func() {
		sess.sendError(msg, "org.freedesktop.DBus.Error.ServiceUnknown", "Blocked by ndi policy: "+dest)
	})
}

func (sess *session) hostToClient(r *ConnReader) {
	for {
		msg, err := r.ReadMessage()
		if err != nil {
			return
		}
		sess.handleHostMessage(msg)
	}
}

func (sess *session) handleHostMessage(msg *Message) {
	defer msg.CloseFDs()
	switch msg.Type {
	case MsgMethodReturn, MsgError:
		sess.mu.Lock()
		pc, ok := sess.pendingCalls[msg.ReplySerial]
		if ok {
			delete(sess.pendingCalls, msg.ReplySerial)
		}
		sess.mu.Unlock()
		if !ok {
			return
		}
		if msg.Type == MsgMethodReturn {
			switch pc.kind {
			case callHello:
				if name, ok := msg.BodyFirstString(); ok {
					sess.mu.Lock()
					sess.myUniqueName = name
					sess.mu.Unlock()
				}
			case callGetNameOwner:
				if owner, ok := msg.BodyFirstString(); ok {
					sess.recordOwner(owner, pc.target)
				}
			case callListNames:
				if names, ok := msg.BodyStringArray(); ok {
					filtered := sess.filterBusNames(names)
					raw := RewriteStringArrayReply(msg, filtered)
					_ = sess.writeClient(raw, msg.FDs)
					return
				}
			case callFileChooser:
				if pc.target != "" && strings.HasPrefix(msg.Sender, ":") {
					sess.recordOwner(msg.Sender, pc.target)
				}
				if pc.fileReq != nil {
					if handle, ok := msg.BodyFirstString(); ok && handle != "" {
						sess.mu.Lock()
						sess.pendingFileReqs[handle] = pc.fileReq
						sess.mu.Unlock()
					}
				}
			case callNormal:
				if pc.target != "" && strings.HasPrefix(msg.Sender, ":") {
					sess.recordOwner(msg.Sender, pc.target)
				}
			}
		} else if pc.kind == callFileChooser && pc.fileReq != nil {
			sess.clearFileChooserReq(pc.fileReq)
		}
		_ = sess.writeClient(msg.Raw, msg.FDs)

	case MsgMethodCall:
		if msg.Flags&FlagNoReplyExpected == 0 && msg.Serial != 0 && msg.Sender != "" {
			sess.mu.Lock()
			sess.incomingCalls[msg.Serial] = msg.Sender
			sess.mu.Unlock()
		}
		_ = sess.writeClient(msg.Raw, msg.FDs)

	case MsgSignal:
		if msg.Sender == "org.freedesktop.DBus" {
			switch msg.Member {
			case "NameAcquired", "NameLost":
				_ = sess.writeClient(msg.Raw, msg.FDs)
			case "NameOwnerChanged":
				name, oldOwner, newOwner, ok := msg.BodyThreeStrings()
				if !ok {
					return
				}
				sess.updateOwnerChange(name, oldOwner, newOwner)
				sess.mu.Lock()
				isSelf := name == sess.myUniqueName
				sess.mu.Unlock()
				if isSelf {
					_ = sess.writeClient(msg.Raw, msg.FDs)
					return
				}
				if isWellKnownName(name) {
					if allowed, _ := sess.srv.cfg.Decider.Check("talk", name, sess.program); allowed {
						_ = sess.writeClient(msg.Raw, msg.FDs)
					}
				}
			}
			return
		}
		if sess.uniqueIsAllowed(msg.Sender) {
			if msg.Interface == portalRequestIf && msg.Member == "Response" && msg.Path != "" {
				sess.mu.Lock()
				freq := sess.pendingFileReqs[msg.Path]
				sess.mu.Unlock()
				if freq != nil {
					sess.clearFileChooserReq(freq)
					if rewritten := sess.rewriteFileChooserSignal(msg, freq); rewritten != nil {
						_ = sess.writeClient(rewritten, msg.FDs)
						return
					}
				}
			}
			_ = sess.writeClient(msg.Raw, msg.FDs)
		}
	}
}

func (sess *session) filterBusNames(names []string) []string {
	sess.mu.Lock()
	self := sess.myUniqueName
	sess.mu.Unlock()
	out := make([]string, 0, len(names))
	for _, n := range names {
		if n == "org.freedesktop.DBus" || (self != "" && n == self) {
			out = append(out, n)
			continue
		}
		if strings.HasPrefix(n, ":") {
			if sess.uniqueIsAllowed(n) {
				out = append(out, n)
			}
			continue
		}
		if allowed, _ := sess.srv.cfg.Decider.Check("talk", n, sess.program); allowed {
			out = append(out, n)
		}
	}
	return out
}

// -----------------------------------------------------------------------------
// Host bus prober (avoids prompting for services that do not exist on the host)
// -----------------------------------------------------------------------------

type hostProber struct {
	busPath string

	mu            sync.Mutex
	conn          *net.UnixConn
	reader        *ConnReader
	serial        uint32
	activatableAt time.Time
	activatable   map[string]bool
}

func newHostProber(busPath string) *hostProber {
	return &hostProber{busPath: busPath}
}

func (p *hostProber) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closeLocked()
}

func (p *hostProber) closeLocked() {
	if p.reader != nil {
		p.reader.CloseFDs()
		p.reader = nil
	}
	if p.conn != nil {
		_ = p.conn.Close()
		p.conn = nil
	}
}

func (p *hostProber) ensureConnLocked() error {
	if p.conn != nil {
		return nil
	}
	conn, reader, _, _, err := DialHostBus(p.busPath)
	if err != nil {
		return err
	}
	p.conn = conn
	p.reader = reader
	p.serial = 0
	if _, err := p.callLocked("Hello"); err != nil {
		p.closeLocked()
		return err
	}
	return nil
}

func (p *hostProber) callLocked(member string, args ...string) (*Message, error) {
	p.serial++
	ser := p.serial
	raw := BuildMethodCall(ser, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", member, args...)
	_ = p.conn.SetDeadline(time.Now().Add(2 * time.Second))
	defer p.conn.SetDeadline(time.Time{})
	if err := WriteMessage(p.conn, raw, nil); err != nil {
		return nil, err
	}
	for {
		msg, err := p.reader.ReadMessage()
		if err != nil {
			return nil, err
		}
		if (msg.Type == MsgMethodReturn || msg.Type == MsgError) && msg.ReplySerial == ser {
			return msg, nil
		}
		msg.CloseFDs()
	}
}

func (p *hostProber) callWithRetry(member string, args ...string) (*Message, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for attempt := 0; attempt < 2; attempt++ {
		if err := p.ensureConnLocked(); err != nil {
			return nil, err
		}
		msg, err := p.callLocked(member, args...)
		if err == nil {
			return msg, nil
		}
		p.closeLocked()
	}
	return nil, errHostBusClosed
}

func (p *hostProber) HasOwner(name string) bool {
	msg, err := p.callWithRetry("NameHasOwner", name)
	if err != nil {
		return false
	}
	defer msg.CloseFDs()
	if msg.Type != MsgMethodReturn {
		return false
	}
	v, ok := msg.BodyBool()
	return ok && v
}

func (p *hostProber) GetOwner(name string) (string, bool) {
	msg, err := p.callWithRetry("GetNameOwner", name)
	if err != nil {
		return "", false
	}
	defer msg.CloseFDs()
	if msg.Type != MsgMethodReturn {
		return "", false
	}
	return msg.BodyFirstString()
}

func (p *hostProber) IsActivatable(name string) bool {
	p.mu.Lock()
	if p.activatable != nil && time.Since(p.activatableAt) < activatableCacheTTL {
		ok := p.activatable[name]
		p.mu.Unlock()
		return ok
	}
	p.mu.Unlock()

	msg, err := p.callWithRetry("ListActivatableNames")
	if err != nil {
		return false
	}
	defer msg.CloseFDs()
	if msg.Type != MsgMethodReturn {
		return false
	}
	names, ok := msg.BodyStringArray()
	if !ok {
		return false
	}
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n] = true
	}
	p.mu.Lock()
	p.activatable = set
	p.activatableAt = time.Now()
	p.mu.Unlock()
	return set[name]
}

func (p *hostProber) Exists(name string) bool {
	return p.HasOwner(name) || p.IsActivatable(name)
}

// -----------------------------------------------------------------------------
// DaemonDecider: connects dbusproxy to ndi-daemon (/dbus-policy & /query)
// -----------------------------------------------------------------------------

type cachedPolicy struct {
	pol     config.Policy
	fetched time.Time
}

// DaemonDecider backs a dbusproxy.Server with live ndi-daemon policy lookups and prompts.
type DaemonDecider struct {
	Socket   string
	Kind     string // "app" or "project"
	Name     string
	AutoOwn  []string
	Fallback config.Policy // used if ndi-daemon is unreachable

	client *http.Client
	mu     sync.Mutex
	cache  map[string]cachedPolicy
}

// NewDaemonDecider creates a Decider talking to ndi-daemon over socketPath.
func NewDaemonDecider(socketPath, kind, name string, autoOwn []string, fallback config.Policy) *DaemonDecider {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &DaemonDecider{
		Socket:   socketPath,
		Kind:     kind,
		Name:     name,
		AutoOwn:  append([]string(nil), autoOwn...),
		Fallback: fallback,
		client:   &http.Client{Transport: tr},
		cache:    make(map[string]cachedPolicy),
	}
}

func (d *DaemonDecider) policyFor(program string) config.Policy {
	if d.Kind != "project" {
		program = ""
	}
	d.mu.Lock()
	if cp, ok := d.cache[program]; ok && time.Since(cp.fetched) < policyCacheTTL {
		d.mu.Unlock()
		return cp.pol
	}
	d.mu.Unlock()

	if d.Socket == "" {
		return d.Fallback
	}
	ctx, cancel := context.WithTimeout(context.Background(), daemonSnapshotTimeout)
	defer cancel()
	q := url.Values{}
	q.Set("kind", d.Kind)
	q.Set("name", d.Name)
	if program != "" {
		q.Set("program", program)
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "http://unix/dbus-policy?"+q.Encode(), nil)
	if err != nil {
		return d.Fallback
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return d.Fallback
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return d.Fallback
	}
	var snap struct {
		Talk     []string `json:"talk"`
		Own      []string `json:"own"`
		DenyTalk []string `json:"deny_talk"`
		DenyOwn  []string `json:"deny_own"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&snap); err != nil {
		return d.Fallback
	}
	pol := config.Policy{
		DBusTalk:     snap.Talk,
		DBusOwn:      snap.Own,
		DenyDBusTalk: snap.DenyTalk,
		DenyDBusOwn:  snap.DenyOwn,
	}
	d.mu.Lock()
	d.cache[program] = cachedPolicy{pol: pol, fetched: time.Now()}
	d.mu.Unlock()
	return pol
}

func (d *DaemonDecider) invalidate(program string) {
	if d.Kind != "project" {
		program = ""
	}
	d.mu.Lock()
	delete(d.cache, program)
	d.mu.Unlock()
}

func (d *DaemonDecider) Check(op, busName, program string) (allowed, denied bool) {
	for _, pat := range d.AutoOwn {
		if config.MatchDBusName(pat, busName) {
			return true, false
		}
	}
	pol := d.policyFor(program)
	if config.PolicyAllowsDBus(pol, op, busName) {
		return true, false
	}
	if config.PolicyDeniesDBus(pol, op, busName) {
		return false, true
	}
	return false, false
}

func (d *DaemonDecider) Decide(ctx context.Context, op, busName, program string) (bool, error) {
	if allowed, denied := d.Check(op, busName, program); allowed {
		return true, nil
	} else if denied {
		return false, nil
	}
	if d.Socket == "" {
		return false, nil
	}
	if d.Kind != "project" {
		program = ""
	}
	body, err := json.Marshal(map[string]any{
		"kind":      d.Kind,
		"name":      d.Name,
		"program":   program,
		"type":      "dbus",
		"operation": op,
		"args":      []string{busName},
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
	d.invalidate(program)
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
