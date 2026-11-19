// ndi-daemon is the root TOMOYO policy syncer and interactive query broker.
// Single source of truth: plain-text files in ~/.config/ndi.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"ndi/internal/config"
	"ndi/internal/tomoyo"
)

type PromptEvent struct {
	Token     string    `json:"token"`
	Expires   time.Time `json:"expires"`
	Kind      string    `json:"kind"`      // "app" or "project"
	Name      string    `json:"name"`      // app or project name
	Program   string    `json:"program"`   // executable basename
	Type      string    `json:"type"`      // "file" or "network"
	Operation string    `json:"operation"` // read, write, connect, ...
	Args      []string  `json:"args"`
}

type Decision struct {
	Token  string `json:"token"`
	Action string `json:"action"` // "deny", "allow", "folder", "pattern"
	Scope  string `json:"scope"`  // "program" or "project" (ignored for apps)
	Mode   string `json:"mode"`   // "ro" or "rw"
	Value  string `json:"value"`  // folder path or wildcard pattern
}

type pendingQuery struct {
	event  PromptEvent
	req    tomoyo.Request
	ctx    context.Context
	result chan bool
}

type daemon struct {
	uid         uint32
	gid         uint32
	home        string
	configDir   string
	projectsDir string
	syncer      *tomoyo.Syncer

	syncMu sync.Mutex
	store  config.Store

	mu         sync.Mutex
	pending    map[string]*pendingQuery
	notify     chan struct{}
	liveGrants map[uint32][]liveRule // in-memory cache for already-running PIDs after first per-program grant
}

type liveRule struct {
	internet bool
	unix     string
	path     string
	rw       bool
}

func (d *daemon) syncPolicy() error {
	d.syncMu.Lock()
	defer d.syncMu.Unlock()
	st, err := config.LoadStore(d.configDir, d.home, d.projectsDir)
	if err != nil {
		return err
	}
	if err := d.syncer.Sync(st); err != nil {
		return err
	}
	d.store = st
	return nil
}

func (d *daemon) wakeWaiters() {
	d.mu.Lock()
	close(d.notify)
	d.notify = make(chan struct{})
	d.mu.Unlock()
}

func (d *daemon) liveAllows(pid uint32, q tomoyo.Request) bool {
	d.mu.Lock()
	rules := d.liveGrants[pid]
	d.mu.Unlock()
	for _, r := range rules {
		if q.Type == "network" && len(q.Args) > 0 {
			if r.internet && q.Args[0] == "inet" {
				return true
			}
			if r.unix != "" && q.Args[0] == "unix" && len(q.Args) >= 3 && matchSimple(r.unix, q.Args[2]) {
				return true
			}
		}
		if q.Type == "file" && len(q.Args) > 0 && r.path != "" {
			if !r.rw && !isReadOnlyOp(q.Operation) {
				continue
			}
			if matchSimple(r.path, q.Args[0]) {
				return true
			}
		}
	}
	return false
}

func isReadOnlyOp(op string) bool {
	return op == "read" || op == "getattr" || op == "execute"
}

func matchSimple(rulePath, target string) bool {
	if strings.ContainsAny(rulePath, "*?") {
		ok, _ := filepath.Match(rulePath, target)
		if ok {
			return true
		}
		if strings.HasSuffix(rulePath, "/*") {
			base := strings.TrimSuffix(rulePath, "/*")
			return target == base || strings.HasPrefix(target, base+"/")
		}
		return false
	}
	c := strings.TrimSuffix(filepath.Clean(rulePath), "/")
	return target == c || strings.HasPrefix(target, c+"/")
}

func exeName(pid uint32) string {
	p, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return "unknown"
	}
	p = strings.TrimSuffix(p, " (deleted)")
	base := filepath.Base(p)
	if !config.ValidName(base) {
		return "unknown"
	}
	return base
}

func (d *daemon) decide(ctx context.Context, q tomoyo.Request) bool {
	if q.UID != d.uid {
		return false
	}
	kind, name, domProg, ok := tomoyo.ParseDomain(q.Domain)
	if !ok {
		return false
	}
	if d.liveAllows(q.PID, q) {
		return true
	}
	prog := domProg
	if prog == "" {
		prog = exeName(q.PID)
	}
	// Never allow sandboxed processes to write to ~/.config/ndi.
	if q.Type == "file" && !isReadOnlyOp(q.Operation) && len(q.Args) > 0 {
		if config.IsProtectedWriteTarget(q.Args[0], d.configDir) {
			log.Printf("ndi-daemon: blocked %s to protected target %q from %s/%s", q.Operation, q.Args[0], kind, name)
			return false
		}
	}

	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return false
	}
	dl, _ := ctx.Deadline()
	ev := PromptEvent{
		Token:     hex.EncodeToString(raw[:]),
		Expires:   dl,
		Kind:      kind,
		Name:      name,
		Program:   prog,
		Type:      q.Type,
		Operation: q.Operation,
		Args:      q.Args,
	}
	pq := &pendingQuery{
		event:  ev,
		req:    q,
		ctx:    ctx,
		result: make(chan bool, 1),
	}
	d.mu.Lock()
	if len(d.pending) >= 32 {
		d.mu.Unlock()
		return false
	}
	d.pending[ev.Token] = pq
	d.mu.Unlock()
	d.wakeWaiters()

	defer func() {
		d.mu.Lock()
		delete(d.pending, ev.Token)
		d.mu.Unlock()
	}()

	select {
	case allow := <-pq.result:
		return allow && ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

func (d *daemon) applyDecision(dec Decision) error {
	d.mu.Lock()
	pq, ok := d.pending[dec.Token]
	if ok {
		delete(d.pending, dec.Token)
	}
	d.mu.Unlock()
	if !ok {
		return errors.New("prompt expired")
	}

	if dec.Action == "deny" || dec.Action == "" {
		pq.result <- false
		return nil
	}

	ev := pq.event
	var targetFile string
	if ev.Kind == "app" {
		targetFile = filepath.Join(d.configDir, "apps", ev.Name)
	} else {
		if dec.Scope == "project" || !config.ValidName(ev.Program) {
			targetFile = filepath.Join(d.configDir, "projects", ev.Name, "_project")
		} else {
			targetFile = filepath.Join(d.configDir, "projects", ev.Name, ev.Program)
		}
	}

	var ruleLine string
	var lr liveRule

	switch ev.Type {
	case "network":
		if len(ev.Args) > 0 && ev.Args[0] == "inet" {
			ruleLine = "internet"
			lr.internet = true
		} else if len(ev.Args) >= 3 && ev.Args[0] == "unix" {
			sock := ev.Args[2]
			if dec.Action == "pattern" && dec.Value != "" {
				sock = config.ExpandHome(dec.Value, d.home)
			}
			ruleLine = "unix " + config.ContractHome(sock, d.home)
			lr.unix = sock
		}
	case "file":
		if len(ev.Args) == 0 {
			pq.result <- false
			return errors.New("missing file path")
		}
		rw := !isReadOnlyOp(ev.Operation)
		if dec.Mode == "rw" {
			rw = true
		} else if dec.Mode == "ro" {
			rw = false
		}
		path := ev.Args[0]
		switch dec.Action {
		case "folder":
			if dec.Value == "" {
				pq.result <- false
				return errors.New("empty folder")
			}
			path = filepath.Clean(config.ExpandHome(dec.Value, d.home))
		case "pattern":
			if dec.Value == "" {
				pq.result <- false
				return errors.New("empty pattern")
			}
			path = config.ExpandHome(dec.Value, d.home)
		case "allow":
			// Scope single file access to its parent directory when appropriate so
			// sibling files don't immediately re-prompt, unless it's a top-level dir.
			if st, err := os.Lstat(path); err == nil && !st.IsDir() {
				dir := filepath.Dir(path)
				if dir != "/" && dir != d.home {
					path = dir
				}
			}
		}
		if rw && config.IsProtectedWriteTarget(path, d.configDir) {
			pq.result <- false
			return fmt.Errorf("refusing write grant to protected path %s", path)
		}
		verb := "ro"
		if rw {
			verb = "rw"
		}
		ruleLine = verb + " " + config.ContractHome(path, d.home)
		lr.path = path
		lr.rw = rw
	}

	if ruleLine != "" {
		if err := config.AppendRule(targetFile, ruleLine, int(d.uid), int(d.gid)); err != nil {
			log.Printf("ndi-daemon: persist rule %q to %s: %v", ruleLine, targetFile, err)
		} else if err := d.syncPolicy(); err != nil {
			log.Printf("ndi-daemon: sync after grant: %v", err)
		}
	}

	// Cache for the already-running PID (covers per-program rules before next exec).
	d.mu.Lock()
	d.liveGrants[pq.req.PID] = append(d.liveGrants[pq.req.PID], lr)
	// Also release any other pending queries now covered by this grant!
	for tok, other := range d.pending {
		if other.event.Kind == ev.Kind && other.event.Name == ev.Name && other.event.Program == ev.Program {
			if matchLive(lr, other.req) {
				delete(d.pending, tok)
				other.result <- true
			}
		}
	}
	d.mu.Unlock()

	pq.result <- true
	return nil
}

func matchLive(r liveRule, q tomoyo.Request) bool {
	if q.Type == "network" && len(q.Args) > 0 {
		if r.internet && q.Args[0] == "inet" {
			return true
		}
		if r.unix != "" && q.Args[0] == "unix" && len(q.Args) >= 3 && matchSimple(r.unix, q.Args[2]) {
			return true
		}
	}
	if q.Type == "file" && len(q.Args) > 0 && r.path != "" {
		if !r.rw && !isReadOnlyOp(q.Operation) {
			return false
		}
		return matchSimple(r.path, q.Args[0])
	}
	return false
}

func (d *daemon) gcLiveGrants(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d.mu.Lock()
			for pid := range d.liveGrants {
				if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
					delete(d.liveGrants, pid)
				}
			}
			d.mu.Unlock()
		}
	}
}

// watchConfig polls ~/.config/ndi modtimes every 2s so manual nvim edits sync live.
func (d *daemon) watchConfig(ctx context.Context) {
	last := d.configSignature()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sig := d.configSignature()
			if sig != last {
				last = sig
				if err := d.syncPolicy(); err != nil {
					log.Printf("ndi-daemon: auto-sync error: %v", err)
				}
			}
		}
	}
}

func (d *daemon) configSignature() string {
	var b strings.Builder
	_ = filepath.WalkDir(d.configDir, func(path string, de os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if info, err := de.Info(); err == nil {
			fmt.Fprintf(&b, "%s:%d:%d\n", path, info.Size(), info.ModTime().UnixNano())
		}
		return nil
	})
	return b.String()
}

type credKey struct{}

func peerUID(r *http.Request) (uint32, bool) {
	u, ok := r.Context().Value(credKey{}).(uint32)
	return u, ok
}

func (d *daemon) handler() http.Handler {
	mux := http.NewServeMux()
	checkPeer := func(w http.ResponseWriter, r *http.Request) bool {
		u, ok := peerUID(r)
		if !ok || (u != d.uid && u != 0) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return false
		}
		return true
	}

	mux.HandleFunc("/sync", func(w http.ResponseWriter, r *http.Request) {
		if !checkPeer(w, r) {
			return
		}
		if err := d.syncPolicy(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})

	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		if !checkPeer(w, r) {
			return
		}
		ver := ""
		if b, err := os.ReadFile(tomoyo.BaseDir + "/version"); err == nil {
			ver = strings.TrimSpace(string(b))
		}
		d.syncMu.Lock()
		apps := config.SortedKeys(d.store.Apps)
		projs := config.SortedKeys(d.store.Projects)
		d.syncMu.Unlock()
		d.mu.Lock()
		nPending := len(d.pending)
		d.mu.Unlock()
		if ver != "" {
			fmt.Fprintf(w, "tomoyo: %s\n", ver)
		}
		fmt.Fprintf(w, "config: %s\napps (%d): %s\nprojects (%d): %s\npending: %d\n",
			d.configDir, len(apps), strings.Join(apps, ", "),
			len(projs), strings.Join(projs, ", "), nPending)
	})

	mux.HandleFunc("/pending", func(w http.ResponseWriter, r *http.Request) {
		if !checkPeer(w, r) {
			return
		}
		collect := func() ([]PromptEvent, chan struct{}) {
			d.mu.Lock()
			defer d.mu.Unlock()
			now := time.Now()
			var evs []PromptEvent
			for _, pq := range d.pending {
				if pq.ctx.Err() == nil && now.Before(pq.event.Expires) {
					evs = append(evs, pq.event)
				}
			}
			sort.Slice(evs, func(i, j int) bool { return evs[i].Expires.Before(evs[j].Expires) })
			return evs, d.notify
		}
		evs, ch := collect()
		if len(evs) == 0 && r.URL.Query().Get("wait") == "1" {
			select {
			case <-ch:
				evs, _ = collect()
			case <-time.After(10 * time.Second):
			case <-r.Context().Done():
				return
			}
		}
		if evs == nil {
			evs = []PromptEvent{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(evs)
	})

	mux.HandleFunc("/decide", func(w http.ResponseWriter, r *http.Request) {
		if !checkPeer(w, r) {
			return
		}
		var dec Decision
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&dec); err != nil {
			http.Error(w, "bad decision", http.StatusBadRequest)
			return
		}
		if err := d.applyDecision(dec); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}

func main() {
	uid := flag.Uint("uid", 1000, "desktop user UID")
	gid := flag.Uint("gid", 100, "desktop user GID")
	home := flag.String("home", "", "desktop user home directory")
	cfgDir := flag.String("config", "", "plain-text config directory (default ~/.config/ndi)")
	projDir := flag.String("projects", "", "projects root directory (default ~/projects)")
	sockPath := flag.String("socket", "/run/ndi/ctl.sock", "control unix socket path")
	flag.Parse()

	if *home == "" {
		log.Fatal("ndi-daemon: --home is required")
	}
	if *cfgDir == "" {
		*cfgDir = filepath.Join(*home, ".config/ndi")
	}
	if *projDir == "" {
		*projDir = filepath.Join(*home, "projects")
	}

	d := &daemon{
		uid:         uint32(*uid),
		gid:         uint32(*gid),
		home:        *home,
		configDir:   *cfgDir,
		projectsDir: *projDir,
		syncer:      tomoyo.NewSyncer(uint32(*uid), *home),
		pending:     make(map[string]*pendingQuery),
		notify:      make(chan struct{}),
		liveGrants:  make(map[uint32][]liveRule),
	}

	if err := d.syncer.EnsureProfile(); err != nil {
		log.Fatalf("ndi-daemon: TOMOYO profile setup failed (is this binary listed in /sys/kernel/security/tomoyo/manager?): %v", err)
	}
	config.EnsureOwnership(d.configDir, int(d.uid), int(d.gid))
	if err := d.syncPolicy(); err != nil {
		log.Printf("ndi-daemon: initial sync warning: %v", err)
	}

	_ = os.MkdirAll(filepath.Dir(*sockPath), 0755)
	_ = os.Remove(*sockPath)
	ln, err := net.Listen("unix", *sockPath)
	if err != nil {
		log.Fatalf("ndi-daemon: listen %s: %v", *sockPath, err)
	}
	_ = os.Chmod(*sockPath, 0666)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv := &http.Server{
		Handler: d.handler(),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			uc, ok := c.(*net.UnixConn)
			if !ok {
				return ctx
			}
			raw, err := uc.SyscallConn()
			if err != nil {
				return ctx
			}
			var ucred *syscall.Ucred
			_ = raw.Control(func(fd uintptr) {
				ucred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
			})
			if ucred != nil {
				return context.WithValue(ctx, credKey{}, ucred.Uid)
			}
			return ctx
		},
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("ndi-daemon: http server: %v", err)
		}
	}()
	go d.watchConfig(ctx)
	go d.gcLiveGrants(ctx)

	log.Printf("ndi-daemon: active (config=%s, socket=%s)", d.configDir, *sockPath)
	if err := tomoyo.RunQueryLoop(ctx, d.decide); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatalf("ndi-daemon: query loop: %v", err)
	}
}
