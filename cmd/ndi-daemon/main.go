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
	"regexp"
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
	Scope  string `json:"scope"`  // "program", "global" (program across all projects), or "project" (ignored for apps)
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
	uid             uint32
	gid             uint32
	home            string
	configDir       string
	projectsDir     string
	baseDefaults    string
	projectDefaults string
	appDefaults     string
	programDefaults string
	syncer          *tomoyo.Syncer

	syncMu  sync.Mutex    // serializes kernel TOMOYO Sync calls
	storeMu sync.RWMutex  // protects in-memory store & defs (never held during I/O)
	store   config.Store
	defs    tomoyo.Defaults
	syncCh  chan struct{} // buffered(1), coalesces async kernel sync requests

	mu      sync.Mutex
	pending map[string]*pendingQuery
	notify  chan struct{}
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
	var defs tomoyo.Defaults
	if d.baseDefaults != "" {
		if p, err := config.ParseFile(d.baseDefaults, d.home); err == nil {
			defs.Base = p
		}
	}
	if d.projectDefaults != "" {
		if p, err := config.ParseFile(d.projectDefaults, d.home); err == nil {
			defs.Project = p
		}
	}
	if d.appDefaults != "" {
		if p, err := config.ParseFile(d.appDefaults, d.home); err == nil {
			defs.App = p
		}
	}
	if d.programDefaults != "" {
		defs.Programs = config.LoadPolicyDir(d.programDefaults, d.home)
	}
	if err := d.syncer.Sync(st, defs); err != nil {
		return err
	}
	d.storeMu.Lock()
	d.store = st
	d.defs = defs
	d.storeMu.Unlock()
	return nil
}

func (d *daemon) triggerAsyncSync() {
	select {
	case d.syncCh <- struct{}{}:
	default:
	}
}

func (d *daemon) runAsyncSyncer(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.syncCh:
			if err := d.syncPolicy(); err != nil {
				log.Printf("ndi-daemon: sync after grant: %v", err)
			}
		}
	}
}

func (d *daemon) wakeWaiters() {
	d.mu.Lock()
	close(d.notify)
	d.notify = make(chan struct{})
	d.mu.Unlock()
}

// storeAllows checks the latest parsed policy for (kind, name, prog).
// This covers already-running multi-threaded processes (all TIDs) that started
// before their per-program TOMOYO subdomain existed, while staying strictly
// in sync with edits/removals in ~/.config/ndi.
func (d *daemon) storeAllows(kind, name, prog string, q tomoyo.Request) bool {
	d.storeMu.RLock()
	var pol config.Policy
	switch kind {
	case "app":
		pol = config.Merge(d.defs.App, d.store.Apps[name])
	case "project":
		proj := d.store.Projects[name]
		pol = config.Merge(d.defs.Project, proj.Base)
		if prog != "" {
			if dp, ok := d.defs.Programs[prog]; ok {
				pol = config.Merge(pol, dp)
			}
			if gp, ok := d.store.Programs[prog]; ok {
				pol = config.Merge(pol, gp)
			}
			if pp, ok := proj.Programs[prog]; ok {
				pol = config.Merge(pol, pp)
			}
		}
	default:
		d.storeMu.RUnlock()
		return false
	}
	d.storeMu.RUnlock()

	if q.Type == "network" && len(q.Args) > 0 {
		if q.Args[0] == "inet" {
			if pol.Internet {
				return true
			}
			if pol.Localhost && len(q.Args) >= 3 && (q.Args[2] == "127.0.0.1" || q.Args[2] == "::1") {
				return true
			}
			return false
		}
		if q.Args[0] == "unix" && len(q.Args) >= 3 {
			for _, u := range pol.Unix {
				if matchSimple(u, q.Args[2]) {
					return true
				}
			}
		}
		return false
	}
	if q.Type == "file" && len(q.Args) > 0 {
		target := q.Args[0]
		for _, r := range pol.RW {
			if matchSimple(r, target) {
				return true
			}
		}
		if isReadOnlyOp(q.Operation) {
			for _, r := range pol.RO {
				if matchSimple(r, target) {
					return true
				}
			}
		}
	}
	return false
}

func isReadOnlyOp(op string) bool {
	return op == "read" || op == "getattr" || op == "execute"
}

func matchGlob(pat, s string) bool {
	var b strings.Builder
	b.WriteByte('^')
	for i := 0; i < len(pat); i++ {
		if strings.HasPrefix(pat[i:], "/**/") {
			b.WriteString(`(?:/|/.+/)`)
			i += 3
			continue
		}
		if strings.HasPrefix(pat[i:], "**") {
			b.WriteString(`.*`)
			i++
			continue
		}
		switch pat[i] {
		case '*':
			b.WriteString(`[^/]*`)
		case '?':
			b.WriteString(`[^/]`)
		default:
			b.WriteString(regexp.QuoteMeta(pat[i : i+1]))
		}
	}
	b.WriteByte('$')
	re, err := regexp.Compile(b.String())
	if err != nil {
		return false
	}
	return re.MatchString(s)
}

func matchSimple(rulePath, target string) bool {
	if strings.ContainsAny(rulePath, "*?") {
		for _, suf := range []string{"/**/*", "/**/", "/**", "/*"} {
			if strings.HasSuffix(rulePath, suf) {
				base := strings.TrimSuffix(rulePath, suf)
				if !strings.ContainsAny(base, "*?") {
					c := strings.TrimSuffix(base, "/")
					return target == c || strings.HasPrefix(target, c+"/")
				}
				return matchGlob(base, strings.TrimSuffix(target, "/")) || matchGlob(base+"/**", target)
			}
		}
		return matchGlob(rulePath, target) || (strings.HasSuffix(target, "/") && matchGlob(rulePath, strings.TrimSuffix(target, "/")))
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
	// Normalize Nix wrapper binary names (e.g. ".wl-copy-wrapped" -> "wl-copy").
	if strings.HasPrefix(base, ".") && strings.HasSuffix(base, "-wrapped") {
		base = strings.TrimSuffix(strings.TrimPrefix(base, "."), "-wrapped")
	}
	if !config.ValidName(base) {
		return "unknown"
	}
	return base
}

func isDirMutatingOp(op string) bool {
	switch op {
	case "create", "mkdir", "mkfifo", "mksock", "unlink", "rmdir", "rename", "link", "symlink":
		return true
	}
	return false
}

func (d *daemon) decide(ctx context.Context, q tomoyo.Request) bool {
	if q.UID != d.uid {
		return false
	}
	kind, name, domProg, ok := tomoyo.ParseDomain(q.Domain)
	if !ok {
		return false
	}
	d.storeMu.RLock()
	shells := d.defs.Base.SessionShells
	d.storeMu.RUnlock()
	prog := domProg
	if prog == "" || tomoyo.IsSessionShell(prog, shells) {
		prog = exeName(q.PID)
	}
	if tomoyo.IsSessionShell(prog, shells) {
		prog = ""
	}
	if d.storeAllows(kind, name, prog, q) {
		return true
	}
	// Deadlock guard: the kernel holds inode_lock(parent_dir) during directory-mutating
	// ops while sleeping in tomoyo_supervisor. Sleeping on a mutation directly inside
	// /run/user/<uid> deadlocks fuzzel/Wayland (lookup_open on /run/user/<uid>).
	if q.Type == "file" && isDirMutatingOp(q.Operation) && len(q.Args) > 0 {
		hostRT := fmt.Sprintf("/run/user/%d", d.uid)
		for _, a := range q.Args {
			if filepath.Dir(filepath.Clean(a)) == hostRT {
				log.Printf("ndi-daemon: fast-denied %s on %q from %s/%s (%s) to prevent /run/user VFS deadlock", q.Operation, a, kind, name, prog)
				return false
			}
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
		if dec.Scope == "global" && config.ValidName(ev.Program) {
			targetFile = filepath.Join(d.configDir, "programs", ev.Program)
		} else if dec.Scope == "project" || !config.ValidName(ev.Program) {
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
			// Scope single file access (including not-yet-created files on create/mksock)
			// to its parent directory so sibling/temp files don't immediately re-prompt.
			// Never call os.Lstat(path) during directory-mutating ops (create/unlink/rename/...)
			// because the sleeping task holds inode_lock(parent_dir) in the kernel, which
			// would deadlock ndi-daemon until /decide times out.
			isNonDir := false
			if isDirMutatingOp(ev.Operation) {
				isNonDir = !strings.HasSuffix(path, "/") && ev.Operation != "mkdir" && ev.Operation != "rmdir"
			} else {
				st, err := os.Lstat(path)
				isNonDir = (err == nil && !st.IsDir()) ||
					(errors.Is(err, os.ErrNotExist) && !strings.HasSuffix(path, "/"))
			}
			if isNonDir {
				dir := filepath.Dir(path)
				if dir != "/" && dir != d.home {
					path = dir
				}
			}
		}
		verb := "ro"
		if rw {
			verb = "rw"
		}
		ruleLine = verb + " " + config.ContractHome(path, d.home)
		lr.path = path
		lr.rw = rw
	}

	var persistErr error
	if ruleLine != "" {
		if err := config.AppendRule(targetFile, ruleLine, int(d.uid), int(d.gid)); err != nil {
			log.Printf("ndi-daemon: persist rule %q to %s: %v", ruleLine, targetFile, err)
			persistErr = err
		} else {
			// Reload in-memory store immediately so storeAllows covers follow-up
			// misses right away, then push the kernel TOMOYO diff asynchronously
			// so /decide never times out under heavy I/O or watchConfig contention.
			if st, err := config.LoadStore(d.configDir, d.home, d.projectsDir); err == nil {
				d.storeMu.Lock()
				d.store = st
				d.storeMu.Unlock()
			}
			d.triggerAsyncSync()
		}
	}

	// Release any other pending queries now covered by this grant.
	d.mu.Lock()
	for tok, other := range d.pending {
		sameScope := false
		if ev.Kind == "app" {
			sameScope = other.event.Kind == "app" && other.event.Name == ev.Name
		} else if dec.Scope == "global" {
			sameScope = other.event.Kind == "project" && other.event.Program == ev.Program
		} else {
			sameScope = other.event.Kind == "project" && other.event.Name == ev.Name &&
				(dec.Scope == "project" || other.event.Program == ev.Program)
		}
		if sameScope && matchLive(lr, other.req) {
			delete(d.pending, tok)
			other.result <- true
		}
	}
	d.mu.Unlock()

	pq.result <- true
	if persistErr != nil {
		return fmt.Errorf("allowed once, but failed to persist rule: %w", persistErr)
	}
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
		d.storeMu.RLock()
		apps := config.SortedKeys(d.store.Apps)
		progs := config.SortedKeys(d.store.Programs)
		projs := config.SortedKeys(d.store.Projects)
		d.storeMu.RUnlock()
		d.mu.Lock()
		nPending := len(d.pending)
		d.mu.Unlock()
		if ver != "" {
			fmt.Fprintf(w, "tomoyo: %s\n", ver)
		}
		fmt.Fprintf(w, "config: %s\napps (%d): %s\nprograms (%d): %s\nprojects (%d): %s\npending: %d\n",
			d.configDir, len(apps), strings.Join(apps, ", "),
			len(progs), strings.Join(progs, ", "),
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
	baseDef := flag.String("base-defaults", "/etc/ndi/defaults/base", "shared baseline policy file")
	projDef := flag.String("project-defaults", "/etc/ndi/defaults/project", "default policy file for projects")
	appDef := flag.String("app-defaults", "/etc/ndi/defaults/app", "default policy file for GUI apps")
	progDef := flag.String("program-defaults", "/etc/ndi/defaults/programs", "default per-program policy directory")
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
		uid:             uint32(*uid),
		gid:             uint32(*gid),
		home:            *home,
		configDir:       *cfgDir,
		projectsDir:     *projDir,
		baseDefaults:    *baseDef,
		projectDefaults: *projDef,
		appDefaults:     *appDef,
		programDefaults: *progDef,
		syncer:          tomoyo.NewSyncer(uint32(*uid), *home),
		syncCh:          make(chan struct{}, 1),
		pending:         make(map[string]*pendingQuery),
		notify:          make(chan struct{}),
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
	go d.runAsyncSyncer(ctx)
	go d.watchConfig(ctx)

	log.Printf("ndi-daemon: active (config=%s, socket=%s)", d.configDir, *sockPath)
	if err := tomoyo.RunQueryLoop(ctx, d.decide); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatalf("ndi-daemon: query loop: %v", err)
	}
}
