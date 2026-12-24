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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"ndi/internal/config"
	"ndi/internal/livemount"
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
	Action string `json:"action"` // "deny", "deny-always", "allow", "folder", "pattern"
	Scope  string `json:"scope"`  // "program", "global" (program across all projects), or "project" (ignored for apps)
	Mode   string `json:"mode"`   // "ro" or "rw"
	Value  string `json:"value"`  // folder path or wildcard pattern
}

type pendingQuery struct {
	event  PromptEvent
	req    tomoyo.Request
	ctx    context.Context
	result chan bool
	done   chan struct{}
	allow  bool
	timer  *time.Timer
	once   sync.Once
}

func (pq *pendingQuery) finish(allow bool) {
	pq.once.Do(func() {
		if pq.timer != nil {
			pq.timer.Stop()
		}
		pq.allow = allow
		if pq.result != nil {
			select {
			case pq.result <- allow:
			default:
			}
		}
		if pq.done != nil {
			close(pq.done)
		}
	})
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
	liveMounts      *livemount.Manager
	procDomain      func(uint32) (string, error) // defaults to tomoyo.ProcessDomain

	syncMu  sync.Mutex    // serializes kernel TOMOYO Sync calls
	storeMu sync.RWMutex  // protects in-memory store & defs (never held during I/O)
	store   config.Store
	defs    tomoyo.Defaults
	syncCh  chan struct{} // buffered(1), coalesces async kernel sync requests

	mu      sync.Mutex
	pending map[string]*pendingQuery
	notify  chan struct{}

	fastDenyMu  sync.Mutex
	fastDenyLog map[string]*fastDenyRate
}

type fastDenyRate struct {
	last       time.Time
	suppressed int
}

func (d *daemon) shouldLogFastDeny(key string, now time.Time) (bool, int) {
	d.fastDenyMu.Lock()
	defer d.fastDenyMu.Unlock()
	if d.fastDenyLog == nil {
		d.fastDenyLog = make(map[string]*fastDenyRate)
	}
	r, ok := d.fastDenyLog[key]
	if !ok {
		if len(d.fastDenyLog) >= 1024 {
			d.fastDenyLog = make(map[string]*fastDenyRate)
		}
		d.fastDenyLog[key] = &fastDenyRate{last: now}
		return true, 0
	}
	if now.Sub(r.last) < time.Minute {
		r.suppressed++
		return false, 0
	}
	sup := r.suppressed
	r.last = now
	r.suppressed = 0
	return true, sup
}

type liveRule struct {
	internet bool
	gpu      bool
	unix     string
	path     string
	rw       bool
	dbusOp   string
	dbusName string
	gpgOp       string
	gpgKey      string
	agentTarget string
}

type QueryRequest struct {
	Kind      string   `json:"kind"`
	Name      string   `json:"name"`
	Program   string   `json:"program"`
	PID       uint32   `json:"pid,omitempty"`
	Type      string   `json:"type"`
	Operation string   `json:"operation"`
	Args      []string `json:"args"`
}

type DBusPolicySnapshot struct {
	Talk     []string `json:"talk"`
	Own      []string `json:"own"`
	DenyTalk []string `json:"deny_talk"`
	DenyOwn  []string `json:"deny_own"`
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
	if d.liveMounts != nil {
		if err := d.liveMounts.Sync(st, defs.App); err != nil {
			log.Printf("ndi-daemon: live mounts sync warning: %v", err)
		}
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

func (d *daemon) effectivePolicy(kind, name, prog string) (config.Policy, bool) {
	d.storeMu.RLock()
	defer d.storeMu.RUnlock()
	var pol config.Policy
	switch kind {
	case "app":
		pol = config.Merge(d.defs.App, d.store.Apps[name])
		if d.home != "" && name != "" {
			pol.RW = append(pol.RW, filepath.Join(d.home, ".local/share/ndi/homes", name))
		}
		if name != "" {
			pol.RW = append(pol.RW, filepath.Join(fmt.Sprintf("/run/user/%d/doc/by-app", d.uid), config.DocAppID(name)))
		}
		return pol, true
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
		if name != "" {
			pol.RW = append(pol.RW, filepath.Join("/tmp/ndi", "project-"+name))
			if d.home != "" {
				pol.RW = append(pol.RW, filepath.Join(d.home, ".local/state/ndi/projects", name))
			}
			if pol.Root != "" {
				pol.RW = append(pol.RW, pol.Root)
			}
		}
		return pol, true
	default:
		return config.Policy{}, false
	}
}

func policyAllowsPath(pol config.Policy, target string, readOnly bool) bool {
	for _, r := range pol.RW {
		if matchSimple(r, target) {
			return true
		}
	}
	if readOnly {
		for _, r := range pol.RO {
			if matchSimple(r, target) {
				return true
			}
		}
	}
	return false
}

// storeAllows checks the latest parsed policy for (kind, name, prog).
// This covers already-running multi-threaded processes (all TIDs) that started
// before their per-program TOMOYO subdomain existed, while staying strictly
// in sync with edits/removals in ~/.config/ndi.
func (d *daemon) storeAllows(kind, name, prog string, q tomoyo.Request) bool {
	pol, ok := d.effectivePolicy(kind, name, prog)
	if !ok {
		return false
	}

	if pol.GPU && !pol.DenyGPU && tomoyo.IsGPURequest(q.Type, q.Operation, q.Args) {
		return true
	}
	if pol.Camera && tomoyo.IsCameraRequest(q.Type, q.Operation, q.Args) {
		return true
	}

	if q.Type == "network" && len(q.Args) > 0 {
		if q.Args[0] == "inet" {
			if pol.Internet {
				return true
			}
			if tomoyo.IsProjectProxyDomain(q.Domain) && !pol.DenyInternet {
				return true
			}
			if (pol.Localhost || pol.HostLocalhost) && len(q.Args) >= 3 && (q.Args[2] == "127.0.0.1" || q.Args[2] == "::1") {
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
		ro := isReadOnlyOp(q.Operation)
		for _, target := range tomoyo.FilePathArgs(q.Operation, q.Args) {
			if !policyAllowsPath(pol, target, ro) {
				return false
			}
		}
		return true
	}
	if q.Type == "dbus" && len(q.Args) > 0 {
		return config.PolicyAllowsDBus(pol, q.Operation, q.Args[0])
	}
	if q.Type == "gpg" && len(q.Args) > 0 {
		return config.PolicyAllowsGPG(pol, q.Operation, q.Args[0])
	}
	if q.Type == "agent" && len(q.Args) > 0 {
		return config.PolicyAllowsAgentTalk(pol, q.Args[0])
	}
	return false
}

// storeDenies checks whether the effective policy explicitly silences prompts
// for q via a "deny" directive.
func (d *daemon) storeDenies(kind, name, prog string, q tomoyo.Request) bool {
	pol, ok := d.effectivePolicy(kind, name, prog)
	if !ok {
		return false
	}
	if pol.DenyGPU && tomoyo.IsGPURequest(q.Type, q.Operation, q.Args) {
		return true
	}
	if q.Type == "dbus" && len(q.Args) > 0 {
		return config.PolicyDeniesDBus(pol, q.Operation, q.Args[0])
	}
	if q.Type == "gpg" && len(q.Args) > 0 {
		return config.PolicyDeniesGPG(pol, q.Operation, q.Args[0])
	}
	if q.Type == "agent" && len(q.Args) > 0 {
		return config.PolicyDeniesAgentTalk(pol, q.Args[0])
	}
	if q.Type == "network" && len(q.Args) > 0 {
		if q.Args[0] == "inet" {
			return pol.DenyInternet
		}
		if q.Args[0] == "unix" && len(q.Args) >= 3 {
			for _, r := range pol.Deny {
				if matchSimple(r, q.Args[2]) {
					return true
				}
			}
		}
		return false
	}
	if q.Type == "file" && len(q.Args) > 0 {
		for _, target := range tomoyo.FilePathArgs(q.Operation, q.Args) {
			for _, r := range pol.Deny {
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
		for strings.Contains(rulePath, "/**/**") {
			rulePath = strings.ReplaceAll(rulePath, "/**/**", "/**")
		}
		for _, suf := range []string{"/**/*", "/**/", "/**", "/*"} {
			if strings.HasSuffix(rulePath, suf) {
				base := strings.TrimRight(strings.TrimSuffix(rulePath, suf), "/")
				if base == "" {
					return strings.HasPrefix(target, "/")
				}
				if !strings.ContainsAny(base, "*?") {
					return target == base || strings.HasPrefix(target, base+"/")
				}
				return matchGlob(base, strings.TrimSuffix(target, "/")) || matchGlob(base+"/**", target)
			}
		}
		if strings.HasSuffix(rulePath, "/") {
			base := strings.TrimRight(rulePath, "/")
			if base == "" {
				return strings.HasPrefix(target, "/")
			}
			return matchGlob(base, strings.TrimSuffix(target, "/")) || matchGlob(base+"/**", target)
		}
		if strings.HasSuffix(rulePath, "**") {
			base := strings.TrimSuffix(rulePath, "**") + "*"
			return matchGlob(base, strings.TrimSuffix(target, "/")) || matchGlob(base+"/**", target)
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
	if d.storeDenies(kind, name, prog, q) {
		return false
	}
	// Deadlock guard: the kernel holds inode_lock(parent_dir) during directory-mutating
	// ops while sleeping in tomoyo_supervisor. Sleeping on a mutation directly inside
	// /run/user/<uid> deadlocks fuzzel/Wayland (lookup_open on /run/user/<uid>).
	if q.Type == "file" && isDirMutatingOp(q.Operation) && len(q.Args) > 0 {
		hostRT := fmt.Sprintf("/run/user/%d", d.uid)
		for _, a := range tomoyo.FilePathArgs(q.Operation, q.Args) {
			if filepath.Dir(filepath.Clean(a)) == hostRT {
				key := kind + "/" + name + "/" + prog + "/" + q.Operation
				if ok, sup := d.shouldLogFastDeny(key, time.Now()); ok {
					if sup > 0 {
						log.Printf("ndi-daemon: fast-denied %s on %q from %s/%s (%s) to prevent /run/user VFS deadlock (+%d suppressed)", q.Operation, a, kind, name, prog, sup)
					} else {
						log.Printf("ndi-daemon: fast-denied %s on %q from %s/%s (%s) to prevent /run/user VFS deadlock", q.Operation, a, kind, name, prog)
					}
				}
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

func (d *daemon) normalizeProgram(kind, prog string) string {
	if kind != "project" || !config.ValidName(prog) {
		return ""
	}
	d.storeMu.RLock()
	shells := d.defs.Base.SessionShells
	d.storeMu.RUnlock()
	if tomoyo.IsSessionShell(prog, shells) {
		return ""
	}
	return prog
}

func (d *daemon) getProcessDomain(pid uint32) (string, error) {
	if d.procDomain != nil {
		return d.procDomain(pid)
	}
	return tomoyo.ProcessDomain(pid)
}

func procOwnerUID(pid uint32) (uint32, bool) {
	st, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	if err != nil {
		return 0, false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return sys.Uid, true
}

func procPPid(pid uint32) uint32 {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	// Format: "<pid> (<comm>) <state> <ppid> ..." — comm may contain spaces/parens.
	s := string(raw)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return 0
	}
	fields := strings.Fields(s[idx+2:])
	if len(fields) < 2 {
		return 0
	}
	ppid, err := strconv.ParseUint(fields[1], 10, 32)
	if err != nil {
		return 0
	}
	return uint32(ppid)
}

func nixStoreExeName(pid uint32) string {
	p, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return ""
	}
	p = strings.TrimSuffix(p, " (deleted)")
	if !strings.HasPrefix(p, "/nix/store/") {
		return ""
	}
	base := filepath.Base(p)
	if strings.HasPrefix(base, ".") && strings.HasSuffix(base, "-wrapped") {
		base = strings.TrimSuffix(strings.TrimPrefix(base, "."), "-wrapped")
	}
	if !config.ValidName(base) {
		return ""
	}
	return base
}

func isGPGHelperProg(prog string) bool {
	switch prog {
	case "gpg", "gpg2", "gpg-sq", "gpgsm", "gpg-connect-agent", "pass":
		return true
	}
	return false
}

// resolveCallerByPID inspects pid's kernel TOMOYO domain to unforgeably determine
// its (kind, name, prog). When pid is unconfined (<kernel>), unconfined=true.
func (d *daemon) resolveCallerByPID(pid uint32) (kind, name, prog string, unconfined, ok bool) {
	if pid == 0 {
		return "", "", "", false, false
	}
	if d.procDomain == nil {
		owner, uok := procOwnerUID(pid)
		if !uok || owner != d.uid {
			return "", "", "", false, false
		}
	}
	dom, err := d.getProcessDomain(pid)
	if err != nil {
		return "", "", "", false, false
	}
	if dom == "<kernel>" {
		return "", "", "", true, true
	}
	kind, name, domProg, parsed := tomoyo.ParseDomain(dom)
	if !parsed {
		return "", "", "", false, false
	}
	prog = domProg
	if kind == "project" && prog == "" && d.procDomain == nil {
		d.storeMu.RLock()
		shells := d.defs.Base.SessionShells
		d.storeMu.RUnlock()
		cur := pid
		for hop := 0; hop < 16 && cur > 1; hop++ {
			cdom, cerr := d.getProcessDomain(cur)
			if cerr != nil || cdom != dom {
				break
			}
			exe := nixStoreExeName(cur)
			if exe != "" && !tomoyo.IsSessionShell(exe, shells) && !isGPGHelperProg(exe) {
				prog = exe
				break
			}
			cur = procPPid(cur)
		}
		if prog == "" {
			exe := nixStoreExeName(pid)
			if exe != "" && !tomoyo.IsSessionShell(exe, shells) {
				prog = exe
			}
		}
	}
	return kind, name, prog, false, true
}

func (d *daemon) decideDBus(ctx context.Context, kind, name, prog, op, busName string) bool {
	return d.decideInteractive(ctx, kind, name, prog, "dbus", op, []string{busName})
}

func (d *daemon) decideGPG(ctx context.Context, kind, name, prog, op string, args []string) bool {
	return d.decideInteractive(ctx, kind, name, prog, "gpg", op, args)
}

// decideInteractive checks policy and, if undecided, enqueues a fuzzel prompt whose
// lifetime is decoupled from transient client HTTP contexts (preventing "prompt expired"
// when short-lived D-Bus/GPG clients disconnect while the user is answering).
// Identical concurrent queries coalesce onto a single pending prompt.
func (d *daemon) decideInteractive(ctx context.Context, kind, name, prog, qType, op string, args []string) bool {
	prog = d.normalizeProgram(kind, prog)
	if len(args) == 0 {
		return false
	}
	q := tomoyo.Request{
		Type:      qType,
		Operation: op,
		Args:      args,
	}
	if d.storeAllows(kind, name, prog, q) {
		return true
	}
	if d.storeDenies(kind, name, prog, q) {
		return false
	}

	const promptTTL = 120 * time.Second
	now := time.Now()

	d.mu.Lock()
	var pq *pendingQuery
	for _, existing := range d.pending {
		if qType != "agent" && existing.done != nil &&
			now.Before(existing.event.Expires) &&
			existing.event.Kind == kind &&
			existing.event.Name == name &&
			existing.event.Program == prog &&
			existing.event.Type == qType &&
			existing.event.Operation == op &&
			len(existing.event.Args) > 0 && existing.event.Args[0] == args[0] {
			pq = existing
			break
		}
	}
	created := false
	if pq == nil {
		if len(d.pending) >= 32 {
			d.mu.Unlock()
			return false
		}
		var raw [12]byte
		if _, err := rand.Read(raw[:]); err != nil {
			d.mu.Unlock()
			return false
		}
		tok := hex.EncodeToString(raw[:])
		ev := PromptEvent{
			Token:     tok,
			Expires:   now.Add(promptTTL),
			Kind:      kind,
			Name:      name,
			Program:   prog,
			Type:      qType,
			Operation: op,
			Args:      append([]string(nil), args...),
		}
		pq = &pendingQuery{
			event: ev,
			req:   q,
			done:  make(chan struct{}),
		}
		pq.timer = time.AfterFunc(promptTTL, func() {
			d.mu.Lock()
			if cur, ok := d.pending[tok]; ok && cur == pq {
				delete(d.pending, tok)
			}
			d.mu.Unlock()
			pq.finish(false)
		})
		d.pending[tok] = pq
		created = true
	}
	d.mu.Unlock()
	if created {
		d.wakeWaiters()
	}

	select {
	case <-pq.done:
		return pq.allow
	case <-ctx.Done():
		return false
	}
}

func isNoWidenDir(dir, home string, uid uint32) bool {
	if dir == "" || dir == "." || !strings.Contains(dir, "/") {
		return true
	}
	if _, inner, ok := tomoyo.SplitVirtualFSPath(dir); ok {
		dir = inner
	}
	if dir == fmt.Sprintf("/run/user/%d", uid) {
		return true
	}
	switch dir {
	case "/", "/dev", "/etc", "/proc", "/sys", "/run", "/run/user", "/var", "/var/run", "/tmp", "/home", "/usr", "/nix", "/nix/store", home:
		return true
	}
	return false
}

func (d *daemon) isExactFilePath(path string) bool {
	d.storeMu.RLock()
	roots := d.defs.Base.ExactPaths
	d.storeMu.RUnlock()
	if len(roots) == 0 && d.home != "" {
		roots = []string{
			filepath.Join(d.home, ".password-store"),
			filepath.Join(d.home, ".password-store-*"),
			filepath.Join(d.home, ".gnupg"),
			filepath.Join(d.home, ".ssh"),
			filepath.Join(d.home, ".config/sops"),
		}
	}
	for _, r := range roots {
		base := strings.TrimSuffix(r, "/")
		if matchSimple(base, path) || matchSimple(base+"/**", path) {
			return true
		}
	}
	return false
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
		// Drain identical concurrent D-Bus/GPG queries so one Deny answers the burst.
		if (pq.event.Type == "dbus" || pq.event.Type == "gpg") && len(pq.event.Args) > 0 {
			d.mu.Lock()
			for tok, other := range d.pending {
				if other.event.Type == pq.event.Type &&
					other.event.Kind == pq.event.Kind &&
					other.event.Name == pq.event.Name &&
					other.event.Program == pq.event.Program &&
					other.event.Operation == pq.event.Operation &&
					len(other.event.Args) > 0 && other.event.Args[0] == pq.event.Args[0] {
					delete(d.pending, tok)
					other.finish(false)
				}
			}
			d.mu.Unlock()
		}
		pq.finish(false)
		return nil
	}
	if dec.Action == "allow-once" {
		pq.finish(true)
		return nil
	}

	denyAlways := dec.Action == "deny-always"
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

	if (dec.Action == "allow" || dec.Action == "deny-always") && tomoyo.IsGPURequest(ev.Type, ev.Operation, ev.Args) {
		if denyAlways {
			ruleLine = "deny gpu"
		} else {
			ruleLine = "gpu"
		}
		lr.gpu = true
	} else {
		switch ev.Type {
		case "network":
			if len(ev.Args) > 0 && ev.Args[0] == "inet" {
				if denyAlways {
					ruleLine = "deny internet"
				} else {
					ruleLine = "internet"
				}
				lr.internet = true
			} else if len(ev.Args) >= 3 && ev.Args[0] == "unix" {
				sock := ev.Args[2]
				if dec.Action == "pattern" && dec.Value != "" {
					sock = config.ExpandHome(dec.Value, d.home)
				}
				if denyAlways {
					ruleLine = "deny unix " + config.ContractHome(sock, d.home)
				} else {
					ruleLine = "unix " + config.ContractHome(sock, d.home)
				}
				lr.unix = sock
			}
		case "file":
			paths := tomoyo.FilePathArgs(ev.Operation, ev.Args)
			if len(paths) == 0 {
				pq.finish(false)
				return errors.New("missing file path")
			}
			rw := !isReadOnlyOp(ev.Operation)
			if dec.Mode == "rw" {
				rw = true
			} else if dec.Mode == "ro" {
				rw = false
			}
			path := paths[0]
			if len(paths) >= 2 {
				// For 2-path ops (link/rename/pivot_root), target whichever path isn't already allowed.
				if pol, ok := d.effectivePolicy(ev.Kind, ev.Name, ev.Program); ok {
					ro := isReadOnlyOp(ev.Operation)
					if policyAllowsPath(pol, paths[0], ro) && !policyAllowsPath(pol, paths[1], ro) {
						path = paths[1]
					}
				}
			}
			switch dec.Action {
			case "folder":
				if dec.Value == "" {
					pq.finish(false)
					return errors.New("empty folder")
				}
				expanded := config.ExpandHome(dec.Value, d.home)
				if strings.ContainsAny(expanded, "*?") {
					path = expanded
					if !strings.HasSuffix(path, "/") && !strings.HasSuffix(path, "/*") && !strings.HasSuffix(path, "/**") && !strings.HasSuffix(path, "/**/*") {
						path += "/"
					}
				} else {
					path = filepath.Clean(expanded)
				}
			case "pattern":
				if dec.Value == "" {
					pq.finish(false)
					return errors.New("empty pattern")
				}
				path = config.ExpandHome(dec.Value, d.home)
			case "allow", "deny-always":
				// Scope single file access (including not-yet-created files on create/mksock)
				// to its parent directory so sibling/temp files don't immediately re-prompt.
				// Never call os.Lstat(path) during directory-mutating ops (create/unlink/rename/...)
				// because the sleeping task holds inode_lock(parent_dir) in the kernel, which
				// would deadlock ndi-daemon until /decide times out.
				isNonDir := false
				if isDirMutatingOp(ev.Operation) {
					isNonDir = !strings.HasSuffix(path, "/") && ev.Operation != "mkdir" && ev.Operation != "rmdir"
				} else if strings.HasPrefix(path, "/") {
					st, err := os.Lstat(path)
					isNonDir = (err == nil && !st.IsDir()) ||
						(errors.Is(err, os.ErrNotExist) && !strings.HasSuffix(path, "/"))
				} else {
					isNonDir = !strings.HasSuffix(path, "/")
				}
				if isNonDir && strings.Contains(path, "/") && !d.isExactFilePath(path) {
					dir := filepath.Dir(path)
					if !isNoWidenDir(dir, d.home, d.uid) {
						path = dir
					}
				}
			}
			if denyAlways {
				ruleLine = "deny " + config.ContractHome(path, d.home)
				lr.path = path
				lr.rw = true
			} else {
				verb := "ro"
				if rw {
					verb = "rw"
				}
				ruleLine = verb + " " + config.ContractHome(path, d.home)
				lr.path = path
				lr.rw = rw
			}
		case "dbus":
			if len(ev.Args) == 0 || (ev.Operation != "talk" && ev.Operation != "own") {
				pq.finish(false)
				return errors.New("invalid dbus query")
			}
			target := strings.TrimSpace(ev.Args[0])
			if dec.Action == "pattern" && strings.TrimSpace(dec.Value) != "" {
				target = strings.TrimSpace(dec.Value)
			}
			if target == "" || strings.ContainsAny(target, " \t\r\n") {
				pq.finish(false)
				return errors.New("invalid dbus name")
			}
			if denyAlways {
				ruleLine = "deny dbus " + ev.Operation + " " + target
			} else {
				ruleLine = "dbus " + ev.Operation + " " + target
			}
			lr.dbusOp = ev.Operation
			lr.dbusName = target
		case "gpg":
			if len(ev.Args) == 0 || (ev.Operation != "decrypt" && ev.Operation != "sign" && ev.Operation != "auth") {
				pq.finish(false)
				return errors.New("invalid gpg query")
			}
			target := strings.ToUpper(strings.TrimSpace(ev.Args[0]))
			if dec.Action == "pattern" && strings.TrimSpace(dec.Value) != "" {
				target = strings.ToUpper(strings.TrimSpace(dec.Value))
			}
			if target == "" || strings.ContainsAny(target, " \t\r\n") {
				pq.finish(false)
				return errors.New("invalid gpg key pattern")
			}
			if denyAlways {
				ruleLine = "deny gpg " + ev.Operation + " " + target
			} else {
				ruleLine = "gpg " + ev.Operation + " " + target
			}
			lr.gpgOp = ev.Operation
			lr.gpgKey = target
		case "agent":
			if len(ev.Args) == 0 || (ev.Operation != "ask" && ev.Operation != "send") {
				pq.finish(false)
				return errors.New("invalid agent query")
			}
			target := strings.TrimSpace(ev.Args[0])
			if dec.Action == "pattern" && strings.TrimSpace(dec.Value) != "" {
				target = strings.TrimSpace(dec.Value)
			}
			if target == "" || strings.ContainsAny(target, " \t\r\n") {
				pq.finish(false)
				return errors.New("invalid agent target")
			}
			if denyAlways {
				ruleLine = "deny agent-talk " + target
			} else {
				ruleLine = "agent-talk " + target
			}
			lr.agentTarget = target
		}
	}

	var persistErr error
	if ruleLine != "" {
		if err := config.AppendRule(targetFile, ruleLine, int(d.uid), int(d.gid)); err != nil {
			log.Printf("ndi-daemon: persist rule %q to %s: %v", ruleLine, targetFile, err)
			persistErr = err
		} else {
			// Reload in-memory store immediately so storeAllows/storeDenies covers
			// follow-up misses right away; push kernel TOMOYO diff async for allows.
			if st, err := config.LoadStore(d.configDir, d.home, d.projectsDir); err == nil {
				d.storeMu.Lock()
				d.store = st
				d.storeMu.Unlock()
			}
			if !denyAlways && ev.Type != "dbus" && ev.Type != "gpg" && ev.Type != "agent" {
				d.triggerAsyncSync()
			}
		}
	}

	// Release any other pending queries now covered by this decision.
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
		if !sameScope {
			continue
		}
		if denyAlways {
			if matchLive(lr, other.req) || d.storeDenies(other.event.Kind, other.event.Name, other.event.Program, other.req) {
				delete(d.pending, tok)
				other.finish(false)
			}
		} else if matchLive(lr, other.req) || d.storeAllows(other.event.Kind, other.event.Name, other.event.Program, other.req) {
			delete(d.pending, tok)
			other.finish(true)
		}
	}
	d.mu.Unlock()

	pq.finish(!denyAlways)
	if persistErr != nil {
		if denyAlways {
			return fmt.Errorf("denied once, but failed to persist rule: %w", persistErr)
		}
		return fmt.Errorf("allowed once, but failed to persist rule: %w", persistErr)
	}
	return nil
}

func matchLive(r liveRule, q tomoyo.Request) bool {
	if r.gpu && tomoyo.IsGPURequest(q.Type, q.Operation, q.Args) {
		return true
	}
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
		for _, a := range tomoyo.FilePathArgs(q.Operation, q.Args) {
			if matchSimple(r.path, a) {
				return true
			}
		}
	}
	if q.Type == "dbus" && len(q.Args) > 0 && r.dbusName != "" {
		if r.dbusOp == q.Operation || (r.dbusOp == "own" && q.Operation == "talk") {
			return config.MatchDBusName(r.dbusName, q.Args[0])
		}
	}
	if q.Type == "gpg" && len(q.Args) > 0 && r.gpgKey != "" {
		if r.gpgOp == q.Operation {
			return config.MatchGPGKey(r.gpgKey, q.Args[0])
		}
	}
	if q.Type == "agent" && len(q.Args) > 0 && r.agentTarget != "" {
		return config.MatchDBusName(r.agentTarget, q.Args[0])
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
	switch v := r.Context().Value(credKey{}).(type) {
	case *syscall.Ucred:
		if v != nil {
			return v.Uid, true
		}
	case uint32:
		return v, true
	}
	return 0, false
}

func peerPID(r *http.Request) (uint32, bool) {
	if v, ok := r.Context().Value(credKey{}).(*syscall.Ucred); ok && v != nil && v.Pid > 0 {
		return uint32(v.Pid), true
	}
	return 0, false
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
				if (pq.ctx == nil || pq.ctx.Err() == nil) && now.Before(pq.event.Expires) {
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

	mux.HandleFunc("/dbus-policy", func(w http.ResponseWriter, r *http.Request) {
		if !checkPeer(w, r) {
			return
		}
		kind := r.URL.Query().Get("kind")
		name := r.URL.Query().Get("name")
		prog := d.normalizeProgram(kind, r.URL.Query().Get("program"))
		if (kind != "app" && kind != "project") || !config.ValidName(name) {
			http.Error(w, "bad scope", http.StatusBadRequest)
			return
		}
		pol, ok := d.effectivePolicy(kind, name, prog)
		if !ok {
			http.Error(w, "unknown scope", http.StatusBadRequest)
			return
		}
		snap := DBusPolicySnapshot{
			Talk:     pol.DBusTalk,
			Own:      pol.DBusOwn,
			DenyTalk: pol.DenyDBusTalk,
			DenyOwn:  pol.DenyDBusOwn,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(snap)
	})

	mux.HandleFunc("/query", func(w http.ResponseWriter, r *http.Request) {
		if !checkPeer(w, r) {
			return
		}
		var qr QueryRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&qr); err != nil {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		var allow bool
		switch qr.Type {
		case "file":
			if qr.Kind != "app" || !config.ValidName(qr.Name) || qr.Operation != "read" || len(qr.Args) != 1 ||
				!filepath.IsAbs(qr.Args[0]) || strings.ContainsAny(qr.Args[0], "\x00\r\n") {
				http.Error(w, "invalid file query", http.StatusBadRequest)
				return
			}
			pid, ok := peerPID(r)
			if !ok {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			domain, err := d.getProcessDomain(pid)
			if err != nil || domain != "<kernel>" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			allow = d.decideInteractive(r.Context(), "app", qr.Name, "", "file", "read", []string{filepath.Clean(qr.Args[0])})
		case "dbus":
			if (qr.Kind != "app" && qr.Kind != "project") || !config.ValidName(qr.Name) ||
				(qr.Operation != "talk" && qr.Operation != "own") ||
				len(qr.Args) != 1 || strings.TrimSpace(qr.Args[0]) == "" {
				http.Error(w, "invalid query", http.StatusBadRequest)
				return
			}
			allow = d.decideDBus(r.Context(), qr.Kind, qr.Name, qr.Program, qr.Operation, qr.Args[0])
		case "gpg":
			if (qr.Operation != "decrypt" && qr.Operation != "sign" && qr.Operation != "auth") ||
				len(qr.Args) < 1 || len(qr.Args) > 2 || strings.TrimSpace(qr.Args[0]) == "" {
				http.Error(w, "invalid query", http.StatusBadRequest)
				return
			}
			args := append([]string(nil), qr.Args...)
			args[0] = strings.ToUpper(strings.TrimSpace(args[0]))
			if qr.PID > 0 {
				// Only an unconfined host process (e.g. ndi-prompt's gpgproxy) may
				// ask ndi-daemon to resolve a target PID's TOMOYO domain.
				callerPID, ok := peerPID(r)
				if !ok {
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
				if callerDom, err := d.getProcessDomain(callerPID); err != nil || callerDom != "<kernel>" {
					log.Printf("ndi-daemon: /query gpg rejected caller pid=%d dom=%q err=%v", callerPID, callerDom, err)
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
				kind, name, prog, unconfined, ok := d.resolveCallerByPID(qr.PID)
				if !ok {
					log.Printf("ndi-daemon: /query gpg could not resolve peer pid=%d", qr.PID)
					allow = false
				} else if unconfined {
					allow = true
				} else {
					allow = d.decideGPG(r.Context(), kind, name, prog, qr.Operation, args)
				}
			} else {
				if (qr.Kind != "app" && qr.Kind != "project") || !config.ValidName(qr.Name) {
					http.Error(w, "invalid query", http.StatusBadRequest)
					return
				}
				allow = d.decideGPG(r.Context(), qr.Kind, qr.Name, qr.Program, qr.Operation, args)
			}
		case "agent":
			if (qr.Operation != "ask" && qr.Operation != "send") ||
				len(qr.Args) < 1 || len(qr.Args) > 2 || !config.ValidName(strings.TrimSpace(qr.Args[0])) {
				http.Error(w, "invalid agent query", http.StatusBadRequest)
				return
			}
			callerPID, ok := peerPID(r)
			if !ok {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if callerDom, err := d.getProcessDomain(callerPID); err != nil || callerDom != "<kernel>" {
				log.Printf("ndi-daemon: /query agent rejected caller pid=%d dom=%q err=%v", callerPID, callerDom, err)
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			args := append([]string(nil), qr.Args...)
			args[0] = strings.TrimSpace(args[0])
			kind, name, _, unconfined, rok := d.resolveCallerByPID(qr.PID)
			resp := map[string]any{
				"allow":       false,
				"caller_kind": kind,
				"caller_name": name,
				"unconfined":  unconfined,
			}
			if !rok {
				log.Printf("ndi-daemon: /query agent could not resolve peer pid=%d", qr.PID)
			} else if unconfined {
				resp["allow"] = true
			} else if kind == "project" && config.ValidName(name) {
				resp["allow"] = d.decideInteractive(r.Context(), "project", name, "", "agent", qr.Operation, args)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
			return
		default:
			http.Error(w, "invalid query", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"allow": allow})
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
	liveMountsDir := flag.String("live-mounts", livemount.DefaultBaseDir, "base directory for per-app live shared mount roots (empty disables)")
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
	if *liveMountsDir != "" {
		d.liveMounts = livemount.NewManager(*liveMountsDir, *home, uint32(*uid))
	}

	if err := d.syncer.EnsureProfile(); err != nil {
		log.Fatalf("ndi-daemon: TOMOYO profile setup failed (is this binary listed in /sys/kernel/security/tomoyo/manager?): %v", err)
	}
	if exN, domN, err := d.syncer.SeedFromKernel(); err != nil {
		log.Printf("ndi-daemon: seed from live kernel warning: %v", err)
	} else if exN > 0 || domN > 0 {
		log.Printf("ndi-daemon: seeded %d exception lines and %d /prog rules from live kernel", exN, domN)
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
		Handler:           d.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second,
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
				return context.WithValue(ctx, credKey{}, ucred)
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
