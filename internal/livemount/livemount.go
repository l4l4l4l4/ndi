// Package livemount manages per-app MS_SHARED tmpfs mount roots under
// /run/ndi/mounts/<app> so policy ro/rw grants and revocations propagate live
// into already-running bubblewrap GUI sandboxes without restarting them.
package livemount

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"ndi/internal/config"
)

const (
	DefaultBaseDir = "/run/ndi/mounts"

	// Linux modern mount API syscalls (generic across x86_64/arm64/riscv64).
	sysOpenTree     = 428
	sysMoveMount    = 429
	sysMountSetattr = 442

	atFDCWD             = -100
	openTreeClone       = 1 << 0
	openTreeCloexec     = syscall.O_CLOEXEC
	atEmptyPath         = 0x1000
	atRecursive         = 0x8000
	moveMountFEmptyPath = 0x00000004

	mountAttrRdonly = 0x00000001
	mountAttrNosuid = 0x00000002
	mountAttrNodev  = 0x00000004
)

type mountAttr struct {
	AttrSet     uint64
	AttrClr     uint64
	Propagation uint64
	UsernsFD    uint64
}

// bwrapManagedRoots are top-level paths mounted/overmounted directly by bwrap
// itself in cmdApp, so policy binds underneath them stay in bwrap rather than
// the live tmpfs root.
var bwrapManagedRoots = []string{
	"/nix/store",
	"/etc",
	"/run",
	"/proc",
	"/dev",
	"/sys",
	"/tmp",
	"/bin",
	"/usr",
}

// SkeletonDirs are empty mountpoint directories pre-created inside every
// per-app live root so unprivileged bwrap can mount its fixed roots onto them
// without needing write access to /.
var SkeletonDirs = []string{
	"/nix/store",
	"/etc",
	"/run",
	"/proc",
	"/dev",
	"/sys",
	"/tmp",
	"/bin",
	"/usr",
}

// AppRoot returns the per-app live mount root directory.
func AppRoot(baseDir, app string) string {
	if baseDir == "" {
		baseDir = DefaultBaseDir
	}
	return filepath.Join(baseDir, app)
}

// IsMountedRoot reports whether dir is a distinct mounted filesystem
// (i.e. ndi-daemon has mounted a per-app tmpfs at dir).
func IsMountedRoot(dir string) bool {
	if dir == "" {
		return false
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return false
	}
	pst, err := os.Stat(filepath.Dir(dir))
	if err != nil {
		return false
	}
	s1, ok1 := st.Sys().(*syscall.Stat_t)
	s2, ok2 := pst.Sys().(*syscall.Stat_t)
	return ok1 && ok2 && s1.Dev != s2.Dev
}

// IsProtectedSandboxRoot returns true for mount roots managed by ndi's base
// bwrap setup (--dev /dev, --proc /proc, --tmpfs /run, --tmpfs /tmp, --bind appHome, etc.).
// Overwriting them (or any ancestor of appHome) with --bind/--ro-bind destroys
// private mounts, applies MS_NODEV over /dev, or shadows appHome read-only.
func IsProtectedSandboxRoot(p, home, appHome, runUser string) bool {
	switch p {
	case "", "/", home, "/dev", "/proc", "/run", "/run/user", runUser, "/tmp":
		return true
	}
	if appHome != "" {
		ah := filepath.Clean(appHome)
		if p == ah || strings.HasPrefix(ah, p+"/") {
			return true
		}
	}
	return false
}

// IsManagedDevPath returns true for standard device nodes and virtual subtrees
// already provisioned by bwrap's --dev /dev and --tmpfs /dev/shm.
func IsManagedDevPath(p string) bool {
	switch p {
	case "/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom",
		"/dev/tty", "/dev/ptmx", "/dev/pts", "/dev/shm",
		"/dev/fd", "/dev/stdin", "/dev/stdout", "/dev/stderr":
		return true
	}
	return strings.HasPrefix(p, "/dev/pts/")
}

// IsBwrapManagedPath reports whether p equals or lies beneath a root
// overmounted directly by bwrap (/nix/store, /etc, /run, /proc, /dev, /sys,
// /tmp, /bin, /usr).
func IsBwrapManagedPath(p string) bool {
	p = filepath.Clean(p)
	for _, root := range bwrapManagedRoots {
		if p == root || strings.HasPrefix(p, root+"/") {
			return true
		}
	}
	return false
}

func isUnderDir(p, dir string) bool {
	if dir == "" {
		return false
	}
	d := filepath.Clean(dir)
	p = filepath.Clean(p)
	return strings.HasPrefix(p, d+"/")
}

// IsUnderAppHome reports whether p equals or lies inside appHome.
func IsUnderAppHome(p, appHome string) bool {
	if appHome == "" {
		return false
	}
	ah := filepath.Clean(appHome)
	p = filepath.Clean(p)
	return p == ah || strings.HasPrefix(p, ah+"/")
}

// ResolveLiveMounts computes the desired canonical hostPath -> rw map for a GUI
// app's live tmpfs root from its effective policy (excluding paths overmounted
// by bwrap, protected roots, and paths inside appHome).
func ResolveLiveMounts(pol config.Policy, home, appHome, runUser string) map[string]bool {
	out := make(map[string]bool)
	addOne := func(p string, rw bool) {
		p = filepath.Clean(p)
		if !filepath.IsAbs(p) || IsProtectedSandboxRoot(p, home, appHome, runUser) ||
			IsManagedDevPath(p) || IsUnderAppHome(p, appHome) {
			return
		}
		if _, err := os.Stat(p); err != nil {
			return
		}
		if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			if real, err := filepath.EvalSymlinks(p); err == nil && !strings.HasPrefix(real, "/nix/") {
				p = real
			}
		}
		if IsProtectedSandboxRoot(p, home, appHome, runUser) ||
			IsManagedDevPath(p) || (IsBwrapManagedPath(p) && !isUnderDir(p, home)) || IsUnderAppHome(p, appHome) {
			return
		}
		if rw || !out[p] {
			out[p] = rw
		}
	}
	addPattern := func(raw string, rw bool) {
		if strings.ContainsAny(raw, "*?") {
			anc := raw
			for strings.ContainsAny(anc, "*?") && anc != "/" {
				anc = filepath.Dir(anc)
			}
			if IsProtectedSandboxRoot(anc, home, appHome, runUser) {
				base := filepath.Base(raw)
				if base == "*" || base == "**" {
					return
				}
				if matches, err := filepath.Glob(raw); err == nil {
					for _, m := range matches {
						addOne(m, rw)
					}
				}
				return
			}
			addOne(anc, rw)
			return
		}
		addOne(raw, rw)
	}

	for _, p := range pol.RO {
		addPattern(p, false)
	}
	for _, p := range pol.RW {
		addPattern(p, true)
	}
	for _, u := range pol.Unix {
		addPattern(u, true)
	}
	return out
}

type mountEntry struct {
	MountPoint  string
	FSType      string
	RW          bool
	SharedGroup string
}

type mountOps interface {
	readMountInfo() ([]mountEntry, error)
	mountSharedTmpfs(target string) error
	mountBind(src, dst string, rw bool) error
	isolatePropagation(target string) error
	unmount(target string) error
	sameDev(a, b string) bool
}

// Manager reconciles per-app MS_SHARED tmpfs roots under baseDir against the
// current ndi policy store.
type Manager struct {
	baseDir string
	home    string
	uid     uint32
	ops     mountOps

	mu      sync.Mutex
	managed map[string]map[string]bool // app -> relHostPath -> managed by us
}

// NewManager creates a live-mount manager backed by Linux mount syscalls.
func NewManager(baseDir, home string, uid uint32) *Manager {
	if baseDir == "" {
		baseDir = DefaultBaseDir
	}
	return &Manager{
		baseDir: baseDir,
		home:    home,
		uid:     uid,
		ops:     linuxOps{},
		managed: make(map[string]map[string]bool),
	}
}

// Sync reconciles all GUI app live mount roots against st and appDefaults.
func (m *Manager) Sync(st config.Store, appDefaults config.Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := os.MkdirAll(m.baseDir, 0755); err != nil {
		return fmt.Errorf("mkdir %s: %w", m.baseDir, err)
	}
	entries, err := m.ops.readMountInfo()
	if err != nil {
		return fmt.Errorf("read mountinfo: %w", err)
	}

	basePrefix := filepath.Clean(m.baseDir) + "/"
	hostShared := make(map[string]bool)
	for _, e := range entries {
		if e.SharedGroup != "" && !strings.HasPrefix(e.MountPoint, basePrefix) && e.MountPoint != filepath.Clean(m.baseDir) {
			hostShared[e.SharedGroup] = true
		}
	}

	runUser := fmt.Sprintf("/run/user/%d", m.uid)
	var errs []string

	for _, app := range config.SortedKeys(st.Apps) {
		pol := config.Merge(appDefaults, st.Apps[app])
		if err := m.syncApp(app, pol, runUser, entries, hostShared); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", app, err))
		}
	}

	// Clean up live mount roots for deleted apps.
	if dirs, err := os.ReadDir(m.baseDir); err == nil {
		for _, de := range dirs {
			app := de.Name()
			if !de.IsDir() || !config.ValidName(app) {
				continue
			}
			if _, ok := st.Apps[app]; ok {
				continue
			}
			if err := m.removeApp(app, entries); err != nil {
				errs = append(errs, fmt.Sprintf("cleanup %s: %v", app, err))
			}
		}
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (m *Manager) syncApp(app string, pol config.Policy, runUser string, allMounts []mountEntry, hostShared map[string]bool) error {
	root := AppRoot(m.baseDir, app)
	if err := os.MkdirAll(root, 0755); err != nil {
		return err
	}

	rootMounted := false
	current := make(map[string]bool)
	prefix := root + "/"
	for _, e := range allMounts {
		if e.MountPoint == root {
			rootMounted = true
			continue
		}
		if strings.HasPrefix(e.MountPoint, prefix) {
			// Detach any pre-existing bind mounts still sharing a host peer group
			// (e.g. shared:1) before mounting/unmounting so operations never
			// propagate back to the host root or sibling apps.
			if e.SharedGroup != "" && hostShared[e.SharedGroup] {
				_ = m.ops.isolatePropagation(e.MountPoint)
			}
			rel := "/" + strings.TrimPrefix(e.MountPoint, prefix)
			current[rel] = e.RW
		}
	}

	if !rootMounted {
		if err := m.ops.mountSharedTmpfs(root); err != nil {
			return fmt.Errorf("mount tmpfs %s: %w", root, err)
		}
	}

	appHome := ""
	if m.home != "" {
		appHome = filepath.Join(m.home, ".local/share/ndi/homes", app)
	}
	protected := make(map[string]bool)
	markProtected := func(rel string) {
		rel = filepath.Clean(rel)
		for rel != "/" && rel != "." && rel != "" {
			protected[rel] = true
			rel = filepath.Dir(rel)
		}
	}
	for _, skel := range SkeletonDirs {
		if err := os.MkdirAll(filepath.Join(root, skel), 0755); err != nil {
			return err
		}
		markProtected(skel)
	}
	if appHome != "" {
		if err := os.MkdirAll(filepath.Join(root, appHome), 0755); err != nil {
			return err
		}
		markProtected(appHome)
	}

	if m.managed[app] == nil {
		m.managed[app] = make(map[string]bool)
	}
	managed := m.managed[app]
	desired := ResolveLiveMounts(pol, m.home, appHome, runUser)

	// Determine which currently mounted paths need to be unmounted:
	// 1. Removed from desired (skipping unmanaged recursive host submounts of a still-desired ancestor with matching mode).
	// 2. Mode changed (ro <-> rw).
	// 3. Descendants of any path we are about to mount/remount (so the new parent mount never covers an old submount).
	unmountSet := make(map[string]bool)
	for rel, curRW := range current {
		wantRW, ok := desired[rel]
		if !ok {
			if !managed[rel] && hasMatchingDesiredAncestor(rel, curRW, desired) {
				continue
			}
			unmountSet[rel] = true
		} else if curRW != wantRW {
			unmountSet[rel] = true
		}
	}

	willMount := make(map[string]bool)
	for rel := range desired {
		if _, ok := current[rel]; !ok || unmountSet[rel] {
			willMount[rel] = true
		}
	}
	for rel := range current {
		for parent := range willMount {
			if strings.HasPrefix(rel, parent+"/") {
				unmountSet[rel] = true
				break
			}
		}
	}

	toUnmount := make([]string, 0, len(unmountSet))
	for rel := range unmountSet {
		toUnmount = append(toUnmount, rel)
	}
	sortByDepthDesc(toUnmount)

	var errs []string
	for _, rel := range toUnmount {
		dst := filepath.Join(root, rel)
		if err := m.ops.unmount(dst); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOENT) {
			errs = append(errs, fmt.Sprintf("unmount %s: %v", rel, err))
			continue
		}
		delete(current, rel)
		delete(managed, rel)
		_, stillWanted := desired[rel]
		if !stillWanted || hasAncestorInSet(rel, willMount) {
			m.cleanupStub(root, rel, protected)
		}
	}

	toMount := make([]string, 0, len(desired))
	for rel := range desired {
		if _, ok := current[rel]; !ok {
			toMount = append(toMount, rel)
		}
	}
	sortByDepthAsc(toMount)

	for _, rel := range toMount {
		dst := filepath.Join(root, rel)
		if err := m.ensureStub(root, rel); err != nil {
			errs = append(errs, fmt.Sprintf("stub %s: %v", rel, err))
			continue
		}
		if err := m.ops.mountBind(rel, dst, desired[rel]); err != nil {
			errs = append(errs, fmt.Sprintf("bind %s: %v", rel, err))
			m.cleanupStub(root, rel, protected)
			continue
		}
		current[rel] = desired[rel]
		managed[rel] = true
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (m *Manager) removeApp(app string, allMounts []mountEntry) error {
	root := AppRoot(m.baseDir, app)
	prefix := root + "/"
	var subs []string
	rootMounted := false
	for _, e := range allMounts {
		if e.MountPoint == root {
			rootMounted = true
		} else if strings.HasPrefix(e.MountPoint, prefix) {
			subs = append(subs, e.MountPoint)
		}
	}
	sortByDepthDesc(subs)
	for _, mp := range subs {
		_ = m.ops.unmount(mp)
	}
	if rootMounted {
		if err := m.ops.unmount(root); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOENT) {
			return err
		}
	}
	delete(m.managed, app)
	_ = os.Remove(root)
	return nil
}

func hasAncestorInSet(rel string, set map[string]bool) bool {
	dir := filepath.Dir(rel)
	for dir != "/" && dir != "." && dir != "" {
		if set[dir] {
			return true
		}
		dir = filepath.Dir(dir)
	}
	return false
}

func hasMatchingDesiredAncestor(rel string, rw bool, desired map[string]bool) bool {
	dir := filepath.Dir(rel)
	for dir != "/" && dir != "." && dir != "" {
		if wantRW, ok := desired[dir]; ok {
			return wantRW == rw
		}
		dir = filepath.Dir(dir)
	}
	return false
}

func (m *Manager) ensureStub(root, rel string) error {
	st, err := os.Stat(rel)
	if err != nil {
		return err
	}
	dst := filepath.Join(root, rel)
	if existing, err := os.Lstat(dst); err == nil {
		// If dst already exists inside a mounted host parent dir, leave it untouched.
		if existing.IsDir() == st.IsDir() {
			return nil
		}
		if !m.ops.sameDev(dst, root) {
			return fmt.Errorf("type mismatch on host mountpoint %s", rel)
		}
		if err := os.Remove(dst); err != nil {
			return err
		}
	}
	parent := filepath.Dir(dst)
	anc := parent
	for {
		if _, err := os.Lstat(anc); err == nil {
			if !m.ops.sameDev(anc, root) {
				return fmt.Errorf("refused to create stub inside host mount at %s", rel)
			}
			break
		}
		next := filepath.Dir(anc)
		if next == anc {
			return fmt.Errorf("no existing ancestor for %s", dst)
		}
		anc = next
	}
	if err := os.MkdirAll(parent, 0755); err != nil {
		return err
	}
	if st.IsDir() {
		return os.Mkdir(dst, 0755)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_RDONLY, 0644)
	if err != nil {
		return err
	}
	return f.Close()
}

func (m *Manager) cleanupStub(root, rel string, protected map[string]bool) {
	cur := filepath.Clean(rel)
	for cur != "/" && cur != "." && cur != "" {
		if protected[cur] {
			return
		}
		full := filepath.Join(root, cur)
		// Never unlink anything that resides on a host filesystem rather than the tmpfs root.
		if !m.ops.sameDev(full, root) {
			return
		}
		if err := os.Remove(full); err != nil {
			return
		}
		cur = filepath.Dir(cur)
	}
}

func pathDepth(p string) int {
	return strings.Count(filepath.Clean(p), "/")
}

func sortByDepthAsc(paths []string) {
	sort.Slice(paths, func(i, j int) bool {
		di, dj := pathDepth(paths[i]), pathDepth(paths[j])
		if di != dj {
			return di < dj
		}
		return paths[i] < paths[j]
	})
}

func sortByDepthDesc(paths []string) {
	sort.Slice(paths, func(i, j int) bool {
		di, dj := pathDepth(paths[i]), pathDepth(paths[j])
		if di != dj {
			return di > dj
		}
		return paths[i] > paths[j]
	})
}

// parseMountInfo parses /proc/self/mountinfo content.
func parseMountInfo(data []byte) []mountEntry {
	var out []mountEntry
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		sep := -1
		for i := 6; i < len(fields); i++ {
			if fields[i] == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || sep+1 >= len(fields) {
			continue
		}
		mp := unescapeMountInfo(fields[4])
		opts := strings.Split(fields[5], ",")
		rw := true
		for _, o := range opts {
			if o == "ro" {
				rw = false
				break
			}
		}
		sharedGrp := ""
		for _, opt := range fields[6:sep] {
			if grp, ok := strings.CutPrefix(opt, "shared:"); ok {
				sharedGrp = grp
				break
			}
		}
		out = append(out, mountEntry{
			MountPoint:  mp,
			FSType:      fields[sep+1],
			RW:          rw,
			SharedGroup: sharedGrp,
		})
	}
	return out
}

func unescapeMountInfo(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				out = append(out, byte(v))
				i += 3
				continue
			}
		}
		out = append(out, s[i])
	}
	return string(out)
}

// -----------------------------------------------------------------------------
// Linux mount syscall implementation
// -----------------------------------------------------------------------------

type linuxOps struct{}

func (linuxOps) readMountInfo() ([]mountEntry, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	return parseMountInfo(data), nil
}

func (linuxOps) mountSharedTmpfs(target string) error {
	if err := syscall.Mount("tmpfs", target, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "mode=0755,size=8m"); err != nil {
		return err
	}
	if err := syscall.Mount("", target, "", syscall.MS_PRIVATE, ""); err != nil {
		_ = syscall.Unmount(target, syscall.MNT_DETACH)
		return err
	}
	if err := syscall.Mount("", target, "", syscall.MS_SHARED, ""); err != nil {
		_ = syscall.Unmount(target, syscall.MNT_DETACH)
		return err
	}
	return nil
}

func (linuxOps) mountBind(src, dst string, rw bool) error {
	srcPtr, err := syscall.BytePtrFromString(src)
	if err != nil {
		return err
	}
	dstPtr, err := syscall.BytePtrFromString(dst)
	if err != nil {
		return err
	}
	emptyPtr, _ := syscall.BytePtrFromString("")

	dfd := atFDCWD
	r1, _, errno := syscall.Syscall(
		sysOpenTree,
		uintptr(dfd),
		uintptr(unsafe.Pointer(srcPtr)),
		uintptr(openTreeClone|openTreeCloexec|atRecursive),
	)
	if errno != 0 {
		return fmt.Errorf("open_tree %s: %w", src, errno)
	}
	fd := int(r1)
	defer syscall.Close(fd)

	// First detach the cloned tree from the host's mount peer group (e.g. shared:1)
	// while applying nosuid/nodev/(ro), then place it in its own fresh MS_SHARED
	// peer group so nested mounts propagate into this app's bwrap sandboxes without
	// ever propagating back to the host filesystem or sibling apps.
	attr := mountAttr{
		AttrSet:     mountAttrNosuid | mountAttrNodev,
		Propagation: syscall.MS_PRIVATE,
	}
	if !rw {
		attr.AttrSet |= mountAttrRdonly
	}
	_, _, errno = syscall.Syscall6(
		sysMountSetattr,
		uintptr(fd),
		uintptr(unsafe.Pointer(emptyPtr)),
		uintptr(atEmptyPath|atRecursive),
		uintptr(unsafe.Pointer(&attr)),
		uintptr(unsafe.Sizeof(attr)),
		0,
	)
	if errno != 0 {
		return fmt.Errorf("mount_setattr %s: %w", src, errno)
	}

	shareAttr := mountAttr{
		Propagation: syscall.MS_SHARED,
	}
	_, _, errno = syscall.Syscall6(
		sysMountSetattr,
		uintptr(fd),
		uintptr(unsafe.Pointer(emptyPtr)),
		uintptr(atEmptyPath|atRecursive),
		uintptr(unsafe.Pointer(&shareAttr)),
		uintptr(unsafe.Sizeof(shareAttr)),
		0,
	)
	if errno != 0 {
		return fmt.Errorf("mount_setattr share %s: %w", src, errno)
	}

	_, _, errno = syscall.Syscall6(
		sysMoveMount,
		uintptr(fd),
		uintptr(unsafe.Pointer(emptyPtr)),
		uintptr(dfd),
		uintptr(unsafe.Pointer(dstPtr)),
		uintptr(moveMountFEmptyPath),
		0,
	)
	if errno != 0 {
		return fmt.Errorf("move_mount %s -> %s: %w", src, dst, errno)
	}
	return nil
}

func (linuxOps) isolatePropagation(target string) error {
	if err := syscall.Mount("", target, "", syscall.MS_PRIVATE, ""); err != nil {
		return err
	}
	return syscall.Mount("", target, "", syscall.MS_SHARED, "")
}

func (linuxOps) unmount(target string) error {
	return syscall.Unmount(target, syscall.MNT_DETACH)
}

func (linuxOps) sameDev(a, b string) bool {
	sa, err := os.Lstat(a)
	if err != nil {
		return false
	}
	sb, err := os.Lstat(b)
	if err != nil {
		return false
	}
	ta, ok1 := sa.Sys().(*syscall.Stat_t)
	tb, ok2 := sb.Sys().(*syscall.Stat_t)
	return ok1 && ok2 && ta.Dev == tb.Dev
}
