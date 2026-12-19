package livemount

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"ndi/internal/config"
)

type fakeMount struct {
	src    string
	rw     bool
	shared string
}

type fakeOps struct {
	tmpfsRoots map[string]bool
	binds      map[string]fakeMount // dst -> fakeMount
	hostSubs   map[string]bool      // recursive submounts from host (dst -> rw)
	hostMounts []mountEntry         // host mounts outside baseDir
	log        []string
}

func newFakeOps() *fakeOps {
	return &fakeOps{
		tmpfsRoots: make(map[string]bool),
		binds:      make(map[string]fakeMount),
		hostSubs:   make(map[string]bool),
	}
}

func (f *fakeOps) readMountInfo() ([]mountEntry, error) {
	var out []mountEntry
	out = append(out, f.hostMounts...)
	for r := range f.tmpfsRoots {
		out = append(out, mountEntry{MountPoint: r, FSType: "tmpfs", RW: true})
	}
	for dst, b := range f.binds {
		out = append(out, mountEntry{MountPoint: dst, FSType: "ext4", RW: b.rw, SharedGroup: b.shared})
	}
	for dst, rw := range f.hostSubs {
		out = append(out, mountEntry{MountPoint: dst, FSType: "ext4", RW: rw})
	}
	return out, nil
}

func (f *fakeOps) isolatePropagation(target string) error {
	if b, ok := f.binds[target]; ok {
		b.shared = "isolated"
		f.binds[target] = b
	}
	f.log = append(f.log, "isolate:"+target)
	return nil
}

func (f *fakeOps) mountSharedTmpfs(target string) error {
	f.tmpfsRoots[target] = true
	f.log = append(f.log, "tmpfs:"+target)
	return nil
}

func (f *fakeOps) mountBind(src, dst string, rw bool) error {
	f.binds[dst] = fakeMount{src: src, rw: rw}
	mode := "ro"
	if rw {
		mode = "rw"
	}
	f.log = append(f.log, "bind:"+mode+":"+src+"->"+dst)
	// Simulate kernel bind-mount visibility of host directory structure under dst.
	if st, err := os.Stat(src); err == nil && st.IsDir() {
		_ = filepath.WalkDir(src, func(p string, de os.DirEntry, err error) error {
			if err != nil || p == src || !de.IsDir() {
				return nil
			}
			if rel, err := filepath.Rel(src, p); err == nil {
				_ = os.MkdirAll(filepath.Join(dst, rel), 0755)
			}
			return nil
		})
	}
	return nil
}

func (f *fakeOps) unmount(target string) error {
	if b, ok := f.binds[target]; ok {
		if st, err := os.Stat(b.src); err == nil && st.IsDir() {
			// Clear simulated host tree contents when unmounting so dst reverts to an empty mountpoint dir.
			if entries, err := os.ReadDir(target); err == nil {
				for _, e := range entries {
					_ = os.RemoveAll(filepath.Join(target, e.Name()))
				}
			}
		}
	}
	delete(f.tmpfsRoots, target)
	delete(f.binds, target)
	delete(f.hostSubs, target)
	for sub := range f.hostSubs {
		if strings.HasPrefix(sub, target+"/") {
			delete(f.hostSubs, sub)
		}
	}
	f.log = append(f.log, "umount:"+target)
	return nil
}

func (f *fakeOps) sameDev(a, b string) bool {
	// Any path equal to or under an active bind mount is treated as a foreign (host) device.
	a = filepath.Clean(a)
	for dst := range f.binds {
		if a == dst || strings.HasPrefix(a, dst+"/") {
			return false
		}
	}
	return true
}

func TestParseMountInfo(t *testing.T) {
	raw := strings.Join([]string{
		`1405 354 0:84 / /run/ndi/mounts/chromium rw,nosuid,nodev,relatime shared:42 - tmpfs tmpfs rw,mode=755`,
		`1426 1405 254:0 /home/boobay/My\040Docs /run/ndi/mounts/chromium/home/boobay/My\040Docs ro,nosuid,nodev,relatime shared:43 - ext4 /dev/mapper/nixos rw`,
		`1427 1405 254:0 /home/boobay/Downloads /run/ndi/mounts/chromium/home/boobay/Downloads rw,nosuid,nodev,relatime shared:44 - ext4 /dev/mapper/nixos rw`,
	}, "\n")

	got := parseMountInfo([]byte(raw))
	want := []mountEntry{
		{MountPoint: "/run/ndi/mounts/chromium", FSType: "tmpfs", RW: true, SharedGroup: "42"},
		{MountPoint: "/run/ndi/mounts/chromium/home/boobay/My Docs", FSType: "ext4", RW: false, SharedGroup: "43"},
		{MountPoint: "/run/ndi/mounts/chromium/home/boobay/Downloads", FSType: "ext4", RW: true, SharedGroup: "44"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseMountInfo mismatch:\ngot:  %#v\nwant: %#v", got, want)
	}
}

func TestResolveLiveMounts(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	appHome := filepath.Join(home, ".local/share/ndi/homes/chromium")
	review := filepath.Join(home, "projects/def/qpcr/vibe/review")
	downloads := filepath.Join(home, "Downloads")
	fonts := filepath.Join(home, ".local/share/fonts")
	for _, d := range []string{appHome, review, downloads, fonts} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	gtkrc := filepath.Join(home, ".gtkrc-2.0")
	if err := os.WriteFile(gtkrc, []byte("# gtk"), 0644); err != nil {
		t.Fatal(err)
	}

	pol := config.Policy{
		RO: []string{
			"/",
			home,
			home + "/*",
			filepath.Join(home, ".local"),
			filepath.Join(home, ".local/share/ndi/homes"),
			appHome,
			filepath.Join(appHome, "sub"),
			"/dev/dri",
			"/run/user/1000/bus",
			"/etc/fonts",
			"/tmp",
			fonts,
			gtkrc,
			review,
			downloads, // also in RW below -> RW must win
		},
		RW: []string{
			downloads,
			"/tmp",
			"/dev",
		},
		Unix: []string{
			"@/tmp/.X11-unix/X0",
			"/run/dbus/system_bus_socket",
		},
	}

	got := ResolveLiveMounts(pol, home, appHome, "/run/user/1000")
	want := map[string]bool{
		fonts:     false,
		gtkrc:     false,
		review:    false,
		downloads: true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ResolveLiveMounts mismatch:\ngot:  %#v\nwant: %#v", got, want)
	}
}

func TestManagerLiveGrantUpgradeRevokeAndNesting(t *testing.T) {
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "mounts")
	home := filepath.Join(tmp, "home")
	downloads := filepath.Join(home, "Downloads")
	projects := filepath.Join(home, "projects")
	review := filepath.Join(projects, "def/qpcr/vibe/review")
	singleFile := filepath.Join(home, "note.txt")
	for _, d := range []string{downloads, review} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(singleFile, []byte("hi"), 0644); err != nil {
		t.Fatal(err)
	}

	fops := newFakeOps()
	mgr := &Manager{
		baseDir: baseDir,
		home:    home,
		uid:     1000,
		ops:     fops,
		managed: make(map[string]map[string]bool),
	}

	appRoot := AppRoot(baseDir, "chromium")

	// 1. Initial sync: mount tmpfs root, skeleton dirs, appHome stub, and Downloads (rw).
	st := config.Store{
		Apps: map[string]config.Policy{
			"chromium": {RW: []string{downloads}},
		},
	}
	if err := mgr.Sync(st, config.Policy{}); err != nil {
		t.Fatalf("initial sync: %v", err)
	}
	if !fops.tmpfsRoots[appRoot] {
		t.Fatalf("expected tmpfs root mounted at %s", appRoot)
	}
	for _, skel := range SkeletonDirs {
		if fi, err := os.Stat(filepath.Join(appRoot, skel)); err != nil || !fi.IsDir() {
			t.Fatalf("missing skeleton dir %s: %v", skel, err)
		}
	}
	appHomeStub := filepath.Join(appRoot, home, ".local/share/ndi/homes/chromium")
	if fi, err := os.Stat(appHomeStub); err != nil || !fi.IsDir() {
		t.Fatalf("missing appHome stub %s: %v", appHomeStub, err)
	}
	if b, ok := fops.binds[filepath.Join(appRoot, downloads)]; !ok || !b.rw {
		t.Fatalf("expected Downloads rw bind, got %#v", fops.binds)
	}

	// 2. Idempotent re-sync does zero mount/unmount ops.
	fops.log = nil
	if err := mgr.Sync(st, config.Policy{}); err != nil {
		t.Fatalf("idempotent sync: %v", err)
	}
	if len(fops.log) != 0 {
		t.Fatalf("expected no ops on idempotent sync, got %v", fops.log)
	}

	// 3. Live grant: add ro review dir + ro single file without remounting Downloads.
	fops.log = nil
	st.Apps["chromium"] = config.Policy{
		RO: []string{review, singleFile},
		RW: []string{downloads},
	}
	if err := mgr.Sync(st, config.Policy{}); err != nil {
		t.Fatalf("live grant sync: %v", err)
	}
	if b, ok := fops.binds[filepath.Join(appRoot, review)]; !ok || b.rw {
		t.Fatalf("expected review ro bind, got %#v", fops.binds)
	}
	if b, ok := fops.binds[filepath.Join(appRoot, singleFile)]; !ok || b.rw {
		t.Fatalf("expected singleFile ro bind, got %#v", fops.binds)
	}
	if fi, err := os.Lstat(filepath.Join(appRoot, singleFile)); err != nil || fi.IsDir() {
		t.Fatalf("expected regular file stub for singleFile, got fi=%v err=%v", fi, err)
	}

	// 4. Upgrade review from ro -> rw.
	fops.log = nil
	st.Apps["chromium"] = config.Policy{
		RO: []string{singleFile},
		RW: []string{downloads, review},
	}
	if err := mgr.Sync(st, config.Policy{}); err != nil {
		t.Fatalf("upgrade ro->rw sync: %v", err)
	}
	if b, ok := fops.binds[filepath.Join(appRoot, review)]; !ok || !b.rw {
		t.Fatalf("expected review rw bind after upgrade, got %#v", fops.binds)
	}

	// 5. Add parent (ro projects) while child (rw review) is already mounted:
	// child must be unmounted before parent is mounted, then re-mounted on top.
	fops.log = nil
	st.Apps["chromium"] = config.Policy{
		RO: []string{projects, singleFile},
		RW: []string{downloads, review},
	}
	if err := mgr.Sync(st, config.Policy{}); err != nil {
		t.Fatalf("nested parent sync: %v", err)
	}
	wantOrder := []string{
		"umount:" + filepath.Join(appRoot, review),
		"bind:ro:" + projects + "->" + filepath.Join(appRoot, projects),
		"bind:rw:" + review + "->" + filepath.Join(appRoot, review),
	}
	if !reflect.DeepEqual(fops.log, wantOrder) {
		t.Fatalf("unexpected nested mount order:\ngot:  %v\nwant: %v", fops.log, wantOrder)
	}

	// Simulate an unmanaged recursive host submount inside projects (e.g. a partition).
	hostSub := filepath.Join(appRoot, projects, "external-drive")
	fops.hostSubs[hostSub] = false
	fops.log = nil
	if err := mgr.Sync(st, config.Policy{}); err != nil {
		t.Fatalf("sync with host submount: %v", err)
	}
	if len(fops.log) != 0 {
		t.Fatalf("must not unmount unmanaged matching-mode host submount, got %v", fops.log)
	}

	// 6. Revoke projects, review, and singleFile: all unmounted and stub dirs cleaned up.
	fops.log = nil
	st.Apps["chromium"] = config.Policy{
		RW: []string{downloads},
	}
	if err := mgr.Sync(st, config.Policy{}); err != nil {
		t.Fatalf("revoke sync: %v", err)
	}
	if _, ok := fops.binds[filepath.Join(appRoot, projects)]; ok {
		t.Fatalf("projects should be unmounted")
	}
	if _, ok := fops.binds[filepath.Join(appRoot, review)]; ok {
		t.Fatalf("review should be unmounted")
	}
	if _, err := os.Lstat(filepath.Join(appRoot, projects)); !os.IsNotExist(err) {
		t.Fatalf("expected projects stub cleaned up, err=%v", err)
	}
	if _, err := os.Lstat(filepath.Join(appRoot, singleFile)); !os.IsNotExist(err) {
		t.Fatalf("expected singleFile stub cleaned up, err=%v", err)
	}
	// Protected appHome stub must remain intact.
	if _, err := os.Stat(appHomeStub); err != nil {
		t.Fatalf("protected appHome stub should remain: %v", err)
	}

	// 7. Delete app from store: unmounts Downloads and tmpfs root cleanly.
	delete(st.Apps, "chromium")
	if err := mgr.Sync(st, config.Policy{}); err != nil {
		t.Fatalf("app removal sync: %v", err)
	}
	if fops.tmpfsRoots[appRoot] || len(fops.binds) != 0 {
		t.Fatalf("expected app fully unmounted, tmpfs=%v binds=%v", fops.tmpfsRoots, fops.binds)
	}
}

func TestManagerIsolatesPreExistingHostSharedMounts(t *testing.T) {
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "mounts")
	home := filepath.Join(tmp, "home")
	projects := filepath.Join(home, "projects")
	if err := os.MkdirAll(projects, 0755); err != nil {
		t.Fatal(err)
	}
	fops := newFakeOps()
	fops.hostMounts = []mountEntry{{MountPoint: "/", FSType: "ext4", RW: true, SharedGroup: "1"}}
	appRoot := AppRoot(baseDir, "freecad")
	dst := filepath.Join(appRoot, projects)
	fops.tmpfsRoots[appRoot] = true
	fops.binds[dst] = fakeMount{src: projects, rw: true, shared: "1"}

	mgr := &Manager{
		baseDir: baseDir,
		home:    home,
		uid:     1000,
		ops:     fops,
		managed: make(map[string]map[string]bool),
	}
	st := config.Store{
		Apps: map[string]config.Policy{
			"freecad": {RW: []string{projects}},
		},
	}
	if err := mgr.Sync(st, config.Policy{}); err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	found := false
	for _, op := range fops.log {
		if op == "isolate:"+dst {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected isolatePropagation on %s, log=%v", dst, fops.log)
	}
	// Second sync must not re-isolate once detached from host peer group.
	fops.log = nil
	if err := mgr.Sync(st, config.Policy{}); err != nil {
		t.Fatalf("second sync failed: %v", err)
	}
	if len(fops.log) != 0 {
		t.Fatalf("expected no ops on second sync, got %v", fops.log)
	}
}
