package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ndi/internal/gpgproxy"
)

func TestResolveNewProject(t *testing.T) {
	home := t.TempDir()
	cfg := envCfg{
		home:        home,
		configDir:   filepath.Join(home, ".config/ndi"),
		projectsDir: filepath.Join(home, "projects"),
	}

	t.Run("nested relative path", func(t *testing.T) {
		name, root, err := resolveNewProject(cfg, "my/meshcoveragecalculator")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantRoot := filepath.Join(cfg.projectsDir, "my", "meshcoveragecalculator")
		if name != "meshcoveragecalculator" || root != wantRoot {
			t.Fatalf("got (%q, %q), want (%q, %q)", name, root, "meshcoveragecalculator", wantRoot)
		}
	})

	t.Run("absolute path from picker", func(t *testing.T) {
		in := filepath.Join(cfg.projectsDir, "my", "meshcoveragecalculator")
		name, root, err := resolveNewProject(cfg, in)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if name != "meshcoveragecalculator" || root != in {
			t.Fatalf("got (%q, %q), want (%q, %q)", name, root, "meshcoveragecalculator", in)
		}
	})

	t.Run("tilde path", func(t *testing.T) {
		name, root, err := resolveNewProject(cfg, "~/projects/my/tool")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantRoot := filepath.Join(cfg.projectsDir, "my", "tool")
		if name != "tool" || root != wantRoot {
			t.Fatalf("got (%q, %q), want (%q, %q)", name, root, "tool", wantRoot)
		}
	})

	t.Run("simple name", func(t *testing.T) {
		name, root, err := resolveNewProject(cfg, "ndi")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantRoot := filepath.Join(cfg.projectsDir, "ndi")
		if name != "ndi" || root != wantRoot {
			t.Fatalf("got (%q, %q), want (%q, %q)", name, root, "ndi", wantRoot)
		}
	})

	t.Run("collision disambiguates with parent", func(t *testing.T) {
		existingRoot := filepath.Join(cfg.projectsDir, "work", "demo")
		if _, _, err := ensureProjectConfig(cfg, "demo", existingRoot); err != nil {
			t.Fatal(err)
		}
		// Same root reuses existing name.
		name, root, err := resolveNewProject(cfg, "work/demo")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if name != "demo" || root != existingRoot {
			t.Fatalf("same root: got (%q, %q), want (%q, %q)", name, root, "demo", existingRoot)
		}
		// Different root disambiguates to my-demo.
		name, root, err = resolveNewProject(cfg, "my/demo")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantRoot := filepath.Join(cfg.projectsDir, "my", "demo")
		if name != "my-demo" || root != wantRoot {
			t.Fatalf("collision: got (%q, %q), want (%q, %q)", name, root, "my-demo", wantRoot)
		}
	})

	t.Run("rejects unsafe or root paths", func(t *testing.T) {
		for _, bad := range []string{"", "   ", ".", "..", "../escape", "/", "~", "~/projects"} {
			if name, root, err := resolveNewProject(cfg, bad); err == nil {
				t.Fatalf("expected error for %q, got (%q, %q)", bad, name, root)
			}
		}
	})

	t.Run("ensureProjectConfig creates nested folder and policy", func(t *testing.T) {
		name, root, err := resolveNewProject(cfg, "my/meshcoveragecalculator")
		if err != nil {
			t.Fatal(err)
		}
		file, gotRoot, err := ensureProjectConfig(cfg, name, root)
		if err != nil {
			t.Fatal(err)
		}
		if gotRoot != root {
			t.Fatalf("got root %q, want %q", gotRoot, root)
		}
		if st, err := os.Stat(root); err != nil || !st.IsDir() {
			t.Fatalf("expected dir %q to be created", root)
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "root ~/projects/my/meshcoveragecalculator\n") {
			t.Fatalf("unexpected policy contents:\n%s", raw)
		}
	})
}

func TestDiscoverProjectsPrunesDeletedFolders(t *testing.T) {
	home := t.TempDir()
	cfg := envCfg{
		home:        home,
		configDir:   filepath.Join(home, ".config/ndi"),
		projectsDir: filepath.Join(home, "projects"),
	}

	// Create two projects under projectsDir and one outside.
	aliveRoot := filepath.Join(cfg.projectsDir, "alive")
	deletedRoot := filepath.Join(cfg.projectsDir, "my-meshcoveragecalculator")
	externalRoot := filepath.Join(home, "external", "mountproj")

	for _, tc := range []struct {
		name string
		root string
	}{
		{"alive", aliveRoot},
		{"my-meshcoveragecalculator", deletedRoot},
		{"mountproj", externalRoot},
	} {
		if _, _, err := ensureProjectConfig(cfg, tc.name, tc.root); err != nil {
			t.Fatal(err)
		}
		touchMRU(cfg, tc.name)
	}
	if err := os.MkdirAll(filepath.Join(aliveRoot, ".git"), 0755); err != nil {
		t.Fatal(err)
	}

	// Delete the local project folder and simulate unmounting the external one.
	if err := os.RemoveAll(deletedRoot); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(externalRoot); err != nil {
		t.Fatal(err)
	}

	items := discoverProjects(cfg)
	if len(items) != 1 || items[0].name != "alive" {
		t.Fatalf("expected only alive project, got %+v", items)
	}

	// Local deleted project config & MRU should be pruned.
	if exists(filepath.Join(cfg.configDir, "projects", "my-meshcoveragecalculator")) {
		t.Fatalf("expected deleted local project config to be pruned")
	}
	if exists(filepath.Join(mruDir(cfg), "my-meshcoveragecalculator")) {
		t.Fatalf("expected deleted local project MRU to be pruned")
	}

	// External project config should be preserved while hidden.
	if !exists(filepath.Join(cfg.configDir, "projects", "mountproj", "_project")) {
		t.Fatalf("expected external project config to be preserved")
	}
}

func TestDiscoverProjectsGitRepos(t *testing.T) {
	home := t.TempDir()
	cfg := envCfg{
		home:        home,
		configDir:   filepath.Join(home, ".config/ndi"),
		projectsDir: filepath.Join(home, "projects"),
	}

	mkGitDir := func(rel string) string {
		p := filepath.Join(cfg.projectsDir, rel)
		if err := os.MkdirAll(filepath.Join(p, ".git"), 0755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	mkGitFile := func(rel string) string {
		p := filepath.Join(cfg.projectsDir, rel)
		if err := os.MkdirAll(p, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, ".git"), []byte("gitdir: ../main/.git/worktrees/wt\n"), 0644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	mkPlainDir := func(rel string) string {
		p := filepath.Join(cfg.projectsDir, rel)
		if err := os.MkdirAll(p, 0755); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Git repos at depths 1, 2, 3, plus a git worktree (.git file).
	ndiRoot := mkGitDir("ndi")
	toolRoot := mkGitDir("my/tool")
	deepRoot := mkGitDir("work/org/deep-service")
	wtRoot := mkGitFile("work/wt")

	// Colliding basenames at different paths.
	workAPI := mkGitDir("work/api")
	personalAPI := mkGitDir("personal/api")

	// Non-git folders, nested git repo inside a repo, and hidden dirs must be ignored.
	mkPlainDir("notes")
	mkPlainDir("sandbox/scratch")
	mkGitDir("ndi/vendor/nested-repo")
	mkGitDir(".hidden/secret-repo")

	// Already-registered project with custom name should not be duplicated.
	if _, _, err := ensureProjectConfig(cfg, "custom-tool", toolRoot); err != nil {
		t.Fatal(err)
	}

	// Registered non-git container folder under projectsDir should not be listed.
	containerDir := mkPlainDir("container")
	if _, _, err := ensureProjectConfig(cfg, "container", containerDir); err != nil {
		t.Fatal(err)
	}
	if isGitRepo(containerDir) {
		t.Fatalf("ensureProjectConfig must not git-init an already existing dir")
	}

	items := discoverProjects(cfg)
	got := make(map[string]string, len(items))
	for _, it := range items {
		got[it.name] = it.root
	}

	want := map[string]string{
		"ndi":          ndiRoot,
		"custom-tool":  toolRoot,
		"deep-service": deepRoot,
		"wt":           wtRoot,
		"work-api":     workAPI,
		"personal-api": personalAPI,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d projects %v, want %d %v", len(got), got, len(want), want)
	}
	for name, wantRoot := range want {
		if got[name] != wantRoot {
			t.Errorf("project %q: got root %q, want %q", name, got[name], wantRoot)
		}
	}
}

func TestSetupPublicGnupgHomeExcludesPrivateKeys(t *testing.T) {
	tmp := t.TempDir()
	hostHome := filepath.Join(tmp, "home")
	hostGnupg := filepath.Join(hostHome, ".gnupg")
	if err := os.MkdirAll(filepath.Join(hostGnupg, "private-keys-v1.d"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(hostGnupg, "openpgp-revocs.d"), 0700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(hostGnupg, "pubring.kbx"), []byte("public-keyring"), 0600)
	_ = os.WriteFile(filepath.Join(hostGnupg, "gpg.conf"), []byte("use-agent\n"), 0600)
	_ = os.WriteFile(filepath.Join(hostGnupg, "private-keys-v1.d", "secret.key"), []byte("TOPSECRET"), 0600)
	_ = os.WriteFile(filepath.Join(hostGnupg, "openpgp-revocs.d", "rev.asc"), []byte("REVOKE"), 0600)

	dstDir := filepath.Join(tmp, "proj-gnupg")
	hostRT := filepath.Join(tmp, "run")
	proxySock := filepath.Join(hostRT, "ndi-gpg-agent.sock")

	if !setupPublicGnupgHome(hostHome, dstDir, hostRT, proxySock, true) {
		t.Fatalf("expected setupPublicGnupgHome to succeed")
	}

	if data, err := os.ReadFile(filepath.Join(dstDir, "pubring.kbx")); err != nil || string(data) != "public-keyring" {
		t.Fatalf("pubring.kbx not copied: err=%v data=%q", err, string(data))
	}
	conf, err := os.ReadFile(filepath.Join(dstDir, "gpg.conf"))
	if err != nil || !strings.Contains(string(conf), "no-autostart\n") || !strings.Contains(string(conf), "use-agent\n") {
		t.Fatalf("unexpected gpg.conf: err=%v data=%q", err, string(conf))
	}
	for _, secret := range []string{"private-keys-v1.d", "openpgp-revocs.d", "secring.gpg"} {
		if _, err := os.Stat(filepath.Join(dstDir, secret)); err == nil {
			t.Fatalf("secret %s must NEVER be copied into public GNUPGHOME", secret)
		}
	}
	wantLink := filepath.Join(hostRT, "gnupg", gpgproxy.SocketDirHash(dstDir), "S.gpg-agent")
	target, err := os.Readlink(wantLink)
	if err != nil || target != proxySock {
		t.Fatalf("S.gpg-agent symlink = %q (err=%v), want %q", target, err, proxySock)
	}
}

func TestNetproxyStateDirOutsideProjTmp(t *testing.T) {
	cfg := envCfg{uid: os.Getuid()}
	got := netproxyStateDir(cfg, "demo")
	projTmp := filepath.Join("/tmp/ndi", "project-demo")
	if got == projTmp || strings.HasPrefix(got, projTmp+"/") {
		t.Fatalf("netproxyStateDir(%q) must not live inside confined projTmp %q", got, projTmp)
	}
}

func TestCompareProcessNetnsRejectsMismatchedNamespace(t *testing.T) {
	self := os.Getpid()
	if err := compareProcessNetns(self, self, "/tmp/fake.sock"); err != nil {
		t.Fatalf("same netns should pass: %v", err)
	}
	unshareBin, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("unshare not in PATH")
	}
	cmd := exec.Command(unshareBin, "--user", "--net", "--", "sleep", "5")
	if err := cmd.Start(); err != nil {
		t.Skipf("unshare --user --net unavailable: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	// Wait briefly for child to finish unshare(CLONE_NEWNET).
	var mismatched bool
	for i := 0; i < 20; i++ {
		if err := compareProcessNetns(self, cmd.Process.Pid, "/tmp/fake.sock"); err != nil {
			if !strings.Contains(err.Error(), "outside the proxy netns") {
				t.Fatalf("unexpected error message: %v", err)
			}
			mismatched = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !mismatched {
		t.Fatalf("expected compareProcessNetns to fail closed when PIDs are in different network namespaces")
	}
}

func TestFindExistingProjectConID(t *testing.T) {
	tree := []byte(`{
		"id": 1,
		"nodes": [
			{
				"id": 10,
				"nodes": [
					{"id": 200, "pid": 1001, "app_id": "chromium-browser"},
					{"id": 201, "pid": 1002, "app_id": "foot"},
					{"id": 202, "pid": 1003, "app_id": "foot"}
				],
				"floating_nodes": [
					{"id": 301, "pid": 1004, "app_id": "foot"}
				]
			}
		]
	}`)
	match := func(pid int, name string) bool {
		return (pid == 1003 && name == "lutracad") || (pid == 1004 && name == "floatingproj")
	}
	if id, ok := findExistingProjectConID(tree, "lutracad", match); !ok || id != 202 {
		t.Fatalf("lutracad: got (%d, %v), want (202, true)", id, ok)
	}
	if id, ok := findExistingProjectConID(tree, "floatingproj", match); !ok || id != 301 {
		t.Fatalf("floatingproj: got (%d, %v), want (301, true)", id, ok)
	}
	if id, ok := findExistingProjectConID(tree, "missing", match); ok {
		t.Fatalf("missing: expected false, got %d", id)
	}
	// Exact token matching must not confuse "lutracad" with "lutracad2".
	raw := []byte("/bin/foot\x00--title=ndi: lutracad2\x00-e\x00tmux\x00")
	if containsNullToken(raw, "--title=ndi: lutracad") {
		t.Fatalf("containsNullToken matched prefix instead of exact token")
	}
	if !containsNullToken(raw, "--title=ndi: lutracad2") {
		t.Fatalf("containsNullToken failed to match exact token")
	}
}

func TestFormatPromptHeaderGPU(t *testing.T) {
	evFile := promptEvent{
		Kind:      "project",
		Name:      "autocad",
		Program:   "python3",
		Type:      "file",
		Operation: "read",
		Args:      []string{"/dev/nvidiactl"},
	}
	if got, want := formatPromptHeader(evFile, "/home/u"), "project: autocad · python3\ngpu: read /dev/nvidiactl"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	evUnix := promptEvent{
		Kind:      "project",
		Name:      "autocad",
		Program:   "python3",
		Type:      "network",
		Operation: "bind",
		Args:      []string{"unix", "stream", "@cuda-uvmfd-4026531836-1498812"},
	}
	if got, want := formatPromptHeader(evUnix, "/home/u"), "project: autocad · python3\ngpu: unix @cuda-uvmfd-4026531836-1498812"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}


