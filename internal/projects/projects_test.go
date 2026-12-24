package projects

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ndi/internal/config"
	"ndi/internal/ctl"
)

func TestResolveNew(t *testing.T) {
	home := t.TempDir()
	cfg := ctl.Env{
		Home:        home,
		ConfigDir:   filepath.Join(home, ".config/ndi"),
		ProjectsDir: filepath.Join(home, "projects"),
	}

	t.Run("nested relative path", func(t *testing.T) {
		name, root, err := ResolveNew(cfg, "my/meshcoveragecalculator")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantRoot := filepath.Join(cfg.ProjectsDir, "my", "meshcoveragecalculator")
		if name != "meshcoveragecalculator" || root != wantRoot {
			t.Fatalf("got (%q, %q), want (%q, %q)", name, root, "meshcoveragecalculator", wantRoot)
		}
	})

	t.Run("tilde path under projects", func(t *testing.T) {
		name, root, err := ResolveNew(cfg, "~/projects/my/demo")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantRoot := filepath.Join(cfg.ProjectsDir, "my", "demo")
		if name != "demo" || root != wantRoot {
			t.Fatalf("got (%q, %q), want (%q, %q)", name, root, "demo", wantRoot)
		}
	})

	t.Run("disambiguates basename collision", func(t *testing.T) {
		existingRoot := filepath.Join(cfg.ProjectsDir, "work", "api")
		if err := os.MkdirAll(existingRoot, 0755); err != nil {
			t.Fatal(err)
		}
		if _, _, err := EnsureConfig(cfg, "api", existingRoot); err != nil {
			t.Fatal(err)
		}
		name, root, err := ResolveNew(cfg, "my/api")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantRoot := filepath.Join(cfg.ProjectsDir, "my", "api")
		if name != "my-api" || root != wantRoot {
			t.Fatalf("got (%q, %q), want (%q, %q)", name, root, "my-api", wantRoot)
		}
	})

	t.Run("rejects traversal and parent roots", func(t *testing.T) {
		for _, bad := range []string{"../escape", "~", "~/projects", "/"} {
			if name, root, err := ResolveNew(cfg, bad); err == nil {
				t.Fatalf("expected error for %q, got (%q, %q)", bad, name, root)
			}
		}
	})
}

func TestDiscoverPrunesDeletedAndFindsGitRepos(t *testing.T) {
	home := t.TempDir()
	cfg := ctl.Env{
		Home:        home,
		ConfigDir:   filepath.Join(home, ".config/ndi"),
		ProjectsDir: filepath.Join(home, "projects"),
	}

	aliveRoot := filepath.Join(cfg.ProjectsDir, "alive")
	deletedRoot := filepath.Join(cfg.ProjectsDir, "gone")
	nestedRepo := filepath.Join(cfg.ProjectsDir, "org", "subrepo")
	plainDir := filepath.Join(cfg.ProjectsDir, "notes")
	for _, d := range []string{
		filepath.Join(aliveRoot, ".git"),
		filepath.Join(deletedRoot, ".git"),
		filepath.Join(nestedRepo, ".git"),
		plainDir,
	} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := EnsureConfig(cfg, "alive", aliveRoot); err != nil {
		t.Fatal(err)
	}
	if _, _, err := EnsureConfig(cfg, "gone", deletedRoot); err != nil {
		t.Fatal(err)
	}
	_ = os.RemoveAll(deletedRoot)

	items := Discover(cfg)
	got := map[string]string{}
	for _, it := range items {
		got[it.Name] = it.Root
	}
	if got["alive"] != aliveRoot {
		t.Fatalf("expected alive=%q, got %v", aliveRoot, got)
	}
	if got["subrepo"] != nestedRepo {
		t.Fatalf("expected subrepo=%q, got %v", nestedRepo, got)
	}
	if _, ok := got["gone"]; ok {
		t.Fatalf("expected deleted project gone to be pruned, got %v", got)
	}
	if _, ok := got["notes"]; ok {
		t.Fatalf("non-git folder under projectsDir must not be discovered, got %v", got)
	}
	if ctl.Exists(filepath.Join(cfg.ConfigDir, "projects", "gone")) {
		t.Fatal("stale config dir for gone was not removed")
	}
	_ = config.ValidName("alive")
}

func TestPickSortingAndFormatting(t *testing.T) {
	now := float64(time.Now().Unix())
	items := []Item{
		{Name: "offline-old"},
		{Name: "idle-proj"},
		{Name: "busy-proj"},
		{Name: "done-proj"},
		{Name: "err-proj"},
	}
	statuses := map[string]LiveStatus{
		"offline-old": {Alive: false, LastInputAt: now - 3600, HasLastInput: true},
		"idle-proj":   {Alive: true, EffectiveState: "idle", LastInputAt: now - 60, HasLastInput: true},
		"busy-proj":   {Alive: true, EffectiveState: "busy", LastInputAt: now - 30, HasLastInput: true},
		"done-proj":   {Alive: true, EffectiveState: "done", LastInputAt: now - 10, HasLastInput: true},
		"err-proj":    {Alive: true, EffectiveState: "error", LastInputAt: now - 20, HasLastInput: true},
	}
	SortForPick(items, statuses)
	wantOrder := []string{"done-proj", "err-proj", "busy-proj", "idle-proj", "offline-old"}
	for i, w := range wantOrder {
		if items[i].Name != w {
			t.Fatalf("index %d: got %q, want %q", i, items[i].Name, w)
		}
	}
	if !ShouldFocusAgentOnPick(statuses["done-proj"]) || !ShouldFocusAgentOnPick(statuses["err-proj"]) {
		t.Fatal("done/error should focus agent on pick")
	}
	if ShouldFocusAgentOnPick(statuses["busy-proj"]) || ShouldFocusAgentOnPick(statuses["idle-proj"]) {
		t.Fatal("busy/idle should not auto-focus agent on pick")
	}
	line := FormatPickLine(items[0], statuses["done-proj"])
	if !strings.Contains(line, "● done-proj  DONE") {
		t.Fatalf("unexpected pick line: %q", line)
	}
}
