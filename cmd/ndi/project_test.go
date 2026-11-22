package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
