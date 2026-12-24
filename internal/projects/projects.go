// Package projects provides shared project discovery, MRU tracking, config
// creation, and live agent status formatting used by ndi-project, ndi-broker,
// ndi-agent, and ndi-prompt.
package projects

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"ndi/internal/config"
	"ndi/internal/ctl"
)

// Item represents a discovered or registered ndi project.
type Item struct {
	Name string
	Root string
	MRU  int64
}

// MRUDir returns the directory storing per-project MRU marker files.
func MRUDir(home string) string {
	return filepath.Join(home, ".local/state/ndi/mru")
}

// TouchMRU updates the MRU timestamp for project name.
func TouchMRU(home, name string) {
	dir := MRUDir(home)
	_ = os.MkdirAll(dir, 0700)
	p := filepath.Join(dir, name)
	now := time.Now()
	if _, err := os.Stat(p); err != nil {
		_ = os.WriteFile(p, nil, 0600)
	}
	_ = os.Chtimes(p, now, now)
}

// StateDir returns ~/.local/state/ndi/projects/<project>/state.
func StateDir(home, project string) string {
	return filepath.Join(home, ".local/state/ndi/projects", project, "state")
}

// RuntimeDir returns /tmp/ndi/project-<project>/run.
func RuntimeDir(project string) string {
	return filepath.Join("/tmp/ndi", "project-"+project, "run")
}

// MainAgentSockPath returns the per-project main agent IPC Unix socket path.
func MainAgentSockPath(project string) string {
	return filepath.Join(RuntimeDir(project), "agy-main.sock")
}

// AgentStatusPath returns the per-project live agent status JSON path.
func AgentStatusPath(project string) string {
	return filepath.Join(RuntimeDir(project), "agy-status.json")
}

// AgentAckPath returns the per-project agent notification acknowledgment timestamp path.
func AgentAckPath(project string) string {
	return filepath.Join(RuntimeDir(project), "agy-ack")
}

// HumanActivityPath returns the cached human tmux activity timestamp path.
func HumanActivityPath(project string) string {
	return filepath.Join(RuntimeDir(project), "human-activity")
}

// TmuxSocketPath returns the default per-project tmux Unix socket path.
func TmuxSocketPath(uid int, project string) string {
	return filepath.Join("/tmp/ndi", "project-"+project, fmt.Sprintf("tmux-%d", uid), "default")
}

// SanitizeName converts a path or display name into a valid ndi project name.
func SanitizeName(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else if r == ' ' || r == '/' {
			b.WriteByte('-')
		}
	}
	return b.String()
}

// IsGitRepo reports whether dir contains a .git entry.
func IsGitRepo(dir string) bool {
	return ctl.Exists(filepath.Join(dir, ".git"))
}

func initGitRepo(root string) {
	if gitBin, err := exec.LookPath("git"); err == nil {
		_ = exec.Command(gitBin, "init", "-q", root).Run()
	}
}

// DiscoverGitRepos recursively finds git repositories under projectsDir.
func DiscoverGitRepos(projectsDir string) []string {
	cleanRoot := filepath.Clean(projectsDir)
	if !ctl.DirExists(cleanRoot) {
		return nil
	}
	var repos []string
	_ = filepath.WalkDir(cleanRoot, func(path string, de os.DirEntry, err error) error {
		if err != nil || !de.IsDir() || path == cleanRoot {
			return nil
		}
		if strings.HasPrefix(de.Name(), ".") {
			return filepath.SkipDir
		}
		if IsGitRepo(path) {
			repos = append(repos, path)
			return filepath.SkipDir
		}
		return nil
	})
	return repos
}

// PruneMissing removes stale project registrations whose root folder under
// cfg.ProjectsDir has been deleted. Projects outside cfg.ProjectsDir are left intact.
func PruneMissing(cfg ctl.Env) bool {
	if !ctl.DirExists(cfg.ProjectsDir) {
		return false
	}
	st, err := config.LoadStore(cfg.ConfigDir, cfg.Home, cfg.ProjectsDir)
	if err != nil {
		return false
	}
	pruned := false
	for name, p := range st.Projects {
		if p.Base.Root == "" || ctl.DirExists(p.Base.Root) {
			continue
		}
		if !ctl.IsUnderDir(p.Base.Root, cfg.ProjectsDir) {
			continue
		}
		_ = os.RemoveAll(filepath.Join(cfg.ConfigDir, "projects", name))
		_ = os.Remove(filepath.Join(MRUDir(cfg.Home), name))
		pruned = true
	}
	return pruned
}

// Discover lists all registered and git-discovered projects sorted by MRU descending.
func Discover(cfg ctl.Env) []Item {
	if PruneMissing(cfg) && cfg.Socket != "" {
		_, _ = ctl.Request(cfg.Socket, "POST", "/sync", nil, 5*time.Second)
	}
	byName := make(map[string]Item)
	byRoot := make(map[string]bool)
	mruTime := func(name string) int64 {
		if st, err := os.Stat(filepath.Join(MRUDir(cfg.Home), name)); err == nil {
			return st.ModTime().Unix()
		}
		return 0
	}

	// 1. Registered projects in ~/.config/ndi/projects/*
	if st, err := config.LoadStore(cfg.ConfigDir, cfg.Home, cfg.ProjectsDir); err == nil {
		for _, name := range config.SortedKeys(st.Projects) {
			p := st.Projects[name]
			root := p.Base.Root
			if root != "" {
				root = filepath.Clean(root)
				if !ctl.DirExists(root) {
					continue
				}
				if ctl.IsUnderDir(root, cfg.ProjectsDir) && !IsGitRepo(root) {
					continue
				}
				byRoot[root] = true
			}
			byName[name] = Item{Name: name, Root: root, MRU: mruTime(name)}
		}
	}

	// 2. Every git repo under ~/projects (recursively) is a project.
	cleanProjects := filepath.Clean(cfg.ProjectsDir)
	var unregistered []string
	baseCounts := make(map[string]int)
	for _, repo := range DiscoverGitRepos(cleanProjects) {
		cleanRepo := filepath.Clean(repo)
		if byRoot[cleanRepo] {
			continue
		}
		unregistered = append(unregistered, cleanRepo)
		if base := SanitizeName(filepath.Base(cleanRepo)); config.ValidName(base) {
			baseCounts[base]++
		}
	}
	for _, repo := range unregistered {
		base := SanitizeName(filepath.Base(repo))
		pname := ""
		if config.ValidName(base) && baseCounts[base] == 1 {
			if _, dup := byName[base]; !dup {
				pname = base
			}
		}
		if pname == "" {
			if rel, err := filepath.Rel(cleanProjects, repo); err == nil && filepath.IsLocal(rel) {
				if alt := SanitizeName(rel); config.ValidName(alt) {
					if _, dup := byName[alt]; !dup {
						pname = alt
					}
				}
			}
		}
		if pname == "" {
			continue
		}
		byName[pname] = Item{Name: pname, Root: repo, MRU: mruTime(pname)}
		byRoot[repo] = true
	}

	var list []Item
	for _, it := range byName {
		list = append(list, it)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].MRU != list[j].MRU {
			return list[i].MRU > list[j].MRU
		}
		return list[i].Name < list[j].Name
	})
	return list
}

// EnsureConfig ensures the project directory and ~/.config/ndi/projects/<name>/_project exist.
func EnsureConfig(cfg ctl.Env, name, rootOverride string) (string, string, error) {
	dir := filepath.Join(cfg.ConfigDir, "projects", name)
	file := filepath.Join(dir, "_project")
	if _, err := os.Stat(file); err == nil {
		pol, err := config.ParseFile(file, cfg.Home)
		if err != nil {
			return "", "", err
		}
		root := pol.Root
		if root == "" {
			root = filepath.Join(cfg.ProjectsDir, name)
		}
		if rootOverride == "" || filepath.Clean(root) == filepath.Clean(rootOverride) || ctl.DirExists(root) {
			created := !ctl.DirExists(root)
			_ = os.MkdirAll(root, 0755)
			if created && ctl.IsUnderDir(root, cfg.ProjectsDir) && !IsGitRepo(root) {
				initGitRepo(root)
			}
			return file, root, nil
		}
	}
	root := rootOverride
	if root == "" {
		root = filepath.Join(cfg.ProjectsDir, name)
	}
	created := !ctl.DirExists(root)
	if err := os.MkdirAll(root, 0755); err != nil {
		return "", "", err
	}
	if created && ctl.IsUnderDir(root, cfg.ProjectsDir) && !IsGitRepo(root) {
		initGitRepo(root)
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", "", err
	}
	content := fmt.Sprintf("# ndi policy for project: %s\nroot %s\n", name, config.ContractHome(root, cfg.Home))
	if err := os.WriteFile(file, []byte(content), 0644); err != nil {
		return "", "", err
	}
	return file, root, nil
}

func projectNameCollides(cfg ctl.Env, name, root string) bool {
	file := filepath.Join(cfg.ConfigDir, "projects", name, "_project")
	if _, err := os.Stat(file); err != nil {
		return false
	}
	pol, err := config.ParseFile(file, cfg.Home)
	if err != nil {
		return true
	}
	existingRoot := pol.Root
	if existingRoot == "" {
		existingRoot = filepath.Join(cfg.ProjectsDir, name)
	}
	if !ctl.DirExists(existingRoot) {
		return false
	}
	return filepath.Clean(existingRoot) != filepath.Clean(root)
}

// ResolveNew resolves user-typed project name or path into a unique valid (name, root) pair.
func ResolveNew(cfg ctl.Env, raw string) (string, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", fmt.Errorf("invalid project name %q", raw)
	}
	expanded := config.ExpandHome(s, cfg.Home)
	var root string
	if filepath.IsAbs(expanded) {
		root = filepath.Clean(expanded)
	} else {
		clean := filepath.Clean(expanded)
		if !filepath.IsLocal(clean) || clean == "." {
			return "", "", fmt.Errorf("invalid project path %q", raw)
		}
		root = filepath.Join(cfg.ProjectsDir, clean)
	}
	cleanProjects := filepath.Clean(cfg.ProjectsDir)
	cleanHome := filepath.Clean(cfg.Home)
	if root == "/" || root == cleanHome || root == cleanProjects {
		return "", "", fmt.Errorf("invalid project path %q", raw)
	}
	if st, err := os.Stat(root); err == nil && !st.IsDir() {
		return "", "", fmt.Errorf("project path %q is not a directory", root)
	}

	base := SanitizeName(filepath.Base(root))
	if !config.ValidName(base) {
		return "", "", fmt.Errorf("invalid project name %q", raw)
	}

	if !projectNameCollides(cfg, base, root) {
		return base, root, nil
	}
	var altRaw string
	if rel, err := filepath.Rel(cleanProjects, root); err == nil && filepath.IsLocal(rel) {
		altRaw = rel
	} else {
		altRaw = filepath.Base(filepath.Dir(root)) + "-" + filepath.Base(root)
	}
	alt := SanitizeName(altRaw)
	if config.ValidName(alt) && !projectNameCollides(cfg, alt, root) {
		return alt, root, nil
	}
	return "", "", fmt.Errorf("project name %q already exists with a different root", base)
}
