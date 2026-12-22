// Package config reads and writes plain-text ndi policy files under ~/.config/ndi.
// Zero JSON: one human-readable directive per line, '#' comments.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var validName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// Policy represents one plain-text policy file (an app, a project's _project, or a project program).
type Policy struct {
	Root          string   // project root directory (projects only)
	Agent         string   // default main agent driver for project (e.g. freehand, agy-freehand)
	RO            []string // read-only paths or glob patterns
	RW            []string // read-write paths or glob patterns
	Deny          []string // silently denied paths/sockets or glob patterns (no prompt)
	Unix          []string // allowed unix socket paths/patterns
	DBusTalk       []string // allowed D-Bus talk names/patterns
	DBusOwn        []string // allowed D-Bus own names/patterns
	DenyDBusTalk   []string // silently denied D-Bus talk names/patterns (no prompt)
	DenyDBusOwn    []string // silently denied D-Bus own names/patterns (no prompt)
	GPGDecrypt     []string // allowed GPG decrypt keygrips/patterns
	GPGSign        []string // allowed GPG sign keygrips/patterns
	GPGAuth        []string // allowed GPG auth keygrips/patterns
	DenyGPGDecrypt []string // silently denied GPG decrypt keygrips/patterns (no prompt)
	DenyGPGSign    []string // silently denied GPG sign keygrips/patterns (no prompt)
	DenyGPGAuth    []string // silently denied GPG auth keygrips/patterns (no prompt)
	AgentTalk      []string // allowed inter-project agent targets/patterns
	DenyAgentTalk  []string // silently denied inter-project agent targets/patterns (no prompt)
	SessionShells  []string // binaries folded into project base instead of /prog/<name>
	ExactPaths     []string // sensitive path roots where Allow/Deny-always keeps the exact file instead of widening to parent dir
	BlockExecEnv   []string // env var names/globs that block elevation into /prog/<prog> subdomains
	Proxies        []string // proxy URLs/specs (socks5://, http://, https://, host:port[:user:pass])
	ProxyLists     []string // paths to files containing one proxy per line
	Internet      bool
	DenyInternet  bool
	Localhost     bool
	HostLocalhost bool
	Audio         bool
	GPU           bool
	DenyGPU       bool
	Camera        bool
}

// ProjectSpec holds a project's shared _project policy plus per-program overrides.
type ProjectSpec struct {
	Name     string
	Base     Policy
	Programs map[string]Policy // program basename -> extra rules
}

// Store is the parsed snapshot of ~/.config/ndi.
type Store struct {
	Apps     map[string]Policy
	Programs map[string]Policy // global per-program rules applied across all projects
	Projects map[string]ProjectSpec
}

// ValidName reports whether s is a safe app, project, or program identifier.
func ValidName(s string) bool {
	return s != "" && s != "." && s != ".." && len(s) <= 128 && validName.MatchString(s)
}

// DocAppID returns a canonical, injective xdg-document-portal application ID
// for GUI app name (3-segment D-Bus/Flatpak format, e.g. "org.ndi.app_chromium").
func DocAppID(app string) string {
	var b strings.Builder
	b.WriteString("org.ndi.app_")
	for i := 0; i < len(app); i++ {
		c := app[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "_%02x", c)
		}
	}
	return b.String()
}

// ExpandHome replaces a leading "~" or "~/" with home.
func ExpandHome(p, home string) string {
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, p[2:])
	}
	return p
}

// ContractHome replaces a leading home prefix with "~" for readable config files.
func ContractHome(p, home string) string {
	if p == home {
		return "~"
	}
	if strings.HasPrefix(p, home+"/") {
		return "~/" + strings.TrimPrefix(p, home+"/")
	}
	return p
}

// ParseFile parses one plain-text policy file. Missing files return an empty Policy.
func ParseFile(path, home string) (Policy, error) {
	var p Policy
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "internet":
			p.Internet = true
		case "localhost":
			p.Localhost = true
		case "host-localhost":
			p.HostLocalhost = true
		case "audio":
			p.Audio = true
		case "gpu":
			p.GPU = true
		case "camera":
			p.Camera = true
		case "session-shell":
			if len(fields) >= 2 && ValidName(fields[1]) {
				p.SessionShells = appendUnique(p.SessionShells, fields[1])
			}
		case "exact":
			if len(fields) >= 2 {
				p.ExactPaths = appendUnique(p.ExactPaths, cleanPattern(ExpandHome(strings.Join(fields[1:], " "), home)))
			}
		case "block-exec-env":
			if len(fields) >= 2 {
				p.BlockExecEnv = appendUnique(p.BlockExecEnv, strings.TrimSpace(fields[1]))
			}
		case "proxy":
			if len(fields) >= 2 {
				p.Proxies = appendUnique(p.Proxies, strings.TrimSpace(fields[1]))
			}
		case "proxy-list":
			if len(fields) >= 2 {
				p.ProxyLists = appendUnique(p.ProxyLists, filepath.Clean(ExpandHome(strings.Join(fields[1:], " "), home)))
			}
		case "root":
			if len(fields) >= 2 {
				p.Root = filepath.Clean(ExpandHome(strings.Join(fields[1:], " "), home))
			}
		case "agent":
			if len(fields) >= 2 && ValidName(fields[1]) {
				p.Agent = fields[1]
			}
		case "ro":
			if len(fields) >= 2 {
				p.RO = appendUnique(p.RO, cleanPattern(ExpandHome(strings.Join(fields[1:], " "), home)))
			}
		case "rw":
			if len(fields) >= 2 {
				p.RW = appendUnique(p.RW, cleanPattern(ExpandHome(strings.Join(fields[1:], " "), home)))
			}
		case "deny":
			if len(fields) >= 2 {
				if fields[1] == "internet" && len(fields) == 2 {
					p.DenyInternet = true
				} else if fields[1] == "gpu" && len(fields) == 2 {
					p.DenyGPU = true
				} else if fields[1] == "unix" && len(fields) >= 3 {
					p.Deny = appendUnique(p.Deny, cleanPattern(ExpandHome(strings.Join(fields[2:], " "), home)))
				} else if fields[1] == "dbus" && len(fields) == 4 && fields[2] == "talk" {
					p.DenyDBusTalk = appendUnique(p.DenyDBusTalk, fields[3])
				} else if fields[1] == "dbus" && len(fields) == 4 && fields[2] == "own" {
					p.DenyDBusOwn = appendUnique(p.DenyDBusOwn, fields[3])
				} else if fields[1] == "dbus" && len(fields) == 3 {
					p.DenyDBusTalk = appendUnique(p.DenyDBusTalk, fields[2])
					p.DenyDBusOwn = appendUnique(p.DenyDBusOwn, fields[2])
				} else if fields[1] == "gpg" && len(fields) == 4 && fields[2] == "decrypt" {
					p.DenyGPGDecrypt = appendUnique(p.DenyGPGDecrypt, strings.ToUpper(fields[3]))
				} else if fields[1] == "gpg" && len(fields) == 4 && fields[2] == "sign" {
					p.DenyGPGSign = appendUnique(p.DenyGPGSign, strings.ToUpper(fields[3]))
				} else if fields[1] == "gpg" && len(fields) == 4 && fields[2] == "auth" {
					p.DenyGPGAuth = appendUnique(p.DenyGPGAuth, strings.ToUpper(fields[3]))
				} else if fields[1] == "gpg" && ((len(fields) == 4 && fields[2] == "key") || len(fields) == 3) {
					pat := strings.ToUpper(fields[len(fields)-1])
					p.DenyGPGDecrypt = appendUnique(p.DenyGPGDecrypt, pat)
					p.DenyGPGSign = appendUnique(p.DenyGPGSign, pat)
					p.DenyGPGAuth = appendUnique(p.DenyGPGAuth, pat)
				} else if fields[1] == "agent-talk" && len(fields) == 3 {
					p.DenyAgentTalk = appendUnique(p.DenyAgentTalk, fields[2])
				} else {
					p.Deny = appendUnique(p.Deny, cleanPattern(ExpandHome(strings.Join(fields[1:], " "), home)))
				}
			}
		case "unix":
			if len(fields) >= 2 {
				p.Unix = appendUnique(p.Unix, cleanPattern(ExpandHome(strings.Join(fields[1:], " "), home)))
			}
		case "dbus":
			if len(fields) == 3 && fields[1] == "talk" {
				p.DBusTalk = appendUnique(p.DBusTalk, fields[2])
			} else if len(fields) == 3 && fields[1] == "own" {
				p.DBusOwn = appendUnique(p.DBusOwn, fields[2])
			}
		case "gpg":
			if len(fields) == 3 {
				pat := strings.ToUpper(fields[2])
				switch fields[1] {
				case "decrypt":
					p.GPGDecrypt = appendUnique(p.GPGDecrypt, pat)
				case "sign":
					p.GPGSign = appendUnique(p.GPGSign, pat)
				case "auth":
					p.GPGAuth = appendUnique(p.GPGAuth, pat)
				case "key":
					p.GPGDecrypt = appendUnique(p.GPGDecrypt, pat)
					p.GPGSign = appendUnique(p.GPGSign, pat)
					p.GPGAuth = appendUnique(p.GPGAuth, pat)
				}
			}
		case "agent-talk":
			if len(fields) == 2 {
				p.AgentTalk = appendUnique(p.AgentTalk, fields[1])
			}
		}
	}
	return p, sc.Err()
}

func cleanPattern(p string) string {
	if strings.ContainsAny(p, "*?") {
		return p
	}
	return filepath.Clean(p)
}

func appendUnique(dst []string, v string) []string {
	if v == "" {
		return dst
	}
	for _, x := range dst {
		if x == v {
			return dst
		}
	}
	return append(dst, v)
}

// Merge combines a base policy with an overlay policy.
func Merge(base, extra Policy) Policy {
	out := Policy{
		Root:         base.Root,
		Agent:        base.Agent,
		Internet:      base.Internet || extra.Internet,
		DenyInternet:  base.DenyInternet || extra.DenyInternet,
		Localhost:     base.Localhost || extra.Localhost,
		HostLocalhost: base.HostLocalhost || extra.HostLocalhost,
		Audio:         base.Audio || extra.Audio,
		GPU:          base.GPU || extra.GPU,
		DenyGPU:      base.DenyGPU || extra.DenyGPU,
		Camera:       base.Camera || extra.Camera,
	}
	if extra.Root != "" {
		out.Root = extra.Root
	}
	if extra.Agent != "" {
		out.Agent = extra.Agent
	}
	mergeSlice := func(a, b []string) []string {
		var dst []string
		for _, v := range a {
			dst = appendUnique(dst, v)
		}
		for _, v := range b {
			dst = appendUnique(dst, v)
		}
		return dst
	}
	out.RO = mergeSlice(base.RO, extra.RO)
	out.RW = mergeSlice(base.RW, extra.RW)
	out.Deny = mergeSlice(base.Deny, extra.Deny)
	out.Unix = mergeSlice(base.Unix, extra.Unix)
	out.DBusTalk = mergeSlice(base.DBusTalk, extra.DBusTalk)
	out.DBusOwn = mergeSlice(base.DBusOwn, extra.DBusOwn)
	out.DenyDBusTalk = mergeSlice(base.DenyDBusTalk, extra.DenyDBusTalk)
	out.DenyDBusOwn = mergeSlice(base.DenyDBusOwn, extra.DenyDBusOwn)
	out.GPGDecrypt = mergeSlice(base.GPGDecrypt, extra.GPGDecrypt)
	out.GPGSign = mergeSlice(base.GPGSign, extra.GPGSign)
	out.GPGAuth = mergeSlice(base.GPGAuth, extra.GPGAuth)
	out.DenyGPGDecrypt = mergeSlice(base.DenyGPGDecrypt, extra.DenyGPGDecrypt)
	out.DenyGPGSign = mergeSlice(base.DenyGPGSign, extra.DenyGPGSign)
	out.DenyGPGAuth = mergeSlice(base.DenyGPGAuth, extra.DenyGPGAuth)
	out.AgentTalk = mergeSlice(base.AgentTalk, extra.AgentTalk)
	out.DenyAgentTalk = mergeSlice(base.DenyAgentTalk, extra.DenyAgentTalk)
	out.SessionShells = mergeSlice(base.SessionShells, extra.SessionShells)
	out.ExactPaths = mergeSlice(base.ExactPaths, extra.ExactPaths)
	out.BlockExecEnv = mergeSlice(base.BlockExecEnv, extra.BlockExecEnv)
	out.Proxies = mergeSlice(base.Proxies, extra.Proxies)
	out.ProxyLists = mergeSlice(base.ProxyLists, extra.ProxyLists)
	return out
}

// MatchDBusName reports whether a D-Bus policy pattern (exact name or '*'/'?' glob)
// matches a well-known D-Bus bus name.
func MatchDBusName(pattern, name string) bool {
	if pattern == "" || name == "" {
		return false
	}
	if !strings.ContainsAny(pattern, "*?") {
		return pattern == name
	}
	var b strings.Builder
	b.WriteByte('^')
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '*':
			b.WriteString(`.*`)
		case '?':
			b.WriteByte('.')
		default:
			b.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
		}
	}
	b.WriteByte('$')
	re, err := regexp.Compile(b.String())
	if err != nil {
		return false
	}
	return re.MatchString(name)
}

// PolicyAllowsDBus reports whether pol grants D-Bus op ("talk" or "own") on name.
// Note that "own" implies "talk".
func PolicyAllowsDBus(pol Policy, op, name string) bool {
	for _, pat := range pol.DBusOwn {
		if MatchDBusName(pat, name) {
			return true
		}
	}
	if op == "talk" {
		for _, pat := range pol.DBusTalk {
			if MatchDBusName(pat, name) {
				return true
			}
		}
	}
	return false
}

// PolicyDeniesDBus reports whether pol explicitly silences D-Bus op ("talk" or "own") on name.
func PolicyDeniesDBus(pol Policy, op, name string) bool {
	list := pol.DenyDBusTalk
	if op == "own" {
		list = pol.DenyDBusOwn
	}
	for _, pat := range list {
		if MatchDBusName(pat, name) {
			return true
		}
	}
	return false
}

// MatchGPGKey reports whether a GPG policy pattern (exact keygrip or '*'/'?' glob)
// matches a keygrip case-insensitively.
func MatchGPGKey(pattern, keygrip string) bool {
	return MatchDBusName(strings.ToUpper(strings.TrimSpace(pattern)), strings.ToUpper(strings.TrimSpace(keygrip)))
}

// PolicyAllowsGPG reports whether pol grants GPG op ("decrypt", "sign", or "auth") on keygrip.
func PolicyAllowsGPG(pol Policy, op, keygrip string) bool {
	var list []string
	switch op {
	case "decrypt":
		list = pol.GPGDecrypt
	case "sign":
		list = pol.GPGSign
	case "auth":
		list = pol.GPGAuth
	default:
		return false
	}
	for _, pat := range list {
		if MatchGPGKey(pat, keygrip) {
			return true
		}
	}
	return false
}

// PolicyDeniesGPG reports whether pol explicitly silences GPG op ("decrypt", "sign", or "auth") on keygrip.
func PolicyDeniesGPG(pol Policy, op, keygrip string) bool {
	var list []string
	switch op {
	case "decrypt":
		list = pol.DenyGPGDecrypt
	case "sign":
		list = pol.DenyGPGSign
	case "auth":
		list = pol.DenyGPGAuth
	default:
		return false
	}
	for _, pat := range list {
		if MatchGPGKey(pat, keygrip) {
			return true
		}
	}
	return false
}

// PolicyAllowsAgentTalk reports whether pol allows inter-project agent messages to target.
func PolicyAllowsAgentTalk(pol Policy, target string) bool {
	for _, pat := range pol.AgentTalk {
		if MatchDBusName(pat, target) {
			return true
		}
	}
	return false
}

// PolicyDeniesAgentTalk reports whether pol explicitly denies inter-project agent messages to target.
func PolicyDeniesAgentTalk(pol Policy, target string) bool {
	for _, pat := range pol.DenyAgentTalk {
		if MatchDBusName(pat, target) {
			return true
		}
	}
	return false
}

// LoadPolicyDir loads every valid policy file directly inside dir.
func LoadPolicyDir(dir, home string) map[string]Policy {
	out := make(map[string]Policy)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") || !ValidName(e.Name()) {
			continue
		}
		if p, err := ParseFile(filepath.Join(dir, e.Name()), home); err == nil {
			out[e.Name()] = p
		}
	}
	return out
}

// LoadStore scans configDir/{apps,programs,projects} into a Store.
func LoadStore(configDir, home, projectsDir string) (Store, error) {
	st := Store{
		Apps:     LoadPolicyDir(filepath.Join(configDir, "apps"), home),
		Programs: LoadPolicyDir(filepath.Join(configDir, "programs"), home),
		Projects: make(map[string]ProjectSpec),
	}

	projRoot := filepath.Join(configDir, "projects")
	if entries, err := os.ReadDir(projRoot); err == nil {
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") || !ValidName(e.Name()) {
				continue
			}
			name := e.Name()
			dir := filepath.Join(projRoot, name)
			base, err := ParseFile(filepath.Join(dir, "_project"), home)
			if err != nil {
				continue
			}
			if base.Root == "" && projectsDir != "" {
				base.Root = filepath.Join(projectsDir, name)
			}
			spec := ProjectSpec{
				Name:     name,
				Base:     base,
				Programs: make(map[string]Policy),
			}
			if subs, err := os.ReadDir(dir); err == nil {
				for _, s := range subs {
					if s.IsDir() || s.Name() == "_project" || strings.HasPrefix(s.Name(), ".") || !ValidName(s.Name()) {
						continue
					}
					pp, err := ParseFile(filepath.Join(dir, s.Name()), home)
					if err != nil {
						continue
					}
					spec.Programs[s.Name()] = pp
				}
			}
			st.Projects[name] = spec
		}
	}
	return st, nil
}

// AppendRule appends one plain-text line to file if not already present.
// When uid/gid >= 0, any newly created dirs/files are chowned to uid:gid so
// the desktop user always owns ~/.config/ndi.
func AppendRule(file, line string, uid, gid int) error {
	line = strings.TrimSpace(line)
	if line == "" || strings.ContainsAny(line, "\r\n") {
		return errors.New("invalid rule line")
	}
	if err := mkdirAllChown(filepath.Dir(file), 0755, uid, gid); err != nil {
		return err
	}
	existing, rerr := os.ReadFile(file)
	if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return rerr
	}
	for _, l := range strings.Split(string(existing), "\n") {
		if strings.TrimSpace(l) == line {
			if uid >= 0 && gid >= 0 {
				_ = os.Chown(file, uid, gid)
			}
			return nil
		}
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	prefix := ""
	if len(existing) > 0 && existing[len(existing)-1] != '\n' {
		prefix = "\n"
	}
	_, werr := fmt.Fprintf(f, "%s%s\n", prefix, line)
	cerr := f.Close()
	if uid >= 0 && gid >= 0 {
		_ = os.Chown(file, uid, gid)
	}
	if werr != nil {
		return werr
	}
	return cerr
}

// EnsureOwnership repairs any root-owned files/dirs inside configDir so the
// desktop user can always edit plain-text policies freely.
func EnsureOwnership(configDir string, uid, gid int) {
	if uid < 0 || gid < 0 {
		return
	}
	_ = filepath.WalkDir(configDir, func(path string, de os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		_ = os.Chown(path, uid, gid)
		return nil
	})
}

func mkdirAllChown(dir string, perm os.FileMode, uid, gid int) error {
	var missing []string
	for cur := filepath.Clean(dir); cur != "/" && cur != "."; cur = filepath.Dir(cur) {
		if _, err := os.Stat(cur); err == nil {
			break
		}
		missing = append(missing, cur)
	}
	if err := os.MkdirAll(dir, perm); err != nil {
		return err
	}
	if uid >= 0 && gid >= 0 {
		for i := len(missing) - 1; i >= 0; i-- {
			_ = os.Chown(missing[i], uid, gid)
		}
	}
	return nil
}

// ReplaceProxyDirectives rewrites proxy / proxy-list lines in a policy file
// while preserving all other lines and comments.
func ReplaceProxyDirectives(path, home string, proxies, proxyLists []string) error {
	var kept []string
	if data, err := os.ReadFile(path); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			line := sc.Text()
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) > 0 && (fields[0] == "proxy" || fields[0] == "proxy-list") {
				continue
			}
			kept = append(kept, line)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, p := range proxies {
		p = strings.TrimSpace(p)
		if p != "" {
			kept = append(kept, "proxy "+p)
		}
	}
	for _, pl := range proxyLists {
		pl = strings.TrimSpace(pl)
		if pl != "" {
			kept = append(kept, "proxy-list "+ContractHome(pl, home))
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	content := strings.Join(kept, "\n")
	if content != "" {
		content += "\n"
	}
	return os.WriteFile(path, []byte(content), 0644)
}

// SetHostLocalhostDirective adds or removes the `host-localhost` line in a
// policy file while preserving all other lines and comments.
func SetHostLocalhostDirective(path string, enabled bool) error {
	var kept []string
	if data, err := os.ReadFile(path); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			line := sc.Text()
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) > 0 && fields[0] == "host-localhost" {
				continue
			}
			kept = append(kept, line)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if enabled {
		kept = append(kept, "host-localhost")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	content := strings.Join(kept, "\n")
	if content != "" {
		content += "\n"
	}
	return os.WriteFile(path, []byte(content), 0644)
}

// SortedKeys returns sorted map keys for deterministic policy generation.
func SortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
