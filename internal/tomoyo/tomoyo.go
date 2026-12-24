// Package tomoyo compiles ndi plain-text policies into native Linux TOMOYO 2.5
// kernel policy and reads/answers /sys/kernel/security/tomoyo/query misses.
package tomoyo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"ndi/internal/config"
)

const (
	BaseDir           = "/sys/kernel/security/tomoyo"
	QueryPath         = BaseDir + "/query"
	DomainPolicyPath  = BaseDir + "/domain_policy"
	ExceptPolicyPath  = BaseDir + "/exception_policy"
	ProfilePath       = BaseDir + "/profile"
	SelfDomainPath    = BaseDir + "/self_domain"
	ProcessStatusPath = BaseDir + "/.process_status"
	decisionTimeout   = 120 * time.Second
	keepaliveInterval = 2 * time.Second
	burstSlice        = 5 * time.Millisecond
	activePollSlice   = 15 * time.Millisecond
	idleSlice         = 100 * time.Millisecond
	burstWindow       = time.Second
	maxInFlight       = 32
	maxFrame          = 2 << 20
	progKeepFallback  = `file execute /prog/\* keep`
)

var defaultBlockExecEnv = []string{
	"LD_PRELOAD",
	"LD_AUDIT",
	"LD_LIBRARY_PATH",
	"GCONV_PATH",
	"BASH_ENV",
	"ENV",
	"SHELLOPTS",
	"BASH_FUNC_*",
	"PYTHONPATH",
	"PYTHONSTARTUP",
	"PYTHONHOME",
	"PYTHONINSPECT",
	"NODE_OPTIONS",
	"PERL5OPT",
	"RUBYOPT",
	"PASSWORD_STORE_DIR",
	"PASSWORD_STORE_GPG_OPTS",
}

func escapeEnvPattern(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= ' ' || c >= 127 || c == '"' || c == '=' || c == '/' {
			return "", false
		}
		switch c {
		case '*':
			b.WriteString(`\*`)
		case '?':
			b.WriteString(`\?`)
		case '\\':
			b.WriteString(`\\`)
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), true
}

func formatExecEnvCondition(vars []string) string {
	if len(vars) == 0 {
		vars = defaultBlockExecEnv
	}
	var parts []string
	for _, v := range vars {
		pat, ok := escapeEnvPattern(v)
		if !ok {
			continue
		}
		parts = append(parts, `exec.envp["`+pat+`"]=NULL`)
	}
	return strings.Join(parts, " ")
}

// AppDomain returns the TOMOYO domain for GUI app name.
func AppDomain(name string) string {
	return "<kernel> /iso/app/" + name
}

// ProjectDomain returns the TOMOYO domain for project name.
func ProjectDomain(name string) string {
	return "<kernel> /iso/project/" + name
}

// ProjectProgDomain returns the TOMOYO domain for program prog inside project name.
func ProjectProgDomain(project, prog string) string {
	return "<kernel> /iso/project/" + project + " /prog/" + prog
}

// ProjectProxyDomain returns the TOMOYO domain for a project running inside its
// isolated proxy network namespace. Only ndi after entering the project's proxy
// netns transitions into this domain, so inet access can be granted in-kernel
// without risking direct host network leaks.
func ProjectProxyDomain(name string) string {
	return "<kernel> /iso/project-proxy/" + name
}

// ProjectProxyProgDomain returns the TOMOYO domain for program prog inside a
// proxied project.
func ProjectProxyProgDomain(project, prog string) string {
	return "<kernel> /iso/project-proxy/" + project + " /prog/" + prog
}

// IsProjectProxyDomain reports whether domain is a proxied project domain (or
// one of its /prog/<prog> subdomains).
func IsProjectProxyDomain(domain string) bool {
	return strings.HasPrefix(domain, "<kernel> /iso/project-proxy/")
}

// IsSessionShell reports whether prog is a project session container or shell
// that spawns arbitrary user programs. Giving such binaries a keep_domain
// /prog/<prog> subdomain traps every child process inside /prog/<prog> and
// blocks per-program transitions (e.g. /prog/agy, /prog/nvim).
func IsSessionShell(prog string, configured []string) bool {
	if len(configured) > 0 {
		for _, s := range configured {
			if s == prog {
				return true
			}
		}
		return false
	}
	switch prog {
	case "tmux", "zsh", "bash", "sh", "dash", "fish", "nu", "env":
		return true
	}
	return false
}

// ParseDomain extracts the scope from a TOMOYO domain string.
// Returns kind ("app" or "project"), name, and optional program.
func ParseDomain(domain string) (kind, name, prog string, ok bool) {
	if strings.HasPrefix(domain, "<kernel> /iso/app/") {
		rest := strings.TrimPrefix(domain, "<kernel> /iso/app/")
		name, _, _ = strings.Cut(rest, " ")
		return "app", name, "", config.ValidName(name)
	}
	var rest string
	switch {
	case strings.HasPrefix(domain, "<kernel> /iso/project/"):
		rest = strings.TrimPrefix(domain, "<kernel> /iso/project/")
	case strings.HasPrefix(domain, "<kernel> /iso/project-proxy/"):
		rest = strings.TrimPrefix(domain, "<kernel> /iso/project-proxy/")
	default:
		return "", "", "", false
	}
	parts := strings.Split(rest, " ")
	name = parts[0]
	if !config.ValidName(name) {
		return "", "", "", false
	}
	if len(parts) >= 2 && strings.HasPrefix(parts[1], "/prog/") {
		p := strings.TrimPrefix(parts[1], "/prog/")
		if config.ValidName(p) {
			prog = p
		}
	}
	return "project", name, prog, true
}

// ProcessDomain queries TOMOYO's .process_status pseudofile for pid's current domain.
// Must be called by a TOMOYO policy manager process (e.g., ndi-daemon).
func ProcessDomain(pid uint32) (string, error) {
	if pid == 0 {
		return "", errors.New("invalid pid 0")
	}
	fd, err := syscall.Open(ProcessStatusPath, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer syscall.Close(fd)

	// Linux security/tomoyo/common.c (tomoyo_read_pid) expects "<pid>\n" or
	// "global-pid <pid>\n" and replies "<pid> <profile> <domainname>".
	if err := writeLine(fd, formatProcessStatusQuery(pid)); err != nil {
		return "", err
	}
	buf := make([]byte, 8192)
	for {
		n, rerr := syscall.Read(fd, buf)
		if rerr == syscall.EINTR {
			continue
		}
		if rerr != nil {
			return "", rerr
		}
		return parseProcessStatus(string(buf[:n]), pid)
	}
}

func formatProcessStatusQuery(pid uint32) string {
	return fmt.Sprintf("global-pid %d\n", pid)
}

func parseProcessStatus(raw string, wantPID uint32) (string, error) {
	want := strconv.FormatUint(uint64(wantPID), 10)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Format from kernel security/tomoyo/common.c:
		// "<pid> <profile> <domainname>" or "PID=<pid> profile=<n> <domainname>"
		first, rest, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		pidToken := strings.TrimPrefix(first, "PID=")
		if pidToken != want {
			continue
		}
		rest = strings.TrimSpace(rest)
		_, dom, ok := strings.Cut(rest, " ")
		if !ok {
			continue
		}
		dom = strings.TrimSpace(dom)
		if strings.HasPrefix(dom, "<kernel>") {
			return dom, nil
		}
	}
	return "", fmt.Errorf("process %d domain not found", wantPID)
}

// Escape encodes a literal path string using TOMOYO octal escaping.
func Escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' {
			b.WriteString(`\\`)
		} else if c <= ' ' || c >= 127 {
			fmt.Fprintf(&b, `\%03o`, c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// Unescape decodes TOMOYO octal escapes back to a regular path string.
func Unescape(s string) string {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			out = append(out, s[i])
			continue
		}
		next := s[i+1]
		if next == '\\' {
			out = append(out, '\\')
			i++
		} else if next >= '0' && next <= '3' && i+3 < len(s) {
			v := (next-'0')*64 + (s[i+2]-'0')*8 + (s[i+3] - '0')
			out = append(out, v)
			i += 3
		} else {
			out = append(out, '\\', next)
			i++
		}
	}
	return string(out)
}

// FilePathArgs returns only the pathname arguments of a TOMOYO file operation.
// Most file operations take a single path (optionally followed by numeric mode,
// uid/gid, or device numbers such as "0755" for mkdir/create/chmod); only link,
// rename, and pivot_root take two pathnames.
func FilePathArgs(op string, args []string) []string {
	if len(args) == 0 {
		return nil
	}
	switch op {
	case "link", "rename", "pivot_root":
		if len(args) >= 2 {
			return args[:2]
		}
	}
	return args[:1]
}

func isDeviceRWOp(op string) bool {
	switch op {
	case "read", "write", "append", "truncate", "getattr", "ioctl":
		return true
	}
	return false
}

// IsGPUFile reports whether path is a GPU / CUDA / DRI device node or directory
// governed by the `gpu` policy directive.
func IsGPUFile(path string) bool {
	p := strings.TrimRight(path, "/")
	switch {
	case p == "/dev/dri" || strings.HasPrefix(p, "/dev/dri/"):
		return true
	case p == "/dev/nvidia-caps" || strings.HasPrefix(p, "/dev/nvidia-caps/"):
		return true
	case p == "/dev/nvidia-caps-imex-channels" || strings.HasPrefix(p, "/dev/nvidia-caps-imex-channels/"):
		return true
	case p == "/dev/kfd":
		return true
	case strings.HasPrefix(p, "/dev/nvidia") && !strings.Contains(p[len("/dev/"):], "/"):
		return true
	}
	return false
}

// IsGPUUnixSocket reports whether a Unix socket address is a GPU / CUDA runtime
// socket governed by the `gpu` policy directive.
func IsGPUUnixSocket(addr string) bool {
	if strings.HasPrefix(addr, "@cuda-uvmfd-") {
		return true
	}
	return addr == "/run/nvidia-persistenced/socket" || addr == "/var/run/nvidia-persistenced/socket"
}

// IsGPURequest reports whether a TOMOYO query corresponds to GPU / CUDA device
// or runtime socket access governed by the `gpu` directive.
func IsGPURequest(qType, op string, args []string) bool {
	if qType == "file" && isDeviceRWOp(op) && len(args) > 0 {
		paths := FilePathArgs(op, args)
		if len(paths) == 0 {
			return false
		}
		for _, p := range paths {
			if !IsGPUFile(p) {
				return false
			}
		}
		return true
	}
	if qType == "network" && len(args) >= 3 && args[0] == "unix" {
		addr := args[2]
		if strings.HasPrefix(addr, "@cuda-uvmfd-") {
			return true
		}
		if (addr == "/run/nvidia-persistenced/socket" || addr == "/var/run/nvidia-persistenced/socket") &&
			args[1] == "stream" && op == "connect" {
			return true
		}
	}
	return false
}

// IsCameraRequest reports whether a TOMOYO query corresponds to camera device
// access governed by the `camera` directive.
func IsCameraRequest(qType, op string, args []string) bool {
	if qType != "file" || len(args) == 0 {
		return false
	}
	paths := FilePathArgs(op, args)
	if len(paths) == 0 {
		return false
	}
	for _, raw := range paths {
		p := strings.TrimRight(raw, "/")
		switch {
		case (strings.HasPrefix(p, "/dev/video") || strings.HasPrefix(p, "/dev/media")) && !strings.Contains(p[len("/dev/"):], "/"):
			if !isDeviceRWOp(op) {
				return false
			}
		case p == "/dev/v4l" || strings.HasPrefix(p, "/dev/v4l/") || p == "/dev/media" || strings.HasPrefix(p, "/dev/media/"):
			if op != "read" && op != "getattr" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// SplitVirtualFSPath splits a TOMOYO non-root filesystem path such as
// "dev(254,0):/tmp/podman/..." or "proc:/sys/net/ipv4" into its "<fs>:"
// prefix and leading-"/" inner path. Regular paths like "/a/b:c/d" return ok=false.
func SplitVirtualFSPath(p string) (prefix, inner string, ok bool) {
	idx := strings.Index(p, ":/")
	if idx <= 0 {
		return "", "", false
	}
	pref := p[:idx+1]
	for i := 0; i < len(pref); i++ {
		c := pref[i]
		if c == '/' || c <= ' ' || c >= 127 {
			return "", "", false
		}
	}
	return pref, p[idx+1:], true
}

func globToTomoyo(raw string, escapeDollar bool) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '$' && escapeDollar:
			b.WriteString(`\$`)
		case c == '*' && i+1 < len(raw) && raw[i+1] == '*':
			// TOMOYO only accepts \{\*\} when immediately preceded and followed by '/'.
			// Anywhere else (e.g. dev(**):/a or /tmp/foo**bar), emit \* so the kernel accepts it.
			prevSlash := i > 0 && raw[i-1] == '/'
			nextSlash := i+2 < len(raw) && raw[i+2] == '/'
			if prevSlash && nextSlash {
				b.WriteString(`\{\*\}`)
			} else {
				b.WriteString(`\*`)
			}
			i++
		case c == '*':
			b.WriteString(`\*`)
		case c == '?':
			b.WriteString(`\?`)
		case c == '\\':
			b.WriteString(`\\`)
		case c <= ' ' || c >= 127:
			fmt.Fprintf(&b, `\%03o`, c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func expandDirSubtree(base string) []string {
	if base == "" {
		return []string{"/", `/\*`, `/\*/`, `/\{\*\}/\*`, `/\{\*\}/\*/`}
	}
	return []string{
		base,
		base + "/",
		base + `/\*`,
		base + `/\*/`,
		base + `/\{\*\}/\*`,
		base + `/\{\*\}/\*/`,
	}
}

func expandInteriorRecursive(pat string) []string {
	const needle = `/\{\*\}/`
	parts := strings.Split(pat, needle)
	if len(parts) == 1 {
		return []string{pat}
	}
	if len(parts)-1 > 4 {
		return []string{strings.Join(parts, "/"), pat}
	}
	out := []string{parts[0]}
	for _, part := range parts[1:] {
		next := make([]string, 0, len(out)*2)
		for _, prefix := range out {
			next = append(next, prefix+"/"+part)
		}
		for _, prefix := range out {
			next = append(next, prefix+needle+part)
		}
		out = next
	}
	return out
}

func expandBaseSubtrees(basePat string) []string {
	bases := expandInteriorRecursive(basePat)
	out := make([]string, 0, len(bases)*6)
	seen := make(map[string]bool, len(bases)*6)
	for _, b := range bases {
		for _, p := range expandDirSubtree(b) {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

// ExpandPathPatterns converts a plain path or glob pattern into TOMOYO pathname patterns.
// Plain paths cover the path itself plus any directory subtree at arbitrary depth.
// Globs support '*' (within or across segments via suffix), '**' (any depth), '?',
// and trailing '/' for recursive wildcard folders (e.g. dev(254,0):/tmp/podman/*/ or .../diff/).
func ExpandPathPatterns(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	// Abstract Unix sockets use standard "@name" notation in plain-text policies;
	// TOMOYO represents the leading NUL byte as \000.
	if strings.HasPrefix(raw, "@") {
		rest := raw[1:]
		var b strings.Builder
		b.WriteString(`\000`)
		for i := 0; i < len(rest); i++ {
			c := rest[i]
			switch {
			case c == '*' && i+1 < len(rest) && rest[i+1] == '*':
				b.WriteString(`\{\*\}`)
				i++
			case c == '*':
				b.WriteString(`\*`)
			case c == '?':
				b.WriteString(`\?`)
			case c == '\\' && strings.HasPrefix(rest[i:], `\000`):
				b.WriteString(`\000`)
				i += 3
			case c == '\\':
				b.WriteString(`\\`)
			case c <= ' ' || c >= 127:
				fmt.Fprintf(&b, `\%03o`, c)
			default:
				b.WriteByte(c)
			}
		}
		pat := b.String()
		if !strings.HasSuffix(pat, `\*`) && !strings.HasSuffix(pat, `\{\*\}`) && !strings.HasSuffix(pat, `\000`) {
			return []string{pat, pat + `\000`}
		}
		return []string{pat}
	}
	// TOMOYO proc:/ and sys:/ rules may use '$' for numeric wildcards (e.g. proc:/$/oom_score_adj).
	escapeDollar := strings.HasPrefix(raw, "proc:/") || strings.HasPrefix(raw, "sys:/")
	if !strings.ContainsAny(raw, "*?") && !(escapeDollar && strings.Contains(raw, "$")) {
		clean := strings.TrimSuffix(filepath.Clean(raw), "/")
		if clean == "" {
			clean = "/"
		}
		esc := Escape(clean)
		// If it already exists as a regular file (not dir), still harmless to allow exact only.
		if st, err := os.Lstat(clean); err == nil && st.Mode().IsRegular() {
			return []string{esc}
		}
		if clean == "/" {
			return expandDirSubtree("")
		}
		return expandDirSubtree(esc)
	}
	// Collapse repeated recursive segments so trailing-glob stripping never leaves dangling /**.
	for strings.Contains(raw, "/**/**") {
		raw = strings.ReplaceAll(raw, "/**/**", "/**")
	}
	// Recursive trailing globs (/**, /**/, /**/*, /*) expand to cover the directory
	// itself plus direct children and arbitrarily nested files/dirs in TOMOYO syntax.
	for _, suf := range []string{"/**/*", "/**/", "/**", "/*"} {
		if strings.HasSuffix(raw, suf) {
			baseRaw := strings.TrimRight(strings.TrimSuffix(raw, suf), "/")
			if baseRaw == "" {
				return expandDirSubtree("")
			}
			return expandBaseSubtrees(globToTomoyo(baseRaw, escapeDollar))
		}
	}
	// A wildcard path ending with "/" explicitly denotes a folder subtree, e.g.
	// dev(254,0):/tmp/podman/storage/graph/overlay/*/ or .../overlay/*/diff/ or dev(*,*):/tmp/podman/.
	if strings.HasSuffix(raw, "/") {
		baseRaw := strings.TrimRight(raw, "/")
		if baseRaw == "" {
			return expandDirSubtree("")
		}
		return expandBaseSubtrees(globToTomoyo(baseRaw, escapeDollar))
	}
	// Trailing "**" not preceded by "/" (e.g. dev(254,0):/tmp/podman**) cannot use bare \{\*\}
	// in TOMOYO; expand as prefix* plus its directory subtree.
	if strings.HasSuffix(raw, "**") {
		baseRaw := strings.TrimSuffix(raw, "**") + "*"
		return expandBaseSubtrees(globToTomoyo(baseRaw, escapeDollar))
	}
	return expandInteriorRecursive(globToTomoyo(raw, escapeDollar))
}

func groupTag(kind, key string) string {
	h := sha256.Sum256([]byte(kind + "\x00" + key))
	return "NDI_" + kind + "_" + hex.EncodeToString(h[:8])
}

// Defaults holds Nix-configured baseline policies merged into every app/project.
type Defaults struct {
	Base     config.Policy
	App      config.Policy
	Project  config.Policy
	Programs map[string]config.Policy
}

// Syncer maintains the exact set of exception & domain lines pushed into the
// kernel so edits or removals in ~/.config/ndi apply live via incremental diff.
type Syncer struct {
	mu       sync.Mutex
	uid      uint32
	home     string
	excepts  map[string]bool
	domains  map[string]map[string]bool // domain -> set of ACL lines
}

func NewSyncer(uid uint32, home string) *Syncer {
	return &Syncer{
		uid:     uid,
		home:    home,
		excepts: make(map[string]bool),
		domains: make(map[string]map[string]bool),
	}
}

// EnsureProfile sets profile 0 (disabled) and profile 1 (enforcing, without
// ioctl/getattr/namespace-mount noise or grant_log spam) live in the kernel.
func (s *Syncer) EnsureProfile() error {
	prof := strings.Join([]string{
		"PROFILE_VERSION=20150505",
		"0-CONFIG={ mode=disabled grant_log=no reject_log=no }",
		"1-CONFIG={ mode=disabled grant_log=no reject_log=yes }",
		"1-CONFIG::file={ mode=enforcing grant_log=no reject_log=yes }",
		"1-CONFIG::file::ioctl={ mode=disabled grant_log=no reject_log=no }",
		"1-CONFIG::file::getattr={ mode=disabled grant_log=no reject_log=no }",
		"1-CONFIG::file::mount={ mode=disabled grant_log=no reject_log=no }",
		"1-CONFIG::file::unmount={ mode=disabled grant_log=no reject_log=no }",
		"1-CONFIG::file::pivot_root={ mode=disabled grant_log=no reject_log=no }",
		"1-CONFIG::file::chroot={ mode=disabled grant_log=no reject_log=no }",
		"1-CONFIG::network={ mode=enforcing grant_log=no reject_log=yes }",
		"",
	}, "\n")
	return writePolicy(ProfilePath, prof)
}

func isVirtualProgPath(raw string) bool {
	c := strings.TrimSuffix(filepath.Clean(strings.TrimSpace(raw)), "/")
	return c == "/prog" || strings.HasPrefix(c, "/prog/")
}

// Compile builds the desired exception_policy and domain_policy sets for st + defs.
func (s *Syncer) Compile(st config.Store, defs Defaults) (map[string]bool, map[string]map[string]bool) {
	newExcepts := make(map[string]bool)
	newDomains := make(map[string]map[string]bool)

	addExcept := func(line string) { newExcepts[line] = true }
	addDom := func(dom, line string) {
		if newDomains[dom] == nil {
			newDomains[dom] = make(map[string]bool)
		}
		newDomains[dom][line] = true
	}

	// Memoize ExpandPathPatterns per Compile so repeated paths across projects/programs
	// only trigger one os.Lstat instead of tens of thousands.
	patCache := make(map[string][]string)
	expandCached := func(raw string) []string {
		if pats, ok := patCache[raw]; ok {
			return pats
		}
		pats := ExpandPathPatterns(raw)
		patCache[raw] = pats
		return pats
	}

	addPathGroup := func(grp string, paths ...[]string) bool {
		has := false
		for _, list := range paths {
			for _, r := range list {
				if isVirtualProgPath(r) {
					// /prog/* is TOMOYO's virtual aggregator namespace, handled explicitly
					// by guarded `file execute /prog/<prog>` + `progKeepFallback`. Allowing
					// legacy `ro /prog` into @NDI_RO_* would shadow incremental transitions.
					continue
				}
				for _, pat := range expandCached(r) {
					addExcept("path_group " + grp + " " + pat)
					has = true
				}
			}
		}
		return has
	}

	// 1. Shared baseline path groups (read-only OS & virtual objects).
	// NOTE: Never expand "/" recursively — only allow literal "/" so
	// readdir("/") works without exposing /home or other user directories.
	addExcept("path_group NDI_BASE_RO /")
	baseRO := defs.Base.RO
	if len(baseRO) == 0 {
		baseRO = []string{
			"/nix/store", "/etc", "/proc", "/sys",
			"/run/current-system", "/run/wrappers",
			"/run/opengl-driver", "/run/opengl-driver-32",
			"/run/systemd/resolve", "/run/udev",
			"/bin", "/usr", "/lib", "/lib64",
		}
	}
	for _, p := range baseRO {
		if p == "/" {
			continue
		}
		for _, pat := range expandCached(p) {
			addExcept("path_group NDI_BASE_RO " + pat)
		}
	}
	for _, pat := range []string{
		`proc:/`, `proc:/\*`, `proc:/\*/`, `proc:/\{\*\}/\*`, `proc:/\{\*\}/\*/`,
		`sys:/`, `sys:/\*`, `sys:/\*/`, `sys:/\{\*\}/\*`, `sys:/\{\*\}/\*/`,
		`sysfs:/`, `sysfs:/\*`, `sysfs:/\*/`, `sysfs:/\{\*\}/\*`, `sysfs:/\{\*\}/\*/`,
	} {
		addExcept("path_group NDI_BASE_RO " + pat)
	}
	// Process-inherent virtual kernel objects + configured base RW devices/proc knobs.
	for _, pat := range []string{
		`devpts:/`, `devpts:/\*`, `devpts:/\*/`, `devpts:/\{\*\}/\*`, `devpts:/\{\*\}/\*/`, `devpts:/ptmx`,
		`pipe:[\*]`, `socket:[\*]`, `anon_inode:[\*]`,
		`net:[\*]`, `mnt:[\*]`, `user:[\*]`, `uts:[\*]`, `ipc:[\*]`,
		`pid:[\*]`, `pid_for_children:[\*]`, `cgroup:[\*]`, `time:[\*]`, `time_for_children:[\*]`,
		`/memfd:\*`, `memfd:\*`, `/memfd:/\*`, `memfd:/\*`,
		`/memfd:/\{\*\}/\*`, `memfd:/\{\*\}/\*`,
		`proc:/self/\*`, `proc:/self/\*/`, `proc:/self/\{\*\}/\*`, `proc:/self/\{\*\}/\*/`,
		`proc:/thread-self/\*`, `proc:/thread-self/\*/`, `proc:/thread-self/\{\*\}/\*`, `proc:/thread-self/\{\*\}/\*/`,
	} {
		addExcept("path_group NDI_BASE_RW " + pat)
	}
	baseRW := defs.Base.RW
	if len(baseRW) == 0 {
		baseRW = []string{
			"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom",
			"/dev/tty", "/dev/ptmx", "/dev/pts/*", "/dev/shm/*",
			"proc:/$/uid_map", "proc:/$/gid_map", "proc:/$/setgroups",
			"proc:/$/oom_score_adj", "proc:/$/oom_adj", "proc:/$/clear_refs",
			"proc:/$/task/$/comm",
		}
	}
	for _, p := range baseRW {
		for _, pat := range expandCached(p) {
			addExcept("path_group NDI_BASE_RW " + pat)
		}
	}
	baseUnix := defs.Base.Unix
	if len(baseUnix) == 0 {
		baseUnix = []string{"/var/run/nscd/socket", "/run/nscd/socket"}
	}

	// Shared default path groups for apps and projects so shared defaults are
	// emitted once rather than duplicated across every (project x program) pair.
	hasAppDefRO := addPathGroup("NDI_APP_DEF_RO", defs.App.RO)
	hasAppDefRW := addPathGroup("NDI_APP_DEF_RW", defs.App.RW)
	hasProjDefRO := addPathGroup("NDI_PROJ_DEF_RO", defs.Project.RO)
	hasProjDefRW := addPathGroup("NDI_PROJ_DEF_RW", defs.Project.RW)

	// Shared per-program path groups (defs.Programs + st.Programs) emitted once
	// globally instead of once per project.
	globalProgs := make(map[string]bool, len(defs.Programs)+len(st.Programs))
	for prog := range defs.Programs {
		globalProgs[prog] = true
	}
	for prog := range st.Programs {
		globalProgs[prog] = true
	}
	globalProgROGrp := make(map[string]string)
	globalProgRWGrp := make(map[string]string)
	for _, prog := range config.SortedKeys(globalProgs) {
		if IsSessionShell(prog, defs.Base.SessionShells) {
			continue
		}
		roGrp := groupTag("RO", "prog/"+prog)
		if addPathGroup(roGrp, defs.Programs[prog].RO, st.Programs[prog].RO) {
			globalProgROGrp[prog] = roGrp
		}
		rwGrp := groupTag("RW", "prog/"+prog)
		if addPathGroup(rwGrp, defs.Programs[prog].RW, st.Programs[prog].RW) {
			globalProgRWGrp[prog] = rwGrp
		}
	}

	// Helper to emit file/network rules for a single domain referencing layered path groups.
	emitDomain := func(dom string, p config.Policy, roGroups, rwGroups, extraUnix []string, isApp, proxyNetns bool) {
		addDom(dom, "use_profile 1")
		addDom(dom, "file read/execute @NDI_BASE_RO")
		addDom(dom, progKeepFallback)
		addDom(dom, "file read/write/append/unlink/rmdir/truncate/execute/symlink @NDI_BASE_RW")
		addDom(dom, "file create/mkdir/mkfifo/mksock @NDI_BASE_RW 0-07777")
		addDom(dom, "file chmod @NDI_BASE_RW 0-07777")
		addDom(dom, "file chown/chgrp @NDI_BASE_RW 0-0xffffffff")
		addDom(dom, "file link/rename @NDI_BASE_RW @NDI_BASE_RW")
		// Linux Unix autobind/unnamed sockets carry no host path or named abstract socket.
		addDom(dom, "network unix stream bind/listen/connect anonymous")
		addDom(dom, "network unix dgram bind/send anonymous")
		addDom(dom, "network unix seqpacket bind/listen/connect anonymous")
		for _, u := range baseUnix {
			for _, pat := range expandCached(u) {
				addDom(dom, "network unix stream connect "+pat)
				addDom(dom, "network unix dgram send "+pat)
			}
		}
		addDom(dom, fmt.Sprintf("network unix stream connect /run/user/%d/ndi-gpg-agent.sock", s.uid))
		if !isApp {
			addDom(dom, fmt.Sprintf("network unix stream connect /run/user/%d/ndi-agent-broker.sock", s.uid))
		}

		if isApp {
			// GUI apps run inside bwrap with private /tmp, private /dev/shm,
			// private /run/ndi-rt (XDG_RUNTIME_DIR) tmpfs, and private PID namespace.
			// /newroot and /oldroot only exist inside nested bwrap (NixOS buildFHSEnv / AppImage).
			// /run/ndi-rt does not exist on the host, so allowing RW inside it cannot
			// touch host /run/user/<uid> even for usesOwnBwrap apps.
			runUser := fmt.Sprintf("/run/user/%d", s.uid)
			for _, base := range []string{"/tmp", "/run/ndi-rt", "/newroot", "/oldroot", "/etc/ld.so.*", runUser + "/dconf", runUser + "/pulse"} {
				for _, pat := range expandCached(base) {
					addExcept("path_group NDI_APP_TMP " + pat)
				}
			}
			addDom(dom, "file read/write/append/unlink/rmdir/truncate/execute/symlink @NDI_APP_TMP")
			addDom(dom, "file create/mkdir/mkfifo/mksock @NDI_APP_TMP 0-07777")
			addDom(dom, "file chmod @NDI_APP_TMP 0-07777")
			addDom(dom, "file chown/chgrp @NDI_APP_TMP 0-0xffffffff")
			addDom(dom, "file link/rename @NDI_APP_TMP @NDI_APP_TMP")
			addDom(dom, `network unix stream bind/listen/connect /tmp/\*`)
			addDom(dom, `network unix stream bind/listen/connect /tmp/\{\*\}/\*`)
			addDom(dom, `network unix dgram bind/send /tmp/\*`)
			addDom(dom, `network unix dgram bind/send /tmp/\{\*\}/\*`)
			addDom(dom, `network unix stream bind/listen/connect /run/ndi-rt/\*`)
			addDom(dom, `network unix stream bind/listen/connect /run/ndi-rt/\{\*\}/\*`)
			addDom(dom, `network unix dgram bind/send /run/ndi-rt/\*`)
			addDom(dom, `network unix dgram bind/send /run/ndi-rt/\{\*\}/\*`)
			addDom(dom, `network unix seqpacket bind/listen/connect /run/ndi-rt/\*`)
			addDom(dom, `network unix seqpacket bind/listen/connect /run/ndi-rt/\{\*\}/\*`)
			addDom(dom, "network unix dgram send /dev/log")
			addDom(dom, "network unix dgram send /var/run/log")
			addDom(dom, "network unix dgram send /var/run/syslog")
			addDom(dom, "network unix dgram send /run/systemd/journal/dev-log")
			addDom(dom, fmt.Sprintf(`network unix stream connect /run/user/%d/wayland-\*`, s.uid))
			addDom(dom, fmt.Sprintf("network unix stream connect /run/user/%d/bus", s.uid))
			addDom(dom, fmt.Sprintf(`network unix stream connect /run/user/%d/ndi-app-\*/\*`, s.uid))
			addDom(dom, "network unix stream connect /run/udev/control")
			if p.Audio || p.Camera {
				addDom(dom, fmt.Sprintf("network unix stream connect /run/user/%d/pipewire-0", s.uid))
			}
			if p.Audio {
				addDom(dom, fmt.Sprintf("network unix stream connect /run/user/%d/pulse/native", s.uid))
				addDom(dom, "network unix stream connect /var/run/pulse/native")
			}
		}
		if p.GPU && !p.DenyGPU {
			addDom(dom, `file read /dev/dri/`)
			addDom(dom, `file read /dev/dri/\*/`)
			addDom(dom, `file read /dev/dri/\{\*\}/\*/`)
			addDom(dom, `file read/write/append/truncate /dev/dri/\*`)
			addDom(dom, `file read/write/append/truncate /dev/dri/\{\*\}/\*`)
			addDom(dom, `file read/write/append/truncate /dev/nvidia\*`)
			addDom(dom, `file read /dev/nvidia-caps/`)
			addDom(dom, `file read/write/append/truncate /dev/nvidia-caps/\*`)
			addDom(dom, `file read /dev/nvidia-caps-imex-channels/`)
			addDom(dom, `file read/write/append/truncate /dev/nvidia-caps-imex-channels/\*`)
			addDom(dom, `file read/write/append/truncate /dev/kfd`)
			addDom(dom, `network unix stream bind/listen/connect \000cuda-uvmfd-\*`)
			addDom(dom, `network unix dgram bind/send \000cuda-uvmfd-\*`)
			addDom(dom, `network unix seqpacket bind/listen/connect \000cuda-uvmfd-\*`)
			addDom(dom, `network unix stream connect /run/nvidia-persistenced/socket`)
			addDom(dom, `network unix stream connect /var/run/nvidia-persistenced/socket`)
		}
		if p.Camera {
			addDom(dom, `file read/write/append/truncate /dev/video\*`)
			addDom(dom, `file read/write/append/truncate /dev/media\*`)
			addDom(dom, `file read /dev/v4l/\*`)
			addDom(dom, `file read /dev/v4l/\{\*\}/\*`)
			addDom(dom, `file read /dev/media/\*`)
			addDom(dom, `file read /dev/media/\{\*\}/\*`)
		}

		for _, roGrp := range roGroups {
			addDom(dom, "file read/execute @"+roGrp)
		}

		for _, rwGrp := range rwGroups {
			addDom(dom, "file read/write/append/unlink/rmdir/truncate/execute/symlink @"+rwGrp)
			addDom(dom, "file create/mkdir/mkfifo/mksock @"+rwGrp+" 0-07777")
			addDom(dom, "file mkchar @"+rwGrp+" 0-07777 0 0")
			addDom(dom, "file chmod @"+rwGrp+" 0-07777")
			addDom(dom, "file chown/chgrp @"+rwGrp+" 0-0xffffffff")
		}
		// Allow cross-group link/rename across all RW groups of this domain
		// (plus NDI_BASE_RW, and NDI_APP_TMP for GUI apps).
		for _, g1 := range rwGroups {
			for _, g2 := range rwGroups {
				addDom(dom, "file link/rename @"+g1+" @"+g2)
			}
			addDom(dom, "file link/rename @NDI_BASE_RW @"+g1)
			addDom(dom, "file link/rename @"+g1+" @NDI_BASE_RW")
			if isApp {
				addDom(dom, "file link/rename @NDI_APP_TMP @"+g1)
				addDom(dom, "file link/rename @"+g1+" @NDI_APP_TMP")
			}
		}

		for _, u := range append(append([]string(nil), extraUnix...), p.Unix...) {
			for _, pat := range expandCached(u) {
				addDom(dom, "network unix stream bind/listen/connect "+pat)
				addDom(dom, "network unix dgram bind/send "+pat)
				addDom(dom, "network unix seqpacket bind/listen/connect "+pat)
			}
		}
		if p.Internet || (proxyNetns && !p.DenyInternet) {
			addDom(dom, "network inet stream bind/listen/connect 0.0.0.0-255.255.255.255 0-65535")
			addDom(dom, "network inet dgram bind/send 0.0.0.0-255.255.255.255 0-65535")
			addDom(dom, "network inet stream bind/listen/connect ::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 0-65535")
			addDom(dom, "network inet dgram bind/send ::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 0-65535")
		} else if p.Localhost || p.HostLocalhost {
			addDom(dom, "network inet stream bind/listen/connect 127.0.0.1 0-65535")
			addDom(dom, "network inet dgram bind/send 127.0.0.1 0-65535")
			addDom(dom, "network inet stream bind/listen/connect ::1 0-65535")
			addDom(dom, "network inet dgram bind/send ::1 0-65535")
		}
	}

	// 2. GUI Apps
	for _, app := range config.SortedKeys(st.Apps) {
		appPol := st.Apps[app]
		p := config.Merge(defs.App, appPol)
		dom := AppDomain(app)
		addDom("<kernel>", "task manual_domain_transition "+dom)
		addExcept("keep_domain any from " + dom)

		appHome := filepath.Join(s.home, ".local/share/ndi/homes", app)
		appDocDir := filepath.Join(fmt.Sprintf("/run/user/%d/doc/by-app", s.uid), config.DocAppID(app))

		var roGroups, rwGroups []string
		if hasAppDefRO {
			roGroups = append(roGroups, "NDI_APP_DEF_RO")
		}
		if roGrp := groupTag("RO", "app/"+app); addPathGroup(roGrp, appPol.RO) {
			roGroups = append(roGroups, roGrp)
		}
		if hasAppDefRW {
			rwGroups = append(rwGroups, "NDI_APP_DEF_RW")
		}
		if rwGrp := groupTag("RW", "app/"+app); addPathGroup(rwGrp, []string{appHome, appDocDir}, appPol.RW) {
			rwGroups = append(rwGroups, rwGrp)
		}
		// Inside bwrap, appHome and appDocDir are mounted at their canonical paths,
		// so TOMOYO sees identical paths for both bwrap and usesOwnBwrap apps.
		emitDomain(dom, p, roGroups, rwGroups, nil, true, false)
	}

	// 3. CLI Projects + per-project-program subdomains (both direct and proxy-netns domains)
	envCond := formatExecEnvCondition(defs.Base.BlockExecEnv)
	for _, name := range config.SortedKeys(st.Projects) {
		proj := st.Projects[name]
		base := config.Merge(defs.Project, proj.Base)
		dom := ProjectDomain(name)
		proxyDom := ProjectProxyDomain(name)
		addDom("<kernel>", "task manual_domain_transition "+dom)
		addExcept("keep_domain any from " + dom)
		addDom("<kernel>", "task manual_domain_transition "+proxyDom)
		addExcept("keep_domain any from " + proxyDom)

		projTmp := filepath.Join("/tmp/ndi", "project-"+name)
		projState := filepath.Join(s.home, ".local/state/ndi/projects", name)
		extraRW := []string{projTmp, projState}
		if base.Root != "" {
			extraRW = append(extraRW, base.Root)
		}
		extraUnix := []string{projTmp + "/*", projState + "/*"}

		progSet := make(map[string]bool, len(proj.Programs)+len(st.Programs)+len(defs.Programs))
		for prog := range defs.Programs {
			progSet[prog] = true
		}
		for prog := range st.Programs {
			progSet[prog] = true
		}
		for prog := range proj.Programs {
			progSet[prog] = true
		}
		// Fold any legacy tmux/shell program rules into the project base domain
		// instead of creating a /prog/<shell> subdomain that would trap all children.
		var shellRO, shellRW []string
		for _, prog := range config.SortedKeys(progSet) {
			if IsSessionShell(prog, defs.Base.SessionShells) {
				for _, sp := range []config.Policy{defs.Programs[prog], st.Programs[prog], proj.Programs[prog]} {
					base = config.Merge(base, sp)
					shellRO = append(shellRO, sp.RO...)
					shellRW = append(shellRW, sp.RW...)
				}
			}
		}

		var projROGroups, projRWGroups []string
		if hasProjDefRO {
			projROGroups = append(projROGroups, "NDI_PROJ_DEF_RO")
		}
		if projROGrp := groupTag("RO", "proj/"+name); addPathGroup(projROGrp, proj.Base.RO, shellRO) {
			projROGroups = append(projROGroups, projROGrp)
		}
		if hasProjDefRW {
			projRWGroups = append(projRWGroups, "NDI_PROJ_DEF_RW")
		}
		if projRWGrp := groupTag("RW", "proj/"+name); addPathGroup(projRWGrp, extraRW, proj.Base.RW, shellRW) {
			projRWGroups = append(projRWGroups, projRWGrp)
		}

		emitDomain(dom, base, projROGroups, projRWGroups, extraUnix, false, false)
		emitDomain(proxyDom, base, projROGroups, projRWGroups, extraUnix, false, true)

		for _, prog := range config.SortedKeys(progSet) {
			if IsSessionShell(prog, defs.Base.SessionShells) {
				continue
			}
			merged := config.Merge(base, defs.Programs[prog])
			merged = config.Merge(merged, st.Programs[prog])
			merged = config.Merge(merged, proj.Programs[prog])
			progDom := ProjectProgDomain(name, prog)
			proxyProgDom := ProjectProxyProgDomain(name, prog)
			escProg := Escape(prog)
			// Map any Nix store version of <prog> (bin/, libexec/, or .<prog>-wrapped) to /prog/<prog>.
			addExcept(fmt.Sprintf(`aggregator /nix/store/\{\*\}/%s /prog/%s`, escProg, escProg))
			addExcept(fmt.Sprintf(`aggregator /nix/store/\{\*\}/.%s-wrapped /prog/%s`, escProg, escProg))
			// Only transition from the project base domain into /prog/<prog> when
			// code-injection env vars (LD_PRELOAD, BASH_ENV, PYTHONPATH, ...) are unset;
			// dirty environments fall through to `file execute /prog/\* keep` and stay
			// in the unprivileged project base domain.
			transRule := fmt.Sprintf("file execute /prog/%s /prog/%s", escProg, escProg)
			if envCond != "" {
				transRule += " " + envCond
			}

			subROGroups := append([]string(nil), projROGroups...)
			if g, ok := globalProgROGrp[prog]; ok {
				subROGroups = append(subROGroups, g)
			}
			if pp, ok := proj.Programs[prog]; ok && len(pp.RO) > 0 {
				if g := groupTag("RO", "proj/"+name+"/"+prog); addPathGroup(g, pp.RO) {
					subROGroups = append(subROGroups, g)
				}
			}

			subRWGroups := append([]string(nil), projRWGroups...)
			if g, ok := globalProgRWGrp[prog]; ok {
				subRWGroups = append(subRWGroups, g)
			}
			if pp, ok := proj.Programs[prog]; ok && len(pp.RW) > 0 {
				if g := groupTag("RW", "proj/"+name+"/"+prog); addPathGroup(g, pp.RW) {
					subRWGroups = append(subRWGroups, g)
				}
			}

			addDom(dom, transRule)
			addExcept("keep_domain any from " + progDom)
			emitDomain(progDom, merged, subROGroups, subRWGroups, extraUnix, false, false)

			addDom(proxyDom, transRule)
			addExcept("keep_domain any from " + proxyProgDom)
			emitDomain(proxyProgDom, merged, subROGroups, subRWGroups, extraUnix, false, true)
		}
	}

	return newExcepts, newDomains
}

// SeedFromKernel loads existing ndi-managed exception_policy lines and
// /prog/* domain transition ACLs from the live kernel so that restarting
// ndi-daemon without rebooting cleanly reconciles (deletes) stale kernel rules
// such as legacy path_group /prog/* entries or old no_keep_domain directives.
func (s *Syncer) SeedFromKernel() (exceptCount, domRuleCount int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if raw, rerr := os.ReadFile(ExceptPolicyPath); rerr == nil {
		for line := range parseKernelExceptionPolicy(string(raw)) {
			s.excepts[line] = true
			exceptCount++
		}
	} else {
		err = fmt.Errorf("read exception_policy: %w", rerr)
	}

	if raw, rerr := os.ReadFile(DomainPolicyPath); rerr == nil {
		for dom, rules := range parseKernelDomainPolicy(string(raw)) {
			if s.domains[dom] == nil {
				s.domains[dom] = make(map[string]bool)
			}
			for rule := range rules {
				s.domains[dom][rule] = true
				domRuleCount++
			}
		}
	} else if err == nil {
		err = fmt.Errorf("read domain_policy: %w", rerr)
	}

	return exceptCount, domRuleCount, err
}

func isManagedExceptLine(line string) bool {
	switch {
	case strings.HasPrefix(line, "path_group NDI_"):
		return true
	case strings.HasPrefix(line, "aggregator /nix/store/") && strings.Contains(line, " /prog/"):
		return true
	case strings.HasPrefix(line, "no_keep_domain /prog/") && strings.Contains(line, " from <kernel> /iso/"):
		return true
	case strings.HasPrefix(line, "keep_domain any from <kernel> /iso/"):
		return true
	}
	return false
}

func parseKernelExceptionPolicy(raw string) map[string]bool {
	out := make(map[string]bool)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "<kernel> ")
		if isManagedExceptLine(line) {
			out[line] = true
		}
	}
	return out
}

func parseKernelDomainPolicy(raw string) map[string]map[string]bool {
	out := make(map[string]map[string]bool)
	var curDom string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "<kernel>") {
			if strings.HasPrefix(line, "<kernel> /iso/") {
				curDom = line
			} else {
				curDom = ""
			}
			continue
		}
		if curDom == "" {
			continue
		}
		if strings.HasPrefix(line, "file execute /prog/") {
			if out[curDom] == nil {
				out[curDom] = make(map[string]bool)
			}
			out[curDom][line] = true
		}
	}
	return out
}

// Sync compiles the entire Store into TOMOYO exception_policy & domain_policy
// and applies only the diff (adds + deletes) to the live kernel.
func (s *Syncer) Sync(st config.Store, defs Defaults) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	newExcepts, newDomains := s.Compile(st, defs)

	// 4. Diff and push exception_policy (adds first, then deletes of stale lines).
	var exBuf strings.Builder
	for line := range newExcepts {
		if !s.excepts[line] {
			exBuf.WriteString(line)
			exBuf.WriteByte('\n')
		}
	}
	for line := range s.excepts {
		if !newExcepts[line] {
			exBuf.WriteString("delete ")
			exBuf.WriteString(line)
			exBuf.WriteByte('\n')
		}
	}
	if exBuf.Len() > 0 {
		if err := writePolicy(ExceptPolicyPath, exBuf.String()); err != nil {
			return fmt.Errorf("write exception_policy: %w", err)
		}
	}
	s.excepts = newExcepts

	// 5. Diff and push domain_policy.
	var domBuf strings.Builder
	allDoms := make(map[string]bool)
	for d := range newDomains {
		allDoms[d] = true
	}
	for d := range s.domains {
		allDoms[d] = true
	}
	for _, d := range config.SortedKeys(allDoms) {
		ops := diffDomainOps(s.domains[d], newDomains[d])
		if len(ops) == 0 {
			continue
		}
		domBuf.WriteString(d)
		domBuf.WriteByte('\n')
		for _, op := range ops {
			domBuf.WriteString(op)
			domBuf.WriteByte('\n')
		}
		domBuf.WriteByte('\n')
	}
	if domBuf.Len() > 0 {
		if err := writePolicy(DomainPolicyPath, domBuf.String()); err != nil {
			return fmt.Errorf("write domain_policy: %w", err)
		}
	}
	s.domains = newDomains
	return nil
}

func isProgTransitionRule(line string) bool {
	return strings.HasPrefix(line, "file execute /prog/") && line != progKeepFallback
}

// diffDomainOps computes ordered domain_policy lines to transform oldSet into newSet.
// Conditional `/prog/<prog>` transition rules are always placed BEFORE the
// unconditional `file execute /prog/\* keep` fallback; when new transition rules
// are added incrementally, any existing fallback is deleted and re-appended last
// so kernel ACL list order stays exact.
func diffDomainOps(oldSet, newSet map[string]bool) []string {
	var ops []string
	if newSet["use_profile 1"] && !oldSet["use_profile 1"] {
		ops = append(ops, "use_profile 1")
	}

	var deletes, transitions, normals []string
	for line := range oldSet {
		if !newSet[line] && !strings.HasPrefix(line, "use_profile ") {
			deletes = append(deletes, line)
		}
	}
	for line := range newSet {
		if line == "use_profile 1" || line == progKeepFallback {
			continue
		}
		if !oldSet[line] {
			if isProgTransitionRule(line) {
				transitions = append(transitions, line)
			} else {
				normals = append(normals, line)
			}
		}
	}

	sort.Strings(deletes)
	sort.Strings(transitions)
	sort.Strings(normals)

	reemitFallback := len(transitions) > 0 && oldSet[progKeepFallback] && newSet[progKeepFallback]
	for _, line := range deletes {
		ops = append(ops, "delete "+line)
	}
	if reemitFallback {
		ops = append(ops, "delete "+progKeepFallback)
	}
	ops = append(ops, transitions...)
	ops = append(ops, normals...)
	if newSet[progKeepFallback] && (!oldSet[progKeepFallback] || reemitFallback) {
		ops = append(ops, progKeepFallback)
	}
	return ops
}

func writePolicy(path, body string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(body)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

// Request represents one kernel query from /sys/kernel/security/tomoyo/query.
type Request struct {
	ID        uint32
	Domain    string
	PID       uint32
	UID       uint32
	Type      string // "file" or "network"
	Operation string
	Args      []string // unescaped paths or network fields
}

type qPending struct {
	cancel   context.CancelFunc
	deadline time.Time
}

type qResult struct {
	id      uint32
	pending *qPending
	allow   bool
}

func waitReadable(fd int, timeout time.Duration) (bool, error) {
	var set syscall.FdSet
	if fd < 0 || fd >= len(set.Bits)*64 {
		return false, errors.New("tomoyo: query fd out of select range")
	}
	set.Bits[fd/64] |= 1 << (uint(fd) % 64)
	tv := syscall.NsecToTimeval(timeout.Nanoseconds())
	n, err := syscall.Select(fd+1, &set, nil, nil, &tv)
	if err == syscall.EINTR {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func writeLine(fd int, line string) error {
	b := []byte(line)
	for len(b) > 0 {
		n, err := syscall.Write(fd, b)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// RunQueryLoop opens /sys/kernel/security/tomoyo/query and dispatches every
// kernel policy miss concurrently to decide.
func RunQueryLoop(ctx context.Context, decide func(context.Context, Request) bool) error {
	fd, err := syscall.Open(QueryPath, syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", QueryPath, err)
	}
	defer syscall.Close(fd)

	if err := writeLine(fd, "\n"); err != nil {
		return fmt.Errorf("authorize query manager: %w", err)
	}

	pending := make(map[uint32]*qPending)
	defer func() {
		for _, p := range pending {
			p.cancel()
		}
	}()
	results := make(chan qResult, maxInFlight)
	active := 0
	keepalive := time.NewTicker(keepaliveInterval)
	defer keepalive.Stop()
	activePoll := time.NewTicker(activePollSlice)
	defer activePoll.Stop()
	buf := make([]byte, 65536)
	var frame []byte
	lastActivity := time.Now()

	answer := func(id uint32, allow bool) error {
		code := 2
		if allow {
			code = 1
		}
		return writeLine(fd, fmt.Sprintf("A%d=%d\n", id, code))
	}

	expire := func() error {
		now := time.Now()
		for id, p := range pending {
			if !now.Before(p.deadline) {
				delete(pending, id)
				p.cancel()
				if err := answer(id, false); err != nil {
					return err
				}
			}
		}
		return nil
	}

	drain := func() (int, error) {
		added := 0
		for range 64 {
			n, rerr := syscall.Read(fd, buf)
			if rerr == syscall.EINTR {
				continue
			}
			if rerr == syscall.EAGAIN {
				break
			}
			if rerr != nil {
				return added, rerr
			}
			if n == 0 {
				break
			}
			frame = append(frame, buf[:n]...)
			for {
				end := bytes.IndexByte(frame, 0)
				if end < 0 {
					if len(frame) > maxFrame {
						return added, errors.New("query frame too large")
					}
					break
				}
				req, idOK, perr := parseQuery(string(frame[:end]))
				frame = frame[end+1:]
				if !idOK {
					continue
				}
				if _, dup := pending[req.ID]; dup {
					continue
				}
				if perr != nil || active >= maxInFlight || ctx.Err() != nil {
					if err := answer(req.ID, false); err != nil {
						return added, err
					}
					continue
				}
				dl := time.Now().Add(decisionTimeout)
				rctx, cancel := context.WithDeadline(ctx, dl)
				p := &qPending{cancel: cancel, deadline: dl}
				pending[req.ID] = p
				active++
				added++
				go func(req Request, p *qPending) {
					ok := false
					defer func() {
						if recover() != nil {
							ok = false
						}
						results <- qResult{id: req.ID, pending: p, allow: ok}
					}()
					ok = decide(rctx, req) && rctx.Err() == nil
				}(req, p)
			}
		}
		return added, nil
	}

	for {
		if active == 0 {
			slice := idleSlice
			if time.Since(lastActivity) < burstWindow {
				slice = burstSlice
			}
			ready, err := waitReadable(fd, slice)
			if err != nil {
				return err
			}
			if ready {
				n, err := drain()
				if err != nil {
					return err
				}
				if n > 0 {
					lastActivity = time.Now()
				}
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-keepalive.C:
				if err := expire(); err != nil {
					return err
				}
				if err := writeLine(fd, "\n"); err != nil {
					return err
				}
			default:
			}
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-keepalive.C:
			if err := expire(); err != nil {
				return err
			}
			if err := writeLine(fd, "\n"); err != nil {
				return err
			}
			if _, err := drain(); err != nil {
				return err
			}
		case r := <-results:
			active--
			p := pending[r.id]
			if p != r.pending {
				continue
			}
			delete(pending, r.id)
			p.cancel()
			allow := r.allow && ctx.Err() == nil && time.Now().Before(p.deadline)
			if err := answer(r.id, allow); err != nil {
				return err
			}
			lastActivity = time.Now()
		case <-activePoll.C:
			if _, err := drain(); err != nil {
				return err
			}
		}
	}
}

var headerRe = regexp.MustCompile(`\(global-pid=([0-9]+)\) task=\{[^}]*\buid=([0-9]+)\b`)

func parseQuery(frame string) (Request, bool, error) {
	var req Request
	lines := strings.Split(frame, "\n")
	if len(lines) < 4 || !strings.HasPrefix(lines[0], "Q") {
		return req, false, errors.New("malformed query")
	}
	idStr, _, ok := strings.Cut(strings.TrimPrefix(lines[0], "Q"), "-")
	if !ok {
		return req, false, errors.New("missing query id")
	}
	id, err := strconv.ParseUint(idStr, 10, 32)
	if err != nil {
		return req, false, err
	}
	req.ID = uint32(id)

	m := headerRe.FindStringSubmatch(lines[1])
	if m == nil {
		return req, true, errors.New("malformed header")
	}
	pid, err1 := strconv.ParseUint(m[1], 10, 32)
	uid, err2 := strconv.ParseUint(m[2], 10, 32)
	if err1 != nil || err2 != nil {
		return req, true, errors.New("bad pid/uid")
	}
	req.PID, req.UID = uint32(pid), uint32(uid)
	req.Domain = lines[2]

	fields := strings.Fields(lines[3])
	if len(fields) < 3 {
		return req, true, errors.New("short op")
	}
	req.Type = fields[0]
	switch req.Type {
	case "file":
		req.Operation = fields[1]
		for _, a := range fields[2:] {
			req.Args = append(req.Args, Unescape(a))
		}
	case "network":
		if len(fields) < 5 {
			return req, true, errors.New("short network op")
		}
		req.Operation = fields[3]
		req.Args = append(req.Args, fields[1], fields[2])
		for _, a := range fields[4:] {
			u := Unescape(a)
			// TOMOYO encodes abstract Unix sockets with a leading \000 (NUL byte).
			// Convert to standard "@" notation, strip trailing NUL padding (e.g.
			// CUDA UVM @"cuda-uvmfd-<id>\0"), and escape any interior NULs so
			// argv/config files never contain raw NUL bytes.
			if fields[1] == "unix" && strings.HasPrefix(u, "\x00") {
				rest := strings.TrimRight(u[1:], "\x00")
				rest = strings.ReplaceAll(rest, "\x00", `\000`)
				u = "@" + rest
			}
			req.Args = append(req.Args, u)
		}
		if fields[1] == "inet" && len(req.Args) >= 3 {
			if _, err := netip.ParseAddr(req.Args[2]); err != nil {
				log.Printf("tomoyo: weird inet addr %q", req.Args[2])
			}
		}
	default:
		return req, true, errors.New("unsupported type")
	}
	return req, true, nil
}
