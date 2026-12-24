// ndi-wrap-gui is a build-time Nix utility that generates sandboxed .desktop
// entries, bin/ shims, mimeinfo.cache, and reverse-DNS auto-dbus-own metadata.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	desktopTargetsStart = "--ndi-open-targets"
	desktopTargetsEnd   = "--ndi-open-targets-end"
)

type wrapPkg struct {
	Out string `json:"out"`
	Bin string `json:"bin"`
}

func run(args []string) int {
	fs := flag.NewFlagSet("ndi-wrap-gui", flag.ContinueOnError)
	manifestPath := fs.String("manifest", "", "JSON array of {out,bin} packages")
	excludePath := fs.String("exclude", "", "JSON array of excluded app/stem names")
	neverWrapPath := fs.String("never-wrap", "", "JSON array of forbidden bin shim names")
	aliasesPath := fs.String("aliases", "", "JSON object mapping secondary app/stem names to shared sandbox app name")
	ndiAppBin := fs.String("ndi-app-bin", "", "absolute path to ndi-app binary (preferred)")
	ndiBin := fs.String("ndi-bin", "", "absolute path to ndi binary (legacy fallback)")
	shellBin := fs.String("shell", "/bin/sh", "runtime shell for bin shims")
	outDir := fs.String("out", "", "output directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	launcherBin := *ndiAppBin
	launcherSub := ""
	if launcherBin == "" && *ndiBin != "" {
		launcherBin = *ndiBin
		launcherSub = "app"
	}
	if *manifestPath == "" || launcherBin == "" || *outDir == "" {
		fmt.Fprintln(os.Stderr, "usage: ndi-wrap-gui --manifest=... (--ndi-app-bin=... | --ndi-bin=...) --out=... [--exclude=...] [--never-wrap=...] [--aliases=...] [--shell=...]")
		return 2
	}
	if err := generateGuiWrappers(*manifestPath, *excludePath, *neverWrapPath, *aliasesPath, launcherBin, launcherSub, *shellBin, *outDir); err != nil {
		fmt.Fprintf(os.Stderr, "ndi-wrap-gui: %v\n", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func readJSONStringMap(path string) (map[string]string, error) {
	out := map[string]string{}
	if path == "" {
		return out, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func readJSONStrings(path string) (map[string]bool, error) {
	out := map[string]bool{}
	if path == "" {
		return out, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, err
	}
	for _, s := range list {
		out[s] = true
	}
	return out, nil
}

func formatLauncherPrefix(launcherBin, launcherSub, appName string) string {
	if launcherSub != "" {
		return fmt.Sprintf("%s %s %s --", launcherBin, launcherSub, appName)
	}
	return fmt.Sprintf("%s %s --", launcherBin, appName)
}

func formatShimExec(launcherBin, launcherSub, appName, realBin string) string {
	if launcherSub != "" {
		return fmt.Sprintf("exec %s %s %s -- %s \"$@\"", shQuote(launcherBin), launcherSub, shQuote(appName), shQuote(realBin))
	}
	return fmt.Sprintf("exec %s %s -- %s \"$@\"", shQuote(launcherBin), shQuote(appName), shQuote(realBin))
}

func generateGuiWrappers(manifestPath, excludePath, neverWrapPath, aliasesPath, launcherBin, launcherSub, shellBin, outDir string) error {
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	var manifest []wrapPkg
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return err
	}
	excludes, err := readJSONStrings(excludePath)
	if err != nil {
		return err
	}
	neverWrap, err := readJSONStrings(neverWrapPath)
	if err != nil {
		return err
	}
	aliases, err := readJSONStringMap(aliasesPath)
	if err != nil {
		return err
	}

	shellBins := map[string]bool{
		"sh": true, "bash": true, "zsh": true, "dash": true,
		"fish": true, "ash": true, "ksh": true, "csh": true, "tcsh": true,
	}
	skipDesktopBins := map[string]bool{
		"xdg-open": true, "gio": true, "dbus-send": true, "dbus-launch": true,
		"systemd-run": true, "systemctl": true, "su": true, "sudo": true,
		"doas": true, "pkexec": true, "true": true, "false": true,
	}
	for k := range shellBins {
		neverWrap[k] = true
	}
	for k := range skipDesktopBins {
		neverWrap[k] = true
	}

	appsOut := filepath.Join(outDir, "share", "applications")
	binOut := filepath.Join(outDir, "bin")
	if err := os.MkdirAll(appsOut, 0755); err != nil {
		return err
	}
	if err := os.MkdirAll(binOut, 0755); err != nil {
		return err
	}

	binMap := map[string]string{}
	for _, entry := range manifest {
		bdir := filepath.Join(entry.Bin, "bin")
		entries, err := os.ReadDir(bdir)
		if err != nil {
			continue
		}
		for _, child := range entries {
			if _, ok := binMap[child.Name()]; !ok {
				binMap[child.Name()] = filepath.Join(bdir, child.Name())
			}
		}
	}

	resolveExec := func(cmd, pkgBin string) string {
		if filepath.IsAbs(cmd) {
			return cmd
		}
		local := filepath.Join(pkgBin, "bin", cmd)
		if _, err := os.Stat(local); err == nil {
			return local
		}
		if p, ok := binMap[cmd]; ok {
			return p
		}
		return cmd
	}

	wrappedBins := map[string]bool{}
	seenDesktop := map[string]bool{}
	appBusNames := map[string]map[string]bool{}
	mimeCache := map[string][]string{}

	for _, entry := range manifest {
		appDir := filepath.Join(entry.Out, "share", "applications")
		entries, err := os.ReadDir(appDir)
		if err != nil {
			continue
		}
		var names []string
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".desktop") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)

		for _, name := range names {
			if seenDesktop[name] {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(appDir, name))
			if err != nil {
				continue
			}
			lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
			dtype, mainExec, mimeTypes, terminal, noDisplay, hidden := parseDesktopHeader(lines)
			if dtype != "Application" || terminal || noDisplay || hidden || mainExec == "" {
				continue
			}
			cmd, _ := extractDesktopCmd(mainExec)
			if cmd == "" {
				continue
			}
			binName := filepath.Base(cmd)
			if skipDesktopBins[binName] {
				continue
			}
			stem := strings.TrimSuffix(name, ".desktop")
			appName := safeWrapName(binName)
			if shellBins[binName] {
				appName = safeWrapName(stem)
			}
			if excludes[binName] || excludes[stem] || excludes[appName] {
				continue
			}
			if target, ok := aliases[appName]; ok && target != "" {
				appName = safeWrapName(target)
			} else if target, ok := aliases[stem]; ok && target != "" {
				appName = safeWrapName(target)
			} else if target, ok := aliases[binName]; ok && target != "" {
				appName = safeWrapName(target)
			}

			seenDesktop[name] = true
			for _, mt := range mimeTypes {
				mimeCache[mt] = append(mimeCache[mt], name)
			}
			if isReverseDNSBusName(stem) {
				if appBusNames[appName] == nil {
					appBusNames[appName] = map[string]bool{}
				}
				appBusNames[appName][stem] = true
			}
			var outLines []string
			for _, line := range lines {
				switch {
				case strings.HasPrefix(line, "Exec="):
					val := strings.TrimPrefix(line, "Exec=")
					outLines = append(outLines, "Exec="+rewriteDesktopExec(val, appName, launcherBin, launcherSub, entry.Bin, resolveExec))
				case strings.HasPrefix(line, "TryExec="), strings.HasPrefix(line, "DBusActivatable="):
					continue
				default:
					outLines = append(outLines, line)
				}
			}
			if err := os.WriteFile(filepath.Join(appsOut, name), []byte(strings.Join(outLines, "\n")), 0644); err != nil {
				return err
			}

			realBin := resolveExec(cmd, entry.Bin)
			if !neverWrap[binName] && !wrappedBins[binName] && filepath.IsAbs(realBin) && !strings.Contains(binName, "/") {
				wrappedBins[binName] = true
				shim := fmt.Sprintf("#!%s\nif [ \"${NDI_SCOPE:-}\" = %s ]; then exec %s \"$@\"; fi\n%s\n",
					shellBin, shQuote("app:"+appName), shQuote(realBin), formatShimExec(launcherBin, launcherSub, appName, realBin))
				if err := os.WriteFile(filepath.Join(binOut, binName), []byte(shim), 0755); err != nil {
					return err
				}
			}
		}
	}

	if len(mimeCache) > 0 {
		mimes := make([]string, 0, len(mimeCache))
		for mt := range mimeCache {
			mimes = append(mimes, mt)
		}
		sort.Strings(mimes)
		var buf strings.Builder
		buf.WriteString("[MIME Cache]\n")
		for _, mt := range mimes {
			apps := mimeCache[mt]
			sort.Strings(apps)
			buf.WriteString(mt)
			buf.WriteByte('=')
			buf.WriteString(strings.Join(apps, ";"))
			buf.WriteString(";\n")
		}
		if err := os.WriteFile(filepath.Join(appsOut, "mimeinfo.cache"), []byte(buf.String()), 0644); err != nil {
			return err
		}
	}

	if len(appBusNames) > 0 {
		dbusOwnOut := filepath.Join(outDir, "share", "ndi", "dbus-own")
		if err := os.MkdirAll(dbusOwnOut, 0755); err != nil {
			return err
		}
		for appName, set := range appBusNames {
			var list []string
			for bus := range set {
				list = append(list, bus)
			}
			sort.Strings(list)
			if err := os.WriteFile(filepath.Join(dbusOwnOut, appName), []byte(strings.Join(list, "\n")+"\n"), 0644); err != nil {
				return err
			}
		}
	}

	// Hard safety assertion: never allow shells or plumbing shims into ndi/bin.
	binEntries, _ := os.ReadDir(binOut)
	for _, e := range binEntries {
		if neverWrap[e.Name()] {
			return fmt.Errorf("refused forbidden bin shim: %s", e.Name())
		}
	}
	return nil
}

func parseDesktopHeader(lines []string) (dtype, mainExec string, mimeTypes []string, terminal, noDisplay, hidden bool) {
	inMain := false
	seenMime := map[string]bool{}
	for _, raw := range lines {
		s := strings.TrimSpace(raw)
		if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			inMain = (s == "[Desktop Entry]")
			continue
		}
		if !inMain || strings.HasPrefix(s, "#") {
			continue
		}
		k, v, ok := strings.Cut(raw, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "Type":
			dtype = v
		case "Terminal":
			terminal = strings.EqualFold(v, "true")
		case "NoDisplay":
			noDisplay = strings.EqualFold(v, "true")
		case "Hidden":
			hidden = strings.EqualFold(v, "true")
		case "Exec":
			if mainExec == "" {
				mainExec = v
			}
		case "MimeType":
			for _, part := range strings.Split(v, ";") {
				mt := strings.TrimSpace(part)
				if mt != "" && !seenMime[mt] {
					seenMime[mt] = true
					mimeTypes = append(mimeTypes, mt)
				}
			}
		}
	}
	return
}

func splitExecTokens(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	esc := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if esc {
			cur.WriteByte(c)
			esc = false
			continue
		}
		if c == '\\' && quote != '\'' {
			esc = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == ' ' || c == '\t' {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func extractDesktopCmd(execVal string) (string, []string) {
	toks := splitExecTokens(execVal)
	idx := 0
	if idx < len(toks) && filepath.Base(toks[idx]) == "env" {
		idx++
		for idx < len(toks) && (strings.Contains(toks[idx], "=") || strings.HasPrefix(toks[idx], "-")) {
			idx++
		}
	}
	if idx >= len(toks) {
		return "", toks
	}
	return toks[idx], toks
}

var desktopFileField = regexp.MustCompile(`(^|[ \t])(%[fFuU])($|[ \t])`)

func rewriteDesktopExec(val, appName, launcherBin, launcherSub, pkgBin string, resolve func(string, string) string) string {
	val = desktopFileField.ReplaceAllString(val, "${1}"+desktopTargetsStart+" ${2} "+desktopTargetsEnd+"${3}")
	cmd, toks := extractDesktopCmd(val)
	if cmd == "" {
		return val
	}
	prefix := formatLauncherPrefix(launcherBin, launcherSub, appName)
	resolved := resolve(cmd, pkgBin)
	if len(toks) > 0 && toks[0] == cmd {
		after := ""
		if strings.HasPrefix(val, cmd) {
			after = strings.TrimLeft(val[len(cmd):], " \t")
		} else if len(toks) > 1 {
			after = strings.Join(toks[1:], " ")
		}
		if after != "" {
			return fmt.Sprintf("%s %s %s", prefix, resolved, after)
		}
		return fmt.Sprintf("%s %s", prefix, resolved)
	}
	if len(toks) > 0 && filepath.Base(toks[0]) == "env" {
		idx := 1
		for idx < len(toks) && (strings.Contains(toks[idx], "=") || strings.HasPrefix(toks[idx], "-")) {
			idx++
		}
		if idx < len(toks) {
			parts := make([]string, 0, len(toks))
			parts = append(parts, resolve(toks[0], pkgBin))
			parts = append(parts, toks[1:idx]...)
			parts = append(parts, resolved)
			parts = append(parts, toks[idx+1:]...)
			return fmt.Sprintf("%s %s", prefix, strings.Join(parts, " "))
		}
	}
	return fmt.Sprintf("%s %s", prefix, val)
}

func safeWrapName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "app"
	}
	return s
}

func isReverseDNSBusName(s string) bool {
	if !strings.Contains(s, ".") {
		return false
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for i, r := range p {
			isLetter := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_'
			isDigit := r >= '0' && r <= '9'
			if i == 0 && !isLetter {
				return false
			}
			if !isLetter && !isDigit && r != '-' {
				return false
			}
		}
	}
	return true
}

func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
