package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ndi/internal/config"
	"ndi/internal/tomoyo"
)

// -----------------------------------------------------------------------------
// ndi edit / ndi grant (Win+G quick permission manager)
// -----------------------------------------------------------------------------

func cmdEdit(cfg envCfg, args []string) int {
	if pruneMissingProjects(cfg) && cfg.socket != "" {
		_, _ = ctlRequest(cfg.socket, "POST", "/sync", nil, 5*time.Second)
	}
	var files []string
	_ = filepath.WalkDir(cfg.configDir, func(path string, de os.DirEntry, err error) error {
		if err != nil || de.IsDir() || strings.HasPrefix(de.Name(), ".") {
			return nil
		}
		rel, _ := filepath.Rel(cfg.configDir, path)
		files = append(files, rel)
		return nil
	})
	sort.Strings(files)
	if len(files) == 0 {
		notifyError("ndi: no policy files in " + cfg.configDir + " yet")
		return 0
	}

	var rel string
	if len(args) > 0 {
		rel = args[0]
	} else {
		sel, err := runFuzzel(context.Background(), "edit",
			[]string{"--dmenu", "--prompt", "ndi policy> "},
			strings.Join(files, "\n")+"\n")
		if err != nil || sel == "" {
			return 0
		}
		rel = sel
	}
	target := filepath.Join(cfg.configDir, rel)

	// Quick action menu: open in editor, add folder, or toggle internet/gpu/camera.
	act, err := runFuzzel(context.Background(), "edit",
		[]string{"--dmenu", "--lines=6", "--prompt", rel + "> "},
		"Edit file\nAdd folder (ro)\nAdd folder (rw)\nAllow internet\nAllow GPU\nAllow camera\n")
	if err != nil || act == "" {
		return 0
	}
	switch act {
	case "Edit file":
		editor := os.Getenv("EDITOR")
		if editor == "" {
			editor = "nvim"
		}
		if os.Getenv("WAYLAND_DISPLAY") != "" && !isTerminal(os.Stdin.Fd()) {
			cmd := exec.Command("foot", "-e", editor, target)
			_ = cmd.Run()
		} else {
			cmd := exec.Command(editor, target)
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
			_ = cmd.Run()
		}
	case "Add folder (ro)", "Add folder (rw)":
		p, err := runPicker(context.Background(), "path", cfg.home)
		if err != nil || p == "" {
			return 0
		}
		verb := "ro"
		if act == "Add folder (rw)" {
			verb = "rw"
		}
		if err := config.AppendRule(target, verb+" "+config.ContractHome(p, cfg.home), -1, -1); err != nil {
			notifyError(fmt.Sprintf("ndi: write %s: %v", target, err))
			return 1
		}
	case "Allow internet":
		_ = config.AppendRule(target, "internet", -1, -1)
	case "Allow GPU":
		_ = config.AppendRule(target, "gpu", -1, -1)
	case "Allow camera":
		_ = config.AppendRule(target, "camera", -1, -1)
	}
	if _, err := ctlRequest(cfg.socket, "POST", "/sync", nil, 5*time.Second); err != nil {
		notifyError(fmt.Sprintf("ndi edit: sync failed: %v", err))
		return 1
	}
	return 0
}

func cmdGrant(cfg envCfg, args []string) int {
	if len(args) == 0 {
		return cmdEdit(cfg, nil)
	}
	var kind, name, prog string
	var pos []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--app":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "ndi grant: --app requires a name")
				return 2
			}
			kind = "app"
			i++
			name = args[i]
		case "--project":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "ndi grant: --project requires a name")
				return 2
			}
			kind = "project"
			i++
			name = args[i]
		case "--program":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "ndi grant: --program requires a name")
				return 2
			}
			i++
			prog = args[i]
		default:
			pos = append(pos, args[i])
		}
	}
	if kind == "" {
		fmt.Fprintln(os.Stderr, "usage: ndi grant (--app <name> | --project <name> [--program <prog>]) <ro|rw> <path>")
		return 2
	}
	if !config.ValidName(name) {
		fmt.Fprintf(os.Stderr, "ndi grant: invalid %s name %q\n", kind, name)
		return 2
	}
	if prog != "" && !config.ValidName(prog) {
		fmt.Fprintf(os.Stderr, "ndi grant: invalid program name %q\n", prog)
		return 2
	}
	if len(pos) != 2 || (pos[0] != "ro" && pos[0] != "rw") {
		fmt.Fprintln(os.Stderr, "usage: ndi grant (--app <name> | --project <name> [--program <prog>]) <ro|rw> <path>")
		return 2
	}
	mode := pos[0]
	rawPath := config.ExpandHome(pos[1], cfg.home)
	var absPath string
	if _, _, isVFS := tomoyo.SplitVirtualFSPath(rawPath); isVFS {
		if strings.ContainsAny(rawPath, "*?") {
			absPath = rawPath
		} else {
			absPath = filepath.Clean(rawPath)
		}
	} else if strings.ContainsAny(rawPath, "*?") && filepath.IsAbs(rawPath) {
		absPath = rawPath
	} else {
		var err error
		absPath, err = filepath.Abs(rawPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ndi grant: resolve %s: %v\n", pos[1], err)
			return 1
		}
		if !strings.ContainsAny(absPath, "*?") {
			absPath = filepath.Clean(absPath)
		}
	}

	var target, scope string
	if kind == "app" {
		target = ensureAppConfig(cfg, name)
		scope = "app:" + name
	} else {
		dir := filepath.Join(cfg.configDir, "projects", name)
		if err := os.MkdirAll(dir, 0755); err != nil {
			fmt.Fprintf(os.Stderr, "ndi grant: mkdir %s: %v\n", dir, err)
			return 1
		}
		if prog != "" {
			target = filepath.Join(dir, prog)
			scope = "project:" + name + "/" + prog
		} else {
			target = filepath.Join(dir, "_project")
			scope = "project:" + name
		}
	}

	contracted := config.ContractHome(absPath, cfg.home)
	if err := config.AppendRule(target, mode+" "+contracted, -1, -1); err != nil {
		fmt.Fprintf(os.Stderr, "ndi grant: write %s: %v\n", target, err)
		return 1
	}
	if _, err := ctlRequest(cfg.socket, "POST", "/sync", nil, 5*time.Second); err != nil {
		fmt.Fprintf(os.Stderr, "ndi grant: sync failed: %v\n", err)
		return 1
	}
	fmt.Printf("granted %s %s -> %s\n", mode, contracted, scope)
	return 0
}

// -----------------------------------------------------------------------------
// ndi prompt (interactive TOMOYO query UI daemon)
// -----------------------------------------------------------------------------

type promptEvent struct {
	Token     string    `json:"token"`
	Expires   time.Time `json:"expires"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Program   string    `json:"program"`
	Type      string    `json:"type"`
	Operation string    `json:"operation"`
	Args      []string  `json:"args"`
}

func runPicker(ctx context.Context, mode, startOrInit string) (string, error) {
	bin, err := exec.LookPath(pickPathBin)
	if err != nil {
		return "", err
	}
	var args []string
	switch mode {
	case "new":
		args = []string{"--new", startOrInit}
	default:
		args = []string{startOrInit}
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", nil
	}
	return strings.TrimRight(string(out), "\r\n"), nil
}

func formatPromptHeader(ev promptEvent, home string) string {
	who := fmt.Sprintf("app: %s", ev.Name)
	if ev.Kind == "project" {
		if ev.Program != "" {
			who = fmt.Sprintf("project: %s · %s", ev.Name, ev.Program)
		} else {
			who = fmt.Sprintf("project: %s", ev.Name)
		}
	}
	what := ev.Operation + ": " + strings.Join(ev.Args, " ")
	if tomoyo.IsGPURequest(ev.Type, ev.Operation, ev.Args) {
		if ev.Type == "network" && len(ev.Args) >= 3 {
			what = fmt.Sprintf("gpu: unix %s", config.ContractHome(ev.Args[2], home))
		} else if ev.Type == "file" {
			paths := tomoyo.FilePathArgs(ev.Operation, ev.Args)
			if len(paths) >= 1 {
				what = fmt.Sprintf("gpu: %s %s", ev.Operation, paths[0])
			}
		}
	} else if ev.Type == "network" && len(ev.Args) >= 4 && ev.Args[0] == "inet" {
		what = fmt.Sprintf("internet: %s:%s (%s)", ev.Args[2], ev.Args[3], ev.Args[1])
	} else if ev.Type == "network" && len(ev.Args) >= 3 && ev.Args[0] == "unix" {
		what = fmt.Sprintf("unix socket: %s", config.ContractHome(ev.Args[2], home))
	} else if ev.Type == "dbus" && len(ev.Args) >= 1 {
		what = fmt.Sprintf("dbus %s: %s", ev.Operation, ev.Args[0])

	} else if ev.Type == "agent" && len(ev.Args) >= 1 {
		what = fmt.Sprintf("agent %s -> %s", ev.Operation, ev.Args[0])
		if len(ev.Args) >= 2 && ev.Args[1] != "" {
			what += "\n\"" + ev.Args[1] + "\""
		}
	} else if ev.Type == "file" {
		paths := tomoyo.FilePathArgs(ev.Operation, ev.Args)
		if len(paths) >= 2 {
			what = fmt.Sprintf("%s: %s -> %s", ev.Operation, config.ContractHome(paths[0], home), config.ContractHome(paths[1], home))
		} else if len(paths) == 1 {
			what = fmt.Sprintf("%s: %s", ev.Operation, config.ContractHome(paths[0], home))
		}
	}
	return who + "\n" + what
}

func handlePrompt(cfg envCfg, client *http.Client, ev promptEvent) (waylandUnavailable bool) {
	send := func(action, scope, mode, value string) {
		body, _ := json.Marshal(map[string]string{
			"token":  ev.Token,
			"action": action,
			"scope":  scope,
			"mode":   mode,
			"value":  value,
		})
		if _, err := ctlRequestWithClient(client, "POST", "/decide", body); err != nil && action != "deny" {
			notifyError(fmt.Sprintf("ndi: failed to apply %s: %v", action, err))
		}
	}

	hasProg := ev.Kind == "project" && ev.Program != ""
	pickModeAndScope := func(needMode bool) (scope, mode string, ok bool) {
		ctx, cancel := context.WithDeadline(context.Background(), ev.Expires)
		defer cancel()
		if needMode {
			if hasProg {
				opts := []string{
					fmt.Sprintf("ro (%s/%s)", ev.Name, ev.Program),
					fmt.Sprintf("rw (%s/%s)", ev.Name, ev.Program),
					fmt.Sprintf("ro (%s in all projects)", ev.Program),
					fmt.Sprintf("rw (%s in all projects)", ev.Program),
					fmt.Sprintf("ro (project: %s)", ev.Name),
					fmt.Sprintf("rw (project: %s)", ev.Name),
				}
				sel, err := runFuzzel(ctx, "prompt",
					[]string{"--dmenu", "--index", "--lines=6", "--prompt", "mode> "},
					strings.Join(opts, "\n")+"\n")
				if err != nil {
					return "", "", false
				}
				switch strings.TrimSpace(sel) {
				case "0":
					return "program", "ro", true
				case "1":
					return "program", "rw", true
				case "2":
					return "global", "ro", true
				case "3":
					return "global", "rw", true
				case "4":
					return "project", "ro", true
				case "5":
					return "project", "rw", true
				default:
					return "", "", false
				}
			}
			m, err := runFuzzel(ctx, "prompt",
				[]string{"--dmenu", "--lines=2", "--prompt", "mode> "}, "ro\nrw\n")
			if err != nil || (m != "ro" && m != "rw") {
				return "", "", false
			}
			if ev.Kind == "project" {
				return "project", m, true
			}
			return "program", m, true
		}
		if hasProg {
			opts := []string{
				fmt.Sprintf("%s/%s", ev.Name, ev.Program),
				fmt.Sprintf("%s in all projects", ev.Program),
				fmt.Sprintf("project: %s", ev.Name),
			}
			sel, err := runFuzzel(ctx, "prompt",
				[]string{"--dmenu", "--index", "--lines=3", "--prompt", "scope> "},
				strings.Join(opts, "\n")+"\n")
			if err != nil {
				return "", "", false
			}
			switch strings.TrimSpace(sel) {
			case "0":
				return "program", "", true
			case "1":
				return "global", "", true
			case "2":
				return "project", "", true
			default:
				return "", "", false
			}
		}
		if ev.Kind == "project" {
			return "project", "", true
		}
		return "program", "", true
	}

	var choices []string
	if ev.Type == "agent" && len(ev.Args) >= 1 {
		choices = []string{
			"Deny",
			"Allow once",
			fmt.Sprintf("Allow always (%s -> %s)", ev.Name, ev.Args[0]),
			"Deny always",
		}
	} else {
		choices = append(choices, "Deny")
		if hasProg {
			choices = append(choices, fmt.Sprintf("Allow (%s/%s)", ev.Name, ev.Program))
			choices = append(choices, fmt.Sprintf("Allow (%s in all projects)", ev.Program))
			choices = append(choices, fmt.Sprintf("Allow (project: %s)", ev.Name))
		} else if ev.Kind == "project" {
			choices = append(choices, fmt.Sprintf("Allow (project: %s)", ev.Name))
		} else {
			choices = append(choices, fmt.Sprintf("Allow (%s)", ev.Name))
		}
		if ev.Type == "file" && !tomoyo.IsGPURequest(ev.Type, ev.Operation, ev.Args) {
			choices = append(choices, "Folder…")
		}
		choices = append(choices, "Pattern…")
		if hasProg {
			choices = append(choices, "Deny always…")
		} else {
			choices = append(choices, "Deny always")
		}
	}

	ctx, cancel := context.WithDeadline(context.Background(), ev.Expires)
	sel, err := runFuzzel(ctx, "prompt",
		[]string{
			"--dmenu",
			"--index",
			"--no-exit-on-keyboard-focus-loss",
			"--prompt", "ndi> ",
			"--mesg", formatPromptHeader(ev, cfg.home),
			"--lines=" + strconv.Itoa(len(choices)),
		},
		strings.Join(choices, "\n")+"\n")
	cancel()
	if err != nil {
		send("deny", "", "", "")
		return errors.Is(err, errWaylandUnavailable)
	}
	idx, err := strconv.Atoi(strings.TrimSpace(sel))
	if err != nil || idx <= 0 || idx >= len(choices) {
		send("deny", "", "", "")
		return false
	}

	picked := choices[idx]
	switch {
	case picked == "Allow once":
		send("allow-once", "", "", "")
	case strings.HasPrefix(picked, "Allow always ("):
		send("allow", "project", "", "")
	case strings.HasSuffix(picked, " in all projects)"):
		send("allow", "global", "", "")
	case strings.HasPrefix(picked, "Allow (project: "):
		send("allow", "project", "", "")
	case strings.HasPrefix(picked, "Allow ("):
		send("allow", "program", "", "")
	case picked == "Folder…":
		start := cfg.home
		if len(ev.Args) > 0 {
			arg := ev.Args[0]
			if filepath.IsAbs(arg) {
				start = filepath.Dir(arg)
			} else if prefix, inner, ok := tomoyo.SplitVirtualFSPath(arg); ok {
				start = prefix + filepath.Dir(inner)
			}
		}
		pctx, pcancel := context.WithDeadline(context.Background(), ev.Expires)
		folder, _ := runPicker(pctx, "path", start)
		pcancel()
		if folder == "" {
			send("deny", "", "", "")
			return false
		}
		scope, mode, ok := pickModeAndScope(true)
		if !ok {
			send("deny", "", "", "")
			return false
		}
		send("folder", scope, mode, folder)
	case picked == "Pattern…":
		initial := "*"
		if ev.Type == "file" && len(ev.Args) > 0 {
			initial = config.ContractHome(ev.Args[0], cfg.home)
		} else if ev.Type == "network" && len(ev.Args) >= 3 && ev.Args[0] == "unix" {
			initial = config.ContractHome(ev.Args[2], cfg.home)
		} else if ev.Type == "dbus" && len(ev.Args) >= 1 {
			initial = ev.Args[0]

		}
		pctx, pcancel := context.WithDeadline(context.Background(), ev.Expires)
		pat, _ := editPatternInEditor(pctx, formatPromptHeader(ev, cfg.home), initial)
		pcancel()
		if pat == "" {
			send("deny", "", "", "")
			return false
		}
		scope, mode, ok := pickModeAndScope(ev.Type == "file")
		if !ok {
			send("deny", "", "", "")
			return false
		}
		send("pattern", scope, mode, pat)
	case picked == "Deny always…", picked == "Deny always":
		scope, _, ok := pickModeAndScope(false)
		if !ok {
			send("deny", "", "", "")
			return false
		}
		send("deny-always", scope, "", "")
	default:
		send("deny", "", "", "")
	}
	return false
}

// editPatternInEditor opens the initial pattern in nvim (inside foot) so the
// user can edit wildcards comfortably with normal Vim motions. The first
// non-empty, non-comment line is returned on save & quit; an empty file or
// non-zero exit (e.g. :cq) cancels.
func editPatternInEditor(ctx context.Context, header, initial string) (string, error) {
	f, err := os.CreateTemp("", "ndi-pattern-*.txt")
	if err != nil {
		return "", err
	}
	tmpPath := f.Name()
	defer os.Remove(tmpPath)

	var buf strings.Builder
	buf.WriteString(initial)
	buf.WriteString("\n# Edit the pattern on line 1, then save & quit (:wq). Delete line or :cq to cancel.\n")
	buf.WriteString("# Wildcards: * (single segment), ** (recursive), trailing / (folder subtree).\n")
	for _, line := range strings.Split(header, "\n") {
		if strings.TrimSpace(line) != "" {
			buf.WriteString("# ")
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	if _, err := f.WriteString(buf.String()); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}

	editor := os.Getenv("EDITOR")
	if editor == "" {
		editor = "nvim"
	}
	var cmd *exec.Cmd
	if os.Getenv("WAYLAND_DISPLAY") != "" && !isTerminal(os.Stdin.Fd()) {
		cmd = exec.CommandContext(ctx, "foot", "--app-id=ndi-pattern", "--title=ndi: edit pattern", "-e", editor, tmpPath)
	} else {
		cmd = exec.CommandContext(ctx, editor, tmpPath)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	}
	if err := cmd.Run(); err != nil {
		return "", err
	}
	data, err := os.ReadFile(tmpPath)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		return line, nil
	}
	return "", nil
}

func cmdPrompt(cfg envCfg) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pollClient := &http.Client{
		Timeout:   15 * time.Second,
		Transport: ctlTransport(cfg.socket, true),
	}
	if tr, ok := pollClient.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}

	for {
		if ctx.Err() != nil {
			return 0
		}
		data, err := ctlRequestWithClient(pollClient, "GET", "/pending?wait=1", nil)
		if err != nil {
			select {
			case <-ctx.Done():
				return 0
			case <-time.After(time.Second):
			}
			continue
		}
		var evs []promptEvent
		if json.Unmarshal(data, &evs) != nil || len(evs) == 0 {
			continue
		}
		if handlePrompt(cfg, pollClient, evs[0]) {
			select {
			case <-ctx.Done():
				return 0
			case <-time.After(time.Second):
			}
		}
	}
}
