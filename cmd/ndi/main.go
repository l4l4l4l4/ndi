// ndi (Nix Desktop Isolation) — thin convenience dispatcher for standalone
// ndi-* CLI utilities plus status, reload, and raw commands.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"ndi/internal/ctl"
	"ndi/internal/tomoyo"
)

func resolveDispatch(args []string) (bin string, subArgs []string, ok bool) {
	if len(args) == 0 {
		return "", nil, false
	}
	rest := args[1:]
	switch args[0] {
	case "app":
		return "ndi-app", rest, true
	case "project":
		return "ndi-project", rest, true
	case "pick":
		return "ndi-project", append([]string{"pick"}, rest...), true
	case "proxy":
		return "ndi-proxy", rest, true
	case "netproxy-daemon":
		return "ndi-proxy", append([]string{"daemon"}, rest...), true
	case "netns-init":
		return "ndi-proxy", append([]string{"netns-init"}, rest...), true
	case "netns-enter":
		return "ndi-proxy", append([]string{"netns-enter"}, rest...), true
	case "agent":
		return "ndi-agent", rest, true
	case "ask":
		return "ndi-broker", append([]string{"ask"}, rest...), true
	case "send":
		return "ndi-broker", append([]string{"send"}, rest...), true
	case "broker":
		return "ndi-broker", rest, true
	case "open":
		return "ndi-open", rest, true
	case "edit":
		return "ndi-prompt", append([]string{"edit"}, rest...), true
	case "grant":
		return "ndi-prompt", append([]string{"grant"}, rest...), true
	case "prompt":
		return "ndi-prompt", rest, true
	case "wrap-gui":
		return "ndi-wrap-gui", rest, true
	default:
		return "", nil, false
	}
}

func execSibling(bin string, args []string) int {
	path, err := ctl.FindSiblingBin(bin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ndi: %s not found: %v\n", bin, err)
		return 127
	}
	argv := append([]string{path}, args...)
	if err := syscall.Exec(path, argv, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "ndi: exec %s: %v\n", path, err)
		return 127
	}
	return 127
}

func cmdStatus(cfg ctl.Env) int {
	fmt.Println("=== ndi status ===")
	if ver, err := os.ReadFile("/sys/kernel/security/tomoyo/version"); err == nil {
		fmt.Printf("TOMOYO kernel: active (%s)\n", strings.TrimSpace(string(ver)))
	} else if _, err := os.Stat(tomoyo.SelfDomainPath); err == nil {
		fmt.Println("TOMOYO kernel: active")
	} else {
		fmt.Println("TOMOYO kernel: NOT ACTIVE (reboot into TOMOYO generation)")
	}
	if dom, err := os.ReadFile(tomoyo.SelfDomainPath); err == nil {
		fmt.Printf("Current domain: %s\n", strings.TrimSpace(string(dom)))
	}
	if out, err := ctl.Request(cfg.Socket, "GET", "/status", nil, 3*time.Second); err == nil {
		fmt.Print(string(out))
	} else {
		fmt.Printf("ndi-daemon: unreachable (%v)\n", err)
	}

	fmt.Println("\n=== systemd service hardening audit ===")
	auditServices()
	return 0
}

func auditServices() {
	out, err := exec.Command("systemd-analyze", "security", "--no-pager").Output()
	if err != nil {
		fmt.Printf("(unable to run systemd-analyze security: %v)\n", err)
		return
	}
	issues := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if strings.Contains(line, "UNSAFE") || strings.Contains(line, "EXPOSED") {
			fmt.Println(" ", line)
			issues++
		}
	}
	if issues == 0 {
		fmt.Println("  No UNSAFE/EXPOSED services reported by systemd-analyze security.")
	}
}

func cmdRaw(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ndi raw <command> [args...]")
		return 2
	}
	env := ctl.StripWrapperPath(os.Environ())
	bin := args[0]
	if !filepath.IsAbs(bin) {
		p, err := ctl.LookPathInEnv(bin, env)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ndi raw: %s not found\n", bin)
			return 127
		}
		bin = p
	}
	_ = syscall.Exec(bin, args, env)
	return 127
}

func usage() {
	fmt.Print(`ndi — Nix Desktop Isolation

Usage:
  ndi app <name> [-- cmd ...]       Run a GUI app in bubblewrap + TOMOYO (ndi-app)
  ndi project <name> [-- cmd ...]   Open a project terminal or run cmd under TOMOYO (ndi-project)
  ndi proxy [status|set|add|clear]  Manage rotating network proxies for a project (ndi-proxy)
  ndi ask <project> "<question>"    Ask another project's live main agent session (ndi-broker)
  ndi send <project> "<message>"    Send a message to another project's main agent (ndi-broker)
  ndi agent [run|spawn|tmux|status|use|pin|reset]
                                    Manage a project's persistent main agent session (ndi-agent)
  ndi open <file|URL>               Open a file or URL through the desktop portal (ndi-open)
  ndi pick                          Pick or create a project (ndi-project pick)
  ndi edit [policy-rel-path]        Edit or grant permissions in ~/.config/ndi (ndi-prompt edit)
  ndi grant --app <name> <ro|rw> <path>
                                    Grant a path rule and sync TOMOYO live (ndi-prompt grant)
  ndi prompt                        Run interactive TOMOYO prompt listener (ndi-prompt)
  ndi broker                        Run inter-project agent & pick broker (ndi-broker)
  ndi status                        Show TOMOYO/daemon status and audit systemd services
  ndi reload                        Sync ~/.config/ndi into kernel TOMOYO immediately
  ndi raw <cmd> [args...]           Run an auto-wrapped command unsandboxed
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	if bin, subArgs, ok := resolveDispatch(os.Args[1:]); ok {
		os.Exit(execSibling(bin, subArgs))
	}
	cfg := ctl.LoadEnv()
	switch os.Args[1] {
	case "status":
		os.Exit(cmdStatus(cfg))
	case "reload":
		if _, err := ctl.Request(cfg.Socket, "POST", "/sync", nil, 5*time.Second); err != nil {
			fmt.Fprintf(os.Stderr, "ndi reload: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("ok")
	case "raw":
		os.Exit(cmdRaw(os.Args[2:]))
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "ndi: unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}
