package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"ndi/internal/config"
	"ndi/internal/dbusproxy"
)

const (
	portalBrowser       = "/run/current-system/sw/bin/xdg-open"
	desktopTargetsStart = "--ndi-open-targets"
	desktopTargetsEnd   = "--ndi-open-targets-end"
)

var uriScheme = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*:`)

// takeDesktopTargets strips the markers around the expanded desktop field.
// The returned targets share storage with cmdArgs so they can be replaced.
func takeDesktopTargets(args []string) (cmdArgs, targets []string) {
	start := slices.Index(args, desktopTargetsStart)
	if start < 1 {
		return args, nil
	}
	count := slices.Index(args[start+1:], desktopTargetsEnd)
	if count < 0 {
		return args, nil
	}
	cmdArgs = slices.Delete(slices.Clone(args), start, start+1)
	cmdArgs = slices.Delete(cmdArgs, start+count, start+count+1)
	return cmdArgs, cmdArgs[start : start+count]
}

func prepareDesktopTargets(cfg envCfg, app string, targets []string, hostBus, docRoot string, ro, rw []string, ownBwrap bool) error {
	if ownBwrap {
		return nil
	}
	mounts := append([]string{"/nix/store", "/etc"}, ro...)
	mounts = append(mounts, rw...)
	mounted := func(path string) bool {
		// /tmp/ndi is hidden even in sandboxes that share the rest of /tmp.
		if path == "/tmp/ndi" || isUnderDir(path, "/tmp/ndi") {
			return false
		}
		return slices.ContainsFunc(mounts, func(root string) bool {
			return path == root || isUnderDir(path, root)
		})
	}
	for i, target := range targets {
		path, _, err := openTarget(target)
		if err != nil || !filepath.IsAbs(path) {
			continue
		}
		realPath, err := filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
		if mounted(path) && mounted(realPath) {
			continue
		}
		if docRoot == "" {
			return fmt.Errorf("the document portal is unavailable for %q", path)
		}
		exported, err := grantDesktopFile(cfg, app, realPath, hostBus, docRoot)
		if err != nil {
			return err
		}
		if uriScheme.MatchString(target) {
			u, _ := url.Parse(target) // openTarget already validated the file URI.
			u.Host, u.Path, u.RawPath = "", exported, ""
			exported = u.String()
		}
		targets[i] = exported
	}
	return nil
}

func grantDesktopFile(cfg envCfg, app, path, hostBus, docRoot string) (string, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	defer file.Close()
	if actual, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", file.Fd())); err != nil || actual != path {
		return "", fmt.Errorf("file changed while opening %q", path)
	}
	query, err := json.Marshal(map[string]any{
		"type": "file", "kind": "app", "name": app, "operation": "read", "args": []string{path},
	})
	if err != nil {
		return "", err
	}
	data, err := ctlRequest(cfg.socket, "POST", "/query", query, 130*time.Second)
	if err != nil {
		return "", err
	}
	var decision struct{ Allow bool }
	if err := json.Unmarshal(data, &decision); err != nil {
		return "", err
	}
	if !decision.Allow {
		return "", fmt.Errorf("read access denied for %q", path)
	}
	if actual, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", file.Fd())); err != nil || actual != path {
		return "", fmt.Errorf("file changed while opening %q", path)
	}
	return dbusproxy.ExportReadOnlyDocument(hostBus, file, config.DocAppID(app), docRoot)
}

// extractPortalTarget recognizes a GUI open request while preserving flags
// and subcommands meant for the executable itself.
func extractPortalTarget(cmdArgs []string) string {
	if len(cmdArgs) < 2 {
		return ""
	}
	args := cmdArgs[1:]
	if len(args) == 2 && args[0] == "--new-tab" && uriScheme.MatchString(args[1]) {
		return args[1]
	}
	if len(args) == 2 && args[0] == "--" {
		args = args[1:]
	} else if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return ""
	}
	target := args[0]
	if uriScheme.MatchString(target) || strings.ContainsRune(target, '/') {
		return target
	}
	// A bare name may be a subcommand. Explicit paths go straight to open.
	if st, err := os.Stat(target); err == nil && (st.Mode().IsRegular() || st.IsDir()) {
		return target
	}
	return ""
}

func openTarget(target string) (path, uri string, err error) {
	scheme := uriScheme.FindString(target)
	if scheme == "" {
		return target, "", nil
	}
	if !strings.EqualFold(scheme, "file:") {
		return "", target, nil
	}
	u, err := url.Parse(target)
	if err != nil {
		return "", "", err
	}
	if !filepath.IsAbs(u.Path) || u.User != nil || (u.Host != "" && !strings.EqualFold(u.Host, "localhost")) {
		return "", "", fmt.Errorf("expected a local file URI, got %q", target)
	}
	return u.Path, "", nil
}

func openWithPortal(address, target, activationToken string) error {
	path, uri, err := openTarget(target)
	if err != nil {
		return err
	}
	var file *os.File
	if path != "" {
		// Opening the file directly lets TOMOYO request read permission. Send
		// the resulting descriptor so the portal receives the authorized file.
		file, err = os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() && !info.IsDir() {
			return fmt.Errorf("cannot open %q in the desktop portal: expected a regular file or directory", path)
		}
	}

	addr, _, _ := strings.Cut(address, ";")
	options, ok := strings.CutPrefix(addr, "unix:")
	if ok {
		for _, option := range strings.Split(options, ",") {
			if rawPath, ok := strings.CutPrefix(option, "path="); ok && rawPath != "" {
				busPath, err := url.PathUnescape(rawPath)
				if err != nil {
					return fmt.Errorf("invalid session bus address: %w", err)
				}
				return dbusproxy.OpenInPortal(busPath, uri, file, activationToken)
			}
		}
	}
	return errors.New("the desktop portal needs a Unix session bus socket")
}

func cmdOpen(args []string) int {
	if len(args) == 2 && args[0] == "--" {
		args = args[1:]
	} else if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(os.Stderr, "usage: ndi open <file|URL>")
		return 2
	}
	if args[0] == "" {
		fmt.Fprintln(os.Stderr, "usage: ndi open <file|URL>")
		return 2
	}
	if err := openWithPortal(os.Getenv("DBUS_SESSION_BUS_ADDRESS"), args[0], os.Getenv("XDG_ACTIVATION_TOKEN")); err != nil {
		fmt.Fprintf(os.Stderr, "ndi open: %v\n", err)
		return 1
	}
	return 0
}
