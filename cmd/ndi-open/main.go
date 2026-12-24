// ndi-open opens a local file or URI through the host xdg-desktop-portal
// OpenURI / OpenFile interface over the session D-Bus socket.
package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"syscall"

	"ndi/internal/dbusproxy"
)

func openWithPortal(address, target, activationToken string) error {
	path, uri, err := dbusproxy.ParseOpenTarget(target)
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

func run(args []string) int {
	if len(args) == 2 && args[0] == "--" {
		args = args[1:]
	} else if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(os.Stderr, "usage: ndi-open <file|URL>")
		return 2
	}
	if args[0] == "" {
		fmt.Fprintln(os.Stderr, "usage: ndi-open <file|URL>")
		return 2
	}
	if err := openWithPortal(os.Getenv("DBUS_SESSION_BUS_ADDRESS"), args[0], os.Getenv("XDG_ACTIVATION_TOKEN")); err != nil {
		fmt.Fprintf(os.Stderr, "ndi-open: %v\n", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:]))
}
