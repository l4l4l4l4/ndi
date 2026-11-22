package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateGuiWrappers(t *testing.T) {
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "pkg")
	if err := os.MkdirAll(filepath.Join(pkgDir, "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pkgDir, "share", "applications"), 0755); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(pkgDir, "bin", "strawberry")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	desktop := "[Desktop Entry]\nType=Application\nName=Strawberry\nExec=strawberry %U\nTryExec=strawberry\nDBusActivatable=true\n"
	if err := os.WriteFile(filepath.Join(pkgDir, "share", "applications", "strawberry.desktop"), []byte(desktop), 0644); err != nil {
		t.Fatal(err)
	}

	manifestPath := filepath.Join(tmp, "manifest.json")
	data, _ := json.Marshal([]wrapPkg{{Out: pkgDir, Bin: pkgDir}})
	_ = os.WriteFile(manifestPath, data, 0644)

	outDir := filepath.Join(tmp, "out")
	if err := generateGuiWrappers(manifestPath, "", "", "/nix/store/ndi/bin/ndi", "/bin/sh", outDir); err != nil {
		t.Fatalf("generateGuiWrappers: %v", err)
	}

	gotDesktop, err := os.ReadFile(filepath.Join(outDir, "share", "applications", "strawberry.desktop"))
	if err != nil {
		t.Fatalf("missing wrapped desktop: %v", err)
	}
	s := string(gotDesktop)
	if !strings.Contains(s, "Exec=/nix/store/ndi/bin/ndi app strawberry -- "+binPath+" %U") {
		t.Fatalf("unexpected Exec line:\n%s", s)
	}
	if strings.Contains(s, "TryExec=") || strings.Contains(s, "DBusActivatable=") {
		t.Fatalf("TryExec/DBusActivatable should be stripped:\n%s", s)
	}
	gotShim, err := os.ReadFile(filepath.Join(outDir, "bin", "strawberry"))
	if err != nil {
		t.Fatalf("missing bin shim: %v", err)
	}
	if !strings.Contains(string(gotShim), "exec '/nix/store/ndi/bin/ndi' app 'strawberry' -- '"+binPath+"' \"$@\"") {
		t.Fatalf("unexpected shim:\n%s", string(gotShim))
	}
}

func TestGenerateGuiWrappersAutoDBusOwn(t *testing.T) {
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "pkg")
	_ = os.MkdirAll(filepath.Join(pkgDir, "bin"), 0755)
	_ = os.MkdirAll(filepath.Join(pkgDir, "share", "applications"), 0755)
	binPath := filepath.Join(pkgDir, "bin", "dino")
	_ = os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0755)
	desktop := "[Desktop Entry]\nType=Application\nName=Dino\nExec=dino %U\n"
	_ = os.WriteFile(filepath.Join(pkgDir, "share", "applications", "im.dino.Dino.desktop"), []byte(desktop), 0644)

	manifestPath := filepath.Join(tmp, "manifest.json")
	data, _ := json.Marshal([]wrapPkg{{Out: pkgDir, Bin: pkgDir}})
	_ = os.WriteFile(manifestPath, data, 0644)

	outDir := filepath.Join(tmp, "out")
	if err := generateGuiWrappers(manifestPath, "", "", "/nix/store/ndi/bin/ndi", "/bin/sh", outDir); err != nil {
		t.Fatalf("generateGuiWrappers: %v", err)
	}

	t.Setenv("NDI_DBUS_OWN_DIR", filepath.Join(outDir, "share", "ndi", "dbus-own"))
	got := loadAutoDBusOwn("dino")
	if len(got) != 2 || got[0] != "im.dino.Dino" || got[1] != "im.dino.Dino.*" {
		t.Fatalf("unexpected auto dbus-own: %v", got)
	}
}
