package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateGuiWrappersDirectNdiApp(t *testing.T) {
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
	if err := generateGuiWrappers(manifestPath, "", "", "", "/nix/store/ndi/bin/ndi-app", "", "/bin/sh", outDir); err != nil {
		t.Fatalf("generateGuiWrappers: %v", err)
	}

	gotDesktop, err := os.ReadFile(filepath.Join(outDir, "share", "applications", "strawberry.desktop"))
	if err != nil {
		t.Fatalf("missing wrapped desktop: %v", err)
	}
	s := string(gotDesktop)
	if !strings.Contains(s, "Exec=/nix/store/ndi/bin/ndi-app strawberry -- "+binPath+" "+desktopTargetsStart+" %U "+desktopTargetsEnd) {
		t.Fatalf("unexpected Exec line:\n%s", s)
	}
	if strings.Contains(s, "TryExec=") || strings.Contains(s, "DBusActivatable=") {
		t.Fatalf("TryExec/DBusActivatable should be stripped:\n%s", s)
	}
	gotShim, err := os.ReadFile(filepath.Join(outDir, "bin", "strawberry"))
	if err != nil {
		t.Fatalf("missing bin shim: %v", err)
	}
	if !strings.Contains(string(gotShim), "exec '/nix/store/ndi/bin/ndi-app' 'strawberry' -- '"+binPath+"' \"$@\"") {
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
	if err := generateGuiWrappers(manifestPath, "", "", "", "/nix/store/ndi/bin/ndi-app", "", "/bin/sh", outDir); err != nil {
		t.Fatalf("generateGuiWrappers: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(outDir, "share", "ndi", "dbus-own", "dino"))
	if err != nil {
		t.Fatalf("missing dbus-own file: %v", err)
	}
	if strings.TrimSpace(string(got)) != "im.dino.Dino" {
		t.Fatalf("unexpected dbus-own: %q", string(got))
	}
}

func TestGenerateGuiWrappersMimeInfoCache(t *testing.T) {
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "pkg")
	_ = os.MkdirAll(filepath.Join(pkgDir, "bin"), 0755)
	_ = os.MkdirAll(filepath.Join(pkgDir, "share", "applications"), 0755)
	_ = os.WriteFile(filepath.Join(pkgDir, "bin", "AyuGram"), []byte("#!/bin/sh\n"), 0755)
	_ = os.WriteFile(filepath.Join(pkgDir, "bin", "chromium"), []byte("#!/bin/sh\n"), 0755)

	ayu := "[Desktop Entry]\nType=Application\nName=AyuGram\nExec=AyuGram -- %U\nMimeType=x-scheme-handler/tg;x-scheme-handler/tonsite;\n"
	chr := "[Desktop Entry]\nType=Application\nName=Chromium\nExec=chromium %U\nMimeType=x-scheme-handler/http;x-scheme-handler/https;x-scheme-handler/tg;\n"
	_ = os.WriteFile(filepath.Join(pkgDir, "share", "applications", "com.ayugram.desktop.desktop"), []byte(ayu), 0644)
	_ = os.WriteFile(filepath.Join(pkgDir, "share", "applications", "chromium-browser.desktop"), []byte(chr), 0644)

	manifestPath := filepath.Join(tmp, "manifest.json")
	data, _ := json.Marshal([]wrapPkg{{Out: pkgDir, Bin: pkgDir}})
	_ = os.WriteFile(manifestPath, data, 0644)

	outDir := filepath.Join(tmp, "out")
	if err := generateGuiWrappers(manifestPath, "", "", "", "/nix/store/ndi/bin/ndi-app", "", "/bin/sh", outDir); err != nil {
		t.Fatalf("generateGuiWrappers: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(outDir, "share", "applications", "mimeinfo.cache"))
	if err != nil {
		t.Fatalf("missing mimeinfo.cache: %v", err)
	}
	want := "[MIME Cache]\n" +
		"x-scheme-handler/http=chromium-browser.desktop;\n" +
		"x-scheme-handler/https=chromium-browser.desktop;\n" +
		"x-scheme-handler/tg=chromium-browser.desktop;com.ayugram.desktop.desktop;\n" +
		"x-scheme-handler/tonsite=com.ayugram.desktop.desktop;\n"
	if string(got) != want {
		t.Fatalf("mimeinfo.cache mismatch:\ngot:\n%s\nwant:\n%s", string(got), want)
	}
}

func TestGenerateGuiWrappersAppAliasesAndLegacyNdiBin(t *testing.T) {
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "kicad")
	_ = os.MkdirAll(filepath.Join(pkgDir, "bin"), 0755)
	_ = os.MkdirAll(filepath.Join(pkgDir, "share", "applications"), 0755)
	pcbBin := filepath.Join(pkgDir, "bin", "pcbnew")
	_ = os.WriteFile(pcbBin, []byte("#!/bin/sh\n"), 0755)

	desktop := "[Desktop Entry]\nType=Application\nName=PCB Editor\nExec=pcbnew %f\nMimeType=application/x-kicad-pcb;\n"
	_ = os.WriteFile(filepath.Join(pkgDir, "share", "applications", "org.kicad.pcbnew.desktop"), []byte(desktop), 0644)

	manifestPath := filepath.Join(tmp, "manifest.json")
	data, _ := json.Marshal([]wrapPkg{{Out: pkgDir, Bin: pkgDir}})
	_ = os.WriteFile(manifestPath, data, 0644)

	aliasesPath := filepath.Join(tmp, "aliases.json")
	adata, _ := json.Marshal(map[string]string{"pcbnew": "kicad"})
	_ = os.WriteFile(aliasesPath, adata, 0644)

	outDir := filepath.Join(tmp, "out")
	if err := generateGuiWrappers(manifestPath, "", "", aliasesPath, "/nix/store/ndi/bin/ndi", "app", "/bin/sh", outDir); err != nil {
		t.Fatalf("generateGuiWrappers: %v", err)
	}

	gotDesktop, err := os.ReadFile(filepath.Join(outDir, "share", "applications", "org.kicad.pcbnew.desktop"))
	if err != nil {
		t.Fatalf("read desktop: %v", err)
	}
	if !strings.Contains(string(gotDesktop), "Exec=/nix/store/ndi/bin/ndi app kicad -- "+pcbBin+" "+desktopTargetsStart+" %f "+desktopTargetsEnd) {
		t.Fatalf("expected pcbnew desktop to share kicad sandbox:\n%s", string(gotDesktop))
	}

	gotShim, err := os.ReadFile(filepath.Join(outDir, "bin", "pcbnew"))
	if err != nil {
		t.Fatalf("read shim: %v", err)
	}
	if !strings.Contains(string(gotShim), `if [ "${NDI_SCOPE:-}" = 'app:kicad' ]; then exec '`+pcbBin+`' "$@"; fi`) {
		t.Fatalf("expected pcbnew shim to only bypass ndi inside app:kicad:\n%s", string(gotShim))
	}
	if !strings.Contains(string(gotShim), "exec '/nix/store/ndi/bin/ndi' app 'kicad' -- '"+pcbBin+"' \"$@\"") {
		t.Fatalf("expected pcbnew shim to launch app kicad:\n%s", string(gotShim))
	}
}
