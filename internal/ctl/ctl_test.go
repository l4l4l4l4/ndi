package ctl

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGpgSocketDirHashAndPublicHome(t *testing.T) {
	hash := GpgSocketDirHash("/tmp/ndi/project-demo/gnupg")
	if len(hash) != 26 || hash[:2] != "d." {
		t.Fatalf("unexpected gpg socket dir hash: %q", hash)
	}

	tmp := t.TempDir()
	hostHome := filepath.Join(tmp, "home")
	hostGnupg := filepath.Join(hostHome, ".gnupg")
	hostRT := filepath.Join(tmp, "rt")
	extraSock := filepath.Join(hostRT, "gnupg", "S.gpg-agent.extra")
	_ = os.MkdirAll(filepath.Join(hostGnupg, "private-keys-v1.d"), 0700)
	_ = os.MkdirAll(filepath.Dir(extraSock), 0700)
	_ = os.WriteFile(filepath.Join(hostGnupg, "pubring.kbx"), []byte("pub"), 0600)
	_ = os.WriteFile(filepath.Join(hostGnupg, "private-keys-v1.d", "secret.key"), []byte("secret"), 0600)
	_ = os.WriteFile(extraSock, nil, 0600)

	dst := filepath.Join(tmp, "proj-gnupg")
	if !SetupPublicGnupgHome(hostHome, dst, hostRT, extraSock, true) {
		t.Fatal("SetupPublicGnupgHome returned false")
	}
	if !Exists(filepath.Join(dst, "pubring.kbx")) {
		t.Fatal("pubring.kbx not copied")
	}
	if Exists(filepath.Join(dst, "private-keys-v1.d")) {
		t.Fatal("private-keys-v1.d must never be copied")
	}
	link := filepath.Join(hostRT, "gnupg", GpgSocketDirHash(dst), "S.gpg-agent")
	target, err := os.Readlink(link)
	if err != nil || target != extraSock {
		t.Fatalf("S.gpg-agent symlink = %q (%v), want %q", target, err, extraSock)
	}
}

func TestEnvHelpers(t *testing.T) {
	env := []string{"PATH=" + WrapperBinDir + ":/usr/bin", "FOO=1"}
	env = StripWrapperPath(env)
	env = SetEnv(env, "FOO", "2")
	env = SetEnvIfUnset(env, "FOO", "3")
	env = SetEnvIfUnset(env, "BAR", "4")
	env = UnsetEnv(env, "FOO")
	want := map[string]bool{"PATH=/usr/bin": true, "BAR=4": true}
	if len(env) != len(want) {
		t.Fatalf("unexpected env: %v", env)
	}
	for _, e := range env {
		if !want[e] {
			t.Fatalf("unexpected env entry %q", e)
		}
	}
}
