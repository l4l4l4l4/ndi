package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ndi/internal/ctl"
)

func TestNetproxyStateDirOutsideProjTmp(t *testing.T) {
	cfg := ctl.Env{UID: os.Getuid()}
	got := netproxyStateDir(cfg, "demo")
	projTmp := filepath.Join("/tmp/ndi", "project-demo")
	if got == projTmp || ctl.IsUnderDir(got, projTmp) {
		t.Fatalf("netproxyStateDir(%q) = %q must not live inside %q", "demo", got, projTmp)
	}
}

func TestCompareProcessNetnsRejectsMismatchedNamespace(t *testing.T) {
	selfPID := os.Getpid()
	if err := compareProcessNetns(selfPID, selfPID, "/tmp/fake.sock"); err != nil {
		t.Fatalf("same process netns should match: %v", err)
	}

	unshareBin, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("unshare not available")
	}
	cmd := exec.Command(unshareBin, "--user", "--net", "--", "sleep", "5")
	if err := cmd.Start(); err != nil {
		t.Skipf("unshare --user --net unavailable: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	var mismatched bool
	for i := 0; i < 20; i++ {
		if err := compareProcessNetns(selfPID, cmd.Process.Pid, "/tmp/fake.sock"); err != nil {
			if !strings.Contains(err.Error(), "outside the proxy netns") {
				t.Fatalf("unexpected error: %v", err)
			}
			mismatched = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !mismatched {
		t.Fatal("expected compareProcessNetns to reject mismatched network namespaces")
	}
}
