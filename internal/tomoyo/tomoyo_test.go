package tomoyo

import (
	"reflect"
	"testing"
)

func TestEscapeUnescape(t *testing.T) {
	orig := `/home/alice/My Notes/file\name.txt`
	esc := Escape(orig)
	if esc != `/home/alice/My\040Notes/file\\name.txt` {
		t.Fatalf("unexpected escape: %q", esc)
	}
	if got := Unescape(esc); got != orig {
		t.Fatalf("roundtrip mismatch: got %q want %q", got, orig)
	}
}

func TestParseDomain(t *testing.T) {
	k, n, p, ok := ParseDomain("<kernel> /iso/app/chromium")
	if !ok || k != "app" || n != "chromium" || p != "" {
		t.Fatalf("bad app parse: %q %q %q %v", k, n, p, ok)
	}
	k, n, p, ok = ParseDomain("<kernel> /iso/project/grants")
	if !ok || k != "project" || n != "grants" || p != "" {
		t.Fatalf("bad project parse: %q %q %q %v", k, n, p, ok)
	}
	k, n, p, ok = ParseDomain("<kernel> /iso/project/grants /prog/git")
	if !ok || k != "project" || n != "grants" || p != "git" {
		t.Fatalf("bad project prog parse: %q %q %q %v", k, n, p, ok)
	}
}

func TestParseQuery(t *testing.T) {
	frame := "Q12-0\n#2026/11/19 16:00:00# profile=1 mode=enforcing granted=no (global-pid=4242) task={ pid=10 ppid=1 uid=1000 gid=100 }\n<kernel> /iso/project/demo\nfile read /home/alice/My\\040Notes/a.md\n"
	req, idOK, err := parseQuery(frame)
	if err != nil || !idOK {
		t.Fatalf("parseQuery failed: idOK=%v err=%v", idOK, err)
	}
	if req.ID != 12 || req.PID != 4242 || req.UID != 1000 || req.Type != "file" || req.Operation != "read" {
		t.Fatalf("unexpected req: %+v", req)
	}
	if !reflect.DeepEqual(req.Args, []string{"/home/alice/My Notes/a.md"}) {
		t.Fatalf("unexpected args: %v", req.Args)
	}
}

func TestExpandPathPatterns(t *testing.T) {
	got := ExpandPathPatterns("/nonexistent/dir")
	want := []string{
		"/nonexistent/dir",
		"/nonexistent/dir/",
		`/nonexistent/dir/\*`,
		`/nonexistent/dir/\*/`,
		`/nonexistent/dir/\{\*\}/\*`,
		`/nonexistent/dir/\{\*\}/\*/`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}
