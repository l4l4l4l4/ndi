package main

import (
	"testing"

	"ndi/internal/tomoyo"
)

func TestMatchSimple(t *testing.T) {
	cases := []struct {
		rule   string
		target string
		want   bool
	}{
		{"/home/u/.gemini", "/home/u/.gemini", true},
		{"/home/u/.gemini", "/home/u/.gemini/", true},
		{"/home/u/.gemini", "/home/u/.gemini/a/b/c", true},
		{"/home/u/.gemini", "/home/u/.gemini2/a", false},
		{"/home/u/.gemini/**", "/home/u/.gemini/", true},
		{"/home/u/.gemini/**", "/home/u/.gemini/a/b/c", true},
		{"/home/u/.gemini/**", "/home/u/.gemini2/a", false},
		{"/home/u/.gemini/**/*", "/home/u/.gemini/a/b/c", true},
		{"/home/u/.gemini/*", "/home/u/.gemini/a/b/c", true},
		{"/home/u/foo*.txt", "/home/u/foo123.txt", true},
		{"/home/u/foo*.txt", "/home/u/foo/bar.txt", false},
		{"/a/**/b.txt", "/a/b.txt", true},
		{"/a/**/b.txt", "/a/x/y/b.txt", true},
		{"/run/user/*/gnupg/*", "/run/user/1000/gnupg/S.gpg-agent", true},
		{"@*/bus/*/*", "@5e6e/bus/tmux: server/user", true},
	}
	for _, tc := range cases {
		if got := matchSimple(tc.rule, tc.target); got != tc.want {
			t.Errorf("matchSimple(%q, %q) = %v, want %v", tc.rule, tc.target, got, tc.want)
		}
	}
}

func TestMatchLiveWildcardDrain(t *testing.T) {
	lr := liveRule{path: "/home/u/.gemini/**", rw: true}
	req := tomoyo.Request{
		Type:      "file",
		Operation: "create",
		Args:      []string{"/home/u/.gemini/antigravity-cli/brain/123/out.txt"},
	}
	if !matchLive(lr, req) {
		t.Fatalf("expected ** liveRule to match nested pending file query")
	}
	roRule := liveRule{path: "/home/u/.gemini/**", rw: false}
	if matchLive(roRule, req) {
		t.Fatalf("RO rule must not match write/create pending query")
	}
	roReq := tomoyo.Request{
		Type:      "file",
		Operation: "read",
		Args:      []string{"/home/u/.gemini/antigravity-cli/brain/123/"},
	}
	if !matchLive(roRule, roReq) {
		t.Fatalf("RO ** rule should match nested pending read query")
	}
}
