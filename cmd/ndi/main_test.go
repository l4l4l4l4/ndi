package main

import (
	"reflect"
	"testing"
)

func TestResolveDispatch(t *testing.T) {
	cases := []struct {
		in      []string
		wantBin string
		wantArg []string
		wantOK  bool
	}{
		{[]string{"app", "firefox", "--", "--new-tab"}, "ndi-app", []string{"firefox", "--", "--new-tab"}, true},
		{[]string{"project", "--gui", "demo"}, "ndi-project", []string{"--gui", "demo"}, true},
		{[]string{"pick"}, "ndi-project", []string{"pick"}, true},
		{[]string{"proxy", "status", "demo"}, "ndi-proxy", []string{"status", "demo"}, true},
		{[]string{"netproxy-daemon", "--project", "demo"}, "ndi-proxy", []string{"daemon", "--project", "demo"}, true},
		{[]string{"netns-init", "--project", "demo"}, "ndi-proxy", []string{"netns-init", "--project", "demo"}, true},
		{[]string{"netns-enter", "/run/x", "--", "sh"}, "ndi-proxy", []string{"netns-enter", "/run/x", "--", "sh"}, true},
		{[]string{"agent", "tmux", "--toggle"}, "ndi-agent", []string{"tmux", "--toggle"}, true},
		{[]string{"ask", "other", "hi"}, "ndi-broker", []string{"ask", "other", "hi"}, true},
		{[]string{"send", "other", "hi"}, "ndi-broker", []string{"send", "other", "hi"}, true},
		{[]string{"broker"}, "ndi-broker", []string{}, true},
		{[]string{"open", "https://example.com"}, "ndi-open", []string{"https://example.com"}, true},
		{[]string{"edit", "apps/firefox"}, "ndi-prompt", []string{"edit", "apps/firefox"}, true},
		{[]string{"grant", "--app", "firefox", "ro", "~/a"}, "ndi-prompt", []string{"grant", "--app", "firefox", "ro", "~/a"}, true},
		{[]string{"prompt"}, "ndi-prompt", []string{}, true},
		{[]string{"wrap-gui", "--out", "/tmp/out"}, "ndi-wrap-gui", []string{"--out", "/tmp/out"}, true},
		{[]string{"status"}, "", nil, false},
		{[]string{"reload"}, "", nil, false},
		{[]string{"raw", "firefox"}, "", nil, false},
		{[]string{"unknown"}, "", nil, false},
		{nil, "", nil, false},
	}
	for _, tc := range cases {
		bin, args, ok := resolveDispatch(tc.in)
		if ok != tc.wantOK || bin != tc.wantBin || !reflect.DeepEqual(args, tc.wantArg) {
			t.Errorf("resolveDispatch(%v) = (%q, %v, %v), want (%q, %v, %v)",
				tc.in, bin, args, ok, tc.wantBin, tc.wantArg, tc.wantOK)
		}
	}
}
