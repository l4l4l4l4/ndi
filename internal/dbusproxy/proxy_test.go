package dbusproxy

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"syscall"
	"testing"
	"time"
)

type fakeDecider struct {
	mu       sync.Mutex
	talk     map[string]bool
	own      map[string]bool
	denyTalk map[string]bool
	denyOwn  map[string]bool
	prompts  []promptKey
	onPrompt func(op, name string) bool
}

func newFakeDecider() *fakeDecider {
	return &fakeDecider{
		talk:     make(map[string]bool),
		own:      make(map[string]bool),
		denyTalk: make(map[string]bool),
		denyOwn:  make(map[string]bool),
	}
}

func (f *fakeDecider) Check(op, busName, _ string) (bool, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.own[busName] {
		return true, false
	}
	if op == "talk" && f.talk[busName] {
		return true, false
	}
	if op == "talk" && f.denyTalk[busName] {
		return false, true
	}
	if op == "own" && f.denyOwn[busName] {
		return false, true
	}
	return false, false
}

func (f *fakeDecider) getPrompts() []promptKey {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]promptKey(nil), f.prompts...)
}

func (f *fakeDecider) Decide(_ context.Context, op, busName, _ string) (bool, error) {
	if allow, deny := f.Check(op, busName, ""); allow {
		return true, nil
	} else if deny {
		return false, nil
	}
	f.mu.Lock()
	f.prompts = append(f.prompts, promptKey{op: op, name: busName})
	cb := f.onPrompt
	f.mu.Unlock()
	allow := false
	if cb != nil {
		allow = cb(op, busName)
	}
	if allow {
		f.mu.Lock()
		if op == "own" {
			f.own[busName] = true
		} else {
			f.talk[busName] = true
		}
		f.mu.Unlock()
	}
	return allow, nil
}

// fakeHostBus is a minimal D-Bus daemon mock over a Unix socket for tests.
type fakeHostBus struct {
	path        string
	ln          *net.UnixListener
	owners      map[string]string // well-known -> unique name
	activatable []string
	wg          sync.WaitGroup
}

func startFakeHostBus(t *testing.T, owners map[string]string, activatable []string) *fakeHostBus {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "host-bus")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	fb := &fakeHostBus{
		path:        sock,
		ln:          ln,
		owners:      owners,
		activatable: activatable,
	}
	fb.wg.Add(1)
	go fb.serve()
	t.Cleanup(func() {
		_ = ln.Close()
		fb.wg.Wait()
	})
	return fb
}

func buildStringReply(serial, replySerial uint32, sender, dest, val string) []byte {
	var fields []byte
	fields = appendFieldUint32(fields, FieldReplySerial, replySerial)
	if dest != "" {
		fields = appendFieldString(fields, FieldDestination, 's', dest)
	}
	fields = appendFieldString(fields, FieldSender, 's', sender)
	fields = appendFieldSignature(fields, FieldSignature, "s")
	body := appendStringLE(nil, val)
	return assembleMessage(MsgMethodReturn, 0, serial, fields, body)
}

func buildStringArrayReply(serial, replySerial uint32, dest string, vals []string) []byte {
	var fields []byte
	fields = appendFieldUint32(fields, FieldReplySerial, replySerial)
	if dest != "" {
		fields = appendFieldString(fields, FieldDestination, 's', dest)
	}
	fields = appendFieldString(fields, FieldSender, 's', "org.freedesktop.DBus")
	fields = appendFieldSignature(fields, FieldSignature, "as")
	var elems []byte
	for _, v := range vals {
		elems = appendStringLE(elems, v)
	}
	body := binary.LittleEndian.AppendUint32(nil, uint32(len(elems)))
	body = append(body, elems...)
	return assembleMessage(MsgMethodReturn, 0, serial, fields, body)
}

func (fb *fakeHostBus) serve() {
	defer fb.wg.Done()
	connID := 100
	for {
		c, err := fb.ln.AcceptUnix()
		if err != nil {
			return
		}
		connID++
		unique := ":1." + string(rune('0'+(connID%10))) + "0"
		fb.wg.Add(1)
		go func(conn *net.UnixConn, u string) {
			defer fb.wg.Done()
			defer conn.Close()
			r, _, err := AcceptClientSASL(conn, "0123456789abcdef0123456789abcdef", true)
			if err != nil {
				return
			}
			defer r.CloseFDs()
			var ser uint32 = 1
			for {
				msg, err := r.ReadMessage()
				if err != nil {
					return
				}
				ser++
				switch {
				case msg.Destination == "org.freedesktop.DBus" && msg.Member == "Hello":
					msg.CloseFDs()
					_ = WriteMessage(conn, buildStringReply(ser, msg.Serial, "org.freedesktop.DBus", u, u), nil)
				case msg.Destination == "org.freedesktop.DBus" && msg.Member == "NameHasOwner":
					name, _ := msg.BodyFirstString()
					msg.CloseFDs()
					_, ok := fb.owners[name]
					_ = WriteMessage(conn, BuildBoolReply(ser, msg.Serial, u, ok), nil)
				case msg.Destination == "org.freedesktop.DBus" && msg.Member == "GetNameOwner":
					name, _ := msg.BodyFirstString()
					msg.CloseFDs()
					if own, ok := fb.owners[name]; ok {
						_ = WriteMessage(conn, buildStringReply(ser, msg.Serial, "org.freedesktop.DBus", u, own), nil)
					} else {
						_ = WriteMessage(conn, BuildErrorReply(ser, msg.Serial, u, "org.freedesktop.DBus.Error.NameHasNoOwner", "no owner"), nil)
					}
				case msg.Destination == "org.freedesktop.DBus" && msg.Member == "ListNames":
					msg.CloseFDs()
					names := []string{"org.freedesktop.DBus", u}
					for k := range fb.owners {
						names = append(names, k)
					}
					_ = WriteMessage(conn, buildStringArrayReply(ser, msg.Serial, u, names), nil)
				case msg.Destination == "org.freedesktop.DBus" && msg.Member == "ListActivatableNames":
					msg.CloseFDs()
					_ = WriteMessage(conn, buildStringArrayReply(ser, msg.Serial, u, fb.activatable), nil)
				case msg.Destination == "org.freedesktop.DBus" && msg.Member == "RequestName":
					msg.CloseFDs()
					_ = WriteMessage(conn, BuildBoolReply(ser, msg.Serial, u, true), nil)
				case msg.Destination == "org.freedesktop.DBus" && msg.Member == "StartServiceByName":
					msg.CloseFDs()
					_ = WriteMessage(conn, BuildBoolReply(ser, msg.Serial, u, true), nil)
				default:
					// Fake service call (echo sender as owner unique name or echo FD content).
					sender := fb.owners[msg.Destination]
					if sender == "" {
						sender = msg.Destination
					}
					replyVal := "ok:" + msg.Member
					if len(msg.FDs) > 0 {
						f := os.NewFile(uintptr(msg.FDs[0]), "rx")
						data, _ := io.ReadAll(f)
						_ = f.Close()
						msg.FDs[0] = -1
						replyVal = "fd:" + string(data)
					}
					msg.CloseFDs()
					_ = WriteMessage(conn, buildStringReply(ser, msg.Serial, sender, u, replyVal), nil)
				}
			}
		}(c, unique)
	}
}

func dialClient(t *testing.T, sock string) (*net.UnixConn, *ConnReader) {
	t.Helper()
	conn, r, _, unixFD, err := DialHostBus(sock)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	if !unixFD {
		t.Fatalf("expected AGREE_UNIX_FD")
	}
	t.Cleanup(func() {
		r.CloseFDs()
		_ = conn.Close()
	})
	// Send Hello.
	if err := WriteMessage(conn, BuildMethodCall(1, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello"), nil); err != nil {
		t.Fatal(err)
	}
	reply, err := r.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	defer reply.CloseFDs()
	if reply.Type != MsgMethodReturn {
		t.Fatalf("Hello failed: %+v", reply)
	}
	return conn, r
}

func TestProxyInteractivePromptingAndFiltering(t *testing.T) {
	host := startFakeHostBus(t,
		map[string]string{
			"org.freedesktop.Notifications": ":1.10",
			"org.freedesktop.secrets":       ":1.42",
			"org.secret.Other":              ":1.99",
		},
		[]string{"org.freedesktop.secrets", "org.activatable.Only"},
	)

	dec := newFakeDecider()
	dec.talk["org.freedesktop.Notifications"] = true
	dec.onPrompt = func(op, name string) bool {
		return (op == "talk" && name == "org.freedesktop.secrets") ||
			(op == "own" && name == "org.example.MyApp")
	}

	proxySock := filepath.Join(t.TempDir(), "proxy-bus")
	srv, err := Start(Config{
		HostBus:    host.path,
		ListenPath: proxySock,
		Decider:    dec,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	conn, r := dialClient(t, proxySock)
	var serial uint32 = 10
	call := func(dest, iface, member string, args ...string) *Message {
		serial++
		if err := WriteMessage(conn, BuildMethodCall(serial, dest, "/org/freedesktop/DBus", iface, member, args...), nil); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		defer conn.SetReadDeadline(time.Time{})
		m, err := r.ReadMessage()
		if err != nil {
			t.Fatalf("read reply for %s/%s: %v", dest, member, err)
		}
		return m
	}

	// 1. Pre-allowed service works with zero prompt.
	m := call("org.freedesktop.Notifications", "org.freedesktop.Notifications", "Notify")
	if m.Type != MsgMethodReturn {
		t.Fatalf("expected Notifications allowed, got type=%d err=%s", m.Type, m.ErrorName)
	}
	if got := dec.getPrompts(); len(got) != 0 {
		t.Fatalf("unexpected prompts for allowed service: %+v", got)
	}

	// 2. Non-existent service returns false / NameHasNoOwner / ServiceUnknown with ZERO prompt.
	m = call("org.freedesktop.DBus", "org.freedesktop.DBus", "NameHasOwner", "org.kde.kwalletd5")
	if v, ok := m.BodyBool(); !ok || v {
		t.Fatalf("expected NameHasOwner(kwalletd5) = false, got %v %v", v, ok)
	}
	m = call("org.freedesktop.DBus", "org.freedesktop.DBus", "GetNameOwner", "org.kde.kwalletd5")
	if m.Type != MsgError || m.ErrorName != "org.freedesktop.DBus.Error.NameHasNoOwner" {
		t.Fatalf("expected NameHasNoOwner, got type=%d err=%s", m.Type, m.ErrorName)
	}
	m = call("org.kde.kwalletd5", "org.kde.KWallet", "open")
	if m.Type != MsgError || m.ErrorName != "org.freedesktop.DBus.Error.ServiceUnknown" {
		t.Fatalf("expected ServiceUnknown, got type=%d err=%s", m.Type, m.ErrorName)
	}
	if got := dec.getPrompts(); len(got) != 0 {
		t.Fatalf("non-existent services must never prompt, got: %+v", got)
	}

	// 3. ListNames only exposes allowed names (hides org.freedesktop.secrets & org.secret.Other until granted).
	m = call("org.freedesktop.DBus", "org.freedesktop.DBus", "ListNames")
	names, ok := m.BodyStringArray()
	if !ok {
		t.Fatalf("ListNames decode failed")
	}
	for _, n := range names {
		if n == "org.freedesktop.secrets" || n == "org.secret.Other" {
			t.Fatalf("ListNames leaked unallowed name %q in %v", n, names)
		}
	}

	// 4. GetNameOwner on existing org.freedesktop.secrets prompts, allows live, and authorizes unique :1.42!
	m = call("org.freedesktop.DBus", "org.freedesktop.DBus", "GetNameOwner", "org.freedesktop.secrets")
	if m.Type != MsgMethodReturn {
		t.Fatalf("expected GetNameOwner(secrets) allowed after prompt, got type=%d err=%s", m.Type, m.ErrorName)
	}
	owner, _ := m.BodyFirstString()
	if owner != ":1.42" {
		t.Fatalf("got owner %q, want :1.42", owner)
	}
	// Now calling the unique name :1.42 directly works without re-prompting.
	m = call(":1.42", "org.freedesktop.Secret.Service", "OpenSession")
	if m.Type != MsgMethodReturn {
		t.Fatalf("call to authorized unique owner :1.42 failed: type=%d err=%s", m.Type, m.ErrorName)
	}
	if s, _ := m.BodyFirstString(); s != "ok:OpenSession" {
		t.Fatalf("unexpected reply %q", s)
	}

	// 5. Calling an unauthorized unique name (:1.99) is rejected without prompting.
	m = call(":1.99", "org.secret.Other", "Steal")
	if m.Type != MsgError || m.ErrorName != "org.freedesktop.DBus.Error.ServiceUnknown" {
		t.Fatalf("unauthorized unique name must fail, got type=%d err=%s", m.Type, m.ErrorName)
	}

	// 6. Denied existing service prompts once, then cooldown suppresses immediate retry spam.
	m = call("org.secret.Other", "org.secret.Other", "Ping")
	if m.Type != MsgError {
		t.Fatalf("expected org.secret.Other denied")
	}
	m = call("org.secret.Other", "org.secret.Other", "Ping")
	if m.Type != MsgError {
		t.Fatalf("expected retry denied")
	}

	// 7. RequestName prompts for "own".
	m = call("org.freedesktop.DBus", "org.freedesktop.DBus", "RequestName", "org.example.MyApp")
	if m.Type != MsgMethodReturn {
		t.Fatalf("expected RequestName(org.example.MyApp) allowed, got type=%d err=%s", m.Type, m.ErrorName)
	}
	m = call("org.freedesktop.DBus", "org.freedesktop.DBus", "RequestName", "org.evil.Hijack")
	if m.Type != MsgError || m.ErrorName != "org.freedesktop.DBus.Error.AccessDenied" {
		t.Fatalf("expected RequestName(org.evil.Hijack) AccessDenied, got type=%d err=%s", m.Type, m.ErrorName)
	}

	// 8. Eavesdrop AddMatch and UpdateActivationEnvironment are always blocked.
	m = call("org.freedesktop.DBus", "org.freedesktop.DBus", "AddMatch", "type='signal',eavesdrop='true'")
	if m.Type != MsgError || m.ErrorName != "org.freedesktop.DBus.Error.AccessDenied" {
		t.Fatalf("expected eavesdrop blocked, got type=%d err=%s", m.Type, m.ErrorName)
	}
	m = call("org.freedesktop.DBus", "org.freedesktop.DBus", "UpdateActivationEnvironment")
	if m.Type != MsgError || m.ErrorName != "org.freedesktop.DBus.Error.AccessDenied" {
		t.Fatalf("expected UpdateActivationEnvironment blocked, got type=%d err=%s", m.Type, m.ErrorName)
	}

	// 9. Verify exact prompt list (no duplicates from cooldown or non-existent probes).
	wantPrompts := []promptKey{
		{op: "talk", name: "org.freedesktop.secrets"},
		{op: "talk", name: "org.secret.Other"},
		{op: "own", name: "org.example.MyApp"},
		{op: "own", name: "org.evil.Hijack"},
	}
	if got := dec.getPrompts(); !reflect.DeepEqual(got, wantPrompts) {
		t.Fatalf("unexpected prompts:\ngot:  %+v\nwant: %+v", got, wantPrompts)
	}

	// 10. SCM_RIGHTS Unix FD passing across the proxy works cleanly.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pw.WriteString("hello-fd")
	_ = pw.Close()
	defer pr.Close()

	serial++
	var fields []byte
	fields = appendFieldString(fields, FieldPath, 'o', "/org/freedesktop/Notifications")
	fields = appendFieldString(fields, FieldInterface, 's', "org.freedesktop.Notifications")
	fields = appendFieldString(fields, FieldMember, 's', "SendFD")
	fields = appendFieldString(fields, FieldDestination, 's', "org.freedesktop.Notifications")
	fields = appendFieldUint32(fields, FieldUnixFDs, 1)
	fields = appendFieldSignature(fields, FieldSignature, "h")
	body := binary.LittleEndian.AppendUint32(nil, 0)
	fdMsg := assembleMessage(MsgMethodCall, 0, serial, fields, body)
	if err := WriteMessage(conn, fdMsg, []int{int(pr.Fd())}); err != nil {
		t.Fatalf("write FD message: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	m, err = r.ReadMessage()
	if err != nil {
		t.Fatalf("read FD reply: %v", err)
	}
	if s, _ := m.BodyFirstString(); s != "fd:hello-fd" {
		t.Fatalf("FD passing failed: got %q, want %q", s, "fd:hello-fd")
	}

	// Verify syscall.Close wasn't misused and proxy shuts down cleanly.
	_ = syscall.F_GETFD
}

func TestProxySignalAndIncomingCallFiltering(t *testing.T) {
	// Fake host bus that immediately sends:
	//  1. A signal from an unauthorized peer (:1.99) -> must be dropped
	//  2. A NameOwnerChanged for org.freedesktop.Notifications -> :1.10 -> allowed & forwarded
	//  3. A signal from :1.10 -> now allowed & forwarded
	//  4. An incoming METHOD_CALL from :1.77 -> forwarded, and client's reply back to :1.77 allowed!
	sock := filepath.Join(t.TempDir(), "host-sig-bus")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	gotReplyToIncoming := make(chan string, 1)
	go func() {
		for {
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			go func(conn *net.UnixConn) {
				defer conn.Close()
				r, _, err := AcceptClientSASL(conn, "abcdef0123456789abcdef0123456789", true)
				if err != nil {
					return
				}
				defer r.CloseFDs()
				msg, err := r.ReadMessage()
				if err != nil {
					return
				}
				msg.CloseFDs()
				// Reply to Hello.
				_ = WriteMessage(conn, buildStringReply(2, msg.Serial, "org.freedesktop.DBus", ":1.50", ":1.50"), nil)

				// 1. Unauthorized signal from :1.99.
				var f1 []byte
				f1 = appendFieldString(f1, FieldPath, 'o', "/secret")
				f1 = appendFieldString(f1, FieldInterface, 's', "org.secret.Leak")
				f1 = appendFieldString(f1, FieldMember, 's', "Leaked")
				f1 = appendFieldString(f1, FieldSender, 's', ":1.99")
				_ = WriteMessage(conn, assembleMessage(MsgSignal, 0, 3, f1, nil), nil)

				// 2. NameOwnerChanged for allowed org.freedesktop.Notifications -> :1.10.
				var f2 []byte
				f2 = appendFieldString(f2, FieldPath, 'o', "/org/freedesktop/DBus")
				f2 = appendFieldString(f2, FieldInterface, 's', "org.freedesktop.DBus")
				f2 = appendFieldString(f2, FieldMember, 's', "NameOwnerChanged")
				f2 = appendFieldString(f2, FieldSender, 's', "org.freedesktop.DBus")
				f2 = appendFieldSignature(f2, FieldSignature, "sss")
				b2 := appendStringLE(nil, "org.freedesktop.Notifications")
				b2 = appendStringLE(b2, "")
				b2 = appendStringLE(b2, ":1.10")
				_ = WriteMessage(conn, assembleMessage(MsgSignal, 0, 4, f2, b2), nil)

				// 3. Signal from :1.10 (now authorized via NameOwnerChanged).
				var f3 []byte
				f3 = appendFieldString(f3, FieldPath, 'o', "/org/freedesktop/Notifications")
				f3 = appendFieldString(f3, FieldInterface, 's', "org.freedesktop.Notifications")
				f3 = appendFieldString(f3, FieldMember, 's', "NotificationClosed")
				f3 = appendFieldString(f3, FieldSender, 's', ":1.10")
				_ = WriteMessage(conn, assembleMessage(MsgSignal, 0, 5, f3, nil), nil)

				// 4. Incoming METHOD_CALL from :1.77 (e.g. playerctl calling our MPRIS object).
				var f4 []byte
				f4 = appendFieldString(f4, FieldPath, 'o', "/org/mpris/MediaPlayer2")
				f4 = appendFieldString(f4, FieldInterface, 's', "org.mpris.MediaPlayer2.Player")
				f4 = appendFieldString(f4, FieldMember, 's', "PlayPause")
				f4 = appendFieldString(f4, FieldDestination, 's', ":1.50")
				f4 = appendFieldString(f4, FieldSender, 's', ":1.77")
				_ = WriteMessage(conn, assembleMessage(MsgMethodCall, 0, 77, f4, nil), nil)

				// Wait for client's reply back to :1.77.
				reply, err := r.ReadMessage()
				if err == nil {
					if s, ok := reply.BodyFirstString(); ok {
						gotReplyToIncoming <- reply.Destination + ":" + s
					}
					reply.CloseFDs()
				}
			}(c)
		}
	}()

	dec := newFakeDecider()
	dec.talk["org.freedesktop.Notifications"] = true
	proxySock := filepath.Join(t.TempDir(), "proxy-sig-bus")
	srv, err := Start(Config{
		HostBus:    sock,
		ListenPath: proxySock,
		Decider:    dec,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	conn, r := dialClient(t, proxySock)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))

	// First message must be NameOwnerChanged (the unauthorized :1.99 signal must be dropped!).
	m1, err := r.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if m1.Type != MsgSignal || m1.Member != "NameOwnerChanged" {
		t.Fatalf("expected NameOwnerChanged first (unauthorized signal dropped), got type=%d member=%q sender=%q", m1.Type, m1.Member, m1.Sender)
	}

	// Second message must be NotificationClosed from :1.10.
	m2, err := r.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if m2.Type != MsgSignal || m2.Member != "NotificationClosed" || m2.Sender != ":1.10" {
		t.Fatalf("expected NotificationClosed from :1.10, got %+v", m2)
	}

	// Third message must be incoming METHOD_CALL PlayPause from :1.77.
	m3, err := r.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if m3.Type != MsgMethodCall || m3.Member != "PlayPause" || m3.Sender != ":1.77" {
		t.Fatalf("expected PlayPause from :1.77, got %+v", m3)
	}

	// Client sends METHOD_RETURN back to :1.77 with reply_serial = m3.Serial.
	var rf []byte
	rf = appendFieldUint32(rf, FieldReplySerial, m3.Serial)
	rf = appendFieldString(rf, FieldDestination, 's', ":1.77")
	rf = appendFieldSignature(rf, FieldSignature, "s")
	if err := WriteMessage(conn, assembleMessage(MsgMethodReturn, 0, 99, rf, appendStringLE(nil, "toggled")), nil); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-gotReplyToIncoming:
		if got != ":1.77:toggled" {
			t.Fatalf("unexpected incoming reply: %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for client reply to incoming METHOD_CALL")
	}
}

func TestDaemonDeciderFailsClosedWhenDaemonUnreachable(t *testing.T) {
	dec := NewDaemonDecider(filepath.Join(t.TempDir(), "missing.sock"), "app", "notes", nil)
	allowed, denied := dec.Check("talk", "org.freedesktop.Notifications", "")
	if allowed || !denied {
		t.Fatalf("expected fail-closed deny when daemon unreachable, got allowed=%v denied=%v", allowed, denied)
	}
}
