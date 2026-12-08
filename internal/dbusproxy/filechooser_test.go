package dbusproxy

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func buildDictEntry(bo binary.ByteOrder, key, sig string, val []byte) []byte {
	var b []byte
	b = appendStringOrder(b, key, bo)
	b = append(b, byte(len(sig)))
	b = append(b, sig...)
	b = append(b, 0)
	b = appendPad(b, dbusTypeAlign(sig))
	b = append(b, val...)
	return b
}

func buildStringArrayBytes(bo binary.ByteOrder, items []string) []byte {
	var elems []byte
	for _, s := range items {
		elems = appendStringOrder(elems, s, bo)
	}
	var out []byte
	var u32 [4]byte
	bo.PutUint32(u32[:], uint32(len(elems)))
	out = append(out, u32[:]...)
	out = append(out, elems...)
	return out
}

func TestParseFileChooserOptions(t *testing.T) {
	bo := binary.LittleEndian
	var body []byte
	body = appendStringOrder(body, "", bo)          // parent_window
	body = appendStringOrder(body, "Open File", bo) // title

	// Build a{sv}: filters (complex a(sa(us))), directory (b=true), handle_token (s="tok42")
	var dict []byte
	// Complex entry: filters = a(sa(us)) with 1 filter ("Images", [(0, "*.png")])
	var innerPairs []byte
	innerPairs = appendPad(innerPairs, 8)
	innerPairs = binary.LittleEndian.AppendUint32(innerPairs, 0)
	innerPairs = appendStringOrder(innerPairs, "*.png", bo)
	var filterElem []byte
	filterElem = appendStringOrder(filterElem, "Images", bo)
	filterElem = appendPad(filterElem, 4)
	filterElem = binary.LittleEndian.AppendUint32(filterElem, uint32(len(innerPairs)))
	filterElem = appendPad(filterElem, 8)
	filterElem = append(filterElem, innerPairs...)
	var filtersVal []byte
	filtersVal = binary.LittleEndian.AppendUint32(filtersVal, uint32(len(filterElem)))
	filtersVal = appendPad(filtersVal, 8)
	filtersVal = append(filtersVal, filterElem...)

	dict = appendPad(dict, 8)
	dict = append(dict, buildDictEntry(bo, "filters", "a(sa(us))", filtersVal)...)

	var trueVal [4]byte
	bo.PutUint32(trueVal[:], 1)
	dict = appendPad(dict, 8)
	dict = append(dict, buildDictEntry(bo, "directory", "b", trueVal[:])...)

	tokVal := appendStringOrder(nil, "tok42", bo)
	dict = appendPad(dict, 8)
	dict = append(dict, buildDictEntry(bo, "handle_token", "s", tokVal)...)

	body = appendPad(body, 4)
	body = binary.LittleEndian.AppendUint32(body, uint32(len(dict)))
	body = appendPad(body, 8)
	body = append(body, dict...)

	var fields []byte
	fields = appendFieldString(fields, FieldPath, 'o', "/org/freedesktop/portal/desktop")
	fields = appendFieldString(fields, FieldInterface, 's', portalFileChooserIf)
	fields = appendFieldString(fields, FieldMember, 's', "OpenFile")
	fields = appendFieldSignature(fields, FieldSignature, "ssa{sv}")
	raw := assembleMessage(MsgMethodCall, 0, 1, fields, body)

	msg := &Message{
		Raw:       raw,
		Endian:    'l',
		Type:      MsgMethodCall,
		BodyStart: len(raw) - len(body),
	}

	tok, dir := parseFileChooserOptions(msg)
	if tok != "tok42" || !dir {
		t.Fatalf("parseFileChooserOptions = (%q, %v), want (tok42, true)", tok, dir)
	}
}

func TestRewriteFileChooserResponsePreservesOtherEntries(t *testing.T) {
	bo := binary.LittleEndian

	// Build a{sv}: writable (b=true), uris (as), choices (a(ss))
	var dict []byte
	var trueVal [4]byte
	bo.PutUint32(trueVal[:], 1)
	dict = appendPad(dict, 8)
	dict = append(dict, buildDictEntry(bo, "writable", "b", trueVal[:])...)

	origURIs := []string{
		"file:///home/boobay/Documents/my%20file.pdf",
		"file:///home/boobay/Downloads/already.txt",
	}
	dict = appendPad(dict, 8)
	dict = append(dict, buildDictEntry(bo, "uris", "as", buildStringArrayBytes(bo, origURIs))...)

	var pair []byte
	pair = appendStringOrder(pair, "enc", bo)
	pair = appendStringOrder(pair, "utf8", bo)
	var choicesVal []byte
	choicesVal = binary.LittleEndian.AppendUint32(choicesVal, uint32(len(pair)))
	choicesVal = appendPad(choicesVal, 8)
	choicesVal = append(choicesVal, pair...)
	dict = appendPad(dict, 8)
	dict = append(dict, buildDictEntry(bo, "choices", "a(ss)", choicesVal)...)

	var body []byte
	body = binary.LittleEndian.AppendUint32(body, 0) // response == 0 (success)
	body = binary.LittleEndian.AppendUint32(body, uint32(len(dict)))
	body = append(body, dict...)

	var fields []byte
	fields = appendFieldString(fields, FieldPath, 'o', "/org/freedesktop/portal/desktop/request/1_2/t")
	fields = appendFieldString(fields, FieldInterface, 's', portalRequestIf)
	fields = appendFieldString(fields, FieldMember, 's', "Response")
	fields = appendFieldSignature(fields, FieldSignature, "ua{sv}")
	raw := assembleMessage(MsgSignal, 0, 99, fields, body)

	orig := &Message{
		Raw:       raw,
		Endian:    'l',
		Type:      MsgSignal,
		BodyStart: len(raw) - len(body),
	}

	rewritten, changed := rewriteFileChooserResponse(orig, func(u string) string {
		p, ok := fileURIToPath(u)
		if !ok {
			return u
		}
		if strings.HasPrefix(p, "/home/boobay/Documents/") {
			return pathToFileURI("/run/user/1000/doc/by-app/org.ndi.app_chromium/deadbeef/" + filepath.Base(p))
		}
		return u
	})
	if !changed {
		t.Fatalf("expected URI rewrite")
	}

	// Verify rewritten body decodes cleanly with updated URIs and intact other entries.
	gotBodyLen := bo.Uint32(rewritten[4:8])
	gotBody := rewritten[orig.BodyStart:]
	if int(gotBodyLen) != len(gotBody) {
		t.Fatalf("header bodyLen=%d != actual %d", gotBodyLen, len(gotBody))
	}
	if resp := bo.Uint32(gotBody[0:4]); resp != 0 {
		t.Fatalf("unexpected response code %d", resp)
	}
	arrLen := int(bo.Uint32(gotBody[4:8]))
	if 8+arrLen != len(gotBody) {
		t.Fatalf("array length mismatch: 8+%d != %d", arrLen, len(gotBody))
	}

	seen := map[string]bool{}
	var gotURIs []string
	off := 8
	for off < len(gotBody) {
		off = alignUp(off, 8)
		key, next, ok := readStringAt(gotBody, off, bo)
		if !ok {
			t.Fatalf("failed reading dict key at %d", off)
		}
		vsig, next, ok := readSigAt(gotBody, next)
		if !ok {
			t.Fatalf("failed reading variant sig for %q", key)
		}
		seen[key] = true
		if key == "uris" {
			gotURIs, off, ok = readStringArrayAt(gotBody, next, bo)
			if !ok {
				t.Fatalf("failed reading rewritten uris")
			}
			continue
		}
		var err error
		off, err = skipDBusValue(gotBody, next, vsig, bo)
		if err != nil {
			t.Fatalf("failed skipping preserved entry %q (%s): %v", key, vsig, err)
		}
	}

	wantURIs := []string{
		"file:///run/user/1000/doc/by-app/org.ndi.app_chromium/deadbeef/my%20file.pdf",
		"file:///home/boobay/Downloads/already.txt",
	}
	if !reflect.DeepEqual(gotURIs, wantURIs) {
		t.Fatalf("got URIs %v, want %v", gotURIs, wantURIs)
	}
	if !seen["writable"] || !seen["choices"] {
		t.Fatalf("lost preserved dict entries: %v", seen)
	}
}

func TestPickerContextAndDirectAccess(t *testing.T) {
	ctxFile := filepath.Join(t.TempDir(), "ndi-picker-ctx")
	fc := FileChooserConfig{
		Kind:         "app",
		Name:         "chromium",
		DocAppID:     "org.ndi.app_chromium",
		DocMountRoot: "/run/user/1000/doc/by-app/org.ndi.app_chromium",
		ContextFile:  ctxFile,
		DirectRO:     []string{"/home/boobay/Pictures"},
		DirectRW:     []string{"/home/boobay/Downloads"},
	}

	if !fc.isDirectlyAccessible("/home/boobay/Downloads/a.zip", true) {
		t.Fatalf("expected DirectRW path accessible for write")
	}
	if !fc.isDirectlyAccessible("/home/boobay/Pictures/a.png", false) {
		t.Fatalf("expected DirectRO path accessible for read")
	}
	if fc.isDirectlyAccessible("/home/boobay/Pictures/a.png", true) {
		t.Fatalf("DirectRO path must not be considered writable")
	}
	if fc.isDirectlyAccessible("/home/boobay/Documents/secret.pdf", false) {
		t.Fatalf("ungranted path must require document portal export")
	}
	if !fc.isDirectlyAccessible("/run/user/1000/doc/by-app/org.ndi.app_chromium/abcd/file", true) {
		t.Fatalf("already-exported doc path must not be re-exported")
	}

	fc.writePickerContext("open", "tok1")
	raw, err := os.ReadFile(ctxFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "NDI_PICKER_NAME=chromium") || !strings.Contains(string(raw), "NDI_PICKER_TOKEN=tok1") {
		t.Fatalf("unexpected context file:\n%s", string(raw))
	}

	// Clearing with a different token must not remove the active context file.
	fc.clearPickerContext("other")
	if _, err := os.Stat(ctxFile); err != nil {
		t.Fatalf("wrong token removed context file")
	}
	fc.clearPickerContext("tok1")
	if _, err := os.Stat(ctxFile); !os.IsNotExist(err) {
		t.Fatalf("matching token should have removed context file")
	}
}

func TestProxyFileChooserEndToEndRewriteAndContext(t *testing.T) {
	tmp := t.TempDir()
	hostSock := filepath.Join(tmp, "host-bus")
	proxySock := filepath.Join(tmp, "proxy-bus")
	ctxFile := filepath.Join(tmp, "ndi-picker-ctx")

	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: hostSock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Minimal fake host bus + FileChooser portal responder.
	ctxSeenDuringCall := make(chan string, 1)
	go func() {
		for {
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			go func(conn *net.UnixConn) {
				defer conn.Close()
				r, _, err := AcceptClientSASL(conn, "11223344556677889900aabbccddeeff", true)
				if err != nil {
					return
				}
				defer r.CloseFDs()
				var ser uint32 = 100
				for {
					msg, err := r.ReadMessage()
					if err != nil {
						return
					}
					msg.CloseFDs()
					if msg.Destination == "org.freedesktop.DBus" && msg.Member == "Hello" {
						ser++
						_ = WriteMessage(conn, buildStringReply(ser, msg.Serial, "org.freedesktop.DBus", ":1.55", ":1.55"), nil)
						continue
					}
					if msg.Interface == portalFileChooserIf && msg.Member == "OpenFile" {
						rawCtx, _ := os.ReadFile(ctxFile)
						ctxSeenDuringCall <- string(rawCtx)

						reqPath := "/org/freedesktop/portal/desktop/request/1_55/pick1"
						ser++
						var rf []byte
						rf = appendFieldUint32(rf, FieldReplySerial, msg.Serial)
						rf = appendFieldString(rf, FieldDestination, 's', ":1.55")
						rf = appendFieldString(rf, FieldSender, 's', ":1.9")
						rf = appendFieldSignature(rf, FieldSignature, "o")
						_ = WriteMessage(conn, assembleMessage(MsgMethodReturn, 0, ser, rf, appendStringLE(nil, reqPath)), nil)

						// Emit Request::Response signal with an out-of-sandbox host URI.
						bo := binary.LittleEndian
						dict := buildDictEntry(bo, "uris", "as", buildStringArrayBytes(bo, []string{"file:///home/boobay/Secret/note.txt"}))
						var body []byte
						body = binary.LittleEndian.AppendUint32(body, 0)
						body = binary.LittleEndian.AppendUint32(body, uint32(len(dict)))
						body = append(body, dict...)
						ser++
						var sf []byte
						sf = appendFieldString(sf, FieldPath, 'o', reqPath)
						sf = appendFieldString(sf, FieldInterface, 's', portalRequestIf)
						sf = appendFieldString(sf, FieldMember, 's', "Response")
						sf = appendFieldString(sf, FieldSender, 's', ":1.9")
						sf = appendFieldString(sf, FieldDestination, 's', ":1.55")
						sf = appendFieldSignature(sf, FieldSignature, "ua{sv}")
						_ = WriteMessage(conn, assembleMessage(MsgSignal, 0, ser, sf, body), nil)
					}
				}
			}(c)
		}
	}()

	dec := newFakeDecider()
	dec.talk[portalDesktopDest] = true
	exportedPathCh := make(chan string, 1)
	srv, err := Start(Config{
		HostBus:    hostSock,
		ListenPath: proxySock,
		Decider:    dec,
		FileChooser: FileChooserConfig{
			Kind:         "app",
			Name:         "chromium",
			DocAppID:     "org.ndi.app_chromium",
			DocMountRoot: "/run/user/1000/doc/by-app/org.ndi.app_chromium",
			ContextFile:  ctxFile,
			Exporter: func(hostPath string, needWrite bool) (string, error) {
				exportedPathCh <- hostPath
				return "/run/user/1000/doc/by-app/org.ndi.app_chromium/cafe1234/" + filepath.Base(hostPath), nil
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	client, reader, _, _, err := DialHostBus(proxySock)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	defer reader.CloseFDs()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))

	// Hello
	if err := WriteMessage(client, BuildMethodCall(1, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadMessage(); err != nil {
		t.Fatal(err)
	}

	// OpenFile
	bo := binary.LittleEndian
	var openBody []byte
	openBody = appendStringOrder(openBody, "", bo)
	openBody = appendStringOrder(openBody, "Open", bo)
	tokDict := buildDictEntry(bo, "handle_token", "s", appendStringOrder(nil, "pick1", bo))
	openBody = appendPad(openBody, 4)
	openBody = binary.LittleEndian.AppendUint32(openBody, uint32(len(tokDict)))
	openBody = appendPad(openBody, 8)
	openBody = append(openBody, tokDict...)
	var of []byte
	of = appendFieldString(of, FieldPath, 'o', "/org/freedesktop/portal/desktop")
	of = appendFieldString(of, FieldInterface, 's', portalFileChooserIf)
	of = appendFieldString(of, FieldMember, 's', "OpenFile")
	of = appendFieldString(of, FieldDestination, 's', portalDesktopDest)
	of = appendFieldSignature(of, FieldSignature, "ssa{sv}")
	if err := WriteMessage(client, assembleMessage(MsgMethodCall, 0, 2, of, openBody), nil); err != nil {
		t.Fatal(err)
	}

	// Read MethodReturn (handle)
	reply, err := reader.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if h, ok := reply.BodyFirstString(); !ok || h != "/org/freedesktop/portal/desktop/request/1_55/pick1" {
		t.Fatalf("unexpected handle reply: %q (ok=%v)", h, ok)
	}

	// Read Response signal
	sig, err := reader.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if sig.Type != MsgSignal || sig.Interface != portalRequestIf || sig.Member != "Response" {
		t.Fatalf("unexpected message: type=%d iface=%s member=%s", sig.Type, sig.Interface, sig.Member)
	}
	body := sig.Raw[sig.BodyStart:]
	key, next, ok := readStringAt(body, 8, bo)
	if !ok || key != "uris" {
		t.Fatalf("expected uris key, got %q", key)
	}
	vsig, next, ok := readSigAt(body, next)
	if !ok || vsig != "as" {
		t.Fatalf("expected as variant, got %q", vsig)
	}
	uris, _, ok := readStringArrayAt(body, next, bo)
	if !ok {
		t.Fatalf("failed reading rewritten uris")
	}
	want := []string{"file:///run/user/1000/doc/by-app/org.ndi.app_chromium/cafe1234/note.txt"}
	if !reflect.DeepEqual(uris, want) {
		t.Fatalf("got URIs %v, want %v", uris, want)
	}
	if got := <-exportedPathCh; got != "/home/boobay/Secret/note.txt" {
		t.Fatalf("unexpected exported path: %q", got)
	}

	// Context file was visible during OpenFile and cleaned up after Response.
	seenCtx := <-ctxSeenDuringCall
	if !strings.Contains(seenCtx, "NDI_PICKER_KIND=app") || !strings.Contains(seenCtx, "NDI_PICKER_NAME=chromium") {
		t.Fatalf("context file missing during OpenFile: %q", seenCtx)
	}
	if _, err := os.Stat(ctxFile); !os.IsNotExist(err) {
		t.Fatalf("expected context file cleaned up after Response")
	}
}
