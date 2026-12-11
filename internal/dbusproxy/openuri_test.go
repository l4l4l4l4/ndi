package dbusproxy

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestOpenInPortal(t *testing.T) {
	for _, tc := range []struct {
		member, signature, uri string
		result                 uint32
	}{
		{member: "OpenURI", signature: "ssa{sv}", uri: "https://example.com/?q=a%20b"},
		{member: "OpenFile", signature: "sha{sv}", result: 1},
	} {
		t.Run(tc.member, func(t *testing.T) {
			dir := t.TempDir()
			sock := filepath.Join(dir, "bus")
			ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			_ = ln.SetDeadline(time.Now().Add(3 * time.Second))
			var file *os.File
			if tc.member == "OpenFile" {
				file, err = os.Create(filepath.Join(dir, "notes #1.txt"))
				if err != nil {
					t.Fatal(err)
				}
				defer file.Close()
			}
			done := make(chan error, 1)
			go func() { done <- OpenInPortal(sock, tc.uri, file, "wayland-token") }()
			conn, err := ln.AcceptUnix()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			reader, unixFD, err := AcceptClientSASL(conn, "", true)
			if err != nil || !unixFD {
				t.Fatalf("SASL = %v, FD passing = %v", err, unixFD)
			}
			defer reader.CloseFDs()

			const sender = ":1.32"
			const client = ":1.55"
			for _, member := range []string{"Hello", "AddMatch", tc.member} {
				msg, err := reader.ReadMessage()
				if err != nil {
					t.Fatal(err)
				}
				defer msg.CloseFDs()
				if msg.Member != member {
					t.Fatalf("got call %q, want %q", msg.Member, member)
				}
				var reply []byte
				switch member {
				case "Hello":
					reply = buildStringReply(1, msg.Serial, "org.freedesktop.DBus", client, client)
				case "AddMatch":
					fields := appendFieldUint32(nil, FieldReplySerial, msg.Serial)
					reply = assembleMessage(MsgMethodReturn, 0, 2, fields, nil)
				default:
					if msg.Destination != portalDesktopDest || msg.Path != portalDesktopPath ||
						msg.Interface != portalOpenURIIf || msg.Signature != tc.signature {
						t.Fatalf("unexpected portal call header: %+v", msg)
					}
					body := msg.Raw[msg.BodyStart:]
					_, off, _ := readStringAt(body, 0, msg.byteOrder())
					if file != nil {
						off = alignUp(off, 4)
						if len(msg.FDs) != 1 || len(body) < off+4 || msg.byteOrder().Uint32(body[off:]) != 0 {
							t.Fatalf("expected a reference to the passed file descriptor")
						}
						var want, got syscall.Stat_t
						if syscall.Fstat(int(file.Fd()), &want) != nil || syscall.Fstat(msg.FDs[0], &got) != nil ||
							want.Dev != got.Dev || want.Ino != got.Ino {
							t.Fatal("portal received the wrong file descriptor")
						}
						off += 4
					} else {
						uri, next, ok := readStringAt(body, off, msg.byteOrder())
						if !ok || uri != tc.uri || len(msg.FDs) != 0 {
							t.Fatalf("unexpected URI %q or file descriptors %v", uri, msg.FDs)
						}
						off = next
					}
					start := alignUp(alignUp(off, 4)+4, 8)
					key, off, _ := readStringAt(body, start, msg.byteOrder())
					sig, off, _ := readSigAt(body, off)
					token, end, _ := readStringAt(body, off, msg.byteOrder())
					if key != "activation_token" || sig != "s" || token != "wayland-token" || end != len(body) {
						t.Fatalf("unexpected portal option %q <%s> %q", key, sig, token)
					}
					fields := appendFieldUint32(nil, FieldReplySerial, msg.Serial)
					fields = appendFieldString(fields, FieldSender, 's', sender)
					fields = appendFieldSignature(fields, FieldSignature, "o")
					reply = assembleMessage(MsgMethodReturn, 0, 3, fields, appendStringLE(nil, portalDesktopPath+"/request/1_55/open"))
				}
				if err := WriteMessage(conn, reply, nil); err != nil {
					t.Fatal(err)
				}
			}
			fields := appendFieldString(nil, FieldSender, 's', sender)
			fields = appendFieldString(fields, FieldPath, 'o', portalDesktopPath+"/request/1_55/open")
			fields = appendFieldString(fields, FieldInterface, 's', portalRequestIf)
			fields = appendFieldString(fields, FieldMember, 's', "Response")
			fields = appendFieldSignature(fields, FieldSignature, "ua{sv}")
			body := binary.LittleEndian.AppendUint32(nil, tc.result)
			body = binary.LittleEndian.AppendUint32(body, 0)
			if err := WriteMessage(conn, assembleMessage(MsgSignal, 0, 4, fields, body), nil); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if tc.result == 0 && err != nil || tc.result == 1 && (err == nil || err.Error() != "opening was cancelled") {
					t.Fatalf("OpenInPortal = %v for response %d", err, tc.result)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("OpenInPortal did not process the portal response")
			}
		})
	}
}
