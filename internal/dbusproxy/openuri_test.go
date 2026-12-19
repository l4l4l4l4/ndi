package dbusproxy

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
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

func TestLiveMountHostRoots(t *testing.T) {
	mountInfo := filepath.Join(t.TempDir(), "mountinfo")
	content := strings.Join([]string{
		`1443 45 0:100 / /run/ndi/mounts/ayugram rw,nosuid,nodev shared:1 - tmpfs tmpfs rw`,
		`1472 1443 259:4 /music /run/ndi/mounts/ayugram/booba/My\040Music rw shared:2 - ext4 /dev/nvme1n1p1 rw`,
		`1476 1443 254:0 /home/u/Downloads /run/ndi/mounts/ayugram/home/u/Downloads rw shared:3 - ext4 /dev/dm-0 rw`,
		`1477 1443 254:0 /home/u/Downloads /run/ndi/mounts/ayugram/home/u/Downloads rw shared:3 - ext4 /dev/dm-0 rw`,
		`1490 45 254:0 /home/u/Docs /run/ndi/mounts/other/home/u/Docs ro shared:4 - ext4 /dev/dm-0 rw`,
	}, "\n") + "\n"
	if err := os.WriteFile(mountInfo, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	got := liveMountHostRoots(mountInfo, "/run/ndi/mounts/ayugram")
	want := []string{"/booba/My Music", "/home/u/Downloads"}
	if !slices.Equal(got, want) {
		t.Fatalf("liveMountHostRoots = %q, want %q", got, want)
	}
}

func openFDInBwrap(t *testing.T, bwrapArgs []string, openPath string) int {
	t.Helper()
	bwrapBin, err := exec.LookPath("bwrap")
	if err != nil {
		t.Skip("bwrap not available")
	}
	pyBin, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}

	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	parentSock := os.NewFile(uintptr(fds[0]), "parent-sock")
	childSock := os.NewFile(uintptr(fds[1]), "child-sock")
	defer parentSock.Close()

	args := append([]string{"--ro-bind", "/", "/"}, bwrapArgs...)
	script := `import os, socket, array, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
s = socket.fromfd(3, socket.AF_UNIX, socket.SOCK_STREAM)
s.sendmsg([b"x"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))])
os.close(fd)
`
	args = append(args, "--", pyBin, "-c", script, openPath)
	cmd := exec.Command(bwrapBin, args...)
	cmd.ExtraFiles = []*os.File{childSock}
	if err := cmd.Start(); err != nil {
		childSock.Close()
		t.Skipf("bwrap failed to start: %v", err)
	}
	childSock.Close()

	buf := make([]byte, 16)
	oob := make([]byte, syscall.CmsgSpace(4))
	_, oobn, _, _, err := syscall.Recvmsg(int(parentSock.Fd()), buf, oob, 0)
	waitErr := cmd.Wait()
	if err != nil || waitErr != nil {
		t.Skipf("bwrap fd handoff failed (recv=%v, wait=%v)", err, waitErr)
	}
	scms, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(scms) == 0 {
		t.Fatalf("parse SCM_RIGHTS: %v", err)
	}
	gotFDs, err := syscall.ParseUnixRights(&scms[0])
	if err != nil || len(gotFDs) != 1 {
		t.Fatalf("parse unix rights: %v (%v)", err, gotFDs)
	}
	return gotFDs[0]
}

func TestRemapOpenURIFDBwrap(t *testing.T) {
	base := t.TempDir()
	downloads := filepath.Join(base, "Downloads")
	appHome := filepath.Join(base, "appHome")
	subDir := filepath.Join(downloads, "AyuGram Desktop")
	if err := os.MkdirAll(subDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(appHome, "Downloads"), 0700); err != nil {
		t.Fatal(err)
	}
	pcbHostPath := filepath.Join(subDir, "tpb (2).kicad_pcb")
	if err := os.WriteFile(pcbHostPath, []byte("(kicad_pcb)\n"), 0600); err != nil {
		t.Fatal(err)
	}
	singleHostPath := filepath.Join(base, "single.html")
	if err := os.WriteFile(singleHostPath, []byte("<html></html>"), 0600); err != nil {
		t.Fatal(err)
	}
	singleMountDst := filepath.Join(appHome, "single.html")
	if err := os.WriteFile(singleMountDst, nil, 0600); err != nil {
		t.Fatal(err)
	}

	t.Run("BindMountedDirectoryFile", func(t *testing.T) {
		inSandbox := filepath.Join(appHome, "Downloads", "AyuGram Desktop", "tpb (2).kicad_pcb")
		clientFD := openFDInBwrap(t, []string{"--bind", downloads, filepath.Join(appHome, "Downloads")}, inSandbox)
		defer syscall.Close(clientFD)

		raw, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", clientFD))
		if err != nil {
			t.Fatal(err)
		}
		if raw == pcbHostPath {
			t.Skip("kernel exposed full host path across bwrap bind mount")
		}
		hostFD, ok := remapOpenURIFD(clientFD, []string{appHome, downloads}, nil, "", "")
		if !ok {
			t.Fatalf("remapOpenURIFD failed for raw=%q", raw)
		}
		defer syscall.Close(hostFD)
		gotPath, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", hostFD))
		if err != nil {
			t.Fatal(err)
		}
		if gotPath != pcbHostPath {
			t.Fatalf("remapped /proc/self/fd path = %q, want %q", gotPath, pcbHostPath)
		}
	})

	t.Run("SingleFileBindMount", func(t *testing.T) {
		clientFD := openFDInBwrap(t, []string{"--ro-bind", singleHostPath, singleMountDst}, singleMountDst)
		defer syscall.Close(clientFD)

		hostFD, ok := remapOpenURIFD(clientFD, []string{appHome, singleHostPath}, nil, "", "")
		if !ok {
			t.Fatalf("remapOpenURIFD failed for single-file bind mount")
		}
		defer syscall.Close(hostFD)
		gotPath, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", hostFD))
		if err != nil {
			t.Fatal(err)
		}
		if gotPath != singleHostPath {
			t.Fatalf("remapped /proc/self/fd path = %q, want %q", gotPath, singleHostPath)
		}
	})

	t.Run("DocPortalByAppCanonicalization", func(t *testing.T) {
		docBase := filepath.Join(base, "doc")
		docMountRoot := filepath.Join(docBase, "by-app", "org.ndi.app_ayugram")
		byAppFile := filepath.Join(docMountRoot, "a1b2c3d4", "board.kicad_pcb")
		canonFile := filepath.Join(docBase, "a1b2c3d4", "board.kicad_pcb")
		if err := os.MkdirAll(filepath.Dir(byAppFile), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(canonFile), 0700); err != nil {
			t.Fatal(err)
		}
		// Distinct files on the same filesystem mirror xdg-document-portal FUSE,
		// where by-app/<appID>/<docID>/<name> and <docID>/<name> share st.Dev
		// but have distinct virtual FUSE inode numbers.
		if err := os.WriteFile(byAppFile, []byte("(kicad_pcb)\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(canonFile, []byte("(kicad_pcb)\n"), 0600); err != nil {
			t.Fatal(err)
		}

		// 1. Inside bwrap bind-mount of docMountRoot.
		bwrapFD := openFDInBwrap(t, []string{"--bind", docMountRoot, docMountRoot}, byAppFile)
		defer syscall.Close(bwrapFD)
		hostFD, ok := remapOpenURIFD(bwrapFD, []string{appHome, docMountRoot}, nil, docMountRoot, "")
		if !ok {
			t.Fatalf("remapOpenURIFD failed for bwrap doc/by-app file")
		}
		defer syscall.Close(hostFD)
		gotPath, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", hostFD))
		if err != nil {
			t.Fatal(err)
		}
		if gotPath != canonFile {
			t.Fatalf("bwrap doc/by-app remapped path = %q, want %q", gotPath, canonFile)
		}

		// 2. Host/ownBwrap FD already pointing at doc/by-app/<appID>/...
		ownFD, err := syscall.Open(byAppFile, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(ownFD)
		hostFD2, ok := remapOpenURIFD(ownFD, []string{appHome, docMountRoot}, nil, docMountRoot, "")
		if !ok {
			t.Fatalf("remapOpenURIFD failed for host doc/by-app file")
		}
		defer syscall.Close(hostFD2)
		gotPath2, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", hostFD2))
		if err != nil {
			t.Fatal(err)
		}
		if gotPath2 != canonFile {
			t.Fatalf("host doc/by-app remapped path = %q, want %q", gotPath2, canonFile)
		}
	})

	t.Run("ProxyForwardsRemappedHostFD", func(t *testing.T) {
		inSandbox := filepath.Join(appHome, "Downloads", "AyuGram Desktop", "tpb (2).kicad_pcb")
		clientFD := openFDInBwrap(t, []string{"--bind", downloads, filepath.Join(appHome, "Downloads")}, inSandbox)
		defer syscall.Close(clientFD)

		hostSock := filepath.Join(base, "host-bus")
		proxySock := filepath.Join(base, "proxy-bus")
		hostLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: hostSock, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer hostLn.Close()
		_ = hostLn.SetDeadline(time.Now().Add(5 * time.Second))

		gotHostPath := make(chan string, 1)
		go func() {
			for {
				conn, err := hostLn.AcceptUnix()
				if err != nil {
					return
				}
				go func(conn *net.UnixConn) {
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
					r, _, err := AcceptClientSASL(conn, "", true)
					if err != nil {
						return
					}
					defer r.CloseFDs()
					const sender = ":1.42"
					const client = ":1.99"
					for {
						msg, err := r.ReadMessage()
						if err != nil {
							return
						}
						switch msg.Member {
						case "Hello":
							msg.CloseFDs()
							_ = WriteMessage(conn, buildStringReply(1, msg.Serial, "org.freedesktop.DBus", client, client), nil)
						case "GetNameOwner":
							msg.CloseFDs()
							_ = WriteMessage(conn, buildStringReply(2, msg.Serial, "org.freedesktop.DBus", client, sender), nil)
						case "AddMatch":
							msg.CloseFDs()
							fields := appendFieldUint32(nil, FieldReplySerial, msg.Serial)
							_ = WriteMessage(conn, assembleMessage(MsgMethodReturn, 0, 3, fields, nil), nil)
						case "OpenFile":
							if len(msg.FDs) == 1 {
								p, _ := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", msg.FDs[0]))
								gotHostPath <- p
							}
							msg.CloseFDs()
							fields := appendFieldUint32(nil, FieldReplySerial, msg.Serial)
							fields = appendFieldString(fields, FieldSender, 's', sender)
							fields = appendFieldSignature(fields, FieldSignature, "o")
							_ = WriteMessage(conn, assembleMessage(MsgMethodReturn, 0, 4, fields, appendStringLE(nil, portalDesktopPath+"/request/1_99/open")), nil)

							sigFields := appendFieldString(nil, FieldSender, 's', sender)
							sigFields = appendFieldString(sigFields, FieldPath, 'o', portalDesktopPath+"/request/1_99/open")
							sigFields = appendFieldString(sigFields, FieldInterface, 's', portalRequestIf)
							sigFields = appendFieldString(sigFields, FieldMember, 's', "Response")
							sigFields = appendFieldSignature(sigFields, FieldSignature, "ua{sv}")
							body := binary.LittleEndian.AppendUint32(nil, 0)
							body = binary.LittleEndian.AppendUint32(body, 0)
							_ = WriteMessage(conn, assembleMessage(MsgSignal, 0, 5, sigFields, body), nil)
							return
						default:
							msg.CloseFDs()
						}
					}
				}(conn)
			}
		}()

		dec := newFakeDecider()
		dec.talk[portalDesktopDest] = true
		srv, err := Start(Config{
			HostBus:    hostSock,
			ListenPath: proxySock,
			Decider:    dec,
			FileChooser: FileChooserConfig{
				Kind:     "app",
				Name:     "ayugram",
				DirectRW: []string{appHome, downloads},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		file := os.NewFile(uintptr(clientFD), inSandbox)
		// OpenInPortal does not close file; avoid double-closing clientFD.
		err = OpenInPortal(proxySock, "", file, "")
		if err != nil {
			t.Fatalf("OpenInPortal through proxy: %v", err)
		}
		select {
		case got := <-gotHostPath:
			if got != pcbHostPath {
				t.Fatalf("host bus received FD path %q, want %q", got, pcbHostPath)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("host bus did not receive OpenFile call")
		}
	})
}

func TestRemapOpenURIFDPrefixRewriteForHomeMirror(t *testing.T) {
	tmp := t.TempDir()
	hostDownloads := filepath.Join(tmp, "home", "Downloads")
	subDir := filepath.Join(hostDownloads, "AyuGram Desktop")
	mirrorStub := filepath.Join(tmp, "home", ".local/share/ndi/homes/ayugram/Downloads")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(mirrorStub, 0755); err != nil {
		t.Fatal(err)
	}
	pdf := filepath.Join(subDir, "doc.pdf")
	if err := os.WriteFile(pdf, []byte("%PDF-1.7"), 0644); err != nil {
		t.Fatal(err)
	}
	// Verify PathRewrite resolves sandbox mirror paths when the real file lives at rw.To.
	f, err := os.Open(pdf)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rewrites := []PathRewrite{{From: mirrorStub, To: hostDownloads}}
	// Using a bind-mount-relative simulation: raw path is /home/.../Downloads/AyuGram Desktop/doc.pdf,
	// already matching on host; also verify tryWithReal fallback via rw.To succeeds.
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	if !sameInodePath(filepath.Join(rewrites[0].To, "AyuGram Desktop/doc.pdf"), st) {
		t.Fatalf("expected rewritten host target to match inode")
	}
	// Simulate bwrap mount namespace if unshare is available, verifying full end-to-end rewrite.
	if bwrap, err := exec.LookPath("bwrap"); err == nil {
		sockPath := filepath.Join(tmp, "fd.sock")
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		done := make(chan int, 1)
		go func() {
			c, err := ln.AcceptUnix()
			if err != nil {
				done <- -1
				return
			}
			defer c.Close()
			buf := make([]byte, 8)
			oob := make([]byte, syscall.CmsgSpace(4))
			_, oobn, _, _, err := c.ReadMsgUnix(buf, oob)
			if err != nil {
				done <- -1
				return
			}
			scms, _ := syscall.ParseSocketControlMessage(oob[:oobn])
			for _, scm := range scms {
				if fds, err := syscall.ParseUnixRights(&scm); err == nil && len(fds) > 0 {
					done <- fds[0]
					return
				}
			}
			done <- -1
		}()
		py, pyErr := exec.LookPath("python3")
		if pyErr == nil {
			targetInSandbox := filepath.Join(mirrorStub, "AyuGram Desktop", "doc.pdf")
			script := `import os, socket, array, sys
fd = os.open(sys.argv[2], os.O_RDONLY)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendmsg([b'x'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [fd]))])
s.close()
os.close(fd)`
			cmd := exec.Command(bwrap,
				"--ro-bind", "/", "/",
				"--bind", hostDownloads, mirrorStub,
				"--", py, "-c", script, sockPath, targetInSandbox,
			)
			if out, err := cmd.CombinedOutput(); err == nil {
				clientFD := <-done
				if clientFD >= 0 {
					defer syscall.Close(clientFD)
					hostFD, ok := remapOpenURIFD(clientFD, nil, rewrites, "", "")
					if !ok {
						raw, _ := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", clientFD))
						t.Fatalf("remapOpenURIFD failed for home-mirror bind (raw=%q)", raw)
					}
					defer syscall.Close(hostFD)
					gotPath, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", hostFD))
					if err != nil || gotPath != pdf {
						t.Fatalf("remapped path = %q (err=%v), want %q", gotPath, err, pdf)
					}
				}
			} else {
				_ = ln.Close()
				t.Logf("bwrap subtest skipped: %v (%s)", err, string(out))
			}
		}
	}
}
