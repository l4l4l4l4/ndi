package dbusproxy

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	portalDesktopPath = "/org/freedesktop/portal/desktop"
	portalOpenURIIf   = "org.freedesktop.portal.OpenURI"
)

// OpenInPortal asks the desktop portal to open uri or the already-authorized
// file. It keeps the connection alive until the portal finishes the request.
func OpenInPortal(busPath, uri string, file *os.File, activationToken string) error {
	if !utf8.ValidString(uri) || strings.ContainsRune(uri, '\x00') ||
		!utf8.ValidString(activationToken) || strings.ContainsRune(activationToken, '\x00') {
		return errors.New("invalid desktop portal request string")
	}
	conn, reader, _, unixFD, err := DialHostBus(busPath)
	if err != nil {
		return fmt.Errorf("connect to desktop portal: %w", err)
	}
	defer conn.Close()
	defer reader.CloseFDs()
	if file != nil && !unixFD {
		return errors.New("session bus does not support passing file descriptors")
	}
	// Allow time for the interactive D-Bus policy prompt and the portal chooser.
	_ = conn.SetDeadline(time.Now().Add(4 * time.Minute))
	call := func(serial uint32, raw []byte, fds []int) (*Message, error) {
		if err := WriteMessage(conn, raw, fds); err != nil {
			return nil, err
		}
		msg, err := reader.readMethodReply(serial)
		if err != nil {
			return nil, err
		}
		if err := msg.methodError(); err != nil {
			msg.CloseFDs()
			return nil, err
		}
		return msg, nil
	}
	const busDest = "org.freedesktop.DBus"
	const busObject = "/org/freedesktop/DBus"
	hello, err := call(1, BuildMethodCall(1, busDest, busObject, busDest, "Hello"), nil)
	if err != nil {
		return err
	}
	hello.CloseFDs()
	match := "type='signal',sender='" + portalDesktopDest + "',interface='" + portalRequestIf + "',member='Response'"
	subscribed, err := call(2, BuildMethodCall(2, busDest, busObject, busDest, "AddMatch", match), nil)
	if err != nil {
		return err
	}
	subscribed.CloseFDs()

	var fds []int
	if file != nil {
		fds = []int{int(file.Fd())}
	}
	reply, err := call(3, buildOpenPortalCall(3, uri, file != nil, activationToken), fds)
	if err != nil {
		return err
	}
	handle, ok := reply.BodyFirstString()
	reply.CloseFDs()
	if !ok || reply.Signature != "o" || !strings.HasPrefix(handle, portalDesktopPath+"/request/") {
		return errors.New("invalid desktop portal request handle")
	}
	for {
		msg, err := reader.ReadMessage()
		if err != nil {
			return fmt.Errorf("read desktop portal response: %w", err)
		}
		msg.CloseFDs()
		if msg.Type != MsgSignal || msg.Sender != reply.Sender || msg.Path != handle ||
			msg.Interface != portalRequestIf || msg.Member != "Response" {
			continue
		}
		if msg.Signature != "ua{sv}" || len(msg.Raw)-msg.BodyStart < 4 {
			return errors.New("invalid desktop portal response")
		}
		switch msg.byteOrder().Uint32(msg.Raw[msg.BodyStart:]) {
		case 0:
			return nil
		case 1:
			return errors.New("opening was cancelled")
		default:
			return errors.New("the desktop portal could not open the target")
		}
	}
}

func buildOpenPortalCall(serial uint32, uri string, hasFile bool, activationToken string) []byte {
	var fields []byte
	fields = appendFieldString(fields, FieldPath, 'o', portalDesktopPath)
	fields = appendFieldString(fields, FieldInterface, 's', portalOpenURIIf)
	fields = appendFieldString(fields, FieldDestination, 's', portalDesktopDest)
	body := appendStringLE(nil, "") // parent window
	if hasFile {
		fields = appendFieldString(fields, FieldMember, 's', "OpenFile")
		fields = appendFieldSignature(fields, FieldSignature, "sha{sv}")
		fields = appendFieldUint32(fields, FieldUnixFDs, 1)
		body = appendPad(body, 4)
		body = binary.LittleEndian.AppendUint32(body, 0) // file descriptor index
	} else {
		fields = appendFieldString(fields, FieldMember, 's', "OpenURI")
		fields = appendFieldSignature(fields, FieldSignature, "ssa{sv}")
		body = appendStringLE(body, uri)
	}

	var options []byte
	if activationToken != "" {
		options = appendStringLE(options, "activation_token")
		options = append(options, 1, 's', 0)
		options = appendStringLE(options, activationToken)
	}
	body = appendPad(body, 4)
	body = binary.LittleEndian.AppendUint32(body, uint32(len(options)))
	body = appendPad(body, 8)
	body = append(body, options...)
	return assembleMessage(MsgMethodCall, 0, serial, fields, body)
}

func isOpenURIFDCall(msg *Message) bool {
	if msg.Type != MsgMethodCall || msg.Interface != portalOpenURIIf || len(msg.FDs) != 1 {
		return false
	}
	return msg.Member == "OpenFile" || msg.Member == "OpenDirectory"
}

// unescapeMountInfoPath decodes Linux /proc/self/mountinfo octal escapes
// (such as \040 for space, \011 for tab, \012 for newline, \134 for backslash).
func unescapeMountInfoPath(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				out.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

// liveMountHostRoots reads /proc/self/mountinfo and returns the canonical host
// paths currently bind-mounted inside liveMountRoot (e.g. /run/ndi/mounts/<app>).
func liveMountHostRoots(mountInfoPath, liveMountRoot string) []string {
	root := filepath.Clean(liveMountRoot)
	if root == "" || root == "/" || !filepath.IsAbs(root) {
		return nil
	}
	prefix := root + "/"
	f, err := os.Open(mountInfoPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []string
	seen := make(map[string]struct{})
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			continue
		}
		mp := unescapeMountInfoPath(fields[4])
		if !strings.HasPrefix(mp, prefix) {
			continue
		}
		hostPath := filepath.Clean("/" + strings.TrimPrefix(mp, prefix))
		if hostPath == "/" {
			continue
		}
		if _, dup := seen[hostPath]; dup {
			continue
		}
		seen[hostPath] = struct{}{}
		out = append(out, hostPath)
	}
	return out
}

func sameInodePath(path string, want syscall.Stat_t) bool {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return false
	}
	return st.Dev == want.Dev && st.Ino == want.Ino
}

func openFlagsForClientFD(clientFD int, isDir bool) int {
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(clientFD), syscall.F_GETFL, 0)
	if errno != 0 {
		if isDir {
			return syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_CLOEXEC | syscall.O_NONBLOCK
		}
		return syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	}
	if flags&linuxOPath != 0 {
		return linuxOPath | syscall.O_CLOEXEC
	}
	openFlags := int(flags&syscall.O_ACCMODE) | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	if isDir {
		openFlags |= syscall.O_DIRECTORY
	}
	return openFlags
}

// canonicalDocPortalPath maps an app-scoped document portal path
// ("<docBase>/by-app/<appID>/<docID>/<rel>") to the canonical host document
// portal path ("<docBase>/<docID>/<rel>"). Host xdg-desktop-portal's
// xdp_resolve_document_portal_path only parses "/doc/<docID>/..." and treats
// "by-app" as the doc ID if given a by-app path directly.
func canonicalDocPortalPath(path, docMountRoot string) (string, bool) {
	if docMountRoot == "" {
		return "", false
	}
	cleanRoot := filepath.Clean(docMountRoot)
	parent := filepath.Dir(cleanRoot)
	if filepath.Base(parent) != "by-app" {
		return "", false
	}
	docBase := filepath.Dir(parent)
	if docBase == "" || docBase == "." || docBase == "/" || !filepath.IsAbs(docBase) {
		return "", false
	}
	cleanPath := filepath.Clean(path)
	prefix := cleanRoot + "/"
	if !strings.HasPrefix(cleanPath, prefix) {
		return "", false
	}
	rel := strings.TrimPrefix(cleanPath, prefix)
	if rel == "" {
		return "", false
	}
	canon := filepath.Join(docBase, rel)
	if !pathWithin(canon, docBase) || canon == docBase {
		return "", false
	}
	return canon, true
}

// remapOpenURIFD re-opens a file descriptor received from a bubblewrap mount
// namespace in the host mount namespace so host xdg-desktop-portal resolves
// /proc/self/fd/<fd> to its real host path instead of a bind-mount-relative
// path (such as "/file.kicad_pcb" or "/"). The remapped FD is verified via
// fstat(Dev, Ino) to refer to the exact same kernel inode as clientFD.
// When the verified file lives under docMountRoot (".../doc/by-app/<appID>"),
// it is opened via the canonical ".../doc/<docID>/..." path so host
// xdg-desktop-portal resolves it to the underlying host file.
// PathRewrite maps a sandbox bind-mount target prefix (From) to its backing host
// directory (To), e.g. ~/.local/share/ndi/homes/ayugram/Downloads -> ~/Downloads.
type PathRewrite struct {
	From string
	To   string
}

func remapOpenURIFD(clientFD int, roots []string, rewrites []PathRewrite, docMountRoot, liveMountRoot string) (int, bool) {
	var clientSt syscall.Stat_t
	if err := syscall.Fstat(clientFD, &clientSt); err != nil {
		return -1, false
	}
	ft := clientSt.Mode & syscall.S_IFMT
	if ft != syscall.S_IFREG && ft != syscall.S_IFDIR {
		return -1, false
	}
	isDir := ft == syscall.S_IFDIR

	rawPath, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", clientFD))
	if err != nil || rawPath == "" || !strings.HasPrefix(rawPath, "/") || strings.HasSuffix(rawPath, " (deleted)") {
		return -1, false
	}

	openFlags := openFlagsForClientFD(clientFD, isDir)
	openCanonicalDoc := func(verifiedPath string) (int, bool) {
		canon, ok := canonicalDocPortalPath(verifiedPath, docMountRoot)
		if !ok {
			return -1, false
		}
		hostFD, err := syscall.Open(canon, openFlags, 0)
		if err != nil {
			return -1, false
		}
		var hostSt syscall.Stat_t
		if err := syscall.Fstat(hostFD, &hostSt); err != nil || hostSt.Dev != clientSt.Dev || (hostSt.Mode&syscall.S_IFMT) != ft {
			_ = syscall.Close(hostFD)
			return -1, false
		}
		return hostFD, true
	}

	// Already resolved in the host mount namespace (e.g. non-bwrap project or
	// ownBwrap caller). Still canonicalize doc/by-app/<appID>/ paths.
	if sameInodePath(rawPath, clientSt) {
		return openCanonicalDoc(rawPath)
	}

	openVerified := func(candidate string) (int, bool) {
		if !sameInodePath(candidate, clientSt) {
			return -1, false
		}
		if hostFD, ok := openCanonicalDoc(candidate); ok {
			return hostFD, true
		}
		hostFD, err := syscall.Open(candidate, openFlags, 0)
		if err != nil {
			return -1, false
		}
		var hostSt syscall.Stat_t
		if err := syscall.Fstat(hostFD, &hostSt); err != nil || hostSt.Dev != clientSt.Dev || hostSt.Ino != clientSt.Ino {
			_ = syscall.Close(hostFD)
			return -1, false
		}
		return hostFD, true
	}

	// Rewrite sandbox home-mirror mounts (e.g. appHome/Downloads/<rel> -> ~/Downloads/<rel>).
	cleanRaw := filepath.Clean(rawPath)
	for _, rw := range rewrites {
		from := filepath.Clean(rw.From)
		to := filepath.Clean(rw.To)
		if !filepath.IsAbs(from) || from == "/" || !filepath.IsAbs(to) || to == "/" {
			continue
		}
		var rel string
		if cleanRaw == from {
			rel = ""
		} else if strings.HasPrefix(cleanRaw, from+"/") {
			rel = strings.TrimPrefix(cleanRaw, from+"/")
		} else {
			continue
		}
		for _, dst := range []string{to} {
			candidate := dst
			if rel != "" {
				candidate = filepath.Join(dst, rel)
			}
			if pathWithin(candidate, dst) {
				if fd, ok := openVerified(candidate); ok {
					return fd, true
				}
			}
			if realTo, err := filepath.EvalSymlinks(dst); err == nil && realTo != dst {
				cand2 := realTo
				if rel != "" {
					cand2 = filepath.Join(realTo, rel)
				}
				if pathWithin(cand2, realTo) {
					if fd, ok := openVerified(cand2); ok {
						return fd, true
					}
				}
			}
		}
	}

	seen := make(map[string]struct{}, len(roots)+len(rewrites)+8)
	tryRoot := func(root string) (int, bool) {
		root = filepath.Clean(root)
		if !filepath.IsAbs(root) || root == "/" {
			return -1, false
		}
		if _, dup := seen[root]; dup {
			return -1, false
		}
		seen[root] = struct{}{}

		candidate := filepath.Join(root, rawPath)
		if !pathWithin(candidate, root) || !sameInodePath(candidate, clientSt) {
			return -1, false
		}
		if hostFD, ok := openCanonicalDoc(candidate); ok {
			return hostFD, true
		}
		hostFD, err := syscall.Open(candidate, openFlags, 0)
		if err != nil {
			return -1, false
		}
		var hostSt syscall.Stat_t
		if err := syscall.Fstat(hostFD, &hostSt); err != nil || hostSt.Dev != clientSt.Dev || hostSt.Ino != clientSt.Ino {
			_ = syscall.Close(hostFD)
			return -1, false
		}
		return hostFD, true
	}

	tryWithReal := func(root string) (int, bool) {
		if fd, ok := tryRoot(root); ok {
			return fd, true
		}
		if realRoot, err := filepath.EvalSymlinks(root); err == nil && realRoot != root {
			return tryRoot(realRoot)
		}
		return -1, false
	}

	for _, root := range roots {
		if fd, ok := tryWithReal(root); ok {
			return fd, true
		}
	}
	for _, rw := range rewrites {
		if fd, ok := tryWithReal(rw.To); ok {
			return fd, true
		}
	}
	if liveMountRoot != "" {
		for _, root := range liveMountHostRoots("/proc/self/mountinfo", liveMountRoot) {
			if fd, ok := tryWithReal(root); ok {
				return fd, true
			}
		}
	}
	return -1, false
}
