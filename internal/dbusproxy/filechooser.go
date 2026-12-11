package dbusproxy

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	portalDesktopDest     = "org.freedesktop.portal.Desktop"
	portalFileChooserIf   = "org.freedesktop.portal.FileChooser"
	portalRequestIf       = "org.freedesktop.portal.Request"
	portalDocumentsDest   = "org.freedesktop.portal.Documents"
	portalDocumentsPath   = "/org/freedesktop/portal/documents"
	portalDocumentsIf     = "org.freedesktop.portal.Documents"
	docFlagReuseExisting  = uint32(1 << 0)
	docFlagExportDir      = uint32(1 << 3)
	linuxOPath            = 0x200000
	syscallAccessWritable = 0x2 // W_OK
)

// FileChooserConfig configures ndi integration for org.freedesktop.portal.FileChooser:
//   - advertising the requesting app/project to the host file picker (ContextFile)
//   - exporting chosen out-of-sandbox paths via xdg-document-portal (DocAppID/DocMountRoot)
type FileChooserConfig struct {
	Kind         string   // "app" or "project"
	Name         string   // app or project name
	DocAppID     string   // e.g. "org.ndi.app_chromium" (empty disables doc portal export)
	DocMountRoot string   // e.g. "/run/user/1000/doc/by-app/org.ndi.app_chromium"
	ContextFile  string   // e.g. "/run/user/1000/ndi-picker-ctx"
	DirectRO     []string // host paths already mounted RO inside the sandbox
	DirectRW     []string // host paths already mounted RW inside the sandbox
	// Exporter optionally overrides xdg-document-portal export (used in tests).
	Exporter func(hostPath string, needWrite bool) (string, error)
}

type fileChooserReq struct {
	mode      string // "open", "save", "savefiles"
	directory bool
	ctxToken  string
}

func isFileChooserCall(msg *Message) bool {
	if msg.Type != MsgMethodCall || msg.Interface != portalFileChooserIf {
		return false
	}
	switch msg.Member {
	case "OpenFile", "SaveFile", "SaveFiles":
		return true
	}
	return false
}

func fileChooserMode(member string) string {
	switch member {
	case "SaveFile":
		return "save"
	case "SaveFiles":
		return "savefiles"
	default:
		return "open"
	}
}

// -----------------------------------------------------------------------------
// Active picker context file (/run/user/<uid>/ndi-picker-ctx)
// -----------------------------------------------------------------------------

func newCtxToken() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (fc FileChooserConfig) writePickerContext(mode, token string) {
	if fc.ContextFile == "" || fc.Kind == "" || fc.Name == "" {
		return
	}
	dir := filepath.Dir(fc.ContextFile)
	_ = os.MkdirAll(dir, 0700)
	tmp := fmt.Sprintf("%s.%s.tmp", fc.ContextFile, token)
	content := fmt.Sprintf(
		"NDI_PICKER_KIND=%s\nNDI_PICKER_NAME=%s\nNDI_PICKER_MODE=%s\nNDI_PICKER_TOKEN=%s\nNDI_PICKER_TS=%d\n",
		fc.Kind, fc.Name, mode, token, time.Now().Unix(),
	)
	if err := os.WriteFile(tmp, []byte(content), 0600); err != nil {
		return
	}
	if err := os.Rename(tmp, fc.ContextFile); err != nil {
		_ = os.Remove(tmp)
	}
}

func (fc FileChooserConfig) clearPickerContext(token string) {
	if fc.ContextFile == "" || token == "" {
		return
	}
	raw, err := os.ReadFile(fc.ContextFile)
	if err != nil {
		return
	}
	want := "NDI_PICKER_TOKEN=" + token
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == want {
			_ = os.Remove(fc.ContextFile)
			return
		}
	}
}

// -----------------------------------------------------------------------------
// Direct path checks & URI conversion
// -----------------------------------------------------------------------------

func pathWithin(target, base string) bool {
	t := filepath.Clean(target)
	b := filepath.Clean(base)
	if b == "/" {
		return true
	}
	return t == b || strings.HasPrefix(t, b+"/")
}

func (fc FileChooserConfig) isDirectlyAccessible(hostPath string, needWrite bool) bool {
	if fc.DocMountRoot != "" && pathWithin(hostPath, fc.DocMountRoot) {
		return true
	}
	for _, rw := range fc.DirectRW {
		if rw != "" && pathWithin(hostPath, rw) {
			return true
		}
	}
	if !needWrite {
		for _, ro := range fc.DirectRO {
			if ro != "" && pathWithin(hostPath, ro) {
				return true
			}
		}
	}
	return false
}

func fileURIToPath(rawURI string) (string, bool) {
	u, err := url.Parse(rawURI)
	if err != nil || u.Scheme != "file" {
		return "", false
	}
	if u.Host != "" && u.Host != "localhost" {
		return "", false
	}
	if u.Path == "" {
		return "", false
	}
	return filepath.Clean(u.Path), true
}

func pathToFileURI(p string) string {
	return (&url.URL{Scheme: "file", Path: p}).String()
}

// -----------------------------------------------------------------------------
// Generic D-Bus type parsing / skipping (for FileChooser options & Response)
// -----------------------------------------------------------------------------

func splitCompleteType(sig string) (string, string, error) {
	if len(sig) == 0 {
		return "", "", errors.New("dbus: empty signature")
	}
	switch sig[0] {
	case 'y', 'b', 'n', 'q', 'i', 'u', 'x', 't', 'd', 'h', 's', 'o', 'g', 'v':
		return sig[:1], sig[1:], nil
	case 'a':
		elem, rest, err := splitCompleteType(sig[1:])
		if err != nil {
			return "", "", err
		}
		return "a" + elem, rest, nil
	case '(':
		depth := 0
		for i := 0; i < len(sig); i++ {
			if sig[i] == '(' {
				depth++
			} else if sig[i] == ')' {
				depth--
				if depth == 0 {
					return sig[:i+1], sig[i+1:], nil
				}
			}
		}
		return "", "", errors.New("dbus: unterminated struct signature")
	case '{':
		depth := 0
		for i := 0; i < len(sig); i++ {
			if sig[i] == '{' {
				depth++
			} else if sig[i] == '}' {
				depth--
				if depth == 0 {
					return sig[:i+1], sig[i+1:], nil
				}
			}
		}
		return "", "", errors.New("dbus: unterminated dict entry signature")
	default:
		return "", "", fmt.Errorf("dbus: unknown type %q", sig[0])
	}
}

func dbusTypeAlign(sig string) int {
	if len(sig) == 0 {
		return 1
	}
	switch sig[0] {
	case 'y', 'g', 'v':
		return 1
	case 'n', 'q':
		return 2
	case 'b', 'i', 'u', 'h', 's', 'o', 'a':
		return 4
	case 'x', 't', 'd', '(', '{':
		return 8
	default:
		return 1
	}
}

func readSigAt(body []byte, off int) (string, int, bool) {
	if off >= len(body) {
		return "", off, false
	}
	slen := int(body[off])
	off++
	if off+slen+1 > len(body) {
		return "", off, false
	}
	return string(body[off : off+slen]), off + slen + 1, true
}

func skipDBusValue(body []byte, off int, sig string, bo binary.ByteOrder) (int, error) {
	if len(sig) == 0 {
		return off, errors.New("dbus: empty type")
	}
	switch sig[0] {
	case 'y':
		if off+1 > len(body) {
			return off, errors.New("dbus: truncated byte")
		}
		return off + 1, nil
	case 'n', 'q':
		off = alignUp(off, 2)
		if off+2 > len(body) {
			return off, errors.New("dbus: truncated uint16")
		}
		return off + 2, nil
	case 'b', 'i', 'u', 'h':
		off = alignUp(off, 4)
		if off+4 > len(body) {
			return off, errors.New("dbus: truncated uint32")
		}
		return off + 4, nil
	case 'x', 't', 'd':
		off = alignUp(off, 8)
		if off+8 > len(body) {
			return off, errors.New("dbus: truncated uint64")
		}
		return off + 8, nil
	case 's', 'o':
		_, next, ok := readStringAt(body, off, bo)
		if !ok {
			return off, errors.New("dbus: truncated string")
		}
		return next, nil
	case 'g':
		_, next, ok := readSigAt(body, off)
		if !ok {
			return off, errors.New("dbus: truncated signature")
		}
		return next, nil
	case 'v':
		vsig, next, ok := readSigAt(body, off)
		if !ok {
			return off, errors.New("dbus: truncated variant signature")
		}
		head, rest, err := splitCompleteType(vsig)
		if err != nil || rest != "" {
			return off, errors.New("dbus: invalid variant signature")
		}
		return skipDBusValue(body, next, head, bo)
	case 'a':
		elemSig, rest, err := splitCompleteType(sig[1:])
		if err != nil || rest != "" {
			return off, errors.New("dbus: invalid array signature")
		}
		off = alignUp(off, 4)
		if off+4 > len(body) {
			return off, errors.New("dbus: truncated array length")
		}
		arrLen := int(bo.Uint32(body[off : off+4]))
		off += 4
		off = alignUp(off, dbusTypeAlign(elemSig))
		if arrLen < 0 || off+arrLen > len(body) {
			return off, errors.New("dbus: truncated array body")
		}
		return off + arrLen, nil
	case '(', '{':
		off = alignUp(off, 8)
		inner := sig[1 : len(sig)-1]
		for len(inner) > 0 {
			head, rest, err := splitCompleteType(inner)
			if err != nil {
				return off, err
			}
			off, err = skipDBusValue(body, off, head, bo)
			if err != nil {
				return off, err
			}
			inner = rest
		}
		return off, nil
	default:
		return off, fmt.Errorf("dbus: unsupported type %q", sig)
	}
}

func readStringArrayAt(body []byte, off int, bo binary.ByteOrder) ([]string, int, bool) {
	off = alignUp(off, 4)
	if off+4 > len(body) {
		return nil, off, false
	}
	arrLen := int(bo.Uint32(body[off : off+4]))
	off += 4
	if arrLen < 0 || off+arrLen > len(body) {
		return nil, off, false
	}
	end := off + arrLen
	var out []string
	for off < end {
		s, next, ok := readStringAt(body[:end], off, bo)
		if !ok {
			return nil, off, false
		}
		out = append(out, s)
		off = next
	}
	return out, end, true
}

// parseFileChooserOptions extracts handle_token and directory from OpenFile/SaveFile/SaveFiles
// arguments with signature "ssa{sv}".
func parseFileChooserOptions(msg *Message) (handleToken string, directory bool) {
	if msg.BodyStart >= len(msg.Raw) {
		return "", false
	}
	body := msg.Raw[msg.BodyStart:]
	bo := msg.byteOrder()
	_, off, ok := readStringAt(body, 0, bo) // parent_window
	if !ok {
		return "", false
	}
	_, off, ok = readStringAt(body, off, bo) // title
	if !ok {
		return "", false
	}
	off = alignUp(off, 4)
	if off+4 > len(body) {
		return "", false
	}
	arrLen := int(bo.Uint32(body[off : off+4]))
	off += 4
	off = alignUp(off, 8)
	if arrLen < 0 || off+arrLen > len(body) {
		return "", false
	}
	end := off + arrLen
	for off < end {
		off = alignUp(off, 8)
		if off >= end {
			break
		}
		key, next, ok := readStringAt(body[:end], off, bo)
		if !ok {
			return handleToken, directory
		}
		vsig, next, ok := readSigAt(body[:end], next)
		if !ok {
			return handleToken, directory
		}
		if key == "handle_token" && vsig == "s" {
			if val, after, ok := readStringAt(body[:end], next, bo); ok {
				handleToken = val
				off = after
				continue
			}
			return handleToken, directory
		}
		if key == "directory" && vsig == "b" {
			bOff := alignUp(next, 4)
			if bOff+4 <= end {
				directory = bo.Uint32(body[bOff:bOff+4]) != 0
				off = bOff + 4
				continue
			}
			return handleToken, directory
		}
		after, err := skipDBusValue(body[:end], next, vsig, bo)
		if err != nil {
			return handleToken, directory
		}
		off = after
	}
	return handleToken, directory
}

// rewriteFileChooserResponse inspects an org.freedesktop.portal.Request::Response
// signal (signature "ua{sv}") and rewrites any file:// URIs using mapURI.
// Returns (newRaw, true) if at least one URI was rewritten, or (nil, false) otherwise.
func rewriteFileChooserResponse(orig *Message, mapURI func(string) string) ([]byte, bool) {
	if orig.BodyStart+8 > len(orig.Raw) {
		return nil, false
	}
	body := orig.Raw[orig.BodyStart:]
	bo := orig.byteOrder()

	response := bo.Uint32(body[0:4])
	if response != 0 {
		return nil, false
	}
	arrLen := int(bo.Uint32(body[4:8]))
	if arrLen < 0 || 8+arrLen > len(body) {
		return nil, false
	}
	end := 8 + arrLen

	type dictPiece struct {
		raw  []byte   // verbatim 8-byte-aligned dict entry bytes
		uris []string // non-nil only for the rewritten "uris" entry
	}
	var pieces []dictPiece
	changed := false

	off := 8
	for off < end {
		off = alignUp(off, 8)
		if off >= end {
			break
		}
		entryStart := off
		key, next, ok := readStringAt(body[:end], off, bo)
		if !ok {
			return nil, false
		}
		vsig, next, ok := readSigAt(body[:end], next)
		if !ok {
			return nil, false
		}
		if key == "uris" && vsig == "as" {
			uris, after, ok := readStringArrayAt(body[:end], next, bo)
			if !ok {
				return nil, false
			}
			mapped := make([]string, len(uris))
			for i, u := range uris {
				nu := mapURI(u)
				if nu != u {
					changed = true
				}
				mapped[i] = nu
			}
			pieces = append(pieces, dictPiece{uris: mapped})
			off = after
			continue
		}
		after, err := skipDBusValue(body[:end], next, vsig, bo)
		if err != nil {
			return nil, false
		}
		pieces = append(pieces, dictPiece{raw: body[entryStart:after]})
		off = after
	}
	if !changed {
		return nil, false
	}

	var newBody []byte
	var u32 [4]byte
	bo.PutUint32(u32[:], response)
	newBody = append(newBody, u32[:]...)
	newBody = append(newBody, 0, 0, 0, 0) // placeholder for a{sv} byte length

	for _, p := range pieces {
		newBody = appendPad(newBody, 8)
		if p.uris == nil {
			newBody = append(newBody, p.raw...)
			continue
		}
		newBody = appendStringOrder(newBody, "uris", bo)
		newBody = append(newBody, 2, 'a', 's', 0)
		var elems []byte
		for _, u := range p.uris {
			elems = appendStringOrder(elems, u, bo)
		}
		newBody = appendPad(newBody, 4)
		bo.PutUint32(u32[:], uint32(len(elems)))
		newBody = append(newBody, u32[:]...)
		newBody = append(newBody, elems...)
	}

	bo.PutUint32(newBody[4:8], uint32(len(newBody)-8))

	out := make([]byte, orig.BodyStart+len(newBody))
	copy(out[:orig.BodyStart], orig.Raw[:orig.BodyStart])
	bo.PutUint32(out[4:8], uint32(len(newBody)))
	copy(out[orig.BodyStart:], newBody)
	return out, true
}

// -----------------------------------------------------------------------------
// xdg-document-portal client (org.freedesktop.portal.Documents)
// -----------------------------------------------------------------------------

type docPortalClient struct {
	busPath string

	mu     sync.Mutex
	conn   *net.UnixConn
	reader *ConnReader
	serial uint32
}

func newDocPortalClient(busPath string) *docPortalClient {
	return &docPortalClient{busPath: busPath}
}

func (c *docPortalClient) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeLocked()
}

func (c *docPortalClient) closeLocked() {
	if c.reader != nil {
		c.reader.CloseFDs()
		c.reader = nil
	}
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
}

func (c *docPortalClient) ensureConnLocked() error {
	if c.conn != nil {
		return nil
	}
	conn, reader, _, unixFD, err := DialHostBus(c.busPath)
	if err != nil {
		return err
	}
	if !unixFD {
		reader.CloseFDs()
		_ = conn.Close()
		return errors.New("dbus: host bus does not support UNIX FD passing")
	}
	c.conn = conn
	c.reader = reader
	c.serial = 0

	c.serial++
	hello := BuildMethodCall(c.serial, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello")
	if _, err := c.roundTripLocked(c.serial, hello, nil); err != nil {
		c.closeLocked()
		return err
	}
	return nil
}

func (c *docPortalClient) roundTripLocked(serial uint32, raw []byte, fds []int) (*Message, error) {
	_ = c.conn.SetDeadline(time.Now().Add(5 * time.Second))
	defer c.conn.SetDeadline(time.Time{})

	if err := WriteMessage(c.conn, raw, fds); err != nil {
		c.closeLocked()
		return nil, err
	}
	msg, err := c.reader.readMethodReply(serial)
	if err != nil {
		c.closeLocked()
		return nil, err
	}
	if err := msg.methodError(); err != nil {
		msg.CloseFDs()
		return nil, err
	}
	return msg, nil
}

func buildDocumentsAddFull(serial uint32, flags uint32, appID string, perms []string) []byte {
	var fields []byte
	fields = appendFieldString(fields, FieldPath, 'o', portalDocumentsPath)
	fields = appendFieldString(fields, FieldInterface, 's', portalDocumentsIf)
	fields = appendFieldString(fields, FieldMember, 's', "AddFull")
	fields = appendFieldString(fields, FieldDestination, 's', portalDocumentsDest)
	fields = appendFieldSignature(fields, FieldSignature, "ahusas")
	fields = appendFieldUint32(fields, FieldUnixFDs, 1)

	var body []byte
	// ah: 1 fd at index 0
	body = binary.LittleEndian.AppendUint32(body, 4) // array byte length
	body = binary.LittleEndian.AppendUint32(body, 0) // fd index 0
	// u: flags
	body = binary.LittleEndian.AppendUint32(body, flags)
	// s: app_id
	body = appendStringLE(body, appID)
	// as: permissions
	var permBytes []byte
	for _, p := range perms {
		permBytes = appendStringLE(permBytes, p)
	}
	body = appendPad(body, 4)
	body = binary.LittleEndian.AppendUint32(body, uint32(len(permBytes)))
	body = append(body, permBytes...)

	return assembleMessage(MsgMethodCall, 0, serial, fields, body)
}

func buildDocumentsAddNamedFull(serial uint32, name string, flags uint32, appID string, perms []string) []byte {
	var fields []byte
	fields = appendFieldString(fields, FieldPath, 'o', portalDocumentsPath)
	fields = appendFieldString(fields, FieldInterface, 's', portalDocumentsIf)
	fields = appendFieldString(fields, FieldMember, 's', "AddNamedFull")
	fields = appendFieldString(fields, FieldDestination, 's', portalDocumentsDest)
	fields = appendFieldSignature(fields, FieldSignature, "hayusas")
	fields = appendFieldUint32(fields, FieldUnixFDs, 1)

	var body []byte
	// h: fd index 0
	body = binary.LittleEndian.AppendUint32(body, 0)
	// ay: NUL-terminated filename byte array
	nameBytes := append([]byte(name), 0)
	body = binary.LittleEndian.AppendUint32(body, uint32(len(nameBytes)))
	body = append(body, nameBytes...)
	// u: flags
	body = appendPad(body, 4)
	body = binary.LittleEndian.AppendUint32(body, flags)
	// s: app_id
	body = appendStringLE(body, appID)
	// as: permissions
	var permBytes []byte
	for _, p := range perms {
		permBytes = appendStringLE(permBytes, p)
	}
	body = appendPad(body, 4)
	body = binary.LittleEndian.AppendUint32(body, uint32(len(permBytes)))
	body = append(body, permBytes...)

	return assembleMessage(MsgMethodCall, 0, serial, fields, body)
}

// ExportReadOnlyDocument makes an authorized handle visible under the app's
// document portal mount, without granting the app write access to the source.
func ExportReadOnlyDocument(busPath string, file *os.File, appID, mountRoot string) (string, error) {
	st, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() && !st.IsDir() {
		return "", fmt.Errorf("cannot export %q: expected a regular file or directory", file.Name())
	}
	flags := docFlagReuseExisting
	if st.IsDir() {
		flags |= docFlagExportDir
	}
	fd, err := syscall.Open(fmt.Sprintf("/proc/self/fd/%d", file.Fd()), linuxOPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer syscall.Close(fd)
	c := newDocPortalClient(busPath)
	defer c.Close()
	if err := c.ensureConnLocked(); err != nil {
		return "", err
	}
	id, err := c.addOpenFileLocked(fd, flags, appID, []string{"read"})
	if err != nil {
		return "", err
	}
	return filepath.Join(mountRoot, id, filepath.Base(file.Name())), nil
}

func (c *docPortalClient) addOpenFileLocked(fd int, flags uint32, appID string, perms []string) (string, error) {
	c.serial++
	call := buildDocumentsAddFull(c.serial, flags, appID, perms)
	reply, err := c.roundTripLocked(c.serial, call, []int{fd})
	if err != nil {
		return "", err
	}
	defer reply.CloseFDs()
	ids, ok := reply.BodyStringArray()
	if !ok || len(ids) == 0 || ids[0] == "" {
		return "", errors.New("docportal: AddFull returned empty doc_id")
	}
	return ids[0], nil
}

// Export registers hostPath with xdg-document-portal for appID and returns the
// exported path under mountRoot (e.g. /run/user/1000/doc/by-app/<appID>/<id>/<base>).
func (c *docPortalClient) Export(hostPath, appID, mountRoot string, needWrite bool) (string, error) {
	if hostPath == "" || appID == "" || mountRoot == "" {
		return "", errors.New("docportal: missing arguments")
	}
	base := filepath.Base(hostPath)
	if base == "" || base == "." || base == "/" {
		return "", fmt.Errorf("docportal: invalid path %q", hostPath)
	}

	st, statErr := os.Stat(hostPath)
	exists := statErr == nil
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return "", statErr
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.ensureConnLocked(); err != nil {
		return "", err
	}

	var docID string
	if exists {
		fd, err := syscall.Open(hostPath, linuxOPath|syscall.O_CLOEXEC, 0)
		if err != nil {
			return "", err
		}
		defer syscall.Close(fd)

		flags := docFlagReuseExisting
		isDir := st.IsDir()
		if isDir {
			flags |= docFlagExportDir
		}
		perms := []string{"read"}
		if needWrite || isDir || syscall.Access(hostPath, syscallAccessWritable) == nil {
			perms = []string{"read", "write"}
		}
		docID, err = c.addOpenFileLocked(fd, flags, appID, perms)
		if err != nil {
			return "", err
		}
	} else {
		parentDir := filepath.Dir(hostPath)
		parentFD, err := syscall.Open(parentDir, linuxOPath|syscall.O_CLOEXEC, 0)
		if err != nil {
			return "", err
		}
		defer syscall.Close(parentFD)

		perms := []string{"read", "write"}
		c.serial++
		call := buildDocumentsAddNamedFull(c.serial, base, docFlagReuseExisting, appID, perms)
		reply, err := c.roundTripLocked(c.serial, call, []int{parentFD})
		if err != nil {
			return "", err
		}
		id, ok := reply.BodyFirstString()
		reply.CloseFDs()
		if !ok || id == "" {
			return "", errors.New("docportal: AddNamedFull returned empty doc_id")
		}
		docID = id
	}

	return filepath.Join(mountRoot, docID, base), nil
}
