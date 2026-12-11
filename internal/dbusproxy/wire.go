// Package dbusproxy implements an interactive D-Bus session bus filtering proxy
// for ndi. Allowed names are forwarded directly; undecided names that exist on
// the host bus (or RequestName calls) pause and prompt via ndi-daemon before
// either forwarding live or returning a standard D-Bus error.
package dbusproxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
)

const (
	MsgInvalid      byte = 0
	MsgMethodCall   byte = 1
	MsgMethodReturn byte = 2
	MsgError        byte = 3
	MsgSignal       byte = 4

	FlagNoReplyExpected byte = 0x01

	FieldPath        byte = 1
	FieldInterface   byte = 2
	FieldMember      byte = 3
	FieldErrorName   byte = 4
	FieldReplySerial byte = 5
	FieldDestination byte = 6
	FieldSender      byte = 7
	FieldSignature   byte = 8
	FieldUnixFDs     byte = 9

	maxMessageBytes = 128 << 20 // D-Bus spec limit (128 MiB)
)

// Message is a parsed D-Bus wire message plus any attached SCM_RIGHTS FDs.
type Message struct {
	Raw         []byte
	FDs         []int
	Endian      byte
	Type        byte
	Flags       byte
	Serial      uint32
	BodyStart   int
	Path        string
	Interface   string
	Member      string
	ErrorName   string
	ReplySerial uint32
	Destination string
	Sender      string
	Signature   string
	UnixFDs     uint32
}

// CloseFDs closes any file descriptors owned by m. Safe to call repeatedly.
func (m *Message) CloseFDs() {
	for _, fd := range m.FDs {
		if fd >= 0 {
			_ = syscall.Close(fd)
		}
	}
	m.FDs = nil
}

func (m *Message) byteOrder() binary.ByteOrder {
	if m.Endian == 'B' {
		return binary.BigEndian
	}
	return binary.LittleEndian
}

// ConnReader buffers bytes and SCM_RIGHTS file descriptors from a Unix stream socket.
type ConnReader struct {
	conn *net.UnixConn
	buf  []byte
	fds  []int
}

// NewConnReader creates a buffered D-Bus stream reader for conn.
func NewConnReader(conn *net.UnixConn) *ConnReader {
	return &ConnReader{conn: conn}
}

// CloseFDs closes any unconsumed file descriptors buffered in r.
func (r *ConnReader) CloseFDs() {
	for _, fd := range r.fds {
		if fd >= 0 {
			_ = syscall.Close(fd)
		}
	}
	r.fds = nil
}

func (r *ConnReader) fill() error {
	var tmp [16384]byte
	oob := make([]byte, syscall.CmsgSpace(64*4))
	for {
		n, oobn, _, _, err := r.conn.ReadMsgUnix(tmp[:], oob)
		if oobn > 0 {
			scms, perr := syscall.ParseSocketControlMessage(oob[:oobn])
			if perr == nil {
				for _, scm := range scms {
					if fds, ferr := syscall.ParseUnixRights(&scm); ferr == nil {
						r.fds = append(r.fds, fds...)
					}
				}
			}
		}
		if n > 0 {
			r.buf = append(r.buf, tmp[:n]...)
			return nil
		}
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return err
		}
		if oobn == 0 {
			return io.EOF
		}
	}
}

func (r *ConnReader) ensure(n int) error {
	for len(r.buf) < n {
		if err := r.fill(); err != nil {
			return err
		}
	}
	return nil
}

// ReadByte reads a single byte (used during SASL negotiation).
func (r *ConnReader) ReadByte() (byte, error) {
	if err := r.ensure(1); err != nil {
		return 0, err
	}
	b := r.buf[0]
	r.buf = r.buf[1:]
	return b, nil
}

// ReadLineCRLF reads one CRLF-terminated SASL line (without the trailing \r\n).
func (r *ConnReader) ReadLineCRLF(maxLen int) (string, error) {
	for {
		for i := 0; i+1 < len(r.buf); i++ {
			if r.buf[i] == '\r' && r.buf[i+1] == '\n' {
				line := string(r.buf[:i])
				r.buf = r.buf[i+2:]
				return line, nil
			}
		}
		if len(r.buf) > maxLen {
			return "", errors.New("dbus sasl line too long")
		}
		if err := r.fill(); err != nil {
			return "", err
		}
	}
}

// ReadMessage reads one complete binary D-Bus message and its attached Unix FDs.
func (r *ConnReader) ReadMessage() (*Message, error) {
	if err := r.ensure(16); err != nil {
		return nil, err
	}
	endian := r.buf[0]
	var bo binary.ByteOrder
	switch endian {
	case 'l':
		bo = binary.LittleEndian
	case 'B':
		bo = binary.BigEndian
	default:
		return nil, fmt.Errorf("dbus: invalid endianness byte 0x%02x", endian)
	}
	msgType := r.buf[1]
	flags := r.buf[2]
	version := r.buf[3]
	if version != 1 {
		return nil, fmt.Errorf("dbus: unsupported protocol version %d", version)
	}
	bodyLen := bo.Uint32(r.buf[4:8])
	serial := bo.Uint32(r.buf[8:12])
	fieldsLen := bo.Uint32(r.buf[12:16])

	headerEnd := 16 + uint64(fieldsLen)
	bodyStart := (headerEnd + 7) &^ 7
	totalLen := bodyStart + uint64(bodyLen)
	if totalLen > maxMessageBytes {
		return nil, fmt.Errorf("dbus: message too large (%d bytes)", totalLen)
	}
	if err := r.ensure(int(totalLen)); err != nil {
		return nil, err
	}

	raw := make([]byte, int(totalLen))
	copy(raw, r.buf[:int(totalLen)])
	// Shift remaining bytes to avoid unbounded backing-array growth.
	rem := len(r.buf) - int(totalLen)
	if rem == 0 {
		r.buf = r.buf[:0]
	} else {
		copy(r.buf, r.buf[int(totalLen):])
		r.buf = r.buf[:rem]
	}

	msg := &Message{
		Raw:       raw,
		Endian:    endian,
		Type:      msgType,
		Flags:     flags,
		Serial:    serial,
		BodyStart: int(bodyStart),
	}
	if err := parseHeaderFields(msg, raw[16:int(headerEnd)], bo); err != nil {
		return nil, err
	}
	if msg.UnixFDs > 0 {
		n := int(msg.UnixFDs)
		if len(r.fds) < n {
			return nil, fmt.Errorf("dbus: header expects %d unix fds, only %d received", n, len(r.fds))
		}
		msg.FDs = append([]int(nil), r.fds[:n]...)
		r.fds = r.fds[n:]
	}
	return msg, nil
}

func alignUp(pos, align int) int {
	return (pos + align - 1) &^ (align - 1)
}

func parseHeaderFields(msg *Message, fields []byte, bo binary.ByteOrder) error {
	// Fields start at message offset 16 (already 8-byte aligned).
	pos := 0
	for pos < len(fields) {
		pos = alignUp(pos, 8)
		if pos >= len(fields) {
			break
		}
		if pos+2 > len(fields) {
			return errors.New("dbus: truncated header field")
		}
		code := fields[pos]
		sigLen := int(fields[pos+1])
		pos += 2
		if pos+sigLen+1 > len(fields) {
			return errors.New("dbus: truncated header field signature")
		}
		sig := string(fields[pos : pos+sigLen])
		pos += sigLen + 1 // skip NUL

		switch sig {
		case "s", "o":
			pos = alignUp(pos, 4)
			if pos+4 > len(fields) {
				return errors.New("dbus: truncated header string length")
			}
			slen := int(bo.Uint32(fields[pos : pos+4]))
			pos += 4
			if pos+slen+1 > len(fields) {
				return errors.New("dbus: truncated header string")
			}
			val := string(fields[pos : pos+slen])
			pos += slen + 1
			switch code {
			case FieldPath:
				msg.Path = val
			case FieldInterface:
				msg.Interface = val
			case FieldMember:
				msg.Member = val
			case FieldErrorName:
				msg.ErrorName = val
			case FieldDestination:
				msg.Destination = val
			case FieldSender:
				msg.Sender = val
			}
		case "g":
			if pos+1 > len(fields) {
				return errors.New("dbus: truncated header signature value")
			}
			slen := int(fields[pos])
			pos++
			if pos+slen+1 > len(fields) {
				return errors.New("dbus: truncated header signature bytes")
			}
			val := string(fields[pos : pos+slen])
			pos += slen + 1
			if code == FieldSignature {
				msg.Signature = val
			}
		case "u", "i", "b", "h":
			pos = alignUp(pos, 4)
			if pos+4 > len(fields) {
				return errors.New("dbus: truncated header uint32")
			}
			val := bo.Uint32(fields[pos : pos+4])
			pos += 4
			switch code {
			case FieldReplySerial:
				msg.ReplySerial = val
			case FieldUnixFDs:
				msg.UnixFDs = val
			}
		case "y":
			if pos+1 > len(fields) {
				return errors.New("dbus: truncated header byte")
			}
			pos++
		case "n", "q":
			pos = alignUp(pos, 2)
			if pos+2 > len(fields) {
				return errors.New("dbus: truncated header uint16")
			}
			pos += 2
		case "x", "t", "d":
			pos = alignUp(pos, 8)
			if pos+8 > len(fields) {
				return errors.New("dbus: truncated header uint64")
			}
			pos += 8
		default:
			return fmt.Errorf("dbus: unsupported header field signature %q", sig)
		}
	}
	return nil
}

// WriteMessage writes a complete D-Bus message and optional SCM_RIGHTS FDs to conn.
// The caller retains ownership of fds and is responsible for closing them.
func WriteMessage(conn *net.UnixConn, raw []byte, fds []int) error {
	var oob []byte
	if len(fds) > 0 {
		oob = syscall.UnixRights(fds...)
	}
	off := 0
	for off < len(raw) {
		n, _, err := conn.WriteMsgUnix(raw[off:], oob, nil)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		off += n
		oob = nil
	}
	return nil
}

func readStringAt(body []byte, off int, bo binary.ByteOrder) (string, int, bool) {
	off = alignUp(off, 4)
	if off+4 > len(body) {
		return "", off, false
	}
	slen := int(bo.Uint32(body[off : off+4]))
	off += 4
	if slen < 0 || off+slen+1 > len(body) {
		return "", off, false
	}
	return string(body[off : off+slen]), off + slen + 1, true
}

// BodyFirstString decodes a leading D-Bus 's' argument from m's body.
func (m *Message) BodyFirstString() (string, bool) {
	if m.BodyStart > len(m.Raw) {
		return "", false
	}
	s, _, ok := readStringAt(m.Raw[m.BodyStart:], 0, m.byteOrder())
	return s, ok
}

func (r *ConnReader) readMethodReply(serial uint32) (*Message, error) {
	for {
		msg, err := r.ReadMessage()
		if err != nil {
			return nil, err
		}
		if msg.ReplySerial == serial && (msg.Type == MsgMethodReturn || msg.Type == MsgError) {
			return msg, nil
		}
		msg.CloseFDs()
	}
}

func (m *Message) methodError() error {
	if m.Type != MsgError {
		return nil
	}
	errText, _ := m.BodyFirstString()
	return fmt.Errorf("dbus error %s: %s", m.ErrorName, errText)
}

// BodyThreeStrings decodes three leading 's' arguments (e.g. NameOwnerChanged).
func (m *Message) BodyThreeStrings() (string, string, string, bool) {
	if m.BodyStart > len(m.Raw) {
		return "", "", "", false
	}
	body := m.Raw[m.BodyStart:]
	bo := m.byteOrder()
	s1, off, ok := readStringAt(body, 0, bo)
	if !ok {
		return "", "", "", false
	}
	s2, off, ok := readStringAt(body, off, bo)
	if !ok {
		return "", "", "", false
	}
	s3, _, ok := readStringAt(body, off, bo)
	return s1, s2, s3, ok
}

// BodyBool decodes a leading D-Bus 'b' argument from m's body.
func (m *Message) BodyBool() (bool, bool) {
	if m.BodyStart+4 > len(m.Raw) {
		return false, false
	}
	return m.byteOrder().Uint32(m.Raw[m.BodyStart:m.BodyStart+4]) != 0, true
}

// BodyStringArray decodes a leading D-Bus 'as' argument from m's body.
func (m *Message) BodyStringArray() ([]string, bool) {
	if m.BodyStart+4 > len(m.Raw) {
		return nil, false
	}
	body := m.Raw[m.BodyStart:]
	bo := m.byteOrder()
	arrLen := int(bo.Uint32(body[0:4]))
	if arrLen < 0 || 4+arrLen > len(body) {
		return nil, false
	}
	end := 4 + arrLen
	off := 4
	var out []string
	for off < end {
		s, next, ok := readStringAt(body[:end], off, bo)
		if !ok {
			return nil, false
		}
		out = append(out, s)
		off = next
	}
	return out, true
}

func appendPad(b []byte, align int) []byte {
	rem := len(b) % align
	if rem == 0 {
		return b
	}
	for i := 0; i < align-rem; i++ {
		b = append(b, 0)
	}
	return b
}

func appendStringLE(b []byte, s string) []byte {
	b = appendPad(b, 4)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(s)))
	b = append(b, s...)
	b = append(b, 0)
	return b
}

func appendStringOrder(b []byte, s string, bo binary.ByteOrder) []byte {
	b = appendPad(b, 4)
	var tmp [4]byte
	bo.PutUint32(tmp[:], uint32(len(s)))
	b = append(b, tmp[:]...)
	b = append(b, s...)
	b = append(b, 0)
	return b
}

func appendFieldString(fields []byte, code byte, sig byte, val string) []byte {
	fields = appendPad(fields, 8)
	fields = append(fields, code, 1, sig, 0)
	return appendStringLE(fields, val)
}

func appendFieldUint32(fields []byte, code byte, val uint32) []byte {
	fields = appendPad(fields, 8)
	fields = append(fields, code, 1, 'u', 0)
	fields = appendPad(fields, 4)
	return binary.LittleEndian.AppendUint32(fields, val)
}

func appendFieldSignature(fields []byte, code byte, sig string) []byte {
	fields = appendPad(fields, 8)
	fields = append(fields, code, 1, 'g', 0)
	fields = append(fields, byte(len(sig)))
	fields = append(fields, sig...)
	fields = append(fields, 0)
	return fields
}

func assembleMessage(msgType, flags byte, serial uint32, fields, body []byte) []byte {
	var hdr [16]byte
	hdr[0] = 'l'
	hdr[1] = msgType
	hdr[2] = flags
	hdr[3] = 1
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(body)))
	binary.LittleEndian.PutUint32(hdr[8:12], serial)
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(fields)))

	out := make([]byte, 0, 16+len(fields)+8+len(body))
	out = append(out, hdr[:]...)
	out = append(out, fields...)
	out = appendPad(out, 8)
	out = append(out, body...)
	return out
}

// BuildErrorReply constructs a little-endian D-Bus ERROR reply from org.freedesktop.DBus.
func BuildErrorReply(serial, replySerial uint32, dest, errName, errText string) []byte {
	var fields []byte
	fields = appendFieldString(fields, FieldErrorName, 's', errName)
	fields = appendFieldUint32(fields, FieldReplySerial, replySerial)
	if dest != "" {
		fields = appendFieldString(fields, FieldDestination, 's', dest)
	}
	fields = appendFieldString(fields, FieldSender, 's', "org.freedesktop.DBus")
	fields = appendFieldSignature(fields, FieldSignature, "s")
	body := appendStringLE(nil, errText)
	return assembleMessage(MsgError, 0, serial, fields, body)
}

// BuildBoolReply constructs a little-endian D-Bus METHOD_RETURN with a single boolean.
func BuildBoolReply(serial, replySerial uint32, dest string, val bool) []byte {
	var fields []byte
	fields = appendFieldUint32(fields, FieldReplySerial, replySerial)
	if dest != "" {
		fields = appendFieldString(fields, FieldDestination, 's', dest)
	}
	fields = appendFieldString(fields, FieldSender, 's', "org.freedesktop.DBus")
	fields = appendFieldSignature(fields, FieldSignature, "b")
	var v uint32
	if val {
		v = 1
	}
	body := binary.LittleEndian.AppendUint32(nil, v)
	return assembleMessage(MsgMethodReturn, 0, serial, fields, body)
}

// BuildMethodCall constructs a little-endian D-Bus METHOD_CALL with string arguments.
func BuildMethodCall(serial uint32, dest, path, iface, member string, args ...string) []byte {
	var fields []byte
	fields = appendFieldString(fields, FieldPath, 'o', path)
	if iface != "" {
		fields = appendFieldString(fields, FieldInterface, 's', iface)
	}
	fields = appendFieldString(fields, FieldMember, 's', member)
	if dest != "" {
		fields = appendFieldString(fields, FieldDestination, 's', dest)
	}
	var body []byte
	if len(args) > 0 {
		fields = appendFieldSignature(fields, FieldSignature, strings.Repeat("s", len(args)))
		for _, a := range args {
			body = appendStringLE(body, a)
		}
	}
	return assembleMessage(MsgMethodCall, 0, serial, fields, body)
}

// RewriteStringArrayReply replaces an 'as' reply body with filtered, preserving
// the original message's header fields and byte order.
func RewriteStringArrayReply(orig *Message, filtered []string) []byte {
	bo := orig.byteOrder()
	var elems []byte
	for _, s := range filtered {
		elems = appendStringOrder(elems, s, bo)
	}
	var body []byte
	var arrLen [4]byte
	bo.PutUint32(arrLen[:], uint32(len(elems)))
	body = append(body, arrLen[:]...)
	body = append(body, elems...)

	out := make([]byte, orig.BodyStart+len(body))
	copy(out[:orig.BodyStart], orig.Raw[:orig.BodyStart])
	bo.PutUint32(out[4:8], uint32(len(body)))
	copy(out[orig.BodyStart:], body)
	return out
}

// parseMatchRule parses a D-Bus AddMatch rule into key/value pairs.
func parseMatchRule(rule string) map[string]string {
	out := make(map[string]string)
	i := 0
	for i < len(rule) {
		for i < len(rule) && (rule[i] == ',' || rule[i] == ' ') {
			i++
		}
		if i >= len(rule) {
			break
		}
		eq := strings.IndexByte(rule[i:], '=')
		if eq < 0 {
			break
		}
		key := strings.TrimSpace(rule[i : i+eq])
		i += eq + 1
		var val strings.Builder
		inQuotes := false
		for i < len(rule) {
			c := rule[i]
			if c == '\'' {
				inQuotes = !inQuotes
				i++
				continue
			}
			if c == '\\' && !inQuotes && i+1 < len(rule) {
				i++
				val.WriteByte(rule[i])
				i++
				continue
			}
			if c == ',' && !inQuotes {
				i++
				break
			}
			val.WriteByte(c)
			i++
		}
		out[key] = val.String()
	}
	return out
}
