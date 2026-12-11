package dbusproxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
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
