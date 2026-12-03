package dbusproxy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

const maxSASLLine = 16384

func randomGUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// DialHostBus connects to a host D-Bus Unix socket and completes EXTERNAL SASL auth.
func DialHostBus(busPath string) (*net.UnixConn, *ConnReader, string, bool, error) {
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: busPath, Net: "unix"})
	if err != nil {
		return nil, nil, "", false, err
	}
	reader := NewConnReader(conn)
	uidHex := hex.EncodeToString([]byte(strconv.Itoa(os.Getuid())))
	if _, err := conn.Write([]byte("\x00AUTH EXTERNAL " + uidHex + "\r\n")); err != nil {
		conn.Close()
		return nil, nil, "", false, err
	}
	line, err := reader.ReadLineCRLF(maxSASLLine)
	if err != nil {
		conn.Close()
		return nil, nil, "", false, fmt.Errorf("dbus host auth read: %w", err)
	}
	if !strings.HasPrefix(line, "OK ") {
		conn.Close()
		return nil, nil, "", false, fmt.Errorf("dbus host auth failed: %q", line)
	}
	guid := strings.TrimSpace(strings.TrimPrefix(line, "OK "))

	unixFD := false
	if _, err := conn.Write([]byte("NEGOTIATE_UNIX_FD\r\n")); err != nil {
		conn.Close()
		return nil, nil, "", false, err
	}
	fdLine, err := reader.ReadLineCRLF(maxSASLLine)
	if err != nil {
		conn.Close()
		return nil, nil, "", false, fmt.Errorf("dbus host unix-fd read: %w", err)
	}
	if fdLine == "AGREE_UNIX_FD" {
		unixFD = true
	}
	if _, err := conn.Write([]byte("BEGIN\r\n")); err != nil {
		conn.Close()
		return nil, nil, "", false, err
	}
	return conn, reader, guid, unixFD, nil
}

// AcceptClientSASL performs the server side of D-Bus SASL EXTERNAL authentication
// on conn and returns a ConnReader preserving any pipelined binary bytes after BEGIN.
func AcceptClientSASL(conn *net.UnixConn, guid string, allowUnixFD bool) (*ConnReader, bool, error) {
	if guid == "" {
		guid = randomGUID()
	}
	reader := NewConnReader(conn)
	b, err := reader.ReadByte()
	if err != nil {
		return nil, false, err
	}
	if b != 0 {
		return nil, false, fmt.Errorf("dbus client sasl: expected leading NUL, got 0x%02x", b)
	}

	authed := false
	waitingData := false
	unixFD := false

	writeLine := func(s string) error {
		_, werr := conn.Write([]byte(s + "\r\n"))
		return werr
	}

	for {
		line, err := reader.ReadLineCRLF(maxSASLLine)
		if err != nil {
			return nil, false, err
		}
		cmd, rest, _ := strings.Cut(line, " ")
		switch cmd {
		case "AUTH":
			if rest == "" {
				if err := writeLine("REJECTED EXTERNAL"); err != nil {
					return nil, false, err
				}
				continue
			}
			mech, arg, hasArg := strings.Cut(rest, " ")
			if mech != "EXTERNAL" {
				if err := writeLine("REJECTED EXTERNAL"); err != nil {
					return nil, false, err
				}
				continue
			}
			if !hasArg || arg == "" {
				waitingData = true
				if err := writeLine("DATA"); err != nil {
					return nil, false, err
				}
				continue
			}
			authed = true
			waitingData = false
			if err := writeLine("OK " + guid); err != nil {
				return nil, false, err
			}
		case "DATA":
			if !waitingData {
				if err := writeLine("ERROR"); err != nil {
					return nil, false, err
				}
				continue
			}
			authed = true
			waitingData = false
			if err := writeLine("OK " + guid); err != nil {
				return nil, false, err
			}
		case "NEGOTIATE_UNIX_FD":
			if !authed {
				if err := writeLine("ERROR"); err != nil {
					return nil, false, err
				}
				continue
			}
			if allowUnixFD {
				unixFD = true
				if err := writeLine("AGREE_UNIX_FD"); err != nil {
					return nil, false, err
				}
			} else {
				if err := writeLine("ERROR"); err != nil {
					return nil, false, err
				}
			}
		case "BEGIN":
			if !authed {
				if err := writeLine("ERROR"); err != nil {
					return nil, false, err
				}
				continue
			}
			return reader, unixFD, nil
		case "CANCEL", "ERROR":
			authed = false
			waitingData = false
			if err := writeLine("REJECTED EXTERNAL"); err != nil {
				return nil, false, err
			}
		default:
			if err := writeLine("ERROR"); err != nil {
				return nil, false, err
			}
		}
	}
}

// isWellKnownName reports whether s is a D-Bus well-known bus name (not a unique
// ":1.x" name and not empty).
func isWellKnownName(s string) bool {
	return s != "" && s[0] != ':' && strings.Contains(s, ".")
}

var errHostBusClosed = errors.New("host bus closed")
