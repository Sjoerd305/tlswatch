package probe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

// SQL Server speaks TDS (the MS-TDS specification). Up to TDS 7.4 a client
// first sends a plain PRELOGIN message, which settles whether the connection
// is encrypted. The TLS handshake that follows travels inside TDS packets of
// the same type. The probe ends there: it sends no login, no user name and
// no database name.

// TDS packet types and the header's end-of-message status bit.
const (
	tdsReply    = 0x04
	tdsPrelogin = 0x12
	tdsEOM      = 0x01
)

const (
	tdsHeader = 8
	// tdsPacket is the packet size before a login agrees on another one.
	tdsPacket = 4096
	// maxTDSPacket is the largest packet size TDS allows.
	maxTDSPacket = 32767
	// maxPrelogin bounds the server's PRELOGIN reply, a few dozen bytes.
	maxPrelogin = 16 << 10
)

// PRELOGIN options and the values of the encryption one.
const (
	preloginEncryption = 0x01
	preloginEnd        = 0xFF

	encryptOff    = 0x00 // only the login is encrypted; there is a handshake
	encryptOn     = 0x01
	encryptNotSup = 0x02
	encryptReq    = 0x03
)

// mssqlPrelogin is the PRELOGIN message of the probe: five options (a
// type, an offset and a length each), the terminator, and their values.
var mssqlPrelogin = []byte{
	0x00, 0x00, 0x1A, 0x00, 0x06, // VERSION
	0x01, 0x00, 0x20, 0x00, 0x01, // ENCRYPTION
	0x02, 0x00, 0x21, 0x00, 0x01, // INSTOPT
	0x03, 0x00, 0x22, 0x00, 0x04, // THREADID
	0x04, 0x00, 0x26, 0x00, 0x01, // MARS
	preloginEnd,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // the client's version: none
	encryptOn,
	0x00,                   // the instance is not checked
	0x00, 0x00, 0x00, 0x00, // no thread ID
	0x00, // no MARS
}

// mssqlStartTLS exchanges PRELOGIN messages and returns the connection the
// TLS handshake runs over.
func mssqlStartTLS(conn net.Conn) (net.Conn, error) {
	if err := writeTDS(conn, mssqlPrelogin); err != nil {
		return nil, err
	}
	reply, err := readPrelogin(conn)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("connection closed by server in answer to the TDS prelogin")
		}
		return nil, err
	}
	enc, err := preloginEncrypt(reply)
	if err != nil {
		return nil, err
	}
	switch enc {
	case encryptOff, encryptOn, encryptReq:
		return &tdsConn{Conn: conn}, nil
	case encryptNotSup:
		return nil, &notOffered{"SQL Server does not support encryption"}
	}
	return nil, fmt.Errorf("unexpected encryption value %d in the TDS prelogin reply", enc)
}

// writeTDS sends data as one PRELOGIN message, in as many packets as it
// takes.
func writeTDS(w io.Writer, data []byte) error {
	for id := byte(1); ; id++ {
		n := min(len(data), tdsPacket-tdsHeader)
		status := byte(0)
		if n == len(data) {
			status = tdsEOM
		}
		p := binary.BigEndian.AppendUint16([]byte{tdsPrelogin, status}, u16(tdsHeader+n))
		p = append(p, 0, 0, id, 0) // SPID, packet ID, window
		if _, err := w.Write(append(p, data[:n]...)); err != nil {
			return err
		}
		if data = data[n:]; len(data) == 0 {
			return nil
		}
	}
}

// readTDSHeader reads a packet header and returns the length of what
// follows and whether the packet ends its message.
func readTDSHeader(r io.Reader) (n int, last bool, err error) {
	var h [tdsHeader]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, false, err
	}
	// The answer to the PRELOGIN is typed as a reply and handshake packets
	// as a PRELOGIN, but Microsoft's own Go driver takes handshake packets
	// of either type.
	if h[0] != tdsReply && h[0] != tdsPrelogin {
		return 0, false, fmt.Errorf("the server does not speak TDS: unexpected packet type 0x%02x", h[0])
	}
	size := int(binary.BigEndian.Uint16(h[2:]))
	if size < tdsHeader || size > maxTDSPacket {
		return 0, false, fmt.Errorf("invalid TDS packet length %d", size)
	}
	return size - tdsHeader, h[1]&tdsEOM != 0, nil
}

// readPrelogin reads the server's whole PRELOGIN reply.
func readPrelogin(r io.Reader) ([]byte, error) {
	var msg []byte
	// Counted too: a stream of empty packets never reaches the byte limit.
	for range maxReplyLines {
		n, last, err := readTDSHeader(r)
		if err != nil {
			return nil, err
		}
		if len(msg)+n > maxPrelogin {
			return nil, fmt.Errorf("server sent a TDS prelogin reply longer than %d bytes", maxPrelogin)
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(r, p); err != nil {
			return nil, err
		}
		if msg = append(msg, p...); last {
			return msg, nil
		}
	}
	return nil, fmt.Errorf("server sent more than %d packets in one TDS prelogin reply", maxReplyLines)
}

// preloginEncrypt is the encryption option of a PRELOGIN message.
func preloginEncrypt(msg []byte) (byte, error) {
	for i := 0; i < len(msg) && msg[i] != preloginEnd; i += 5 {
		if i+5 > len(msg) {
			break
		}
		if msg[i] != preloginEncryption {
			continue
		}
		off, n := int(binary.BigEndian.Uint16(msg[i+1:])), int(binary.BigEndian.Uint16(msg[i+3:]))
		if n < 1 || off >= len(msg) {
			break
		}
		return msg[off], nil
	}
	return 0, errors.New("the TDS prelogin reply does not say whether the server encrypts")
}

// tdsConn carries a TLS handshake inside TDS packets. What is written is
// held until the next read, so that a flight goes out as one TDS message
// however many writes it took, as SQL Server expects. It is not meant for
// what follows a handshake, which the probe never sends. Deadlines and
// Close are the connection's own.
type tdsConn struct {
	net.Conn
	out  []byte // written and not sent yet
	left int    // unread bytes of the packet being read
}

func (c *tdsConn) Write(p []byte) (int, error) {
	c.out = append(c.out, p...)
	return len(p), nil
}

func (c *tdsConn) Read(p []byte) (int, error) {
	if len(c.out) > 0 {
		out := c.out
		c.out = nil
		if err := writeTDS(c.Conn, out); err != nil {
			return 0, err
		}
	}
	if len(p) == 0 {
		return 0, nil
	}
	for empty := 0; c.left == 0; empty++ {
		if empty >= maxReplyLines {
			return 0, fmt.Errorf("server sent more than %d empty TDS packets", maxReplyLines)
		}
		n, _, err := readTDSHeader(c.Conn)
		if err != nil {
			return 0, err
		}
		c.left = n
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}
