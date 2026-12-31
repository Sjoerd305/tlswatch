package probe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// tdsPkt is one TDS packet of a server.
func tdsPkt(typ, status byte, data []byte) []byte {
	p := binary.BigEndian.AppendUint16([]byte{typ, status}, uint16(8+len(data)))
	return append(append(p, 0, 0, 1, 0), data...)
}

// preloginReply is a server's PRELOGIN reply with an encryption value,
// after a VERSION option.
func preloginReply(enc byte) []byte {
	return []byte{0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xFF, 16, 0, 4, 0x55, 0, 0, enc}
}

// tdsServerConn is the server's side of the handshake in TDS packets:
// strict about what it reads, and sending in packets of chunk bytes.
type tdsServerConn struct {
	net.Conn
	t     *testing.T
	r     *bufio.Reader
	typ   byte
	chunk int
	msgs  int // whole messages read
	buf   []byte
}

func (c *tdsServerConn) message() ([]byte, error) {
	var msg []byte
	for {
		var h [8]byte
		if _, err := io.ReadFull(c.r, h[:]); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(h[2:]))
		if h[0] != 0x12 || n < 8 || n > 4096 {
			c.t.Errorf("client packet: type 0x%02x, length %d", h[0], n)
			return nil, errors.New("bad packet")
		}
		p := make([]byte, n-8)
		if _, err := io.ReadFull(c.r, p); err != nil {
			return nil, err
		}
		if msg = append(msg, p...); h[1]&1 == 1 {
			c.msgs++
			return msg, nil
		}
	}
}

func (c *tdsServerConn) Read(p []byte) (int, error) {
	if len(c.buf) == 0 {
		var err error
		if c.buf, err = c.message(); err != nil {
			return 0, err
		}
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func (c *tdsServerConn) Write(p []byte) (int, error) {
	for rest := p; len(rest) > 0; {
		n := min(len(rest), c.chunk)
		status := byte(0)
		if n == len(rest) {
			status = 1
		}
		if _, err := c.Conn.Write(tdsPkt(c.typ, status, rest[:n])); err != nil {
			return 0, err
		}
		rest = rest[n:]
	}
	return len(p), nil
}

// serveMSSQL is a server that answers a PRELOGIN asking for encryption
// with enc and does the handshake in packets of typ and chunk bytes.
func serveMSSQL(t *testing.T, cfg *tls.Config, enc, typ byte, chunk int) int {
	return serve(t, nil, func(conn net.Conn, r *bufio.Reader) bool {
		c := &tdsServerConn{Conn: conn, t: t, r: r, typ: typ, chunk: chunk}
		msg, err := c.message()
		if err != nil {
			return false
		}
		if got, err := preloginEncrypt(msg); err != nil || got != encryptOn {
			t.Errorf("client PRELOGIN %x: encryption %d, %v", msg, got, err)
		}
		_, _ = conn.Write(tdsPkt(tdsReply, 1, preloginReply(enc)))
		if enc == encryptNotSup {
			return false
		}
		if tls.Server(c, cfg).Handshake() == nil {
			// The PRELOGIN, the hello, the second flight: one message each.
			if c.msgs != 3 {
				t.Errorf("client sent %d messages, want 3", c.msgs)
			}
			if b, err := r.ReadByte(); err == nil {
				t.Errorf("the probe went on after the handshake: 0x%02x", b)
			}
		}
		return false
	})
}

func TestMSSQL(t *testing.T) {
	p := newPKI(t)
	cfg := serverConfig(p.leaf, p.inter)
	cfg.MaxVersion = tls.VersionTLS12 // TDS 7 has no TLS 1.3
	for _, tc := range []struct {
		name     string
		enc, typ byte
		chunk    int
	}{
		{"encryption on", encryptOn, tdsPrelogin, 4088},
		{"encryption required", encryptReq, tdsPrelogin, 4088},
		{"login only", encryptOff, tdsPrelogin, 4088},
		{"handshake in reply packets", encryptOn, tdsReply, 4088},
		{"flight over many packets", encryptOn, tdsPrelogin, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := req(serveMSSQL(t, cfg, tc.enc, tc.typ, tc.chunk), MSSQL)
			r.ServerName, r.Trust, r.Roots = "good.example", TrustBundle, p.pool
			a := single(t, Probe(context.Background(), r))
			if !a.OK || !a.Verified || !a.HostnameOK || a.TLSVersion != "TLS 1.2" || len(a.Chain) != 2 {
				t.Fatalf("%+v", a)
			}
		})
	}
	a := single(t, Probe(context.Background(), req(serveMSSQL(t, cfg, encryptNotSup, tdsReply, 4088), MSSQL)))
	if a.ErrorKind != ErrStartTLS || !strings.Contains(a.Error, "does not support encryption") {
		t.Fatalf("without encryption: %+v", a)
	}
}

// The configuration test and its hand-built hellos run over TDS too.
func TestMSSQLRawAndVersions(t *testing.T) {
	p := newPKI(t)
	cfg := serverConfig(p.leaf, p.inter)
	cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	ip := net.IPv4(127, 0, 0, 1)
	r := req(serveMSSQL(t, cfg, encryptOn, tdsPrelogin, 4088), MSSQL)
	for v, want := range map[uint16]bool{VersionSSL30: false, tls.VersionTLS10: false, tls.VersionTLS12: true, tls.VersionTLS13: false} {
		if ok, err := handshakeVersion(context.Background(), r, ip, v); err != nil || ok != want {
			t.Errorf("version %04x: %v, %v", v, ok, err)
		}
	}
	suite := tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
	got, err := rawHandshake(context.Background(), r, ip, helloOptions{version: tls.VersionTLS12, extensions: true, serverName: "good.example",
		suites: []uint16{suite, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}, true)
	if err != nil || got == nil {
		t.Fatalf("raw hello: %+v, %v", got, err)
	}
	if got, err = rawHandshake(context.Background(), r, ip, helloOptions{version: tls.VersionTLS12, extensions: true, suites: []uint16{0x0033}}, true); err != nil || got != nil {
		t.Fatalf("raw hello with a suite the server lacks: %+v, %v", got, err)
	}
}

// Whatever answers on the port, the probe says what is wrong and stops.
func TestMSSQLBadReplies(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply []byte
		want  string
	}{
		{"closes", nil, "closed by server"},
		{"another protocol", []byte("HTTP/1.1 400 Bad Request\r\n\r\n"), "does not speak TDS"},
		{"TLS alert", []byte{0x15, 3, 3, 0, 2, 2, 40, 0}, "does not speak TDS"},
		{"length below the header", []byte{4, 1, 0, 7, 0, 0, 1, 0}, "invalid TDS packet length 7"},
		{"length over the maximum", []byte{4, 1, 0xFF, 0xFF, 0, 0, 1, 0}, "invalid TDS packet length 65535"},
		{"no encryption option", tdsPkt(4, 1, []byte{0xFF}), "does not say"},
		{"empty message", tdsPkt(4, 1, nil), "does not say"},
		{"option cut short", tdsPkt(4, 1, []byte{1, 0, 5}), "does not say"},
		{"offset past the end", tdsPkt(4, 1, []byte{1, 0xFF, 0xFF, 0, 1, 0xFF}), "does not say"},
		{"unknown encryption value", tdsPkt(4, 1, preloginReply(9)), "unexpected encryption value 9"},
		{"endless reply", bytes.Repeat(tdsPkt(4, 0, make([]byte, 4000)), 6), "longer than"},
		{"endless empty packets", bytes.Repeat(tdsPkt(4, 0, nil), 200), "more than 100 packets"},
		{"endless empty handshake packets", append(tdsPkt(4, 1, preloginReply(1)), bytes.Repeat(tdsPkt(0x12, 0, nil), 200)...), "empty TDS packets"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := serve(t, nil, func(c net.Conn, r *bufio.Reader) bool {
				_, _ = io.ReadFull(r, make([]byte, 8+len(mssqlPrelogin)))
				_, _ = c.Write(tc.reply)
				_ = c.(*net.TCPConn).CloseWrite()
				_ = c.SetReadDeadline(time.Now().Add(time.Second))
				_, _ = io.Copy(io.Discard, r)
				return false
			})
			a := single(t, Probe(context.Background(), req(port, MSSQL)))
			if a.OK || a.ErrorKind != ErrHandshake || !strings.Contains(a.Error, tc.want) {
				t.Fatalf("%+v", a)
			}
		})
	}
}

// A message over one packet is split, and only its last packet ends it.
func TestWriteTDSSplits(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789"), 1000)
	var b bytes.Buffer
	if err := writeTDS(&b, data); err != nil {
		t.Fatal(err)
	}
	c := &tdsServerConn{t: t, r: bufio.NewReader(&b)}
	if got, err := c.message(); err != nil || !bytes.Equal(got, data) || b.Len() != 0 {
		t.Fatalf("%d bytes back, %v", len(got), err)
	}
}
