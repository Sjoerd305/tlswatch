package probe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshTestServer is an in-process SSH server with the given host keys. It
// counts the authentication attempts it sees, which a probe must never
// cause.
type sshTestServer struct {
	port  int
	auths atomic.Int32
	conns atomic.Int32
}

func sshSigner(t *testing.T, kind string) ssh.Signer {
	t.Helper()
	var key any
	var err error
	switch kind {
	case "ed25519":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case "rsa":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ecdsa":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func startSSH(t *testing.T, cfg ssh.Config, signers ...ssh.Signer) *sshTestServer {
	t.Helper()
	s := &sshTestServer{}
	conf := &ssh.ServerConfig{
		Config:        cfg,
		ServerVersion: "SSH-2.0-tlswatchtest_1.0",
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			s.auths.Add(1)
			return nil, nil
		},
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			s.auths.Add(1)
			return nil, nil
		},
	}
	for _, k := range signers {
		conf.AddHostKey(k)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s.port = ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.conns.Add(1)
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if sc, _, _, err := ssh.NewServerConn(c, conf); err == nil {
					_ = sc.Close()
				}
			}()
		}
	}()
	return s
}

func sshRequest(port int) Request {
	return Request{Host: "127.0.0.1", Port: port, AllowLocal: true, Timeout: 3 * time.Second}
}

func oneSSHAddress(t *testing.T, res SSHResult) SSHAddress {
	t.Helper()
	if res.DNSError != "" || len(res.Addresses) != 1 {
		t.Fatalf("result: %+v", res)
	}
	return res.Addresses[0]
}

func TestSSHReadsAlgorithmsAndEveryHostKey(t *testing.T) {
	ed, rs, ec := sshSigner(t, "ed25519"), sshSigner(t, "rsa"), sshSigner(t, "ecdsa")
	cfg := ssh.Config{
		KeyExchanges: []string{"curve25519-sha256", "diffie-hellman-group14-sha256"},
		Ciphers:      []string{"aes256-gcm@openssh.com", "aes128-ctr"},
		MACs:         []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"},
	}
	srv := startSSH(t, cfg, ed, rs, ec)
	a := oneSSHAddress(t, ProbeSSH(context.Background(), sshRequest(srv.port)))
	if !a.OK || a.Error != "" {
		t.Fatalf("address: %+v", a)
	}
	if a.Banner != "SSH-2.0-tlswatchtest_1.0" {
		t.Errorf("banner %q", a.Banner)
	}
	for _, c := range []struct {
		what      string
		got, want []string
	}{
		// The library offers curve25519 under both of its names.
		{"key exchange", a.Algorithms.KeyExchange, []string{"curve25519-sha256", "curve25519-sha256@libssh.org", "diffie-hellman-group14-sha256"}},
		{"ciphers", a.Algorithms.Ciphers, cfg.Ciphers},
		{"MACs", a.Algorithms.MACs, cfg.MACs},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s: got %v, want %v", c.what, c.got, c.want)
		}
	}
	if !a.StrictKex {
		t.Error("strict key exchange not seen, and its marker must not be listed as an algorithm")
	}
	for _, alg := range []string{"ssh-ed25519", "rsa-sha2-256", "rsa-sha2-512", "ecdsa-sha2-nistp256"} {
		if !slices.Contains(a.Algorithms.HostKey, alg) {
			t.Errorf("host key algorithm %s not listed in %v", alg, a.Algorithms.HostKey)
		}
	}
	if !a.KeysChecked || len(a.Unread) != 0 || len(a.HostKeys) != 3 {
		t.Fatalf("keys: checked %v, unread %v, read %d", a.KeysChecked, a.Unread, len(a.HostKeys))
	}
	want := map[string]ssh.PublicKey{"ssh-ed25519": ed.PublicKey(), "ssh-rsa": rs.PublicKey(), "ecdsa-sha2-nistp256": ec.PublicKey()}
	for _, k := range a.HostKeys {
		pub, ok := want[k.Type]
		if !ok {
			t.Fatalf("unexpected key type %s", k.Type)
		}
		if k.Fingerprint != ssh.FingerprintSHA256(pub) || !bytes.Equal(k.Key, pub.Marshal()) {
			t.Errorf("%s: fingerprint %s, want %s", k.Type, k.Fingerprint, ssh.FingerprintSHA256(pub))
		}
		if (k.Type == "ssh-rsa") != (k.Bits == 2048) {
			t.Errorf("%s: %d bits", k.Type, k.Bits)
		}
	}
	if n := srv.auths.Load(); n != 0 {
		t.Errorf("the probe caused %d authentication attempts", n)
	}
	// One connection for the offer and one per key type.
	if n := srv.conns.Load(); n != 4 {
		t.Errorf("%d connections, want 4", n)
	}
}

func TestSSHNoCommonAlgorithmStillListsTheOffer(t *testing.T) {
	// A key exchange the prober and the server do not share: the offer is
	// read, the key is not, and that is a verdict, not a failed check.
	srv := startSSH(t, ssh.Config{}, sshSigner(t, "ed25519"))
	old := sshClient
	sshClient.KeyExchanges = []string{"diffie-hellman-group1-sha1"}
	t.Cleanup(func() { sshClient = old })
	a := oneSSHAddress(t, ProbeSSH(context.Background(), sshRequest(srv.port)))
	if !a.OK || len(a.Algorithms.KeyExchange) == 0 {
		t.Fatalf("address: %+v", a)
	}
	if !a.KeysChecked || len(a.HostKeys) != 0 || len(a.Unread) != 1 {
		t.Fatalf("keys: checked %v, read %v, unread %v", a.KeysChecked, a.HostKeys, a.Unread)
	}
	if u := a.Unread[0]; u.Type != "ssh-ed25519" || !strings.Contains(u.Error, "share no") {
		t.Errorf("unread: %+v", u)
	}
}

// rawSSH serves one scripted byte stream per connection.
func rawSSH(t *testing.T, script func(n int) []byte) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for n := 0; ; n++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = c.Write(script(n))
				_ = c.SetReadDeadline(time.Now().Add(time.Second))
				_, _ = bufio.NewReader(c).ReadString('\n')
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// sshPacket frames a payload as an unencrypted binary packet.
func sshPacket(payload []byte) []byte {
	padding := 8 - (5+len(payload))%8
	if padding < 4 {
		padding += 8
	}
	p := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding))
	p = append(p, byte(padding))
	p = append(p, payload...)
	return append(p, make([]byte, padding)...)
}

// kexInitPayload builds a KEXINIT with the ten name-lists.
func kexInitPayload(lists ...string) []byte {
	p := append([]byte{sshMsgKexInit}, make([]byte, sshCookieLength)...)
	for i := range sshNameLists {
		l := ""
		if i < len(lists) {
			l = lists[i]
		}
		p = binary.BigEndian.AppendUint32(p, uint32(len(l)))
		p = append(p, l...)
	}
	return append(p, 0, 0, 0, 0, 0)
}

func TestSSHRawOffer(t *testing.T) {
	offer := kexInitPayload(
		"curve25519-sha256,diffie-hellman-group1-sha1,ext-info-s",
		"ssh-foo@example.com",
		"aes128-ctr,3des-cbc", "aes128-ctr,arcfour",
		"hmac-sha1", "hmac-sha1,hmac-md5",
		"none", "none")
	// Lines before the identification string and an IGNORE packet before
	// the offer are both allowed.
	stream := slices.Concat([]byte("Welcome\r\nSSH-1.99-Old\x01Box\r\n"), sshPacket([]byte{2, 0, 0, 0, 0}), sshPacket(offer))
	port := rawSSH(t, func(int) []byte { return stream })
	a := oneSSHAddress(t, ProbeSSH(context.Background(), sshRequest(port)))
	if !a.OK {
		t.Fatalf("address: %+v", a)
	}
	if a.Banner != "SSH-1.99-Old?Box" {
		t.Errorf("banner %q", a.Banner)
	}
	if a.StrictKex {
		t.Error("strict key exchange reported")
	}
	want := SSHAlgorithms{
		KeyExchange: []string{"curve25519-sha256", "diffie-hellman-group1-sha1"},
		HostKey:     []string{"ssh-foo@example.com"},
		Ciphers:     []string{"aes128-ctr", "arcfour", "3des-cbc"},
		MACs:        []string{"hmac-sha1", "hmac-md5"},
	}
	if !slices.Equal(a.Algorithms.KeyExchange, want.KeyExchange) || !slices.Equal(a.Algorithms.HostKey, want.HostKey) ||
		!slices.Equal(a.Algorithms.Ciphers, want.Ciphers) || !slices.Equal(a.Algorithms.MACs, want.MACs) {
		t.Errorf("algorithms %+v, want %+v", a.Algorithms, want)
	}
	// A key type the library does not know is unread without a connection.
	if !a.KeysChecked || len(a.HostKeys) != 0 || len(a.Unread) != 1 || a.Unread[0].Type != "ssh-foo@example.com" {
		t.Errorf("keys: checked %v, read %v, unread %v", a.KeysChecked, a.HostKeys, a.Unread)
	}
}

func TestSSHNotAnSSHServer(t *testing.T) {
	big := binary.BigEndian.AppendUint32(nil, 1<<30)
	for name, c := range map[string]struct {
		stream []byte
		want   string
	}{
		"http":       {[]byte("HTTP/1.1 400 Bad Request\r\n\r\n"), "does not look like an SSH server"},
		"protocol 1": {[]byte("SSH-1.5-Ancient\r\n"), "not SSH protocol 2"},
		"silent":     {nil, "closed the connection"},
		"no offer":   {[]byte("SSH-2.0-x\r\n"), "before its key exchange offer"},
		"huge":       {slices.Concat([]byte("SSH-2.0-x\r\n"), big, []byte{4}), "malformed packet"},
		"cut list":   {slices.Concat([]byte("SSH-2.0-x\r\n"), sshPacket(kexInitPayload()[:30])), "malformed key exchange offer"},
		"endless":    {bytes.Repeat([]byte("x"), 3000), "does not look like an SSH server"},
	} {
		t.Run(name, func(t *testing.T) {
			port := rawSSH(t, func(int) []byte { return c.stream })
			a := oneSSHAddress(t, ProbeSSH(context.Background(), sshRequest(port)))
			if a.OK || a.ErrorKind != ErrHandshake || !strings.Contains(a.Error, c.want) {
				t.Errorf("address: %+v, want an error with %q", a, c.want)
			}
		})
	}
}

func TestSSHDroppedKeyExchangeGivesNoVerdict(t *testing.T) {
	// The offer is served, every later connection is closed at once: the
	// keys are unknown, not absent.
	offer := slices.Concat([]byte("SSH-2.0-x\r\n"), sshPacket(kexInitPayload("curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none")))
	port := rawSSH(t, func(n int) []byte {
		if n == 0 {
			return offer
		}
		return nil
	})
	a := oneSSHAddress(t, ProbeSSH(context.Background(), sshRequest(port)))
	if !a.OK || a.KeysChecked || len(a.HostKeys) != 0 || len(a.Unread) != 0 {
		t.Errorf("address: %+v", a)
	}
}

func TestSSHUnreachableAndRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	a := oneSSHAddress(t, ProbeSSH(context.Background(), sshRequest(port)))
	if a.OK || a.ErrorKind != ErrConnect {
		t.Errorf("closed port: %+v", a)
	}
	req := sshRequest(port)
	req.AllowLocal = false
	a = oneSSHAddress(t, ProbeSSH(context.Background(), req))
	if a.OK || a.ErrorKind != ErrRefused {
		t.Errorf("loopback without AllowLocal: %+v", a)
	}
}

func TestSSHKeyGroups(t *testing.T) {
	got := sshKeyGroups([]string{
		"ssh-ed25519-cert-v01@openssh.com", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "ssh-ed25519",
		"ecdsa-sha2-nistp256-cert-v01@openssh.com",
	})
	want := []sshKeyGroup{
		{"ssh-rsa", []string{"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"}},
		{"ssh-ed25519", []string{"ssh-ed25519"}},
		{"ecdsa-sha2-nistp256", []string{"ecdsa-sha2-nistp256-cert-v01@openssh.com"}},
	}
	if len(got) != len(want) {
		t.Fatalf("groups %+v", got)
	}
	for i := range want {
		if got[i].keyType != want[i].keyType || !slices.Equal(got[i].algorithms, want[i].algorithms) {
			t.Errorf("group %d: %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestSSHHostCertificateGivesTheKeyItCertifies(t *testing.T) {
	host, ca := sshSigner(t, "ed25519"), sshSigner(t, "ed25519")
	cert := &ssh.Certificate{Key: host.PublicKey(), CertType: ssh.HostCert, ValidBefore: ssh.CertTimeInfinity, ValidPrincipals: []string{"127.0.0.1"}}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewCertSigner(cert, host)
	if err != nil {
		t.Fatal(err)
	}
	srv := startSSH(t, ssh.Config{}, signer)
	a := oneSSHAddress(t, ProbeSSH(context.Background(), sshRequest(srv.port)))
	if !a.KeysChecked || len(a.HostKeys) != 1 {
		t.Fatalf("address: %+v", a)
	}
	if k := a.HostKeys[0]; k.Type != "ssh-ed25519" || k.Fingerprint != ssh.FingerprintSHA256(host.PublicKey()) {
		t.Errorf("key %+v, want the host's own key %s", k, ssh.FingerprintSHA256(host.PublicKey()))
	}
}

func FuzzSSHInit(f *testing.F) {
	f.Add(slices.Concat([]byte("SSH-2.0-x\r\n"), sshPacket(kexInitPayload("a,b", "ssh-rsa", "c", "c", "m", "m", "none", "none"))))
	f.Add([]byte("hello\nSSH-1.99-y\n\x00\x00\x00\x0c\x0a\x14"))
	f.Add([]byte("SSH-2.0-x\r\n\xff\xff\xff\xff\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		init, err := readSSHInit(bufio.NewReader(bytes.NewReader(data)))
		if err != nil {
			return
		}
		a := init.algorithms
		for _, list := range [][]string{a.KeyExchange, a.HostKey, a.Ciphers, a.MACs} {
			if len(list) > 2*sshMaxNames {
				t.Fatalf("%d names", len(list))
			}
			for _, n := range list {
				if n == "" || n != Printable(n, 64) {
					t.Fatalf("name %q", n)
				}
			}
		}
		if init.banner != Printable(init.banner, 255) {
			t.Fatalf("banner %q", init.banner)
		}
	})
}
