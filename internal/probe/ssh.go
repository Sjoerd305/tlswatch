package probe

import (
	"bufio"
	"context"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// SSH is the protocol of an SSH target: no certificate chain, but the
// server's host keys and the algorithms it offers. It is probed with
// ProbeSSH, not Probe.
const SSH Protocol = "ssh"

// sshClientVersion is the identification string the probe sends.
const sshClientVersion = "SSH-2.0-tlswatch"

// SSHAlgorithms are the algorithms a server offers in its KEXINIT, in the
// server's order. Ciphers and MACs name both directions: what the server
// lists for sending first, then anything it lists only for receiving.
type SSHAlgorithms struct {
	KeyExchange []string
	HostKey     []string
	Ciphers     []string
	MACs        []string
}

// SSHHostKey is one public host key a server proved it holds.
type SSHHostKey struct {
	// Type is the key type as in known_hosts: "ssh-ed25519", "ssh-rsa",
	// "ecdsa-sha2-nistp256".
	Type string
	// Bits is the size of an RSA modulus, 0 for the other types.
	Bits int
	// Fingerprint is the SHA-256 fingerprint as ssh-keygen prints it,
	// "SHA256:" and unpadded base64.
	Fingerprint string
	// Key is the public key in SSH wire format.
	Key []byte
}

// SSHUnreadKey is a host key type a server offers whose key this prober
// cannot read, with the reason.
type SSHUnreadKey struct {
	Type  string
	Error string
}

// SSHAddress is the result for one resolved address.
type SSHAddress struct {
	IP        string
	OK        bool // the server's KEXINIT was read
	ErrorKind ErrorKind
	Error     string
	// Banner is the server's identification string ("SSH-2.0-OpenSSH_9.9").
	Banner     string
	Algorithms SSHAlgorithms
	// StrictKex reports whether the server offers the strict key exchange
	// of OpenSSH 9.6, the countermeasure against the Terrapin attack.
	StrictKex bool
	// HostKeys are the keys read, one per key type the server offers, in
	// the server's order. Unread lists the types that gave none and never
	// will from this prober. KeysChecked reports whether every type is in
	// one of the two; when it is false (a connect error, a timeout, a
	// dropped connection) a missing key says nothing.
	HostKeys    []SSHHostKey
	Unread      []SSHUnreadKey
	KeysChecked bool
	Duration    time.Duration
}

// SSHResult is the outcome of one probe of one SSH target.
type SSHResult struct {
	Host        string
	Port        int
	StartedAt   time.Time
	Duration    time.Duration
	DNSError    string // set when the name did not resolve
	Addresses   []SSHAddress
	SkippedIPv6 []string // AAAA records skipped: this host has no IPv6 route
}

// ProbeSSH resolves the host and probes each address in parallel. Of the
// request it uses the endpoint, FirstOnly, Timeout, Retries, the address
// rules and the resolver. Per address it reads the server's KEXINIT, which
// names everything the server offers, and then runs one key exchange per
// host key type to read each key. Every connection ends before user
// authentication, so no credentials are involved and none are tried.
func ProbeSSH(ctx context.Context, req Request) SSHResult {
	start := time.Now()
	if req.Timeout <= 0 {
		req.Timeout = defaultTimeout
	}
	if req.Port == 0 {
		req.Port = DefaultPort(SSH)
	}
	req.Protocol = SSH
	res := SSHResult{Host: req.Host, Port: req.Port, StartedAt: start}

	ips, err := resolve(ctx, req)
	if err != nil {
		res.DNSError = err.Error()
		res.Duration = time.Since(start)
		return res
	}
	if req.FirstOnly && len(ips) > 1 {
		ips = ips[:1]
	}
	if len(ips) > maxAddresses {
		ips = ips[:maxAddresses]
	}

	addrs := make([]SSHAddress, len(ips))
	skipped := make([]bool, len(ips))
	var wg sync.WaitGroup
	for i, ip := range ips {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addrs[i], skipped[i] = sshAddress(ctx, req, ip)
		}()
	}
	wg.Wait()
	for i, a := range addrs {
		if skipped[i] {
			res.SkippedIPv6 = append(res.SkippedIPv6, a.IP)
			continue
		}
		res.Addresses = append(res.Addresses, a)
	}
	res.Duration = time.Since(start)
	return res
}

// sshAddress probes one address; skipped reports an IPv6 address this host
// has no route to.
func sshAddress(ctx context.Context, req Request, ip net.IP) (a SSHAddress, skipped bool) {
	a = SSHAddress{IP: ip.String()}
	if !req.AllowLocal && IsLocalIP(ip) {
		a.ErrorKind, a.Error = ErrRefused, "loopback and link-local addresses are not allowed as targets"
		return a, false
	}
	if req.Allow != nil {
		if err := req.Allow(ip); err != nil {
			a.ErrorKind, a.Error = ErrRefused, err.Error()
			return a, false
		}
	}
	for attempt := 0; attempt <= max(req.Retries, 0); attempt++ {
		if attempt > 0 && !backoff(ctx) {
			return a, false
		}
		start := time.Now()
		init, kind, err := sshKexInit(ctx, req, ip)
		a.Duration = time.Since(start)
		if err == nil {
			a.OK, a.ErrorKind, a.Error = true, ErrNone, ""
			a.Banner, a.Algorithms, a.StrictKex = init.banner, init.algorithms, init.strict
			break
		}
		a.ErrorKind, a.Error = kind, cleanError(err, req.Timeout)
		if attempt == 0 && kind == ErrConnect && ip.To4() == nil && isUnreachable(err) && !HasIPv6Route() {
			return a, true
		}
	}
	if a.OK {
		a.HostKeys, a.Unread, a.KeysChecked = sshHostKeys(ctx, req, ip, a.Algorithms.HostKey)
	}
	return a, false
}

// backoff waits between two attempts; false when ctx ended first.
func backoff(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(retryBackoff):
		return true
	}
}

// Limits on what a server may send before and in its KEXINIT, so a hostile
// or broken one cannot stream data at the prober until the deadline. RFC
// 4253 bounds the identification string at 255 bytes and lets a server
// send other lines before it; a packet is at most 35000 bytes.
const (
	sshMaxLine      = 1024
	sshMaxLines     = 64
	sshMaxPacket    = 35000
	sshMaxPreKex    = 8 // packets before the KEXINIT (IGNORE, DEBUG)
	sshMaxNames     = 512
	sshMsgKexInit   = 20
	sshKexStrict    = "kex-strict-s-v00@openssh.com"
	sshKexExtInfo   = "ext-info-s"
	sshCertSuffix   = "-cert-v01@openssh.com"
	sshRSAKeyType   = "ssh-rsa"
	sshNameLists    = 10
	sshCookieLength = 16
)

// sshInit is what the unencrypted start of a connection tells.
type sshInit struct {
	banner     string
	algorithms SSHAlgorithms
	strict     bool
}

// sshKexInit connects, exchanges identification strings and reads the
// server's KEXINIT, then closes. The kind says where an error arose.
func sshKexInit(ctx context.Context, req Request, ip net.IP) (sshInit, ErrorKind, error) {
	conn, done, err := dial(ctx, req, ip)
	if err != nil {
		return sshInit{}, ErrConnect, err
	}
	defer done()
	// Most servers speak first, some wait for the client; sending ours
	// before reading serves both.
	if _, err := io.WriteString(conn, sshClientVersion+"\r\n"); err != nil {
		return sshInit{}, ErrHandshake, err
	}
	init, err := readSSHInit(bufio.NewReaderSize(conn, 4096))
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return sshInit{}, ErrHandshake, err
	}
	return init, ErrNone, nil
}

// readSSHInit reads the identification string and the KEXINIT packet.
func readSSHInit(r *bufio.Reader) (sshInit, error) {
	banner, err := readSSHBanner(r)
	if err != nil {
		return sshInit{}, err
	}
	if !strings.HasPrefix(banner, "SSH-2.0-") && !strings.HasPrefix(banner, "SSH-1.99-") {
		return sshInit{}, fmt.Errorf("the server speaks %s, not SSH protocol 2", Printable(banner, 40))
	}
	for range sshMaxPreKex {
		payload, err := readSSHPacket(r)
		if err != nil {
			return sshInit{}, err
		}
		if len(payload) == 0 || payload[0] != sshMsgKexInit {
			continue
		}
		algs, strict, err := parseKexInit(payload)
		if err != nil {
			return sshInit{}, err
		}
		return sshInit{banner: Printable(banner, 255), algorithms: algs, strict: strict}, nil
	}
	return sshInit{}, errors.New("the server sent no key exchange offer")
}

// readSSHBanner returns the first line that starts with "SSH-", without
// its line end.
func readSSHBanner(r *bufio.Reader) (string, error) {
	notSSH := errors.New("no SSH identification string: this does not look like an SSH server")
	read := 0
	for range sshMaxLines {
		var line []byte
		for {
			b, err := r.ReadByte()
			if errors.Is(err, io.EOF) {
				if read == 0 {
					return "", errors.New("the server closed the connection before identifying itself")
				}
				return "", notSSH
			}
			if err != nil {
				return "", err
			}
			read++
			if b == '\n' {
				break
			}
			if line = append(line, b); len(line) > sshMaxLine {
				return "", notSSH
			}
		}
		if l := strings.TrimSuffix(string(line), "\r"); strings.HasPrefix(l, "SSH-") {
			return l, nil
		}
	}
	return "", notSSH
}

// readSSHPacket reads one unencrypted binary packet (RFC 4253 section 6)
// and returns its payload.
func readSSHPacket(r *bufio.Reader) ([]byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, sshShort(err)
	}
	n, padding := int(binary.BigEndian.Uint32(head[:4])), int(head[4])
	if n > sshMaxPacket || n < padding+1 {
		return nil, errors.New("the server sent a malformed packet")
	}
	body := make([]byte, n-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, sshShort(err)
	}
	return body[:len(body)-padding], nil
}

func sshShort(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return errors.New("the server closed the connection before its key exchange offer")
	}
	return err
}

// parseKexInit reads the name-lists of a KEXINIT payload (RFC 4253 section
// 7.1): after the type and a 16-byte cookie come key exchange, host key,
// ciphers and MACs per direction, compression and languages.
func parseKexInit(payload []byte) (SSHAlgorithms, bool, error) {
	bad := errors.New("the server sent a malformed key exchange offer")
	if len(payload) < 1+sshCookieLength || payload[0] != sshMsgKexInit {
		return SSHAlgorithms{}, false, bad
	}
	rest := payload[1+sshCookieLength:]
	var lists [sshNameLists][]string
	for i := range lists {
		if len(rest) < 4 {
			return SSHAlgorithms{}, false, bad
		}
		n := binary.BigEndian.Uint32(rest)
		rest = rest[4:]
		if uint64(n) > uint64(len(rest)) {
			return SSHAlgorithms{}, false, bad
		}
		lists[i] = nameList(rest[:n])
		rest = rest[n:]
	}
	var algs SSHAlgorithms
	strict := false
	for _, k := range lists[0] {
		switch k {
		case sshKexStrict:
			strict = true
		case sshKexExtInfo:
		default:
			algs.KeyExchange = append(algs.KeyExchange, k)
		}
	}
	algs.HostKey = lists[1]
	// The server's own sending direction first: lists 3 and 5 are server
	// to client, 2 and 4 client to server.
	algs.Ciphers = union(lists[3], lists[2])
	algs.MACs = union(lists[5], lists[4])
	return algs, strict, nil
}

// nameList splits a name-list into at most sshMaxNames printable names,
// dropping empty ones and repeats.
func nameList(b []byte) []string {
	var names []string
	for _, n := range strings.Split(string(b), ",") {
		if n == "" || len(names) == sshMaxNames {
			continue
		}
		if n = Printable(n, 64); !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names
}

func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, n := range b {
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// Printable clips s to max bytes and replaces what is not printable ASCII,
// so text a server controls is safe to store and show.
func Printable(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '?'
		}
		return r
	}, s)
}

// sshClient lists every algorithm the SSH library implements, the insecure
// ones included: the probe reads a key, it protects no session, and an old
// appliance that only offers weak algorithms is exactly what it must read.
var sshClient = func() ssh.Algorithms {
	s, i := ssh.SupportedAlgorithms(), ssh.InsecureAlgorithms()
	return ssh.Algorithms{
		KeyExchanges: slices.Concat(s.KeyExchanges, i.KeyExchanges),
		Ciphers:      slices.Concat(s.Ciphers, i.Ciphers),
		MACs:         slices.Concat(s.MACs, i.MACs),
		HostKeys:     slices.Concat(s.HostKeys, i.HostKeys),
	}
}()

// SSHKeyType is the type of the key a host key algorithm signs with: the
// RSA signature algorithms share the "ssh-rsa" key, and a certificate
// algorithm wraps the key of its plain form.
func SSHKeyType(algorithm string) string {
	t := strings.TrimSuffix(algorithm, sshCertSuffix)
	if t == "rsa-sha2-256" || t == "rsa-sha2-512" {
		return sshRSAKeyType
	}
	return t
}

// sshKeyGroup is the algorithms a server offers for one key type.
type sshKeyGroup struct {
	keyType    string
	algorithms []string
}

// sshKeyGroups sorts the offered host key algorithms by key type, in the
// server's order. A type offered both plainly and as a certificate keeps
// the plain algorithms, which need no certificate parsing for the same
// key.
func sshKeyGroups(offered []string) []sshKeyGroup {
	var groups []sshKeyGroup
	for _, cert := range []bool{false, true} {
		for _, a := range offered {
			if strings.HasSuffix(a, sshCertSuffix) != cert {
				continue
			}
			t := SSHKeyType(a)
			i := slices.IndexFunc(groups, func(g sshKeyGroup) bool { return g.keyType == t })
			if i < 0 {
				groups = append(groups, sshKeyGroup{keyType: t})
				i = len(groups) - 1
			} else if cert && !strings.HasSuffix(groups[i].algorithms[0], sshCertSuffix) {
				continue
			}
			groups[i].algorithms = append(groups[i].algorithms, a)
		}
	}
	return groups
}

// sshHostKeys reads one host key per key type the server offers, one
// connection after the other so a server's limit on unauthenticated
// connections is not met. checked is false when a type gave no verdict.
func sshHostKeys(ctx context.Context, req Request, ip net.IP, offered []string) (keys []SSHHostKey, unread []SSHUnreadKey, checked bool) {
	checked = true
	for _, g := range sshKeyGroups(offered) {
		var algorithms []string
		for _, a := range sshClient.HostKeys {
			if slices.Contains(g.algorithms, a) {
				algorithms = append(algorithms, a)
			}
		}
		if len(algorithms) == 0 {
			unread = append(unread, SSHUnreadKey{Type: g.keyType, Error: "this version of tlswatch cannot read keys of this type"})
			continue
		}
		key, err, final := sshHostKey(ctx, req, ip, algorithms)
		switch {
		case err == nil:
			keys = append(keys, key)
		case final:
			unread = append(unread, SSHUnreadKey{Type: g.keyType, Error: err.Error()})
		default:
			checked = false
		}
	}
	return keys, unread, checked
}

// errHostKeyRead ends a key exchange once the host key is known.
var errHostKeyRead = errors.New("host key read")

// sshHostKey runs key exchanges that accept only the given host key
// algorithms until one yields the key. final reports that the error is the
// server's answer and another attempt would end the same; otherwise the
// attempts ran out on connect errors, timeouts or dropped connections.
func sshHostKey(ctx context.Context, req Request, ip net.IP, algorithms []string) (key SSHHostKey, err error, final bool) {
	for attempt := 0; attempt <= max(req.Retries, 0); attempt++ {
		if attempt > 0 && !backoff(ctx) {
			return key, ctx.Err(), false
		}
		key, err = sshKeyExchange(ctx, req, ip, algorithms)
		if err == nil {
			return key, nil, true
		}
		var mismatch *ssh.AlgorithmNegotiationError
		if errors.As(err, &mismatch) {
			return key, fmt.Errorf("the server and tlswatch share no %s algorithm", mismatch.What), true
		}
		if !sshTransient(ctx, err) {
			return key, errors.New(strings.TrimPrefix(err.Error(), "ssh: handshake failed: ")), true
		}
	}
	return key, err, false
}

func sshTransient(ctx context.Context, err error) bool {
	var ne net.Error
	return ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &ne)
}

// sshKeyExchange runs one key exchange. The library verifies the server's
// signature over the exchange before it hands over the key, so the server
// holds the private half; the callback then refuses the key, which ends
// the connection before user authentication.
func sshKeyExchange(ctx context.Context, req Request, ip net.IP, algorithms []string) (SSHHostKey, error) {
	conn, done, err := dial(ctx, req, ip)
	if err != nil {
		return SSHHostKey{}, err
	}
	defer done()
	var got ssh.PublicKey
	cfg := &ssh.ClientConfig{
		Config: ssh.Config{
			KeyExchanges: sshClient.KeyExchanges,
			Ciphers:      sshClient.Ciphers,
			MACs:         sshClient.MACs,
		},
		ClientVersion:     sshClientVersion,
		HostKeyAlgorithms: algorithms,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			got = k
			return errHostKeyRead
		},
	}
	c, _, _, err := ssh.NewClientConn(conn, net.JoinHostPort(ip.String(), strconv.Itoa(req.Port)), cfg)
	if c != nil {
		_ = c.Close()
	}
	if got == nil {
		if err == nil {
			err = errors.New("the server presented no host key")
		}
		return SSHHostKey{}, err
	}
	return DescribeSSHKey(got), nil
}

// DescribeSSHKey describes a host key; of a host certificate, the key it
// certifies.
func DescribeSSHKey(k ssh.PublicKey) SSHHostKey {
	if cert, ok := k.(*ssh.Certificate); ok {
		k = cert.Key
	}
	key := SSHHostKey{Type: k.Type(), Fingerprint: ssh.FingerprintSHA256(k), Key: k.Marshal()}
	if c, ok := k.(ssh.CryptoPublicKey); ok {
		if pub, ok := c.CryptoPublicKey().(*rsa.PublicKey); ok {
			key.Bits = pub.N.BitLen()
		}
	}
	return key
}

// ParseSSHKey reads a public key as a .pub file holds it ("ssh-ed25519
// AAAA… comment") and describes it.
func ParseSSHKey(line string) (SSHHostKey, error) {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return SSHHostKey{}, err
	}
	return DescribeSSHKey(k), nil
}

// ParseSSHKeyBytes describes a public key in SSH wire format.
func ParseSSHKeyBytes(b []byte) (SSHHostKey, error) {
	k, err := ssh.ParsePublicKey(b)
	if err != nil {
		return SSHHostKey{}, err
	}
	return DescribeSSHKey(k), nil
}
