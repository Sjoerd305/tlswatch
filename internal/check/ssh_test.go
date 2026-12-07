package check

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sjoerd305/tlswatch/internal/probe"
)

func sshKey(typ, fp string) probe.SSHHostKey {
	return probe.SSHHostKey{Type: typ, Fingerprint: "SHA256:" + fp}
}

var (
	edA  = sshKey("ssh-ed25519", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	edB  = sshKey("ssh-ed25519", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
	rsaA = probe.SSHHostKey{Type: "ssh-rsa", Bits: 3072, Fingerprint: "SHA256:RRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRR"}
)

var modern = probe.SSHAlgorithms{
	KeyExchange: []string{"curve25519-sha256"},
	HostKey:     []string{"ssh-ed25519", "rsa-sha2-512"},
	Ciphers:     []string{"chacha20-poly1305@openssh.com", "aes256-ctr"},
	MACs:        []string{"hmac-sha2-256-etm@openssh.com"},
}

func sshAddr(ip string, keys ...probe.SSHHostKey) probe.SSHAddress {
	return probe.SSHAddress{IP: ip, OK: true, Algorithms: modern, HostKeys: keys, KeysChecked: true}
}

func sshResult(addrs ...probe.SSHAddress) probe.SSHResult {
	return probe.SSHResult{Host: "ssh.example", Port: 22, Addresses: addrs}
}

func pins(keys ...probe.SSHHostKey) []SSHKey {
	return sshKeys(probe.SSHAddress{HostKeys: keys})
}

func sshOpen(o SSHOutcome, k Kind) *Finding {
	for i, f := range o.Open {
		if f.Kind == k {
			return &o.Open[i]
		}
	}
	return nil
}

func evalSSH(t SSHTarget, prev Previous, r probe.SSHResult) SSHOutcome {
	if t.Disallowed == nil {
		t.Disallowed = DefaultSSHDisallowed
	}
	return EvaluateSSH(t, prev, r, time.Unix(1_800_000_000, 0))
}

func TestSSHFirstCheckLearnsThePin(t *testing.T) {
	o := evalSSH(SSHTarget{}, Previous{}, sshResult(sshAddr("192.0.2.1", rsaA, edA)))
	if len(o.Open) != 0 || !o.Answered || !o.KeysKnown {
		t.Fatalf("outcome: %+v", o)
	}
	if len(o.Pin) != 2 || o.Pin[0].Type != "ssh-ed25519" || o.Pin[1].Bits != 3072 {
		t.Errorf("pin %+v, want both keys sorted by type", o.Pin)
	}
	if o.Addresses["192.0.2.1"].Status != "ok" || o.OkStreak != 1 {
		t.Errorf("address %+v, streak %d", o.Addresses, o.OkStreak)
	}
	if !slices.Equal(o.Algorithms.Ciphers, modern.Ciphers) {
		t.Errorf("algorithms %+v", o.Algorithms)
	}
}

func TestSSHPinnedKeysServedIsQuiet(t *testing.T) {
	o := evalSSH(SSHTarget{Pinned: pins(edA, rsaA)}, Previous{Open: map[Kind]bool{HostKeyChanged: true}}, sshResult(sshAddr("192.0.2.1", edA, rsaA)))
	if len(o.Open) != 0 || len(o.Keep) != 0 || o.Pin != nil {
		t.Errorf("the pinned set is served, so host_key_changed resolves and nothing is pinned: %+v", o)
	}
}

func TestSSHHostKeyChanged(t *testing.T) {
	for name, c := range map[string]struct {
		served []probe.SSHHostKey
		want   []string
	}{
		"replaced": {[]probe.SSHHostKey{edB, rsaA}, []string{"the ssh-ed25519 key changed from SHA256:AAAAAAAAAAAA… to SHA256:BBBBBBBBBBBB…"}},
		"added":    {[]probe.SSHHostKey{edA, rsaA, sshKey("ecdsa-sha2-nistp256", "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC")}, []string{"new key ecdsa-sha2-nistp256 SHA256:CCCCCCCCCCCC…"}},
		"removed":  {[]probe.SSHHostKey{edA}, []string{"pinned key ssh-rsa SHA256:RRRRRRRRRRRR… is no longer served"}},
	} {
		t.Run(name, func(t *testing.T) {
			o := evalSSH(SSHTarget{Pinned: pins(edA, rsaA)}, Previous{}, sshResult(sshAddr("192.0.2.1", c.served...)))
			f := sshOpen(o, HostKeyChanged)
			if f == nil || f.Severity != Warning || o.Pin != nil {
				t.Fatalf("outcome: %+v", o)
			}
			for _, w := range c.want {
				if !strings.Contains(f.Details, w) {
					t.Errorf("details %q, want %q", f.Details, w)
				}
			}
			if f.Fingerprint != SSHKeySetID(o.Keys) {
				t.Error("the finding does not name the served key set")
			}
		})
	}
}

func TestSSHPinSetByHandWithoutTypes(t *testing.T) {
	pin := []SSHKey{{Fingerprint: rsaA.Fingerprint}, {Fingerprint: edA.Fingerprint}}
	if o := evalSSH(SSHTarget{Pinned: pin}, Previous{}, sshResult(sshAddr("192.0.2.1", edA, rsaA))); len(o.Open) != 0 {
		t.Errorf("a pin of fingerprints alone matches the same keys: %+v", o.Open)
	}
	o := evalSSH(SSHTarget{Pinned: pin}, Previous{}, sshResult(sshAddr("192.0.2.1", edB, rsaA)))
	if f := sshOpen(o, HostKeyChanged); f == nil || !strings.Contains(f.Details, "new key ssh-ed25519") || !strings.Contains(f.Details, "is no longer served") {
		t.Errorf("outcome: %+v", o.Open)
	}
}

func TestSSHNoKeyVerdictKeepsTheFindings(t *testing.T) {
	// The key exchange was dropped: the keys are unknown, so an open
	// host_key_changed neither resolves nor opens, and nothing is pinned.
	a := sshAddr("192.0.2.1")
	a.KeysChecked = false
	prev := Previous{Open: map[Kind]bool{HostKeyChanged: true, Inconsistent: true}}
	o := evalSSH(SSHTarget{Pinned: pins(edA)}, prev, sshResult(a))
	if len(o.Open) != 0 || !slices.Contains(o.Keep, HostKeyChanged) || !slices.Contains(o.Keep, Inconsistent) || o.KeysKnown {
		t.Errorf("outcome: open %+v keep %v", o.Open, o.Keep)
	}
	if o := evalSSH(SSHTarget{}, Previous{}, sshResult(a)); o.Pin != nil {
		t.Errorf("pinned %v from an address without a verdict", o.Pin)
	}
}

func TestSSHAddressesWithDifferentKeys(t *testing.T) {
	// Two backends serve the pinned key, one was reinstalled: the pinned
	// set stays current and the odd address is named.
	o := evalSSH(SSHTarget{Pinned: pins(edA)}, Previous{},
		sshResult(sshAddr("192.0.2.3", edB), sshAddr("192.0.2.1", edA), sshAddr("192.0.2.2", edA)))
	f := sshOpen(o, Inconsistent)
	if f == nil || !strings.Contains(f.Details, "192.0.2.3 serves ssh-ed25519 SHA256:BBBBBBBBBBBB…") {
		t.Fatalf("outcome: %+v", o.Open)
	}
	if sshOpen(o, HostKeyChanged) != nil {
		t.Error("host_key_changed opened although most addresses serve the pinned key")
	}
	if o.Addresses["192.0.2.3"].Status != "warning" || o.Addresses["192.0.2.1"].Status != "ok" {
		t.Errorf("addresses %+v", o.Addresses)
	}
	// One of two changed: the tie goes to the pinned set.
	o = evalSSH(SSHTarget{Pinned: pins(edA)}, Previous{}, sshResult(sshAddr("192.0.2.3", edB), sshAddr("192.0.2.1", edA)))
	if sshOpen(o, Inconsistent) == nil || sshOpen(o, HostKeyChanged) != nil || o.Keys[0].Fingerprint != edA.Fingerprint {
		t.Errorf("tie: %+v, keys %+v", o.Open, o.Keys)
	}
}

func TestSSHDisallowedAlgorithm(t *testing.T) {
	old := sshAddr("192.0.2.2", edA)
	old.Algorithms = probe.SSHAlgorithms{
		KeyExchange: []string{"curve25519-sha256", "diffie-hellman-group1-sha1"},
		HostKey:     []string{"ssh-ed25519", "ssh-dss"},
		Ciphers:     []string{"aes256-ctr", "aes128-cbc", "3des-cbc", "rijndael-cbc@lysator.liu.se", "arcfour256"},
		MACs:        []string{"hmac-sha2-256", "hmac-md5-96", "hmac-sha1"},
	}
	o := evalSSH(SSHTarget{Pinned: pins(edA)}, Previous{}, sshResult(sshAddr("192.0.2.1", edA), old))
	f := sshOpen(o, DisallowedAlgorithm)
	if f == nil || f.Severity != Warning {
		t.Fatalf("outcome: %+v", o.Open)
	}
	want := "the server offers key exchange: diffie-hellman-group1-sha1; host key: ssh-dss; cipher: aes128-cbc, 3des-cbc, rijndael-cbc@lysator.liu.se, arcfour256; MAC: hmac-md5-96 (on 192.0.2.2)"
	if f.Details != want {
		t.Errorf("details\n got %q\nwant %q", f.Details, want)
	}
	if len(o.Disallowed) != 7 || slices.Contains(o.Disallowed, "hmac-sha1") {
		t.Errorf("disallowed %v", o.Disallowed)
	}
	if o.Addresses["192.0.2.2"].Status != "warning" || o.Addresses["192.0.2.1"].Status != "ok" {
		t.Errorf("addresses %+v", o.Addresses)
	}
	if !slices.Contains(o.Algorithms.Ciphers, "chacha20-poly1305@openssh.com") || !slices.Contains(o.Algorithms.Ciphers, "arcfour256") {
		t.Errorf("the algorithms of both addresses are not merged: %v", o.Algorithms.Ciphers)
	}
	// The target's own list decides: an empty one allows everything.
	if o := EvaluateSSH(SSHTarget{Pinned: pins(edA), Disallowed: []string{}}, Previous{}, sshResult(old), time.Now()); len(o.Open) != 0 {
		t.Errorf("empty list: %+v", o.Open)
	}
}

func TestSSHHostKeyUnread(t *testing.T) {
	a := sshAddr("192.0.2.1", edA)
	a.Unread = []probe.SSHUnreadKey{{Type: "ssh-foo", Error: "this version of tlswatch cannot read keys of this type"}}
	o := evalSSH(SSHTarget{Pinned: pins(edA)}, Previous{}, sshResult(a))
	if f := sshOpen(o, HostKeyUnread); f == nil || f.Severity != Info || !strings.HasPrefix(f.Details, "ssh-foo: ") {
		t.Fatalf("outcome: %+v", o.Open)
	}
	// No key at all: a change would go unseen, which is worth a warning,
	// and the pinned keys are not reported as removed.
	a.HostKeys = nil
	o = evalSSH(SSHTarget{Pinned: pins(edA)}, Previous{Open: map[Kind]bool{HostKeyChanged: true}}, sshResult(a))
	if f := sshOpen(o, HostKeyUnread); f == nil || f.Severity != Warning {
		t.Fatalf("outcome: %+v", o.Open)
	}
	if sshOpen(o, HostKeyChanged) != nil || !slices.Contains(o.Keep, HostKeyChanged) || o.Addresses["192.0.2.1"].Status != "warning" {
		t.Errorf("outcome: open %+v keep %v addresses %+v", o.Open, o.Keep, o.Addresses)
	}
}

func TestSSHUnreachableAndDNS(t *testing.T) {
	down := probe.SSHAddress{IP: "192.0.2.1", ErrorKind: probe.ErrConnect, Error: "connection refused"}
	prev := Previous{Open: map[Kind]bool{DisallowedAlgorithm: true}, OkStreak: 4}
	o := evalSSH(SSHTarget{Pinned: pins(edA), Debounce: 2}, prev, sshResult(down))
	if o.Answered || len(o.Open) != 0 || !slices.Contains(o.Waiting, Unreachable) || o.FailStreak != 1 || !slices.Contains(o.Keep, DisallowedAlgorithm) {
		t.Fatalf("first failure: %+v", o)
	}
	prev.FailStreak = 1
	o = evalSSH(SSHTarget{Pinned: pins(edA), Debounce: 2}, prev, sshResult(down))
	if f := sshOpen(o, Unreachable); f == nil || f.Severity != Critical || !strings.Contains(f.Details, "192.0.2.1: connection refused") {
		t.Fatalf("second failure: %+v", o.Open)
	}
	if o.Addresses["192.0.2.1"].Status != "error" {
		t.Errorf("addresses %+v", o.Addresses)
	}

	o = evalSSH(SSHTarget{}, Previous{Open: map[Kind]bool{HostKeyChanged: true}}, probe.SSHResult{Host: "ssh.example", DNSError: "ssh.example: no such host"})
	if f := sshOpen(o, DNSFailed); f == nil || !slices.Contains(o.Keep, HostKeyChanged) {
		t.Errorf("dns: %+v keep %v", o.Open, o.Keep)
	}

	// One address down, one up: no unreachable, the failure is named.
	o = evalSSH(SSHTarget{Pinned: pins(edA)}, Previous{}, sshResult(down, sshAddr("192.0.2.2", edA)))
	if len(o.Open) != 0 || !o.Answered || o.Error != "192.0.2.1: connection refused" {
		t.Errorf("partial: %+v", o)
	}
}

func TestValidSSHPattern(t *testing.T) {
	for _, p := range DefaultSSHDisallowed {
		if !ValidSSHPattern(p) {
			t.Errorf("default pattern %q is not valid", p)
		}
	}
	for _, p := range []string{"", "a b", "a,b", "[a-z]", "a?", `a\*`, strings.Repeat("a", 65)} {
		if ValidSSHPattern(p) {
			t.Errorf("%q accepted", p)
		}
	}
	if sshDisallowed([]string{"none"}, "none@example.com") || !sshDisallowed([]string{"*-cbc"}, "aes128-cbc") || sshDisallowed([]string{"ssh-dss"}, "ssh-dss-cert-v01@openssh.com") {
		t.Error("a pattern without * matches the whole name only")
	}
}

func TestSSHKindsAreLabelled(t *testing.T) {
	for _, k := range []Kind{HostKeyChanged, DisallowedAlgorithm, HostKeyUnread} {
		if !slices.Contains(Kinds, k) || k.Label() == string(k) || k.Short() == string(k) {
			t.Errorf("%s: listed %v, label %q, short %q", k, slices.Contains(Kinds, k), k.Label(), k.Short())
		}
	}
	if !HostKeyChanged.AckResolves() {
		t.Error("acknowledging host_key_changed must resolve it")
	}
}
