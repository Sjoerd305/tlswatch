package check

import (
	"slices"
	"strings"
	"testing"

	"github.com/sjoerd305/tlswatch/internal/probe"
)

// openssh10 is what a current OpenSSH offers by default.
var openssh10 = probe.SSHAlgorithms{
	KeyExchange: []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group16-sha512"},
	HostKey:     []string{"rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"},
	Ciphers:     []string{"chacha20-poly1305@openssh.com", "aes128-ctr", "aes256-gcm@openssh.com"},
	MACs:        []string{"umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"},
}

func gradeOf(algs probe.SSHAlgorithms, strict bool, keys ...probe.SSHHostKey) AddressGrade {
	return gradeSSHAddress(probe.SSHAddress{IP: "192.0.2.1", OK: true, Banner: "SSH-2.0-OpenSSH_10.0", Algorithms: algs, StrictKex: strict, HostKeys: keys, KeysChecked: true})
}

func with(base probe.SSHAlgorithms, list int, names ...string) probe.SSHAlgorithms {
	a := probe.SSHAlgorithms{KeyExchange: slices.Clone(base.KeyExchange), HostKey: slices.Clone(base.HostKey), Ciphers: slices.Clone(base.Ciphers), MACs: slices.Clone(base.MACs)}
	into := []*[]string{&a.KeyExchange, &a.HostKey, &a.Ciphers, &a.MACs}[list]
	*into = append(*into, names...)
	return a
}

func TestSSHGradeCurrentOpenSSHIsA(t *testing.T) {
	g := gradeOf(openssh10, true, edA)
	if g.Grade != GradeA || g.PQ != PQYes {
		t.Fatalf("got %s pq %q: %v", g.Grade, g.PQ, g.Reasons)
	}
	if !slices.Equal(g.Reasons, []string{PQYesReason, StrictKexYesReason}) {
		t.Fatalf("reasons %v", g.Reasons)
	}
}

func TestSSHGradeRules(t *testing.T) {
	cases := []struct {
		name   string
		algs   probe.SSHAlgorithms
		grade  string
		reason string
	}{
		{"none cipher", with(openssh10, sshListCipher, "none"), GradeF, "offers no encryption (none)"},
		{"none MAC", with(openssh10, sshListMAC, "none"), GradeF, "offers no integrity (none)"},
		{"RC4", with(openssh10, sshListCipher, "arcfour", "arcfour256"), GradeF, "offers RC4 (arcfour, arcfour256)"},
		{"DES", with(openssh10, sshListCipher, "des-cbc@ssh.com"), GradeF, "offers single DES (des-cbc@ssh.com)"},
		{"group1", with(openssh10, sshListKex, "diffie-hellman-group1-sha1"), GradeF, "offers a 1024-bit Diffie-Hellman group (diffie-hellman-group1-sha1)"},
		{"DSA", with(openssh10, sshListHostKey, "ssh-dss"), GradeF, "offers DSA host keys (ssh-dss)"},
		{"3DES is not also CBC", with(openssh10, sshListCipher, "3des-cbc"), GradeC, "offers 3DES (3des-cbc)"},
		{"CBC", with(openssh10, sshListCipher, "aes128-cbc", "rijndael-cbc@lysator.liu.se"), GradeC, "offers CBC ciphers (aes128-cbc, rijndael-cbc@lysator.liu.se)"},
		{"MD5 is not also 96-bit", with(openssh10, sshListMAC, "hmac-md5-96"), GradeC, "offers MD5 MACs (hmac-md5-96)"},
		{"96-bit", with(openssh10, sshListMAC, "hmac-sha1-96"), GradeC, "offers 96-bit MACs (hmac-sha1-96)"},
		{"gex sha1", with(openssh10, sshListKex, "diffie-hellman-group-exchange-sha1"), GradeC, "offers SHA-1 group exchange (diffie-hellman-group-exchange-sha1)"},
		{"ssh-rsa", with(openssh10, sshListHostKey, "ssh-rsa"), GradeB, "offers SHA-1 signatures (ssh-rsa)"},
		{"hmac-sha1", with(openssh10, sshListMAC, "hmac-sha1-etm@openssh.com", "hmac-sha1"), GradeB, "offers SHA-1 MACs (hmac-sha1-etm@openssh.com, hmac-sha1)"},
		{"umac-64", with(openssh10, sshListMAC, "umac-64-etm@openssh.com"), GradeB, "offers 64-bit MACs (umac-64-etm@openssh.com)"},
		{"group14 sha1", with(openssh10, sshListKex, "diffie-hellman-group14-sha1"), GradeB, "offers SHA-1 key exchange (diffie-hellman-group14-sha1)"},
	}
	for _, c := range cases {
		g := gradeOf(c.algs, true, edA)
		if g.Grade != c.grade || !slices.Contains(g.Reasons, c.reason) {
			t.Errorf("%s: got %s %v, want %s with %q", c.name, g.Grade, g.Reasons, c.grade, c.reason)
		}
	}
}

func TestSSHGradeLowestRuleWins(t *testing.T) {
	algs := with(with(openssh10, sshListHostKey, "ssh-rsa"), sshListCipher, "aes256-cbc")
	g := gradeOf(algs, true)
	if g.Grade != GradeC || len(slices.DeleteFunc(slices.Clone(g.Reasons), Neutral)) != 2 {
		t.Fatalf("got %s %v", g.Grade, g.Reasons)
	}
}

func TestSSHGradeRSAKeySize(t *testing.T) {
	small := probe.SSHHostKey{Type: "ssh-rsa", Bits: 1024, Fingerprint: "SHA256:x"}
	tiny := probe.SSHHostKey{Type: "ssh-rsa", Bits: 768, Fingerprint: "SHA256:y"}
	if g := gradeOf(openssh10, true, rsaA); g.Grade != GradeA {
		t.Fatalf("3072 bits: %s %v", g.Grade, g.Reasons)
	}
	if g := gradeOf(openssh10, true, small); g.Grade != GradeC || !slices.Contains(g.Reasons, "RSA host key of 1024 bits") {
		t.Fatalf("1024 bits: %s %v", g.Grade, g.Reasons)
	}
	if g := gradeOf(openssh10, true, tiny); g.Grade != GradeF {
		t.Fatalf("768 bits: %s %v", g.Grade, g.Reasons)
	}
}

func TestSSHGradeTerrapin(t *testing.T) {
	g := gradeOf(openssh10, false, edA)
	want := "open to Terrapin, CVE-2023-48795 (chacha20-poly1305@openssh.com, umac-128-etm@openssh.com, hmac-sha2-256-etm@openssh.com without strict key exchange)"
	if g.Grade != GradeC || !slices.Contains(g.Reasons, want) || !slices.Contains(g.Reasons, StrictKexNoReason) {
		t.Fatalf("got %s %v", g.Grade, g.Reasons)
	}
	// Neither ChaCha20 nor EtM: nothing to truncate, strict or not.
	plain := probe.SSHAlgorithms{KeyExchange: []string{"curve25519-sha256"}, HostKey: []string{"ssh-ed25519"}, Ciphers: []string{"aes256-gcm@openssh.com"}, MACs: []string{"hmac-sha2-256"}}
	if g := gradeOf(plain, false, edA); g.Grade != GradeA || g.PQ != PQNo {
		t.Fatalf("plain: %s %q %v", g.Grade, g.PQ, g.Reasons)
	}
}

func TestSSHGradeProtocol1(t *testing.T) {
	g := gradeSSHAddress(probe.SSHAddress{IP: "192.0.2.1", OK: true, Banner: "SSH-1.99-OpenSSH_3.9", Algorithms: openssh10, StrictKex: true})
	if g.Grade != GradeF || !slices.Contains(g.Reasons, "speaks SSH protocol 1 too") {
		t.Fatalf("got %s %v", g.Grade, g.Reasons)
	}
}

func TestSSHGradeOnTheTarget(t *testing.T) {
	good := sshAddr("192.0.2.1", edA)
	good.Algorithms, good.StrictKex = openssh10, true
	old := sshAddr("192.0.2.2", edA)
	old.Algorithms, old.StrictKex = with(openssh10, sshListCipher, "aes128-cbc"), true
	old.Algorithms.KeyExchange = []string{"curve25519-sha256"}
	down := probe.SSHAddress{IP: "192.0.2.3", ErrorKind: probe.ErrConnect, Error: "connection refused"}

	o := evalSSH(SSHTarget{Pinned: pins(edA)}, Previous{Grade: GradeA}, sshResult(good, old, down))
	if !o.GradeChecked || o.GradeRules != SSHGradeRules || o.Grade != GradeC || o.PQ != PQNo || len(o.AddressGrades) != 2 {
		t.Fatalf("got checked=%v rules=%d %s pq=%q %d addresses", o.GradeChecked, o.GradeRules, o.Grade, o.PQ, len(o.AddressGrades))
	}
	if !slices.Contains(o.GradeReasons, "offers CBC ciphers (aes128-cbc)") || slices.Contains(o.GradeReasons, PQYesReason) {
		t.Fatalf("target reasons are the lowest address's: %v", o.GradeReasons)
	}
	if len(o.Events) != 1 || o.Events[0].Kind != GradeChanged || !strings.HasPrefix(o.Events[0].Details, "grade A → C: offers CBC ciphers") {
		t.Fatalf("events %+v", o.Events)
	}
	// The default disallowed list alerts on the CBC cipher; the grade
	// opens nothing of its own.
	if sshOpen(o, DisallowedAlgorithm) == nil || sshOpen(o, WeakConfiguration) != nil {
		t.Fatalf("findings %+v", o.Open)
	}
}

func TestSSHGradeBOpensNothing(t *testing.T) {
	a := sshAddr("192.0.2.1", edA)
	a.Algorithms, a.StrictKex = with(openssh10, sshListMAC, "hmac-sha1"), true
	o := evalSSH(SSHTarget{Pinned: pins(edA)}, Previous{}, sshResult(a))
	if o.Grade != GradeB || len(o.Open) != 0 || len(o.Events) != 0 {
		t.Fatalf("got %s open %+v events %+v", o.Grade, o.Open, o.Events)
	}
}

func TestSSHGradeKeptWhenNothingAnswers(t *testing.T) {
	down := probe.SSHAddress{IP: "192.0.2.1", ErrorKind: probe.ErrConnect, Error: "connection refused"}
	o := evalSSH(SSHTarget{Pinned: pins(edA)}, Previous{Grade: GradeB}, sshResult(down))
	if o.GradeChecked || len(o.Events) != 0 {
		t.Fatalf("got checked=%v events %+v", o.GradeChecked, o.Events)
	}
}

// The forms' families are the grade's: same levels, same patterns, so a
// box ticked against a reason in the grade disallows what it names.
func TestSSHFamiliesMatchTheGrade(t *testing.T) {
	level := map[string]string{GradeF: SSHBroken, GradeC: SSHWeak, GradeB: SSHOld}
	for _, f := range SSHFamilies {
		var pats []string
		for _, r := range sshRules {
			if r.family == f.Key {
				if level[r.grade] != f.Level {
					t.Errorf("%s: level %s, grade %s", f.Key, f.Level, r.grade)
				}
				for _, p := range r.patterns {
					if !slices.Contains(pats, p) {
						pats = append(pats, p)
					}
				}
			}
		}
		if !slices.Equal(pats, f.Patterns) {
			t.Errorf("%s: patterns %v, the grade rules have %v", f.Key, f.Patterns, pats)
		}
	}
	seen := map[string]bool{}
	for _, f := range SSHFamilies {
		if seen[f.Key] {
			t.Errorf("key %s twice", f.Key)
		}
		seen[f.Key] = true
	}
	for _, r := range sshRules {
		if !seen[r.family] {
			t.Errorf("rule %q has no family on the forms", r.label)
		}
	}
}

func TestSSHFamilyListRoundTrip(t *testing.T) {
	list := SSHFamilyList([]string{"cbc", "nope", "none"}, []string{"none", "aes128-ctr"})
	if !slices.Equal(list, []string{"none", "*-cbc", "*-cbc@*", "aes128-ctr"}) {
		t.Fatalf("list %v", list)
	}
	keys, other := SplitSSHList(list)
	if !slices.Equal(keys, []string{"none", "cbc"}) || !slices.Equal(other, []string{"aes128-ctr"}) {
		t.Fatalf("split %v %v", keys, other)
	}
	// A family half on the list is not ticked; its pattern stays a name.
	keys, other = SplitSSHList([]string{"*-cbc"})
	if len(keys) != 0 || !slices.Equal(other, []string{"*-cbc"}) {
		t.Fatalf("half: %v %v", keys, other)
	}
	keys, _ = SplitSSHList(DefaultSSHDisallowed)
	if !slices.Equal(keys, []string{"none", "rc4", "des", "dh-group1", "dsa", "cbc", "md5", "gex-sha1"}) {
		t.Fatalf("default ticks %v", keys)
	}
	if got := SSHFamilies[6].Offered(with(openssh10, sshListCipher, "aes128-cbc")); !slices.Equal(got, []string{"aes128-cbc"}) {
		t.Fatalf("offered %v", got)
	}
}
