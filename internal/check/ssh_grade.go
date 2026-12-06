package check

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/sjoerd305/tlswatch/internal/probe"
)

// SSHGradeRules is the version of the SSH rules table below, stored next to
// an SSH target's grade like GradeRules is for TLS. The two tables have
// their own versions, so tightening one does not re-grade the other. An
// SSH grade costs no extra connection: it follows from what every check
// already reads, so a new version takes effect on the next check.
const SSHGradeRules = 1

// The strict key exchange reasons; like the post-quantum ones they are
// shown with an SSH grade but never lower it.
const (
	StrictKexYesReason = "strict key exchange: yes"
	StrictKexNoReason  = "strict key exchange: no"
)

// sshRule is one row of the SSH rules table: the algorithms of one list it
// matches, the grade it gives and how the reason reads. A name counts for
// the first rule of its list that matches it, so 3des-cbc is 3DES and not
// also CBC, and hmac-md5-96 is MD5 and not also a 96-bit MAC.
type sshRule struct {
	family   string // the key of its SSHFamily on the forms
	list     int    // 0 key exchange, 1 host key, 2 cipher, 3 MAC
	grade    string
	label    string
	patterns []string
}

const (
	sshListKex = iota
	sshListHostKey
	sshListCipher
	sshListMAC
)

// sshRules is the table. F is what is broken: no encryption or integrity,
// RC4, single DES, a 1024-bit Diffie-Hellman group (Logjam) and DSA, which
// SSH fixes at 1024 bits. C is what a client can be pushed onto and should
// not be: CBC (the 2009 plaintext recovery), 3DES (Sweet32), MD5 and
// truncated MACs, SHA-1 group exchange, whose group the server picks. B is
// SHA-1 that nearly every server still offers next to better algorithms:
// worth seeing in a list, not worth an alert.
var sshRules = []sshRule{
	{"none", sshListCipher, GradeF, "no encryption", []string{"none"}},
	{"none", sshListMAC, GradeF, "no integrity", []string{"none"}},
	{"rc4", sshListCipher, GradeF, "RC4", []string{"arcfour*"}},
	{"des", sshListCipher, GradeF, "single DES", []string{"des", "des-cbc", "des-cbc@*"}},
	{"dh-group1", sshListKex, GradeF, "a 1024-bit Diffie-Hellman group", []string{"diffie-hellman-group1-sha1"}},
	{"dsa", sshListHostKey, GradeF, "DSA host keys", []string{"ssh-dss", "ssh-dss-cert-*"}},
	{"3des", sshListCipher, GradeC, "3DES", []string{"3des-*"}},
	{"cbc", sshListCipher, GradeC, "CBC ciphers", []string{"*-cbc", "*-cbc@*"}},
	{"md5", sshListMAC, GradeC, "MD5 MACs", []string{"hmac-md5*"}},
	{"mac96", sshListMAC, GradeC, "96-bit MACs", []string{"*-96", "*-96-etm@*", "*-96@*"}},
	{"gex-sha1", sshListKex, GradeC, "SHA-1 group exchange", []string{"diffie-hellman-group-exchange-sha1"}},
	{"ssh-rsa", sshListHostKey, GradeB, "SHA-1 signatures", []string{"ssh-rsa", "ssh-rsa-cert-*"}},
	{"hmac-sha1", sshListMAC, GradeB, "SHA-1 MACs", []string{"hmac-sha1", "hmac-sha1-etm@*"}},
	{"umac-64", sshListMAC, GradeB, "64-bit MACs", []string{"umac-64@*", "umac-64-etm@*"}},
	{"dh-group14-sha1", sshListKex, GradeB, "SHA-1 key exchange", []string{"diffie-hellman-group14-sha1"}},
}

// sshPQKex are the post-quantum hybrid key exchanges; OpenSSH offers the
// first by default since 10.0 and the sntrup ones since 9.0.
var sshPQKex = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}

func sshMatch(patterns []string, name string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool {
		ok, err := path.Match(p, name)
		return ok && err == nil
	})
}

// sshTerrapin lists what leaves an address open to Terrapin
// (CVE-2023-48795): ChaCha20-Poly1305 or an encrypt-then-MAC MAC without
// the strict key exchange that closes it.
func sshTerrapin(a probe.SSHAddress) []string {
	if a.StrictKex {
		return nil
	}
	var open []string
	for _, c := range a.Algorithms.Ciphers {
		if c == "chacha20-poly1305@openssh.com" {
			open = append(open, c)
		}
	}
	for _, m := range a.Algorithms.MACs {
		if strings.HasSuffix(m, "-etm@openssh.com") {
			open = append(open, m)
		}
	}
	return open
}

// gradeSSHAddress applies the SSH rules to one address that answered. Every
// rule that fires is a reason; the grade is the lowest any rule gives. The
// host keys themselves stay out, except an RSA key's size: a changed key
// has its own finding.
func gradeSSHAddress(a probe.SSHAddress) AddressGrade {
	g := AddressGrade{IP: a.IP, Grade: GradeA}
	lower := func(grade, reason string) {
		if GradeRank(grade) < GradeRank(g.Grade) {
			g.Grade = grade
		}
		g.Reasons = append(g.Reasons, reason)
	}
	if strings.HasPrefix(a.Banner, "SSH-1.99-") {
		lower(GradeF, "speaks SSH protocol 1 too")
	}
	lists := [][]string{a.Algorithms.KeyExchange, a.Algorithms.HostKey, a.Algorithms.Ciphers, a.Algorithms.MACs}
	hits := make([][]string, len(sshRules))
	for list, names := range lists {
		for _, n := range names {
			for i, r := range sshRules {
				if r.list == list && sshMatch(r.patterns, n) {
					if !slices.Contains(hits[i], n) {
						hits[i] = append(hits[i], n)
					}
					break
				}
			}
		}
	}
	for i, r := range sshRules {
		if len(hits[i]) > 0 {
			lower(r.grade, "offers "+r.label+" ("+strings.Join(hits[i], ", ")+")")
		}
	}
	for _, k := range a.HostKeys {
		if k.Type == "ssh-rsa" && k.Bits > 0 && k.Bits < 2048 {
			grade := GradeC
			if k.Bits < 1024 {
				grade = GradeF
			}
			lower(grade, fmt.Sprintf("RSA host key of %d bits", k.Bits))
		}
	}
	if open := sshTerrapin(a); len(open) > 0 {
		lower(GradeC, "open to Terrapin, CVE-2023-48795 ("+strings.Join(open, ", ")+" without strict key exchange)")
	}
	g.PQ = PQNo
	if slices.ContainsFunc(a.Algorithms.KeyExchange, func(k string) bool { return slices.Contains(sshPQKex, k) }) {
		g.PQ = PQYes
	}
	g.Reasons = append(g.Reasons, map[bool]string{true: PQYesReason, false: PQNoReason}[g.PQ == PQYes])
	g.Reasons = append(g.Reasons, map[bool]string{true: StrictKexYesReason, false: StrictKexNoReason}[a.StrictKex])
	return g
}

// sshGrade grades the addresses that answered and records a changed grade
// as an event. Every answering address reads the algorithms, so each check
// that reached one grades; one that reached none leaves the grade as it is.
func (e *evaluation) sshGrade(ok []probe.SSHAddress) {
	if len(ok) == 0 {
		return
	}
	e.out.GradeChecked, e.out.GradeRules = true, SSHGradeRules
	e.out.PQ = PQYes
	for _, a := range ok {
		g := gradeSSHAddress(a)
		if g.PQ == PQNo {
			e.out.PQ = PQNo
		}
		e.out.AddressGrades = append(e.out.AddressGrades, g)
		if e.out.Grade == "" || GradeRank(g.Grade) < GradeRank(e.out.Grade) {
			e.out.Grade = g.Grade
		}
	}
	e.gradeSummary()
}
