package check

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/sjoerd305/tlswatch/internal/probe"
)

// SSHKey names one host key: its type ("ssh-ed25519"), which a pin set by
// hand may leave empty, and its SHA-256 fingerprint as ssh-keygen prints
// it.
type SSHKey struct {
	Type        string `json:"type,omitempty"`
	Fingerprint string `json:"fingerprint"`
	Bits        int    `json:"bits,omitempty"`
}

// SSHFamily is a family of algorithms the forms offer as one checkbox for
// the disallowed list: what the box adds to the list, under a name people
// recognise. The families are those of the grade rules; Level groups them
// as the grade does (broken F, weak C, old B).
type SSHFamily struct {
	Key      string
	Level    string
	Label    string
	Patterns []string
}

// The levels of SSHFamily, in the order the forms show them.
const (
	SSHBroken = "Broken"
	SSHWeak   = "Weak"
	SSHOld    = "Old but common"
)

// SSHFamilies are the families, in the order the forms show them. A
// pattern belongs to one family only.
var SSHFamilies = []SSHFamily{
	{"none", SSHBroken, "No encryption or integrity", []string{"none"}},
	{"rc4", SSHBroken, "RC4", []string{"arcfour*"}},
	{"des", SSHBroken, "Single DES", []string{"des", "des-cbc", "des-cbc@*"}},
	{"dh-group1", SSHBroken, "1024-bit Diffie-Hellman group", []string{"diffie-hellman-group1-sha1"}},
	{"dsa", SSHBroken, "DSA host keys", []string{"ssh-dss", "ssh-dss-cert-*"}},
	{"3des", SSHWeak, "3DES", []string{"3des-*"}},
	{"cbc", SSHWeak, "CBC ciphers", []string{"*-cbc", "*-cbc@*"}},
	{"md5", SSHWeak, "MD5 MACs", []string{"hmac-md5*"}},
	{"mac96", SSHWeak, "96-bit MACs", []string{"*-96", "*-96-etm@*", "*-96@*"}},
	{"gex-sha1", SSHWeak, "SHA-1 group exchange", []string{"diffie-hellman-group-exchange-sha1"}},
	{"ssh-rsa", SSHOld, "SHA-1 signatures", []string{"ssh-rsa", "ssh-rsa-cert-*"}},
	{"hmac-sha1", SSHOld, "SHA-1 MACs", []string{"hmac-sha1", "hmac-sha1-etm@*"}},
	{"umac-64", SSHOld, "64-bit MACs", []string{"umac-64@*", "umac-64-etm@*"}},
	{"dh-group14-sha1", SSHOld, "SHA-1 key exchange", []string{"diffie-hellman-group14-sha1"}},
}

// SSHFamilyList is the disallowed list of the ticked families, in the
// order of SSHFamilies, followed by the other names; a name is listed once
// and an unknown key is ignored.
func SSHFamilyList(keys []string, other []string) []string {
	list := []string{}
	add := func(p string) {
		if !slices.Contains(list, p) {
			list = append(list, p)
		}
	}
	for _, f := range SSHFamilies {
		if slices.Contains(keys, f.Key) {
			for _, p := range f.Patterns {
				add(p)
			}
		}
	}
	for _, p := range other {
		add(p)
	}
	return list
}

// SplitSSHList is the reverse of SSHFamilyList: the families whose
// patterns are all on the list, and the names that are left.
func SplitSSHList(list []string) (keys []string, other []string) {
	var covered []string
	for _, f := range SSHFamilies {
		if !slices.ContainsFunc(f.Patterns, func(p string) bool { return !slices.Contains(list, p) }) {
			keys = append(keys, f.Key)
			covered = append(covered, f.Patterns...)
		}
	}
	for _, p := range list {
		if !slices.Contains(covered, p) {
			other = append(other, p)
		}
	}
	return keys, other
}

// Offered lists the offered algorithms that fall in the family.
func (f SSHFamily) Offered(a probe.SSHAlgorithms) []string {
	return SSHOffending(f.Patterns, a)
}

// DefaultSSHDisallowed is the disallowed list a new installation starts
// with: the broken families, and of the weak ones those a client can be
// pushed onto without noticing (CBC, MD5, SHA-1 group exchange). A pattern
// is an algorithm name in which * stands for any run of characters; it is
// matched against the key exchange, host key, cipher and MAC algorithms a
// server offers.
var DefaultSSHDisallowed = SSHFamilyList([]string{"none", "rc4", "des", "dh-group1", "dsa", "cbc", "md5", "gex-sha1"}, nil)

// ValidSSHPattern reports whether p can be on a disallowed list.
func ValidSSHPattern(p string) bool {
	if p == "" || len(p) > 64 || strings.ContainsAny(p, "[]?\\/, \t\r\n") {
		return false
	}
	_, err := path.Match(p, "")
	return err == nil
}

// SSHListMax is the most patterns a disallowed list holds.
const SSHListMax = 100

// ParseSSHList reads a disallowed list as a person writes it: patterns
// separated by line ends, spaces or commas, in lower case, without
// repeats. The result is never nil.
func ParseSSHList(v string) []string {
	list := []string{}
	for _, p := range strings.FieldsFunc(strings.ToLower(v), func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n' }) {
		if !slices.Contains(list, p) {
			list = append(list, p)
		}
	}
	return list
}

// SSHListError says what is wrong with a disallowed list, "" for nothing.
func SSHListError(list []string) string {
	if len(list) > SSHListMax {
		return fmt.Sprintf("The disallowed SSH algorithms are limited to %d", SSHListMax)
	}
	for _, p := range list {
		if !ValidSSHPattern(p) {
			return fmt.Sprintf("Disallowed SSH algorithm %q is not an algorithm name; * stands for any characters", p)
		}
	}
	return ""
}

// sshDisallowed reports whether name matches a pattern of the list.
func sshDisallowed(list []string, name string) bool {
	return slices.ContainsFunc(list, func(p string) bool {
		ok, err := path.Match(p, name)
		return ok && err == nil
	})
}

// SSHOffending lists the offered algorithms the list disallows.
func SSHOffending(list []string, offered probe.SSHAlgorithms) []string {
	var bad []string
	for _, names := range [][]string{offered.KeyExchange, offered.HostKey, offered.Ciphers, offered.MACs} {
		for _, n := range names {
			if sshDisallowed(list, n) && !slices.Contains(bad, n) {
				bad = append(bad, n)
			}
		}
	}
	return bad
}

// SSHTarget is the configuration the checks of an SSH target need.
type SSHTarget struct {
	// Pinned is the host key set the target must serve; empty before the
	// first check, which learns it.
	Pinned []SSHKey
	// Disallowed is the list in force for the target.
	Disallowed []string
	Debounce   int
}

// SSHOutcome is everything the caller needs to persist for an SSH target.
// Of the embedded outcome it sets the findings, the streaks, the address
// statuses, Answered, Error, Waiting, the grade and its event.
type SSHOutcome struct {
	Outcome
	// KeysKnown reports that an address gave a verdict on every host key
	// type it offers; Keys is then the current key set, the one most
	// addresses serve, sorted by type.
	KeysKnown bool
	Keys      []SSHKey
	// Pin, when not nil, is the key set to pin: the first one seen.
	Pin []SSHKey
	// Algorithms is what the answering addresses offer between them, and
	// Disallowed the names among them the list forbids.
	Algorithms probe.SSHAlgorithms
	Disallowed []string
}

// SSHKeySetID identifies a key set by its fingerprints, whatever their
// order.
func SSHKeySetID(keys []SSHKey) string {
	fps := make([]string, 0, len(keys))
	for _, k := range keys {
		fps = append(fps, k.Fingerprint)
	}
	slices.Sort(fps)
	sum := sha256.Sum256([]byte(strings.Join(fps, "\n")))
	return hex.EncodeToString(sum[:])
}

func sshKeys(a probe.SSHAddress) []SSHKey {
	keys := make([]SSHKey, 0, len(a.HostKeys))
	for _, k := range a.HostKeys {
		keys = append(keys, SSHKey{Type: k.Type, Fingerprint: k.Fingerprint, Bits: k.Bits})
	}
	slices.SortFunc(keys, func(x, y SSHKey) int {
		return strings.Compare(x.Type+" "+x.Fingerprint, y.Type+" "+y.Fingerprint)
	})
	return keys
}

// EvaluateSSH applies the checks of an SSH target to one probe result. Of
// prev it reads the streaks, the open findings and the stored grade. The caller resolves
// every open finding the outcome neither opens nor keeps.
func EvaluateSSH(t SSHTarget, prev Previous, r probe.SSHResult, now time.Time) SSHOutcome {
	e := &evaluation{prev: prev, now: now, debounce: max(t.Debounce, 1)}
	e.out.Addresses = map[string]AddressOutcome{}
	out := SSHOutcome{}
	done := func() SSHOutcome { out.Outcome = e.out; return out }

	if r.DNSError != "" && len(r.Addresses) == 0 {
		e.dnsFailed(r.DNSError)
		return done()
	}
	e.out.DNSOk, e.out.DNSFail = prev.DNSOk+1, 0
	e.recovering(DNSFailed, e.out.DNSOk)

	var ok []probe.SSHAddress
	var failures []string
	for _, a := range r.Addresses {
		if a.OK {
			ok = append(ok, a)
			continue
		}
		e.out.Addresses[a.IP] = AddressOutcome{Status: "error"}
		failures = append(failures, a.IP+": "+a.Error)
	}
	if len(ok) == 0 {
		// Nothing was read, so what is known of the keys and the
		// algorithms stands.
		e.out.FailStreak, e.out.OkStreak = prev.FailStreak+1, 0
		e.out.Error = strings.Join(failures, "; ")
		details := summarise(failures)
		if len(r.Addresses) == 0 && len(r.SkippedIPv6) > 0 {
			e.out.Error = NoIPv6Route(r.Host, r.SkippedIPv6)
			details = e.out.Error
		}
		e.failing(Unreachable, e.out.FailStreak, details)
		e.keepAllBut(Unreachable, DNSFailed)
		return done()
	}
	e.out.Answered = true
	e.out.Error = strings.Join(failures, "; ")
	e.out.OkStreak, e.out.FailStreak = prev.OkStreak+1, 0
	e.recovering(Unreachable, e.out.OkStreak)

	warn := map[string]bool{}
	out.Algorithms, out.Disallowed = sshAlgorithms(e, t, ok, warn)
	sshUnread(e, ok, warn)
	sshHostKeys(e, t, ok, &out, warn)
	e.sshGrade(ok)
	for _, a := range ok {
		status := "ok"
		if warn[a.IP] {
			status = "warning"
		}
		e.out.Addresses[a.IP] = AddressOutcome{Status: status}
	}
	return done()
}

// sshAlgorithms merges what the addresses offer and opens
// disallowed_algorithm for the names on the list.
func sshAlgorithms(e *evaluation, t SSHTarget, ok []probe.SSHAddress, warn map[string]bool) (probe.SSHAlgorithms, []string) {
	var all probe.SSHAlgorithms
	var bad []string
	lists := []struct {
		label string
		into  *[]string
		of    func(probe.SSHAlgorithms) []string
	}{
		{"key exchange", &all.KeyExchange, func(a probe.SSHAlgorithms) []string { return a.KeyExchange }},
		{"host key", &all.HostKey, func(a probe.SSHAlgorithms) []string { return a.HostKey }},
		{"cipher", &all.Ciphers, func(a probe.SSHAlgorithms) []string { return a.Ciphers }},
		{"MAC", &all.MACs, func(a probe.SSHAlgorithms) []string { return a.MACs }},
	}
	var parts []string
	for _, l := range lists {
		var found []string
		for _, a := range ok {
			for _, name := range l.of(a.Algorithms) {
				if !slices.Contains(*l.into, name) {
					*l.into = append(*l.into, name)
				}
				if !sshDisallowed(t.Disallowed, name) {
					continue
				}
				warn[a.IP] = true
				if !slices.Contains(found, name) {
					found = append(found, name)
				}
			}
		}
		if len(found) > 0 {
			parts = append(parts, l.label+": "+strings.Join(found, ", "))
			for _, name := range found {
				if !slices.Contains(bad, name) {
					bad = append(bad, name)
				}
			}
		}
	}
	if len(parts) > 0 {
		details := "the server offers " + strings.Join(parts, "; ")
		if len(ok) > 1 {
			var on []string
			for _, a := range ok {
				if warn[a.IP] {
					on = append(on, a.IP)
				}
			}
			if len(on) < len(ok) {
				details += " (on " + strings.Join(on, ", ") + ")"
			}
		}
		e.open(Finding{Kind: DisallowedAlgorithm, Severity: Warning, Details: details})
	}
	return all, bad
}

// sshUnread opens host_key_unread for the key types no address gave a key
// for: a warning when an address gave no key at all, since a change of
// its keys would go unseen, otherwise info.
func sshUnread(e *evaluation, ok []probe.SSHAddress, warn map[string]bool) {
	var parts []string
	seen := map[string]bool{}
	sev := Info
	for _, a := range ok {
		for _, u := range a.Unread {
			if !seen[u.Type] {
				seen[u.Type] = true
				parts = append(parts, u.Type+": "+u.Error)
			}
		}
		if len(a.Unread) > 0 && len(a.HostKeys) == 0 && a.KeysChecked {
			sev = Warning
			warn[a.IP] = true
		}
	}
	if len(parts) > 0 {
		e.open(Finding{Kind: HostKeyUnread, Severity: sev, Details: strings.Join(parts, "; ")})
	}
}

// sshHostKeys judges the host keys: it learns the pin from the first
// complete key set, opens host_key_changed when the current set differs
// from the pin, and inconsistent when the addresses serve different sets.
// An address whose key exchange gave no verdict is left out; when all are,
// both findings stand as they are.
func sshHostKeys(e *evaluation, t SSHTarget, ok []probe.SSHAddress, out *SSHOutcome, warn map[string]bool) {
	type served struct {
		ip   string
		keys []SSHKey
		id   string
	}
	var sets []served
	counts := map[string]int{}
	for _, a := range ok {
		if !a.KeysChecked || len(a.HostKeys) == 0 {
			continue
		}
		keys := sshKeys(a)
		id := SSHKeySetID(keys)
		sets = append(sets, served{a.IP, keys, id})
		counts[id]++
	}
	if len(sets) == 0 {
		e.keep(HostKeyChanged)
		e.keep(Inconsistent)
		return
	}
	// The current set is the one most addresses serve; of equals, the
	// pinned one, so a single changed backend does not become current.
	pinID := ""
	if len(t.Pinned) > 0 {
		pinID = SSHKeySetID(t.Pinned)
	}
	cur := sets[0]
	for _, s := range sets[1:] {
		if counts[s.id] > counts[cur.id] || counts[s.id] == counts[cur.id] && s.id == pinID {
			cur = s
		}
	}
	out.KeysKnown, out.Keys = true, cur.keys

	if slices.ContainsFunc(sets, func(s served) bool { return s.id != cur.id }) {
		var parts []string
		for _, s := range sets {
			parts = append(parts, s.ip+" serves "+sshKeyList(s.keys))
			if s.id != cur.id {
				warn[s.ip] = true
			}
		}
		e.open(Finding{Kind: Inconsistent, Severity: Warning, Details: strings.Join(parts, "; ")})
	}

	switch {
	case pinID == "":
		out.Pin = cur.keys
	case cur.id != pinID:
		e.open(Finding{Kind: HostKeyChanged, Severity: Warning, Fingerprint: cur.id, Details: SSHKeyDiff(t.Pinned, cur.keys)})
	}
}

// sshKeyList names keys as "ssh-ed25519 SHA256:abcdefgh…".
func sshKeyList(keys []SSHKey) string {
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, sshKeyName(k))
	}
	return strings.Join(parts, ", ")
}

func sshKeyName(k SSHKey) string {
	fp := k.Fingerprint
	if rest, ok := strings.CutPrefix(fp, "SHA256:"); ok && len(rest) > 12 {
		fp = "SHA256:" + rest[:12] + "…"
	}
	if k.Type == "" {
		return fp
	}
	return k.Type + " " + fp
}

// SSHKeyDiff says how the served key set differs from the pinned one: per
// key type the key that replaced another, then the keys that are new and
// the pinned ones no longer served.
func SSHKeyDiff(pinned, served []SSHKey) string {
	has := func(keys []SSHKey, fp string) bool {
		return slices.ContainsFunc(keys, func(k SSHKey) bool { return k.Fingerprint == fp })
	}
	var gone, added []SSHKey
	for _, k := range pinned {
		if !has(served, k.Fingerprint) {
			gone = append(gone, k)
		}
	}
	for _, k := range served {
		if !has(pinned, k.Fingerprint) {
			added = append(added, k)
		}
	}
	var parts []string
	for _, k := range added {
		// A new key replaces the pinned key of its type when there is
		// exactly one of that type on each side.
		i := slices.IndexFunc(gone, func(g SSHKey) bool { return g.Type != "" && g.Type == k.Type })
		same := func(x SSHKey) bool { return x.Type == k.Type }
		if i >= 0 && countKeys(gone, same) == 1 && countKeys(added, same) == 1 {
			parts = append(parts, fmt.Sprintf("the %s key changed from %s to %s", k.Type, sshKeyName(SSHKey{Fingerprint: gone[i].Fingerprint}), sshKeyName(SSHKey{Fingerprint: k.Fingerprint})))
			gone = slices.Delete(gone, i, i+1)
			continue
		}
		parts = append(parts, "new key "+sshKeyName(k))
	}
	for _, k := range gone {
		parts = append(parts, "pinned key "+sshKeyName(k)+" is no longer served")
	}
	return strings.Join(parts, "; ")
}

func countKeys(keys []SSHKey, f func(SSHKey) bool) int {
	n := 0
	for _, k := range keys {
		if f(k) {
			n++
		}
	}
	return n
}
