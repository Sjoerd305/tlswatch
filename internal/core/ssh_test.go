package core

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sjoerd305/tlswatch/internal/check"
	"github.com/sjoerd305/tlswatch/internal/probe"
)

var (
	sshEdA = probe.SSHHostKey{Type: "ssh-ed25519", Fingerprint: "SHA256:" + strings.Repeat("A", 43)}
	sshEdB = probe.SSHHostKey{Type: "ssh-ed25519", Fingerprint: "SHA256:" + strings.Repeat("B", 43)}
	sshRSA = probe.SSHHostKey{Type: "ssh-rsa", Bits: 3072, Fingerprint: "SHA256:" + strings.Repeat("R", 43)}
)

var sshModern = probe.SSHAlgorithms{
	KeyExchange: []string{"curve25519-sha256"},
	HostKey:     []string{"ssh-ed25519", "rsa-sha2-512"},
	Ciphers:     []string{"chacha20-poly1305@openssh.com", "aes256-ctr"},
	MACs:        []string{"hmac-sha2-256-etm@openssh.com"},
}

func sshServed(ip string, algs probe.SSHAlgorithms, keys ...probe.SSHHostKey) probe.SSHAddress {
	return probe.SSHAddress{IP: ip, OK: true, Banner: "SSH-2.0-OpenSSH_9.9", Algorithms: algs, HostKeys: keys, KeysChecked: true}
}

func sshResult(addrs ...probe.SSHAddress) probe.SSHResult {
	return probe.SSHResult{Host: "bastion.example.nl", Port: 22, StartedAt: time.Now(), Addresses: addrs}
}

func (e *env) sshTarget(mut func(*Target)) Target {
	e.t.Helper()
	return e.target(func(t *Target) {
		t.Name, t.Host, t.Port, t.Protocol = "Bastion", "bastion.example.nl", 22, probe.SSH
		// What a form or an import may carry over from a TLS target.
		t.ServerName, t.Trust, t.ExpectedIssuer, t.SkipLegacy = "bastion.example.nl", probe.TrustSelfSigned, "Example CA", false
		if mut != nil {
			mut(t)
		}
	})
}

func (e *env) applySSH(id int64, r probe.SSHResult) Target {
	e.t.Helper()
	t, err := e.svc.Target(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.svc.ApplySSH(e.ctx, t, r); err != nil {
		e.t.Fatal(err)
	}
	t, _ = e.svc.Target(e.ctx, id)
	return t
}

func TestSSHTargetStoresNoCertificateSettings(t *testing.T) {
	e := newEnv(t)
	// Validate, which every form, import and API call runs, drops what a
	// TLS target carried.
	tg := e.sshTarget(func(t *Target) {
		if errs := t.Validate(e.svc.CurrentSettings(e.ctx)); len(errs) != 0 {
			e.t.Fatal(errs)
		}
	})
	if !tg.IsSSH() || tg.ServerName != "" || tg.Trust != probe.TrustSystem || tg.ExpectedIssuer != "" || !tg.SkipLegacy || tg.WarnPct != nil {
		t.Fatalf("an SSH target kept certificate settings: %+v", tg)
	}
	req, err := e.svc.ProbeRequest(e.ctx, tg, e.svc.CurrentSettings(e.ctx))
	if err != nil || req.Legacy || req.Protocol != probe.SSH || req.Port != 22 {
		t.Fatalf("request %+v: %v", req, err)
	}
}

func TestSSHHostKeyLifecycle(t *testing.T) {
	e := newEnv(t)
	tg := e.sshTarget(nil)

	// The first check learns the keys and what the server offers.
	tg = e.applySSH(tg.ID, sshResult(sshServed("192.0.2.9", sshModern, sshEdA, sshRSA)))
	if len(tg.SSHPinned) != 2 || tg.PinSource != PinServer || tg.PinnedAt == 0 || tg.Status != StatusHealthy {
		t.Fatalf("first check: pin %+v source %q status %s", tg.SSHPinned, tg.PinSource, tg.Status)
	}
	if len(tg.SSHKeys) != 2 || !slices.Equal(tg.SSHAlgorithms.Ciphers, sshModern.Ciphers) || len(e.open(tg.ID)) != 0 {
		t.Fatalf("first check: keys %+v algorithms %+v open %v", tg.SSHKeys, tg.SSHAlgorithms, e.open(tg.ID))
	}
	// sshModern offers ChaCha20 and EtM without strict key exchange, and no
	// post-quantum key exchange.
	if tg.Grade != check.GradeC || tg.GradeRules != check.SSHGradeRules || tg.PQ != check.PQNo || len(tg.ConfigTest) != 1 ||
		!slices.ContainsFunc(tg.GradeReasons, func(r string) bool { return strings.HasPrefix(r, "open to Terrapin") }) {
		t.Fatalf("first check: grade %s rules %d pq %q reasons %v", tg.Grade, tg.GradeRules, tg.PQ, tg.GradeReasons)
	}
	var stored string
	if err := e.svc.DB.R.QueryRow("SELECT ssh FROM observations WHERE target_id = ? AND address = '192.0.2.9'", tg.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"banner":"SSH-2.0-OpenSSH_9.9"`, sshEdA.Fingerprint, `"keys_checked":true`, "curve25519-sha256"} {
		if !strings.Contains(stored, want) {
			t.Errorf("observation %s lacks %s", stored, want)
		}
	}

	// A replaced key is a change, alerted as a warning.
	tg = e.applySSH(tg.ID, sshResult(sshServed("192.0.2.9", sshModern, sshEdB, sshRSA)))
	f, ok := e.open(tg.ID)[check.HostKeyChanged]
	if !ok || f.Severity != check.Warning || !strings.Contains(f.Details, "the ssh-ed25519 key changed") {
		t.Fatalf("changed key: %+v", e.open(tg.ID))
	}
	if tg.Status != StatusChanged || len(tg.SSHPinned) != 2 || tg.SSHPinned[0].Fingerprint != sshEdA.Fingerprint {
		t.Fatalf("status %s, pin %+v: a change must not move the pin", tg.Status, tg.SSHPinned)
	}
	e.flush()
	if msgs := e.take("mail"); len(msgs) != 1 || !strings.Contains(msgs[0].Subject, "SSH host key changed") {
		t.Fatalf("alert: %+v", msgs)
	}

	// Acknowledging takes the served set as the pin and resolves it.
	if _, err := e.svc.Acknowledge(e.ctx, f.ID, "op", time.Time{}, "reinstalled"); err != nil {
		t.Fatal(err)
	}
	tg, _ = e.svc.Target(e.ctx, tg.ID)
	if tg.SSHPinned[0].Fingerprint != sshEdB.Fingerprint || tg.PinSource != PinAccepted || tg.PinBy != "op" || tg.Status != StatusHealthy {
		t.Fatalf("acknowledged: pin %+v source %q by %q status %s", tg.SSHPinned, tg.PinSource, tg.PinBy, tg.Status)
	}
	tg = e.applySSH(tg.ID, sshResult(sshServed("192.0.2.9", sshModern, sshEdB, sshRSA)))
	if len(e.open(tg.ID)) != 0 {
		t.Fatalf("after re-pin: %v", e.open(tg.ID))
	}

	// A dropped key exchange says nothing: the keys and the pin stand.
	lost := sshServed("192.0.2.9", sshModern)
	lost.KeysChecked = false
	tg = e.applySSH(tg.ID, sshResult(lost))
	if len(tg.SSHKeys) != 2 || len(e.open(tg.ID)) != 0 {
		t.Fatalf("no verdict: keys %+v open %v", tg.SSHKeys, e.open(tg.ID))
	}

	// Strict key exchange closes Terrapin: the grade rises, recorded as an
	// event without an alert.
	strict := sshServed("192.0.2.9", sshModern, sshEdB, sshRSA)
	strict.StrictKex = true
	tg = e.applySSH(tg.ID, sshResult(strict))
	var ev string
	if err := e.svc.DB.R.QueryRow("SELECT details FROM findings WHERE target_id = ? AND kind = 'grade_changed'", tg.ID).Scan(&ev); err != nil || ev != "grade C → A" {
		t.Fatalf("grade event %q: %v", ev, err)
	}
	if tg.Grade != check.GradeA || len(e.open(tg.ID)) != 0 {
		t.Fatalf("strict: grade %s open %v", tg.Grade, e.open(tg.ID))
	}

	// A new endpoint starts a new baseline.
	tg.Host = "other.example.nl"
	if _, err := e.svc.SaveTarget(e.ctx, tg, "admin"); err != nil {
		t.Fatal(err)
	}
	tg, _ = e.svc.Target(e.ctx, tg.ID)
	if len(tg.SSHPinned) != 0 || len(tg.SSHKeys) != 0 || len(tg.SSHAlgorithms.Ciphers) != 0 || tg.PinSource != "" || tg.Grade != "" {
		t.Fatalf("new endpoint kept the old state: %+v", tg)
	}
}

func TestSSHManualPin(t *testing.T) {
	e := newEnv(t)
	pin, err := ParseSSHPin(sshEdA.Fingerprint + "\n" + sshRSA.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	tg := e.sshTarget(func(t *Target) { t.SetSSHPin = &pin })
	if len(tg.SSHPinned) != 2 || tg.PinSource != PinManual || tg.PinBy != "test" {
		t.Fatalf("manual pin: %+v %q %q", tg.SSHPinned, tg.PinSource, tg.PinBy)
	}
	// The pinned keys served: quiet, and the pin stays the one set by hand.
	tg = e.applySSH(tg.ID, sshResult(sshServed("192.0.2.9", sshModern, sshEdA, sshRSA)))
	if len(e.open(tg.ID)) != 0 || tg.PinSource != PinManual {
		t.Fatalf("pinned keys served: open %v source %q", e.open(tg.ID), tg.PinSource)
	}
	// Another key on the first check after pinning is a change, not a baseline.
	tg = e.applySSH(tg.ID, sshResult(sshServed("192.0.2.9", sshModern, sshEdB, sshRSA)))
	if _, ok := e.open(tg.ID)[check.HostKeyChanged]; !ok || tg.PinSource != PinManual {
		t.Fatalf("other key: open %v source %q", e.open(tg.ID), tg.PinSource)
	}
	// Cleared, the next check learns it again.
	none := []check.SSHKey{}
	tg.SetSSHPin = &none
	if _, err := e.svc.SaveTarget(e.ctx, tg, "admin"); err != nil {
		t.Fatal(err)
	}
	tg = e.applySSH(tg.ID, sshResult(sshServed("192.0.2.9", sshModern, sshEdB, sshRSA)))
	if tg.PinSource != PinServer || tg.SSHPinned[0].Fingerprint != sshEdB.Fingerprint || len(e.open(tg.ID)) != 0 {
		t.Fatalf("relearned: %+v %q open %v", tg.SSHPinned, tg.PinSource, e.open(tg.ID))
	}
}

func TestParseSSHPin(t *testing.T) {
	const pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	const fp = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
	for name, in := range map[string]string{
		"fingerprint":   fp,
		"ssh-keygen -l": "256 " + fp + " github.com (ED25519)",
		"public key":    pub + " root@host",
		"known_hosts":   "github.com,140.82.121.4 " + pub,
	} {
		keys, err := ParseSSHPin("# the bastion\n\n" + in + "\n" + in + "\n")
		if err != nil || len(keys) != 1 || keys[0].Fingerprint != fp {
			t.Errorf("%s: %+v, %v", name, keys, err)
			continue
		}
		if name != "fingerprint" && keys[0].Type != "ssh-ed25519" {
			t.Errorf("%s: type %q", name, keys[0].Type)
		}
	}
	if keys, err := ParseSSHPin("  \n"); err != nil || keys == nil || len(keys) != 0 {
		t.Errorf("empty: %v, %v", keys, err)
	}
	for _, bad := range []string{"SHA256:short", "MD5:aa:bb", "hello world", "ssh-ed25519 notbase64"} {
		if _, err := ParseSSHPin(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := ParseSSHPin(strings.Repeat(fp+"\n", 3) + func() string {
		var b strings.Builder
		for i := range SSHPinMax + 1 {
			b.WriteString("SHA256:" + strings.Repeat(string(rune('a'+i)), 43) + "\n")
		}
		return b.String()
	}()); err == nil {
		t.Error("more keys than the limit accepted")
	}
}

func TestSSHDisallowedListOfSettingAndTarget(t *testing.T) {
	e := newEnv(t)
	old := probe.SSHAlgorithms{KeyExchange: []string{"curve25519-sha256"}, HostKey: []string{"ssh-ed25519"},
		Ciphers: []string{"aes256-ctr", "aes128-cbc"}, MACs: []string{"hmac-sha2-256", "hmac-sha1"}}
	tg := e.sshTarget(nil)
	st := e.svc.CurrentSettings(e.ctx)
	if !slices.Contains(st.Defaults.SSHDisallowed, "*-cbc") {
		t.Fatalf("a new installation has no disallowed list: %v", st.Defaults.SSHDisallowed)
	}

	// The setting: CBC is on the built-in list, SHA-1 MACs are not.
	tg = e.applySSH(tg.ID, sshResult(sshServed("192.0.2.9", old, sshEdA)))
	f, ok := e.open(tg.ID)[check.DisallowedAlgorithm]
	if !ok || f.Details != "the server offers cipher: aes128-cbc" || tg.Status != StatusWarning {
		t.Fatalf("setting: %+v, status %s", e.open(tg.ID), tg.Status)
	}
	if got := tg.SSHOffending(st.Defaults); !slices.Equal(got, []string{"aes128-cbc"}) {
		t.Errorf("offending %v", got)
	}

	// The target's own list replaces it.
	own := []string{"hmac-sha1*"}
	tg.SSHDisallowed = &own
	if _, err := e.svc.SaveTarget(e.ctx, tg, "admin"); err != nil {
		t.Fatal(err)
	}
	tg = e.applySSH(tg.ID, sshResult(sshServed("192.0.2.9", old, sshEdA)))
	if f := e.open(tg.ID)[check.DisallowedAlgorithm]; f.Details != "the server offers MAC: hmac-sha1" {
		t.Fatalf("own list: %+v", e.open(tg.ID))
	}

	// An empty own list allows everything; it is not "follow the setting".
	tg.SSHDisallowed = &[]string{}
	if _, err := e.svc.SaveTarget(e.ctx, tg, "admin"); err != nil {
		t.Fatal(err)
	}
	tg = e.applySSH(tg.ID, sshResult(sshServed("192.0.2.9", old, sshEdA)))
	if tg.SSHDisallowed == nil || len(*tg.SSHDisallowed) != 0 || len(e.open(tg.ID)) != 0 || tg.Status != StatusHealthy {
		t.Fatalf("empty own list: %+v open %v", tg.SSHDisallowed, e.open(tg.ID))
	}

	// The setting emptied stays empty, and a bad pattern is refused.
	st.Defaults.SSHDisallowed = nil
	if err := e.svc.Settings.SaveDefaults(e.ctx, st.Defaults); err != nil {
		t.Fatal(err)
	}
	if got := e.svc.CurrentSettings(e.ctx).Defaults.SSHDisallowed; got == nil || len(got) != 0 {
		t.Fatalf("emptied setting came back as %v", got)
	}
	st.Defaults.SSHDisallowed = []string{"aes[12]"}
	if err := e.svc.Settings.SaveDefaults(e.ctx, st.Defaults); err == nil {
		t.Fatal("a bad pattern was saved in the setting")
	}
	bad := []string{"a b"}
	tg.SSHDisallowed = &bad
	if errs := tg.Validate(e.svc.CurrentSettings(e.ctx)); errs["ssh_disallowed"] == "" {
		t.Fatalf("a bad pattern passed validation: %v", errs)
	}
}

func TestSSHUnreachableKeepsWhatIsKnown(t *testing.T) {
	e := newEnv(t)
	tg := e.sshTarget(func(t *Target) { one := 1; t.Debounce = &one })
	tg = e.applySSH(tg.ID, sshResult(sshServed("192.0.2.9", sshModern, sshEdA)))
	tg = e.applySSH(tg.ID, sshResult(probe.SSHAddress{IP: "192.0.2.9", ErrorKind: probe.ErrConnect, Error: "connection refused"}))
	if _, ok := e.open(tg.ID)[check.Unreachable]; !ok || tg.Status != StatusUnreachable {
		t.Fatalf("down: open %v status %s", e.open(tg.ID), tg.Status)
	}
	if len(tg.SSHKeys) != 1 || len(tg.SSHPinned) != 1 || len(tg.SSHAlgorithms.Ciphers) == 0 {
		t.Fatalf("an unreachable check wiped the state: %+v", tg)
	}
}

func TestSSHTargetNeedsANodeThatCan(t *testing.T) {
	e := newEnv(t)
	id, _, err := e.svc.CreateNode(e.ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.DB.W.Exec("UPDATE nodes SET state = 'confirmed', name = 'dc1', facts = '{\"kinds\":[\"probe\",\"scan\"]}' WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	tg := Target{Name: "Bastion", Host: "bastion.example.nl", Port: 22, Protocol: probe.SSH, Trust: probe.TrustSystem, AllAddresses: true, AllChannels: true, Enabled: true, NodeID: id}
	if _, err := e.svc.SaveTarget(e.ctx, tg, "admin"); err != ErrNodeNoSSH {
		t.Fatalf("an SSH target on a node without the job kind: %v", err)
	}
	if _, err := e.svc.DB.W.Exec("UPDATE nodes SET facts = '{\"kinds\":[\"probe\",\"ssh\"]}' WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SaveTarget(e.ctx, tg, "admin"); err != nil {
		t.Fatalf("a node with the job kind: %v", err)
	}
}

// An SSH target exports with its own list and a pin set by hand, without
// certificate settings, and imports again unchanged; a learned pin is
// state and stays out.
func TestSSHExportImport(t *testing.T) {
	e := newEnv(t)
	pin, err := ParseSSHPin(sshEdA.Fingerprint + " (ED25519)\n" + sshRSA.Fingerprint + " (ecdsa-sha2-nistp256)")
	if err != nil || pin[1].Type != "ecdsa-sha2-nistp256" {
		t.Fatalf("pin: %+v %v", pin, err)
	}
	own := []string{"hmac-sha1*"}
	valid := func(t *Target) {
		if errs := t.Validate(e.svc.CurrentSettings(e.ctx)); len(errs) != 0 {
			e.t.Fatal(errs)
		}
	}
	manual := e.sshTarget(func(t *Target) { t.SetSSHPin, t.SSHDisallowed = &pin, &own; valid(t) })
	learned := e.sshTarget(func(t *Target) { t.Name, t.Host = "Git", "git.example.nl"; valid(t) })
	e.applySSH(learned.ID, sshResult(sshServed("192.0.2.9", sshModern, sshEdB)))
	doc, err := e.svc.Export(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	text := string(doc)
	for _, want := range []string{"protocol: ssh", "- " + sshEdA.Fingerprint + " (ED25519)", "(ecdsa-sha2-nistp256)", "ssh_disallowed: [hmac-sha1*]"} {
		if !strings.Contains(text, want) {
			t.Errorf("the export lacks %q:\n%s", want, text)
		}
	}
	for _, not := range []string{"skip_config_test", "server_name", "trust:", sshEdB.Fingerprint, "port:"} {
		if strings.Contains(text, not) {
			t.Errorf("the export of SSH targets holds %q:\n%s", not, text)
		}
	}
	plan, err := e.svc.PlanImport(e.ctx, doc)
	if err != nil {
		t.Fatal(err)
	}
	for label, op := range planOps(plan) {
		if op != ImportUnchanged {
			t.Errorf("%s: %s after a round trip", label, op)
		}
	}

	// A file that pins the learned target changes it; the one without pin
	// and without list keeps its pin and returns to the setting's list.
	doc2 := "version: 1\ntargets:\n  - host: bastion.example.nl\n    name: Bastion\n    protocol: ssh\n" +
		"  - host: git.example.nl\n    name: Git\n    protocol: ssh\n    ssh_pin:\n      - " + sshEdA.Fingerprint + "\n    ssh_disallowed: []\n"
	if plan, err = e.svc.PlanImport(e.ctx, []byte(doc2)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ApplyImport(e.ctx, plan, false, "importer"); err != nil {
		t.Fatal(err)
	}
	got, _ := e.svc.Target(e.ctx, manual.ID)
	if len(got.SSHPinned) != 2 || got.PinSource != PinManual || got.PinBy != "test" || got.SSHDisallowed != nil {
		t.Fatalf("an import without pin: %+v %q %q, list %v", got.SSHPinned, got.PinSource, got.PinBy, got.SSHDisallowed)
	}
	got, _ = e.svc.Target(e.ctx, learned.ID)
	if len(got.SSHPinned) != 1 || got.SSHPinned[0].Fingerprint != sshEdA.Fingerprint || got.PinSource != PinManual || got.PinBy != "importer" ||
		got.SSHDisallowed == nil || len(*got.SSHDisallowed) != 0 {
		t.Fatalf("imported pin: %+v %q %q, list %v", got.SSHPinned, got.PinSource, got.PinBy, got.SSHDisallowed)
	}

	for body, want := range map[string]string{
		"  - host: x.example.nl\n    ssh_pin: [\"" + sshEdA.Fingerprint + "\"]\n":      "ssh_pin is only for protocol ssh",
		"  - host: x.example.nl\n    ssh_disallowed: [none]\n":                         "ssh_disallowed is only for protocol ssh",
		"  - host: x.example.nl\n    protocol: ssh\n    ssh_pin: [nope]\n":             "ssh_pin: A pinned host key is",
		"  - host: x.example.nl\n    protocol: ssh\n    ssh_disallowed: [\"aes[1\"]\n": "is not an algorithm name",
	} {
		if _, err := e.svc.PlanImport(e.ctx, []byte("version: 1\ntargets:\n"+body)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", body, err, want)
		}
	}
}

// Confirming a host key change pins only the key set the user reviewed,
// and only when the keys the last check read are the set the finding is
// about.
func TestSSHConfirmPinsReviewedKeySet(t *testing.T) {
	e := newEnv(t)
	tg := e.sshTarget(nil)
	e.applySSH(tg.ID, sshResult(sshServed("192.0.2.9", sshModern, sshEdA)))
	e.applySSH(tg.ID, sshResult(sshServed("192.0.2.9", sshModern, sshEdB)))
	f, ok := e.open(tg.ID)[check.HostKeyChanged]
	if !ok {
		t.Fatalf("change to B: %+v", e.open(tg.ID))
	}
	reviewed := f.Fingerprint
	// Another key is served while the finding is open.
	e.applySSH(tg.ID, sshResult(sshServed("192.0.2.9", sshModern, sshRSA)))
	if _, err := e.svc.AcknowledgeReviewed(e.ctx, f.ID, "op", time.Time{}, "", reviewed); err == nil {
		t.Fatal("confirming a key set other than the one reviewed succeeded")
	}
	tg, _ = e.svc.Target(e.ctx, tg.ID)
	if len(tg.SSHPinned) != 1 || tg.SSHPinned[0].Fingerprint != sshEdA.Fingerprint || len(e.open(tg.ID)) != 1 {
		t.Fatalf("refused confirmation: pin %+v open %v", tg.SSHPinned, e.open(tg.ID))
	}

	// Keys stored that are not the set the finding names are not pinned,
	// even without a reviewed fingerprint.
	if _, err := e.svc.DB.W.Exec("UPDATE targets SET ssh_keys = ? WHERE id = ?",
		`[{"type":"ssh-ed25519","fingerprint":"`+sshEdB.Fingerprint+`"}]`, tg.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Acknowledge(e.ctx, f.ID, "op", time.Time{}, ""); err == nil {
		t.Fatal("pinned keys the finding is not about")
	}
	if tg, _ = e.svc.Target(e.ctx, tg.ID); tg.SSHPinned[0].Fingerprint != sshEdA.Fingerprint || len(e.open(tg.ID)) != 1 {
		t.Fatalf("mismatched keys: pin %+v open %v", tg.SSHPinned, e.open(tg.ID))
	}

	// The set now served and shown is pinned.
	e.applySSH(tg.ID, sshResult(sshServed("192.0.2.9", sshModern, sshRSA)))
	f = e.open(tg.ID)[check.HostKeyChanged]
	if _, err := e.svc.AcknowledgeReviewed(e.ctx, f.ID, "op", time.Time{}, "", f.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if tg, _ = e.svc.Target(e.ctx, tg.ID); tg.SSHPinned[0].Fingerprint != sshRSA.Fingerprint || len(e.open(tg.ID)) != 0 {
		t.Fatalf("confirmed: pin %+v open %v", tg.SSHPinned, e.open(tg.ID))
	}
}
