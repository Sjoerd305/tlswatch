package web

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/sjoerd305/tlswatch/internal/authz"
	"github.com/sjoerd305/tlswatch/internal/config"
	"github.com/sjoerd305/tlswatch/internal/core"
	"github.com/sjoerd305/tlswatch/internal/probe"
)

var (
	webEdA = probe.SSHHostKey{Type: "ssh-ed25519", Fingerprint: "SHA256:" + strings.Repeat("A", 43)}
	webEdB = probe.SSHHostKey{Type: "ssh-ed25519", Fingerprint: "SHA256:" + strings.Repeat("B", 43)}
	webRSA = probe.SSHHostKey{Type: "ssh-rsa", Bits: 3072, Fingerprint: "SHA256:" + strings.Repeat("R", 43)}
)

func webSSHResult(algs probe.SSHAlgorithms, keys ...probe.SSHHostKey) probe.SSHResult {
	return probe.SSHResult{Host: "bastion.example.nl", Port: 22, StartedAt: time.Now(), Addresses: []probe.SSHAddress{{
		IP: "192.0.2.9", OK: true, Banner: "SSH-2.0-OpenSSH_9.9", Algorithms: algs, HostKeys: keys, KeysChecked: true, Duration: 12 * time.Millisecond}}}
}

// sshTargetID saves an SSH target through the form and returns its id.
func (hs *harness) sshTargetID(f url.Values) int64 {
	hs.t.Helper()
	rec := hs.do(authz.Operator, "POST", "/targets/new", f, true)
	if rec.Code != http.StatusSeeOther {
		hs.t.Fatalf("save: %d %s", rec.Code, rec.Body.String())
	}
	var id int64
	if err := hs.db.R.QueryRow("SELECT id FROM targets WHERE host = ?", f.Get("host")).Scan(&id); err != nil {
		hs.t.Fatal(err)
	}
	return id
}

func (hs *harness) applySSH(id int64, r probe.SSHResult) {
	hs.t.Helper()
	ctx := context.Background()
	tg, err := hs.srv.Core.Target(ctx, id)
	if err != nil {
		hs.t.Fatal(err)
	}
	if _, err := hs.srv.Core.ApplySSH(ctx, tg, r); err != nil {
		hs.t.Fatal(err)
	}
}

// The form saves an SSH target on port 22 without the certificate
// settings, with its own disallowed list and a pin set by hand; the target
// page then shows the keys, the offered algorithms and what is disallowed.
func TestSSHTargetFormAndPage(t *testing.T) {
	hs := newHarness(t)
	ctx := context.Background()

	form := hs.do(authz.Operator, "GET", "/targets/new", nil, false).Body.String()
	for _, want := range []string{`<option value="ssh" data-port="22">ssh, host keys</option>`, `name="ssh_pin"`, `name="ssh_disallowed_mode"`, "Settings › Defaults · 8 families", `name="ssh_family" value="cbc" checked`} {
		if !strings.Contains(form, want) {
			t.Errorf("the form lacks %s", want)
		}
	}

	// What a browser posts with protocol ssh chosen: the hidden TLS fields
	// travel along and must not stick.
	f := url.Values{"host": {"bastion.example.nl"}, "protocol": {"ssh"}, "trust_mode": {"self-signed"}, "servername": {"x.example.nl"},
		"warn_days": {"40"}, "expected_issuer": {"Example CA"}, "all_channels": {"1"},
		"ssh_pin": {"not a key"}, "ssh_disallowed_mode": {"own"}, "ssh_disallowed": {"hmac-sha1*\r\n*-cbc"}}
	if rec := hs.do(authz.Operator, "POST", "/targets/new", f, true); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "A pinned host key is") {
		t.Fatalf("bad pin: %d", rec.Code)
	}
	f.Set("ssh_pin", webEdA.Fingerprint+" (ED25519)\n"+webRSA.Fingerprint)
	f.Set("ssh_disallowed", "aes[1")
	if rec := hs.do(authz.Operator, "POST", "/targets/new", f, true); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "is not an algorithm name") {
		t.Fatalf("bad pattern: %d", rec.Code)
	}
	f.Set("ssh_disallowed", "hmac-sha1*\r\n*-cbc")
	id := hs.sshTargetID(f)
	tg, _ := hs.srv.Core.Target(ctx, id)
	if tg.Port != 22 || tg.ServerName != "" || tg.Trust != probe.TrustSystem || tg.WarnDays != nil || tg.ExpectedIssuer != "" {
		t.Fatalf("certificate settings stuck to an SSH target: %+v", tg)
	}
	if tg.SSHDisallowed == nil || strings.Join(*tg.SSHDisallowed, ",") != "hmac-sha1*,*-cbc" {
		t.Fatalf("own list: %v", tg.SSHDisallowed)
	}
	if len(tg.SSHPinned) != 2 || tg.SSHPinned[0].Type != "ssh-ed25519" || tg.PinSource != core.PinManual {
		t.Fatalf("pin: %+v %q", tg.SSHPinned, tg.PinSource)
	}

	// Saved again as the form shows it, the pin is not "set" anew.
	edit := hs.do(authz.Operator, "GET", fmt.Sprintf("/targets/%d/edit", id), nil, false).Body.String()
	if !strings.Contains(edit, webEdA.Fingerprint+" (ED25519)\n"+webRSA.Fingerprint) || !strings.Contains(edit, `<option value="own" selected>`) {
		t.Fatalf("the edit form does not show the pin and the own list")
	}
	if _, err := hs.db.W.Exec("UPDATE targets SET pin_by = 'earlier' WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	f.Set("ssh_disallowed_mode", "default")
	if rec := hs.do(authz.Operator, "POST", fmt.Sprintf("/targets/%d/edit", id), f, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("edit: %d %s", rec.Code, rec.Body.String())
	}
	tg, _ = hs.srv.Core.Target(ctx, id)
	if tg.PinBy != "earlier" || tg.SSHDisallowed != nil {
		t.Fatalf("after an edit that changed neither: pin by %q, own list %v", tg.PinBy, tg.SSHDisallowed)
	}

	// The page after a check that found another ed25519 key and a CBC cipher.
	hs.applySSH(id, webSSHResult(probe.SSHAlgorithms{KeyExchange: []string{"curve25519-sha256"}, HostKey: []string{"ssh-ed25519", "rsa-sha2-512"},
		Ciphers: []string{"aes256-ctr", "aes128-cbc"}, MACs: []string{"hmac-sha2-256"}}, webEdB, webRSA))
	page := hs.do(authz.Viewer, "GET", fmt.Sprintf("/targets/%d", id), nil, false)
	body := page.Body.String()
	if page.Code != http.StatusOK {
		t.Fatalf("target page: %d", page.Code)
	}
	for _, want := range []string{"Host keys", "not the pinned keys", webEdB.Fingerprint, "pinned, not served", webEdA.Fingerprint, "3072 bits",
		"Offered algorithms", "1 disallowed", `<span class="warn-t" title="disallowed">aes128-cbc</span>`, "SSH-2.0-OpenSSH_9.9",
		"set by ", "host key changed", "disallowed algorithm", "Settings › Defaults",
		`title="SSH configuration grade">C</span>`, "offers CBC ciphers (aes128-cbc)", "post-quantum key exchange: no"} {
		if !strings.Contains(body, want) {
			t.Errorf("the target page lacks %q", want)
		}
	}

	// The edit form marks the family the server offers; ticking families
	// stores their names, with the other names after them.
	edit = hs.do(authz.Operator, "GET", fmt.Sprintf("/targets/%d/edit", id), nil, false).Body.String()
	if !strings.Contains(edit, `CBC ciphers <span class="tag" title="aes128-cbc">offered</span>`) || strings.Contains(edit, `MD5 MACs <span class="tag"`) {
		t.Errorf("the edit form does not mark the offered family")
	}
	f.Set("ssh_disallowed_mode", "own")
	f["ssh_family"] = []string{"ssh-rsa", "none", "unknown"}
	f.Set("ssh_disallowed", "aes128-ctr, none")
	if rec := hs.do(authz.Operator, "POST", fmt.Sprintf("/targets/%d/edit", id), f, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("families: %d %s", rec.Code, rec.Body.String())
	}
	tg, _ = hs.srv.Core.Target(ctx, id)
	if tg.SSHDisallowed == nil || strings.Join(*tg.SSHDisallowed, ",") != "none,ssh-rsa,ssh-rsa-cert-*,aes128-ctr" {
		t.Fatalf("families saved as %v", tg.SSHDisallowed)
	}
	edit = hs.do(authz.Operator, "GET", fmt.Sprintf("/targets/%d/edit", id), nil, false).Body.String()
	if !strings.Contains(edit, `value="ssh-rsa" checked`) || !strings.Contains(edit, `value="none" checked`) || strings.Contains(edit, `value="cbc" checked`) || !strings.Contains(edit, `value="aes128-ctr"`) {
		t.Errorf("the edit form does not show the own list as ticked families and other names")
	}
	if body := hs.do(authz.Viewer, "GET", fmt.Sprintf("/targets/%d", id), nil, false).Body.String(); !strings.Contains(body, "own list <span class=\"muted\">· 2 families, 1 name</span>") {
		t.Errorf("the target page does not count the own list")
	}
	delete(f, "ssh_family")
	for _, not := range []string{"Server name", "Thresholds", "Chain as served", "until expiry", "TLS 1.0"} {
		if strings.Contains(body, not) {
			t.Errorf("the page of an SSH target shows %q", not)
		}
	}
	list := hs.do(authz.Viewer, "GET", "/targets", nil, false).Body.String()
	if !strings.Contains(list, "2 host keys") || !strings.Contains(list, `<span class="tag">ssh</span>`) {
		t.Errorf("the targets list does not show the SSH target's keys")
	}
	// The grade is in the target's own row, not only in the filter chips.
	row := list[strings.Index(list, fmt.Sprintf(`<tr id="target-%d"`, id)):]
	if row = row[:strings.Index(row, "</tr>")]; !strings.Contains(row, `class="grade warn"`) || !strings.Contains(row, `data-chip-value="C"`) {
		t.Errorf("the SSH target's row lacks its grade:\n%s", row)
	}

	// Confirming the change pins the served keys.
	var fid int64
	if err := hs.db.R.QueryRow("SELECT id FROM findings WHERE target_id = ? AND kind = 'host_key_changed'", id).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	if panel := hs.do(authz.Operator, "GET", fmt.Sprintf("/findings?sel=%d", fid), nil, false).Body.String(); !strings.Contains(panel, "Confirming pins the host keys") || strings.Contains(panel, "accepts the new certificate") {
		t.Errorf("the confirm panel does not say what confirming a host key change does")
	}
	if rec := hs.do(authz.Operator, "POST", fmt.Sprintf("/findings/%d/ack", fid), url.Values{}, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body.String())
	}
	tg, _ = hs.srv.Core.Target(ctx, id)
	if tg.PinSource != core.PinAccepted || tg.SSHPinned[0].Fingerprint != webEdB.Fingerprint {
		t.Fatalf("confirmed: %+v %q", tg.SSHPinned, tg.PinSource)
	}
	if body := hs.do(authz.Viewer, "GET", fmt.Sprintf("/targets/%d", id), nil, false).Body.String(); !strings.Contains(body, "as pinned") || !strings.Contains(body, "accepted by ") {
		t.Errorf("the page does not show the accepted pin")
	}
}

// The disallowed list is a setting on the Defaults page; saving the page
// without touching it keeps it, and an emptied list stays empty.
func TestSSHDisallowedSetting(t *testing.T) {
	hs := newHarness(t)
	page := hs.do(authz.Admin, "GET", "/settings/defaults", nil, false).Body.String()
	if !strings.Contains(page, `name="ssh_disallowed"`) || !strings.Contains(page, `name="ssh_family" value="dh-group1" checked`) || strings.Contains(page, `value="ssh-rsa" checked`) {
		t.Fatal("the Defaults page does not show the disallowed list")
	}
	d := url.Values{"manual_warn": {"30"}, "manual_crit": {"7"}, "managed_warn": {"10"}, "managed_crit": {"3"}, "interval_s": {"86400"},
		"timeout_s": {"10"}, "retries": {"2"}, "debounce": {"2"}, "remind_warn_s": {"604800"}, "remind_crit_s": {"86400"}, "workers": {"8"}, "retention_days": {"180"},
		"digest_weekday": {"1"}, "digest_hour": {"8"}, "ssh_disallowed": {"ssh-dss\r\nHMAC-MD5*, arcfour*"}}
	if rec := hs.do(authz.Admin, "POST", "/settings/defaults", d, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("save: %d %s", rec.Code, rec.Body.String())
	}
	st, _ := hs.srv.Settings.Get(context.Background())
	if strings.Join(st.Defaults.SSHDisallowed, ",") != "ssh-dss,hmac-md5*,arcfour*" {
		t.Fatalf("saved %v", st.Defaults.SSHDisallowed)
	}
	d["ssh_family"] = []string{"cbc", "md5"}
	d.Set("ssh_disallowed", "hmac-md5*")
	if rec := hs.do(authz.Admin, "POST", "/settings/defaults", d, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("families: %d", rec.Code)
	}
	hs.srv.Settings.Invalidate()
	if st, _ = hs.srv.Settings.Get(context.Background()); strings.Join(st.Defaults.SSHDisallowed, ",") != "*-cbc,*-cbc@*,hmac-md5*" {
		t.Fatalf("families saved as %v", st.Defaults.SSHDisallowed)
	}
	delete(d, "ssh_family")
	d.Set("ssh_disallowed", "a b[")
	if rec := hs.do(authz.Admin, "POST", "/settings/defaults", d, true); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "is not an algorithm name") {
		t.Fatalf("bad pattern: %d", rec.Code)
	}
	d.Set("ssh_disallowed", "")
	if rec := hs.do(authz.Admin, "POST", "/settings/defaults", d, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("empty: %d", rec.Code)
	}
	hs.srv.Settings.Invalidate()
	if st, _ = hs.srv.Settings.Get(context.Background()); st.Defaults.SSHDisallowed == nil || len(st.Defaults.SSHDisallowed) != 0 {
		t.Fatalf("an emptied list came back as %v", st.Defaults.SSHDisallowed)
	}
	if rec := hs.do(authz.Operator, "POST", "/settings/defaults", d, true); rec.Code != http.StatusForbidden {
		t.Fatalf("an operator saved the defaults: %d", rec.Code)
	}
}

// Test without saving probes a real SSH server and shows its keys and
// algorithms, with what the target would open.
func TestSSHTestWithoutSaving(t *testing.T) {
	hs := newHarness(t)
	ctx := context.Background()
	if err := hs.srv.Settings.SaveGeneral(ctx, config.General{AllowLocal: true, ServerDiscovery: true}); err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	conf := &ssh.ServerConfig{Config: ssh.Config{Ciphers: []string{"aes256-ctr", "aes128-cbc"}},
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, fmt.Errorf("no") }}
	conf.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_, _, _, _ = ssh.NewServerConn(c, conf)
			}()
		}
	}()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	f := url.Values{"host": {"127.0.0.1"}, "port": {port}, "protocol": {"ssh"}, "all_channels": {"1"}, "ssh_disallowed_mode": {"default"}}
	rec := hs.do(authz.Operator, "POST", "/api/v1/targets/test", f, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("test: %d %s", rec.Code, rec.Body.String())
	}
	var out struct{ HTML string }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	// html/template writes a "+" in the base64 as &#43;.
	fp := strings.ReplaceAll(ssh.FingerprintSHA256(signer.PublicKey()), "+", "&#43;")
	for _, want := range []string{"ssh-ed25519 · " + fp, `<span class="warn-t" title="disallowed">aes128-cbc</span>`, "Disallowed algorithm", "not saved", "Key exchange", "<dt>Grade</dt>", "offers CBC ciphers (aes128-cbc)"} {
		if !strings.Contains(out.HTML, want) {
			t.Errorf("the test result lacks %q:\n%s", want, out.HTML)
		}
	}
	// A pin entered on the form is what the keys are tested against.
	f.Set("ssh_pin", webEdA.Fingerprint)
	rec = hs.do(authz.Operator, "POST", "/api/v1/targets/test", f, true)
	if !strings.Contains(rec.Body.String(), "Host key changed") {
		t.Errorf("a served key other than the entered pin is not reported: %s", rec.Body.String())
	}
}

// sshAPITarget is what the tests read of a target from the API.
type sshAPITarget struct {
	ID            int64       `json:"id"`
	Port          int         `json:"port"`
	ServerName    string      `json:"server_name"`
	Trust         string      `json:"trust"`
	WarnDays      *int        `json:"warn_days"`
	Status        string      `json:"status"`
	Fingerprint   string      `json:"fingerprint"`
	Grade         string      `json:"grade"`
	PinSource     string      `json:"pin_source"`
	SSHKeys       []apiSSHKey `json:"ssh_host_keys"`
	SSHPinned     []apiSSHKey `json:"ssh_pinned_host_keys"`
	SSHAlgorithms apiSSHAlgs  `json:"ssh_algorithms"`
	SSHDisallowed *[]string   `json:"ssh_disallowed"`
	SSHOffending  []string    `json:"ssh_disallowed_offered"`
}

// The API adds and changes an SSH target with its pin and own list, and
// shows the keys and algorithms of the last check.
func TestAPISSHTarget(t *testing.T) {
	hs := newHarness(t)
	tok := hs.apiToken(authz.Operator, authz.Operator)
	rec := hs.api(tok, "POST", "/api/v2/targets", `{"host":"bastion.example.nl","protocol":"ssh","trust":"self-signed","warn_days":20,
		"ssh_pinned_host_keys":["`+webEdA.Fingerprint+` (ED25519)"],"ssh_disallowed":["*-CBC","hmac-sha1*"]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	tg := decodeJSON[sshAPITarget](t, rec)
	if tg.Port != 22 || tg.ServerName != "" || tg.Trust != "system" || tg.WarnDays != nil || tg.PinSource != "manual" ||
		len(tg.SSHPinned) != 1 || tg.SSHPinned[0].Type != "ssh-ed25519" || tg.SSHDisallowed == nil || strings.Join(*tg.SSHDisallowed, ",") != "*-cbc,hmac-sha1*" ||
		tg.SSHKeys == nil || tg.SSHAlgorithms.Ciphers == nil || tg.SSHOffending == nil {
		t.Fatalf("created: %+v", tg)
	}
	path := fmt.Sprintf("/api/v2/targets/%d", tg.ID)
	hs.applySSH(tg.ID, webSSHResult(probe.SSHAlgorithms{KeyExchange: []string{"curve25519-sha256"}, HostKey: []string{"ssh-ed25519"},
		Ciphers: []string{"aes256-ctr", "aes128-cbc"}, MACs: []string{"hmac-sha2-256"}}, webEdB, webRSA))
	tg = decodeJSON[sshAPITarget](t, hs.api(tok, "GET", path, ""))
	if tg.Status != "warning" || len(tg.SSHKeys) != 2 || tg.SSHKeys[1].Bits != 3072 || strings.Join(tg.SSHOffending, ",") != "aes128-cbc" ||
		strings.Join(tg.SSHAlgorithms.Ciphers, ",") != "aes256-ctr,aes128-cbc" || tg.Fingerprint != "" || tg.Grade != "C" {
		t.Fatalf("after a check: %+v", tg)
	}
	// null follows the setting and learns the keys again.
	rec = hs.api(tok, "PATCH", path, `{"ssh_disallowed":null,"ssh_pinned_host_keys":null}`)
	if tg = decodeJSON[sshAPITarget](t, rec); rec.Code != http.StatusOK || tg.SSHDisallowed != nil || len(tg.SSHPinned) != 0 || tg.PinSource != "" {
		t.Fatalf("null: %d %+v", rec.Code, tg)
	}
	for body, field := range map[string]string{
		`{"ssh_pinned_host_keys":["nope"]}`: "ssh_pinned_host_keys",
		`{"ssh_disallowed":["aes[1"]}`:      "ssh_disallowed",
	} {
		if rec := hs.api(tok, "PATCH", path, body); rec.Code != http.StatusBadRequest || decodeJSON[apiErrorBody](t, rec).Error.Fields[field] == "" {
			t.Errorf("%s: %d %s", body, rec.Code, rec.Body.String())
		}
	}
	// On a certificate target the fields are refused, and read as empty.
	rec = hs.api(tok, "POST", "/api/v2/targets", `{"host":"web.example.nl","ssh_disallowed":["none"],"ssh_pinned_host_keys":["`+webEdA.Fingerprint+`"]}`)
	if f := decodeJSON[apiErrorBody](t, rec).Error.Fields; rec.Code != http.StatusBadRequest || f["ssh_disallowed"] == "" || f["ssh_pinned_host_keys"] == "" {
		t.Fatalf("SSH fields on a tls target: %d %s", rec.Code, rec.Body.String())
	}
	rec = hs.api(tok, "POST", "/api/v2/targets", `{"host":"web.example.nl"}`)
	if !strings.Contains(rec.Body.String(), `"ssh_host_keys":[],"ssh_pinned_host_keys":[],"ssh_algorithms":{"key_exchange":[],"host_key":[],"ciphers":[],"macs":[]},"ssh_disallowed":null,"ssh_disallowed_offered":[]`) {
		t.Fatalf("a tls target: %s", rec.Body.String())
	}
}

// Bulk edit offers the disallowed list when SSH targets are selected and
// gives it only to them; they skip the certificate settings.
func TestSSHBulkEdit(t *testing.T) {
	hs := newHarness(t)
	ctx := context.Background()
	f := url.Values{"hosts": {"a.example.nl\nb.example.nl"}, "protocol": {"ssh"}, "trust_mode": {"system"}, "all_channels": {"1"}}
	if rec := hs.do(authz.Operator, "POST", "/targets/bulk-add", f, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("add: %d %s", rec.Code, rec.Body.String())
	}
	f = url.Values{"hosts": {"web.example.nl"}, "protocol": {"tls"}, "trust_mode": {"system"}, "all_channels": {"1"}}
	if rec := hs.do(authz.Operator, "POST", "/targets/bulk-add", f, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("add: %d", rec.Code)
	}
	id := func(host string) int64 {
		var id int64
		if err := hs.db.R.QueryRow("SELECT id FROM targets WHERE host = ?", host).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, b, web := id("a.example.nl"), id("b.example.nl"), id("web.example.nl")
	ids := []string{fmt.Sprint(a), fmt.Sprint(b), fmt.Sprint(web)}

	only := hs.do(authz.Operator, "GET", fmt.Sprintf("/targets/bulk-edit?id=%d&id=%d", a, b), nil, false).Body.String()
	if !strings.Contains(only, `value="ssh_disallowed"`) || strings.Contains(only, `value="trust"`) || strings.Contains(only, `value="thresholds"`) || strings.Contains(only, "Only the SSH targets") {
		t.Fatal("an SSH-only selection shows certificate settings or lacks the disallowed list")
	}
	mixed := hs.do(authz.Operator, "GET", "/targets/bulk-edit?id="+strings.Join(ids, "&id="), nil, false).Body.String()
	if !strings.Contains(mixed, `value="ssh_disallowed"`) || !strings.Contains(mixed, `value="trust"`) || !strings.Contains(mixed, "SSH targets skip the certificate settings") {
		t.Fatal("a mixed selection lacks one kind of settings")
	}
	if tls := hs.do(authz.Operator, "GET", fmt.Sprintf("/targets/bulk-edit?id=%d", web), nil, false).Body.String(); strings.Contains(tls, `value="ssh_disallowed"`) {
		t.Fatal("a TLS-only selection shows the disallowed list")
	}

	post := url.Values{"id": ids, "change": {"ssh_disallowed"}, "ssh_disallowed_mode": {"own"}, "ssh_disallowed": {"aes[1"}}
	if rec := hs.do(authz.Operator, "POST", "/targets/bulk-edit", post, true); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "is not an algorithm name") {
		t.Fatalf("bad pattern: %d", rec.Code)
	}
	post.Set("ssh_disallowed", "hmac-sha1*\r\nssh-rsa")
	post["change"] = []string{"ssh_disallowed", "expected_issuer"}
	post.Set("expected_issuer", "Example CA")
	rec := hs.do(authz.Operator, "POST", "/targets/bulk-edit", post, true)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("save: %d %s", rec.Code, rec.Body.String())
	}
	for _, i := range []int64{a, b} {
		tg, _ := hs.srv.Core.Target(ctx, i)
		if tg.SSHDisallowed == nil || strings.Join(*tg.SSHDisallowed, ",") != "hmac-sha1*,ssh-rsa" || tg.ExpectedIssuer != "" {
			t.Fatalf("SSH target %d: list %v issuer %q", i, tg.SSHDisallowed, tg.ExpectedIssuer)
		}
	}
	tg, _ := hs.srv.Core.Target(ctx, web)
	if tg.SSHDisallowed != nil || tg.ExpectedIssuer != "Example CA" {
		t.Fatalf("TLS target: list %v issuer %q", tg.SSHDisallowed, tg.ExpectedIssuer)
	}
	var detail string
	if err := hs.db.R.QueryRow("SELECT details FROM audit WHERE object = ? ORDER BY id DESC LIMIT 1", fmt.Sprintf("target %d a.example.nl:22", a)).Scan(&detail); err != nil || !strings.Contains(detail, "changed=ssh_disallowed") || strings.Contains(detail, "expected_issuer") {
		t.Fatalf("audit %q: %v", detail, err)
	}

	// Only the certificate setting: the SSH targets take nothing, are not
	// audited and are not counted.
	post = url.Values{"id": ids, "change": {"expected_issuer"}, "expected_issuer": {"Other CA"}}
	rec = hs.do(authz.Operator, "POST", "/targets/bulk-edit", post, true)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("certificate only: %d", rec.Code)
	}
	notice := ""
	for _, c := range rec.Result().Cookies() {
		if b, err := base64.RawURLEncoding.DecodeString(c.Value); err == nil {
			notice += string(b)
		}
	}
	if !strings.Contains(notice, "1 target updated. 2 have none of these settings.") {
		t.Errorf("the notice does not count the targets that took nothing: %q", notice)
	}
	var n int
	if err := hs.db.R.QueryRow("SELECT COUNT(*) FROM audit WHERE action = 'target.update' AND details = 'bulk=true changed='").Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d empty audit lines: %v", n, err)
	}

	// Back to the setting.
	post = url.Values{"id": ids[:2], "change": {"ssh_disallowed"}, "ssh_disallowed_mode": {"default"}}
	if rec := hs.do(authz.Operator, "POST", "/targets/bulk-edit", post, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("default: %d", rec.Code)
	}
	if tg, _ := hs.srv.Core.Target(ctx, a); tg.SSHDisallowed != nil {
		t.Fatalf("list kept: %v", tg.SSHDisallowed)
	}
}
