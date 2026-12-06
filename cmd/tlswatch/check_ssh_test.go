package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sjoerd305/tlswatch/internal/check"
	"github.com/sjoerd305/tlswatch/internal/probe"
)

var (
	cliEdA = probe.SSHHostKey{Type: "ssh-ed25519", Fingerprint: "SHA256:" + strings.Repeat("A", 43)}
	cliEdB = probe.SSHHostKey{Type: "ssh-ed25519", Fingerprint: "SHA256:" + strings.Repeat("B", 43)}
)

// stubSSH makes check -protocol ssh read r instead of probing.
func stubSSH(t *testing.T, r probe.SSHResult) *probe.Request {
	t.Helper()
	var got probe.Request
	old := probeSSH
	probeSSH = func(_ context.Context, req probe.Request) probe.SSHResult { got = req; return r }
	t.Cleanup(func() { probeSSH = old })
	return &got
}

func runSSHCheck(t *testing.T, args ...string) (sshCheckResult, int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := checkCmd(append(args, "-protocol", "ssh"), &out, &errOut)
	var res sshCheckResult
	if out.Len() > 0 {
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("output: %v: %s", err, out.String())
		}
	}
	return res, code, errOut.String()
}

func cliServed(algs probe.SSHAlgorithms, strict bool, keys ...probe.SSHHostKey) probe.SSHResult {
	return probe.SSHResult{Host: "bastion.example.nl", Port: 22, Addresses: []probe.SSHAddress{{IP: "192.0.2.9", OK: true, Banner: "SSH-2.0-OpenSSH_10.0",
		Algorithms: algs, StrictKex: strict, HostKeys: keys, KeysChecked: true}}}
}

var cliModern = probe.SSHAlgorithms{KeyExchange: []string{"mlkem768x25519-sha256", "curve25519-sha256"}, HostKey: []string{"ssh-ed25519"},
	Ciphers: []string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"}, MACs: []string{"hmac-sha2-256-etm@openssh.com"}}

func TestCheckSSH(t *testing.T) {
	req := stubSSH(t, cliServed(cliModern, true, cliEdA))
	res, code, stderr := runSSHCheck(t, "bastion.example.nl", "-first")
	if code != 0 || res.Status != "ok" || res.Grade != "A" || res.Target != "bastion.example.nl:22" || res.Protocol != "ssh" {
		t.Fatalf("exit %d %s: %+v", code, stderr, res)
	}
	if req.Port != 22 || !req.FirstOnly || req.Protocol != probe.SSH {
		t.Fatalf("request %+v", req)
	}
	a := res.Addresses[0]
	if len(res.HostKeys) != 1 || res.HostKeys[0].Fingerprint != cliEdA.Fingerprint || a.Software != "SSH-2.0-OpenSSH_10.0" ||
		a.StrictKex == nil || !*a.StrictKex || a.PQKex == nil || !*a.PQKex || a.Algorithms == nil || len(res.Algorithms.Ciphers) != 2 {
		t.Fatalf("report %+v", res)
	}
	if len(res.Findings) != 0 || len(res.DisallowedOffered) != 0 {
		t.Fatalf("findings %+v", res.Findings)
	}
}

func TestCheckSSHPinAndDisallowed(t *testing.T) {
	dir := t.TempDir()
	pin := filepath.Join(dir, "keys")
	if err := os.WriteFile(pin, []byte("256 "+cliEdA.Fingerprint+" root@bastion (ED25519)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	algs := cliModern
	algs.Ciphers = append(slices.Clone(algs.Ciphers), "aes128-cbc")
	stubSSH(t, cliServed(algs, true, cliEdB))
	res, code, _ := runSSHCheck(t, "bastion.example.nl:2222", "-host-keys", pin)
	kinds := []string{}
	for _, f := range res.Findings {
		kinds = append(kinds, f.Kind)
	}
	if code != 1 || res.Status != "warning" || !slices.Contains(kinds, string(check.HostKeyChanged)) || !slices.Contains(kinds, string(check.DisallowedAlgorithm)) {
		t.Fatalf("exit %d %s: %v", code, res.Status, kinds)
	}
	if res.Grade != "C" || strings.Join(res.DisallowedOffered, ",") != "aes128-cbc" || res.Target != "bastion.example.nl:2222" {
		t.Fatalf("report %+v", res)
	}

	// An empty list allows everything; the grade C still fails a script,
	// unless -no-config-test leaves the grade out.
	stubSSH(t, cliServed(algs, true, cliEdA))
	if res, code, _ := runSSHCheck(t, "bastion.example.nl", "-host-keys", pin, "-disallowed", ""); code != 1 || len(res.Findings) != 0 || res.Grade != "C" {
		t.Fatalf("empty list: exit %d %+v", code, res)
	}
	if res, code, _ := runSSHCheck(t, "bastion.example.nl", "-disallowed", "", "-no-config-test"); code != 0 || res.Grade != "" || res.Addresses[0].Grade != "" {
		t.Fatalf("no grade: exit %d %+v", code, res)
	}
}

func TestCheckSSHUnreachable(t *testing.T) {
	stubSSH(t, probe.SSHResult{Host: "bastion.example.nl", Port: 22, Addresses: []probe.SSHAddress{{IP: "192.0.2.9", ErrorKind: probe.ErrConnect, Error: "connection refused"}}})
	res, code, _ := runSSHCheck(t, "bastion.example.nl")
	if code != 2 || res.Status != "critical" || res.Grade != "" || res.Addresses[0].OK || res.Addresses[0].Error != "connection refused" || res.Addresses[0].Algorithms != nil {
		t.Fatalf("exit %d %+v", code, res)
	}
}

func TestCheckSSHFlagErrors(t *testing.T) {
	stubSSH(t, probe.SSHResult{})
	for _, args := range [][]string{
		{"bastion.example.nl", "-protocol", "ssh", "-servername", "x.example.nl"},
		{"bastion.example.nl", "-protocol", "ssh", "-insecure"},
		{"bastion.example.nl", "-protocol", "ssh", "-warn", "10"},
		{"bastion.example.nl", "-protocol", "ssh", "-disallowed", "aes[1"},
		{"bastion.example.nl", "-protocol", "ssh", "-host-keys", "/nonexistent/keys"},
		{"example.org", "-disallowed", "*-cbc"},
		{"example.org", "-protocol", "smtp", "-host-keys", "keys"},
	} {
		var out, errOut bytes.Buffer
		if code := checkCmd(args, &out, &errOut); code != 2 || out.Len() != 0 || errOut.Len() == 0 {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, code, out.String(), errOut.String())
		}
	}
}
