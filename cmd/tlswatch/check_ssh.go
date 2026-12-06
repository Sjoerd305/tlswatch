package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/sjoerd305/tlswatch/internal/check"
	"github.com/sjoerd305/tlswatch/internal/probe"
)

// probeSSH is the SSH probe check runs; tests replace it.
var probeSSH = probe.ProbeSSH

// sshCheckResult is the report of check -protocol ssh. The fields it shares
// with the TLS report (target, protocol, status, grade, addresses,
// findings, dns_error) mean the same; the rest are named as in the REST
// API.
type sshCheckResult struct {
	Target   string `json:"target"`
	Protocol string `json:"protocol"`
	Status   string `json:"status"`
	Grade    string `json:"grade,omitempty"`
	// HostKeys is the key set most addresses serve, empty when no address
	// gave a verdict on its keys.
	HostKeys []check.SSHKey `json:"host_keys"`
	// Algorithms is what the answering addresses offer between them, and
	// DisallowedOffered the names among them the disallowed list forbids.
	Algorithms        checkSSHAlgs      `json:"algorithms"`
	DisallowedOffered []string          `json:"disallowed_offered"`
	Addresses         []sshCheckAddress `json:"addresses"`
	Findings          []checkFinding    `json:"findings"`
	DNSError          string            `json:"dns_error,omitempty"`
}

type checkSSHAlgs struct {
	KeyExchange []string `json:"key_exchange"`
	HostKey     []string `json:"host_key"`
	Ciphers     []string `json:"ciphers"`
	MACs        []string `json:"macs"`
}

func toCheckSSHAlgs(a probe.SSHAlgorithms) checkSSHAlgs {
	nn := func(s []string) []string {
		if s == nil {
			return []string{}
		}
		return s
	}
	return checkSSHAlgs{KeyExchange: nn(a.KeyExchange), HostKey: nn(a.HostKey), Ciphers: nn(a.Ciphers), MACs: nn(a.MACs)}
}

type sshCheckAddress struct {
	Address string `json:"address"`
	OK      bool   `json:"ok"`
	// Software is the server's identification line ("SSH-2.0-OpenSSH_9.9").
	Software string         `json:"software,omitempty"`
	HostKeys []check.SSHKey `json:"host_keys,omitempty"`
	// UnreadHostKeys are key types the server offers whose key could not
	// be read, with the reason.
	UnreadHostKeys []checkUnreadKey `json:"unread_host_keys,omitempty"`
	Algorithms     *checkSSHAlgs    `json:"algorithms,omitempty"`
	// StrictKex is whether the address offers strict key exchange, the
	// countermeasure against Terrapin; PQKex whether it offers a
	// post-quantum key exchange. Both are absent when it did not answer.
	StrictKex    *bool    `json:"strict_kex,omitempty"`
	PQKex        *bool    `json:"pq_kex,omitempty"`
	Grade        string   `json:"grade,omitempty"`
	GradeReasons []string `json:"grade_reasons,omitempty"`
	Error        string   `json:"error,omitempty"`
	DurationMS   int64    `json:"duration_ms"`
}

type checkUnreadKey struct {
	Type  string `json:"type"`
	Error string `json:"error"`
}

// checkSSHCmd probes one SSH endpoint and prints the report.
func checkSSHCmd(run checkRun, stdout io.Writer) int {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	r := probeSSH(ctx, run.req)
	out := check.EvaluateSSH(check.SSHTarget{Pinned: run.sshPin, Disallowed: run.sshDisallowed, Debounce: 1},
		check.Previous{Open: map[check.Kind]bool{}}, r, time.Now())
	res, code := sshCheckReport(run.req, r, out, run.graded)
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
	return code
}

// sshCheckReport builds the report and the exit code of an SSH check, by
// the same rules as checkReport: the worst finding, and a grade of C or F
// fails a script too unless graded is false (-no-config-test).
func sshCheckReport(req probe.Request, r probe.SSHResult, out check.SSHOutcome, graded bool) (sshCheckResult, int) {
	res := sshCheckResult{Target: net.JoinHostPort(req.Host, strconv.Itoa(req.Port)), Protocol: string(probe.SSH), DNSError: r.DNSError,
		HostKeys: []check.SSHKey{}, Algorithms: toCheckSSHAlgs(out.Algorithms), DisallowedOffered: []string{},
		Addresses: []sshCheckAddress{}, Findings: []checkFinding{}}
	if out.KeysKnown {
		res.HostKeys = out.Keys
	}
	if out.Disallowed != nil {
		res.DisallowedOffered = out.Disallowed
	}
	for _, a := range r.Addresses {
		ca := sshCheckAddress{Address: a.IP, OK: a.OK, Error: a.Error, DurationMS: a.Duration.Milliseconds()}
		if a.OK {
			algs := toCheckSSHAlgs(a.Algorithms)
			strict := a.StrictKex
			ca.Software, ca.Algorithms, ca.StrictKex = a.Banner, &algs, &strict
			for _, k := range a.HostKeys {
				ca.HostKeys = append(ca.HostKeys, check.SSHKey{Type: k.Type, Fingerprint: k.Fingerprint, Bits: k.Bits})
			}
			for _, u := range a.Unread {
				ca.UnreadHostKeys = append(ca.UnreadHostKeys, checkUnreadKey{Type: u.Type, Error: u.Error})
			}
		}
		for _, g := range out.AddressGrades {
			if g.IP == a.IP {
				pq := g.PQ == check.PQYes
				ca.PQKex = &pq
				if graded {
					ca.Grade, ca.GradeReasons = g.Grade, g.Reasons
				}
			}
		}
		res.Addresses = append(res.Addresses, ca)
	}
	if graded {
		res.Grade = out.Grade
	}
	for _, f := range out.Open {
		res.Findings = append(res.Findings, checkFinding{Kind: string(f.Kind), Severity: string(f.Severity), Details: f.Details})
	}
	switch check.Worst(out.Open) {
	case check.Critical:
		res.Status = "critical"
		return res, 2
	case check.Warning:
		res.Status = "warning"
		return res, 1
	}
	if graded && out.GradeChecked && check.GradeRank(out.Grade) <= check.GradeRank(check.GradeC) {
		res.Status = "warning"
		return res, 1
	}
	res.Status = "ok"
	return res, 0
}
