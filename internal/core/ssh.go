package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sjoerd305/tlswatch/internal/check"
	"github.com/sjoerd305/tlswatch/internal/config"
	"github.com/sjoerd305/tlswatch/internal/probe"
	"github.com/sjoerd305/tlswatch/internal/usererr"
)

// KindSSH is the node job kind of an SSH probe; a node lists it in its
// facts when its version runs it.
const KindSSH = "ssh"

// CanSSH reports whether a node can probe SSH targets: it lists the job
// kind in its facts. Nodes from before SSH targets do not.
func (n Node) CanSSH() bool { return slices.Contains(n.Facts.Kinds, KindSSH) }

// ErrNodeNoSSH refuses an SSH probe on a node whose version has none.
var ErrNodeNoSSH = usererr.New("The node runs a version that cannot probe SSH; update it under Settings › Nodes first")

// sshNodeTx refuses a node that cannot probe SSH targets. A node that is
// gone is left to the assignment check.
func sshNodeTx(ctx context.Context, tx *sql.Tx, nodeID int64) error {
	var facts string
	err := tx.QueryRowContext(ctx, "SELECT facts FROM nodes WHERE id = ?", nodeID).Scan(&facts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var f NodeFacts
	_ = json.Unmarshal([]byte(facts), &f)
	if !slices.Contains(f.Kinds, KindSSH) {
		return ErrNodeNoSSH
	}
	return nil
}

// sshListColumn stores a target's own disallowed list: NULL follows the
// setting, a list (also an empty one) is the target's.
func sshListColumn(list *[]string) any {
	if list == nil {
		return nil
	}
	return strings.Join(*list, "\n")
}

// setSSHPinTx sets an SSH target's pinned host keys by hand, or clears
// them (an empty set) so the next check learns them again; the target is
// checked at once.
func setSSHPinTx(ctx context.Context, tx *sql.Tx, id int64, keys []check.SSHKey, user string, now int64) error {
	if len(keys) == 0 {
		_, err := tx.ExecContext(ctx, "UPDATE targets SET ssh_pinned = '', pin_source = '', pin_by = '', pinned_at = 0, next_check = 0 WHERE id = ?", id)
		return err
	}
	j, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE targets SET ssh_pinned = ?, pin_source = ?, pin_by = ?, pinned_at = ?, next_check = 0 WHERE id = ?", string(j), PinManual, user, now, id)
	return err
}

// SSHPinMax is the most host keys a pin holds.
const SSHPinMax = 16

// ParseSSHPin reads pinned host keys as an admin gives them, one per line:
// a SHA-256 fingerprint as ssh-keygen -l prints it ("SHA256:…", alone or
// within that line), or a public key as in a .pub file or a known_hosts
// line, whose fingerprint is taken. Empty stays empty.
func ParseSSHPin(v string) ([]check.SSHKey, error) {
	keys := []check.SSHKey{}
	for _, line := range strings.Split(v, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, err := parseSSHPinLine(line)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(keys, func(o check.SSHKey) bool { return o.Fingerprint == k.Fingerprint }) {
			keys = append(keys, k)
		}
	}
	if len(keys) > SSHPinMax {
		return nil, usererr.New(fmt.Sprintf("Pinned host keys are limited to %d", SSHPinMax))
	}
	return keys, nil
}

func parseSSHPinLine(line string) (check.SSHKey, error) {
	bad := usererr.New("A pinned host key is its SHA-256 fingerprint (SHA256:…) or the public key, one per line")
	fields := strings.Fields(line)
	for i, f := range fields {
		if rest, ok := strings.CutPrefix(f, "SHA256:"); ok {
			// 32 bytes in unpadded base64.
			if len(rest) != 43 || strings.Trim(rest, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") != "" {
				return check.SSHKey{}, bad
			}
			k := check.SSHKey{Fingerprint: f}
			// ssh-keygen -l ends its line with the type: "(ED25519)".
			if last := fields[len(fields)-1]; i < len(fields)-1 && strings.HasPrefix(last, "(") {
				k.Type = sshTypeOfLabel(strings.Trim(last, "()"))
			}
			return k, nil
		}
	}
	// A public key: "type base64 [comment]", after the host names in a
	// known_hosts line.
	for i := range len(fields) - 1 {
		if hk, err := probe.ParseSSHKey(fields[i] + " " + fields[i+1]); err == nil {
			return check.SSHKey{Type: hk.Type, Fingerprint: hk.Fingerprint, Bits: hk.Bits}, nil
		}
	}
	return check.SSHKey{}, bad
}

// sshTypeOfLabel turns the key type as ssh-keygen -l prints it into the
// type of the key; "" for one it cannot tell (ECDSA has three). The type
// itself, as SSHPinLines writes it for the other kinds, is taken as is.
func sshTypeOfLabel(l string) string {
	switch strings.ToUpper(l) {
	case "ED25519":
		return "ssh-ed25519"
	case "RSA":
		return "ssh-rsa"
	case "DSA":
		return "ssh-dss"
	}
	if l = strings.ToLower(l); len(l) <= 64 && check.ValidSSHPattern(l) && !strings.Contains(l, "*") &&
		(strings.HasPrefix(l, "ssh-") || strings.HasPrefix(l, "ecdsa-") || strings.HasPrefix(l, "sk-")) {
		return l
	}
	return ""
}

// SSHPinLines writes pinned host keys one per line as ParseSSHPin reads
// them back: the fingerprint followed by the key type, in the way
// ssh-keygen -l prints it where that names the type.
func SSHPinLines(keys []check.SSHKey) []string {
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		l := k.Fingerprint
		switch k.Type {
		case "":
		case "ssh-ed25519":
			l += " (ED25519)"
		case "ssh-rsa":
			l += " (RSA)"
		case "ssh-dss":
			l += " (DSA)"
		default:
			l += " (" + k.Type + ")"
		}
		lines = append(lines, l)
	}
	return lines
}

// SSHObservation is what one address of an SSH target answered, stored as
// JSON on its observation.
type SSHObservation struct {
	Banner     string               `json:"banner,omitempty"`
	Algorithms probe.SSHAlgorithms  `json:"algorithms"`
	StrictKex  bool                 `json:"strict_kex,omitempty"`
	Keys       []check.SSHKey       `json:"keys,omitempty"`
	Unread     []probe.SSHUnreadKey `json:"unread,omitempty"`
	// KeysChecked is false when the key exchanges gave no verdict, so
	// Keys says nothing about what the address serves.
	KeysChecked bool `json:"keys_checked"`
}

// EvaluateSSH runs the checks of an SSH target against a probe result
// without storing anything; ApplySSH and "Test without saving" share it.
func (s *Service) EvaluateSSH(ctx context.Context, t Target, r probe.SSHResult, st config.Settings) (check.SSHOutcome, error) {
	prev := check.Previous{FailStreak: t.FailStreak, OkStreak: t.OkStreak, DNSFail: t.DNSFail, DNSOk: t.DNSOk, Open: map[check.Kind]bool{}, Grade: t.Grade}
	if t.ID != 0 {
		rows, err := s.DB.R.QueryContext(ctx, "SELECT kind FROM findings WHERE target_id = ? AND resolved_at = 0", t.ID)
		if err != nil {
			return check.SSHOutcome{}, err
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				return check.SSHOutcome{}, err
			}
			prev.Open[check.Kind(k)] = true
		}
		if err := rows.Err(); err != nil {
			return check.SSHOutcome{}, err
		}
	}
	ct := check.SSHTarget{Pinned: t.SSHPinned, Disallowed: t.SSHDisallowedList(st.Defaults), Debounce: t.Effective(st.Defaults).Debounce}
	return check.EvaluateSSH(ct, prev, r, s.now()), nil
}

// ApplySSH stores one probe result of an SSH target: an observation per
// address, finding transitions with their alerts, and the target's new
// state. It is Apply for a target without certificates.
func (s *Service) ApplySSH(ctx context.Context, t Target, r probe.SSHResult) (CheckSummary, error) {
	st := s.CurrentSettings(ctx)
	out, err := s.EvaluateSSH(ctx, t, r, st)
	if err != nil {
		return CheckSummary{}, err
	}
	chans, err := s.recipients(ctx, t)
	if err != nil {
		return CheckSummary{}, err
	}
	now := s.now()
	sum := CheckSummary{CheckID: newCheckID(), Waiting: out.Waiting, Channels: len(chans)}
	checkedAt := r.StartedAt
	if checkedAt.IsZero() {
		checkedAt = now
	}

	tx, err := s.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return sum, err
	}
	defer tx.Rollback()
	if err := unchangedTx(ctx, tx, t); err != nil {
		return sum, err
	}
	if err := storeSSHObservationsTx(ctx, tx, t.ID, t.NodeID, sum.CheckID, r, out, checkedAt.Unix()); err != nil {
		return sum, err
	}
	al := s.outcomeAlerter(tx, st, t, chans, out.Outcome, now)
	if err := applyFindingsTx(ctx, tx, t.ID, out.Outcome, al, &sum, now.Unix()); err != nil {
		return sum, err
	}
	sum.Queued, sum.BelowFloor = al.queued, al.belowFloor

	eff := t.Effective(st.Defaults)
	next := NextCheck(t.ID, time.Duration(eff.IntervalS)*time.Second, now)
	set := []string{"last_check=?", "last_check_id=?", "fail_streak=?", "ok_streak=?", "dns_fail_streak=?", "dns_ok_streak=?", "next_check=?", "last_error=?", "address_count=?"}
	args := []any{checkedAt.Unix(), sum.CheckID, out.FailStreak, out.OkStreak, out.DNSFail, out.DNSOk, next.Unix(), out.Error, len(r.Addresses)}
	if out.Answered {
		algs, err := json.Marshal(out.Algorithms)
		if err != nil {
			return sum, err
		}
		set, args = append(set, "ssh_algorithms=?"), append(args, string(algs))
	}
	if out.GradeChecked {
		ct, err := json.Marshal(out.AddressGrades)
		if err != nil {
			return sum, err
		}
		set = append(set, "grade=?", "grade_reasons=?", "grade_rules=?", "config_test=?", "pq=?")
		args = append(args, out.Grade, strings.Join(out.GradeReasons, "\n"), out.GradeRules, string(ct), out.PQ)
	}
	if out.KeysKnown {
		keys, err := json.Marshal(out.Keys)
		if err != nil {
			return sum, err
		}
		set, args = append(set, "ssh_keys=?"), append(args, string(keys))
	}
	if out.Pin != nil {
		pin, err := json.Marshal(out.Pin)
		if err != nil {
			return sum, err
		}
		src, by := PinServer, ""
		if t.NodeID != 0 {
			src, by = PinNode, t.NodeName
		}
		set = append(set, "ssh_pinned=?", "pin_source=?", "pin_by=?", "pinned_at=?")
		args = append(args, string(pin), src, by, checkedAt.Unix())
	}
	args = append(args, t.ID)
	// #nosec G202 -- set holds the "column=?" literals above; the values are in args
	if _, err := tx.ExecContext(ctx, "UPDATE targets SET "+strings.Join(set, ", ")+" WHERE id=?", args...); err != nil {
		return sum, err
	}
	if sum.Status, err = s.refreshStatusTx(ctx, tx, t.ID); err != nil {
		return sum, err
	}
	if err := tx.Commit(); err != nil {
		return sum, err
	}
	if sum.Queued > 0 {
		s.wake()
	}
	return sum, nil
}

// storeSSHObservationsTx stores one observation per address (and per
// skipped IPv6 address, or one for a DNS failure) of an SSH target.
func storeSSHObservationsTx(ctx context.Context, tx *sql.Tx, targetID, nodeID int64, checkID string, r probe.SSHResult, out check.SSHOutcome, checkedAt int64) error {
	node := nullID(nodeID)
	for _, a := range r.Addresses {
		status := out.Addresses[a.IP].Status
		if status == "" {
			status = "error"
		}
		errText := a.Error
		if a.ErrorKind == probe.ErrRefused && errText == "" {
			errText = "address not allowed"
		}
		detail := ""
		if a.OK {
			o := SSHObservation{Banner: a.Banner, Algorithms: a.Algorithms, StrictKex: a.StrictKex, Unread: a.Unread, KeysChecked: a.KeysChecked}
			for _, k := range a.HostKeys {
				o.Keys = append(o.Keys, check.SSHKey{Type: k.Type, Fingerprint: k.Fingerprint, Bits: k.Bits})
			}
			j, err := json.Marshal(o)
			if err != nil {
				return err
			}
			detail = string(j)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO observations(target_id, check_id, address, checked_at, status, error, duration_ms, node_id, ssh)
			VALUES(?,?,?,?,?,?,?,?,?)`, targetID, checkID, a.IP, checkedAt, status, errText, a.Duration.Milliseconds(), node, detail); err != nil {
			return err
		}
	}
	for _, ip := range r.SkippedIPv6 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO observations(target_id, check_id, address, checked_at, status, error, node_id)
			VALUES(?,?,?,?,'skipped',?,?)`, targetID, checkID, ip, checkedAt, noIPv6Route(nodeID), node); err != nil {
			return err
		}
	}
	if r.DNSError != "" && len(r.Addresses) == 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO observations(target_id, check_id, address, checked_at, status, error, node_id)
			VALUES(?,?,'',?,'error',?,?)`, targetID, checkID, checkedAt, "DNS: "+r.DNSError, node); err != nil {
			return err
		}
	}
	return nil
}
