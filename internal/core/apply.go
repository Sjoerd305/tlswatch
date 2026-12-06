package core

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sjoerd305/tlswatch/internal/check"
	"github.com/sjoerd305/tlswatch/internal/config"
	"github.com/sjoerd305/tlswatch/internal/notify"
	"github.com/sjoerd305/tlswatch/internal/probe"
)

// LegacyEvery is how often a target gets the configuration test (TLS 1.0
// and 1.1, the cipher suite classes). The hour of slack keeps a daily test
// on a daily slot whose check starts a few seconds early.
const LegacyEvery = 24 * time.Hour

const legacySlack = time.Hour

// ProbeRequest builds the probe request for a target. The configuration
// test runs when the last test is older than LegacyEvery, or when the
// target has no grade yet (or one under older rules), so an upgrade grades
// every target on its next check instead of a day later; the caller sets
// req.Legacy to test anyway (Check now, Test without saving).
func (s *Service) ProbeRequest(ctx context.Context, t Target, st config.Settings) (probe.Request, error) {
	eff := t.Effective(st.Defaults)
	req := probe.Request{
		Host: t.Host, Port: t.Port, Protocol: t.Protocol, ServerName: t.ServerName, Trust: t.Trust,
		FirstOnly: !t.AllAddresses, Timeout: time.Duration(eff.TimeoutS) * time.Second, Retries: eff.Retries,
		AllowLocal: st.General.AllowLocal, Now: s.Now,
		Legacy: !t.SkipLegacy && !t.IsSSH() && (s.now().Sub(time.Unix(t.LegacyChecked, 0)) >= LegacyEvery-legacySlack || t.Grade == "" || t.GradeRules < check.GradeRules),
	}
	if t.Trust == probe.TrustBundle {
		p, err := s.BundlePool(ctx, t.BundleID)
		if err != nil {
			return req, err
		}
		req.Roots = p
	}
	return req, nil
}

// Evaluate runs the checks for a target against a probe result without
// storing anything; Apply and the "Test without saving" preview share it.
func (s *Service) Evaluate(ctx context.Context, t Target, r probe.Result, st config.Settings) (check.Outcome, error) {
	prev := check.Previous{
		LeafFP: t.CurrentFP, FailStreak: t.FailStreak, OkStreak: t.OkStreak, DNSFail: t.DNSFail, DNSOk: t.DNSOk,
		Open: map[check.Kind]bool{}, Grade: t.Grade,
	}
	if t.CurrentFP != "" {
		if c, err := s.Certificate(ctx, t.CurrentFP); err == nil {
			prev.IssuerOrg, prev.IssuerCN, prev.SANs = c.IssuerOrg, c.IssuerCN, c.SANs
			if b, _ := pem.Decode([]byte(c.PEM)); b != nil {
				if leaf, err := x509.ParseCertificate(b.Bytes); err == nil {
					info := probe.Describe(leaf)
					prev.Leaf = &info
				}
			}
		}
		if t.ID != 0 {
			var err error
			if prev.Inter, err = s.servedIntermediate(ctx, t.ID, t.CurrentFP); err != nil {
				return check.Outcome{}, err
			}
		}
	}
	if t.ID != 0 {
		rows, err := s.DB.R.QueryContext(ctx, "SELECT kind FROM findings WHERE target_id = ? AND resolved_at = 0", t.ID)
		if err != nil {
			return check.Outcome{}, err
		}
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				_ = rows.Close()
				return check.Outcome{}, err
			}
			prev.Open[check.Kind(k)] = true
		}
		_ = rows.Close()
		if prev.Recent, err = s.recentLeaves(ctx, t.ID); err != nil {
			return check.Outcome{}, err
		}
		if prev.Open[check.Revoked] {
			if err := s.DB.R.QueryRowContext(ctx, "SELECT fingerprint FROM findings WHERE target_id = ? AND kind = ? AND resolved_at = 0",
				t.ID, string(check.Revoked)).Scan(&prev.RevokedFP); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return check.Outcome{}, err
			}
		}
	}
	var err error
	if prev.CRL, err = s.crlStatus(ctx, r); err != nil {
		return check.Outcome{}, err
	}
	eff := t.Effective(st.Defaults)
	ct := check.Target{
		Trust: t.Trust, ServerName: t.ServerName, Warn: t.WarnDays, Crit: t.CritDays, WarnPct: t.WarnPct, CritPct: t.CritPct,
		Manual: checkThresholds(st.Defaults.Manual), Managed: checkThresholds(st.Defaults.Managed), RenewalPoint: eff.RenewalPct,
		RenewalManaged: t.RenewalManaged, RenewalSet: t.RenewalSet, ExpectedIssuer: t.ExpectedIssuer,
		Debounce: eff.Debounce, PinnedFP: t.PinnedFP, SkipLegacy: t.SkipLegacy,
	}
	return check.Evaluate(ct, prev, r, s.now()), nil
}

func checkThresholds(th config.Thresholds) check.Thresholds {
	return check.Thresholds{Warn: th.WarnDays, Crit: th.CritDays, WarnPct: th.WarnPct, CritPct: th.CritPct}
}

// servedIntermediate is the certificate last served after leaf fp on the
// target, for the diff of a change; zero when none was.
func (s *Service) servedIntermediate(ctx context.Context, targetID int64, fp string) (check.Intermediate, error) {
	var chain string
	err := s.DB.R.QueryRowContext(ctx, "SELECT chain FROM observations WHERE target_id = ? AND leaf_fp = ? ORDER BY id DESC LIMIT 1", targetID, fp).Scan(&chain)
	if errors.Is(err, sql.ErrNoRows) {
		return check.Intermediate{}, nil
	}
	if err != nil {
		return check.Intermediate{}, err
	}
	var fps []string
	_ = json.Unmarshal([]byte(chain), &fps)
	if len(fps) < 2 || strings.HasPrefix(fps[1], "root:") {
		return check.Intermediate{}, nil
	}
	in := check.Intermediate{FP: fps[1]}
	if c, err := s.Certificate(ctx, fps[1]); err == nil {
		in.CN = c.SubjectCN
	}
	return in, nil
}

// RecentLeaves is how far back a leaf served at any address of a target
// still counts as known: a balancer member that was briefly down coming
// back with its certificate is not a change.
const RecentLeaves = 24 * time.Hour

func (s *Service) recentLeaves(ctx context.Context, targetID int64) (map[string]bool, error) {
	rows, err := s.DB.R.QueryContext(ctx, "SELECT DISTINCT leaf_fp FROM observations WHERE target_id = ? AND checked_at >= ? AND leaf_fp != ''",
		targetID, s.now().Add(-RecentLeaves).Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]bool{}
	for rows.Next() {
		var fp string
		if err := rows.Scan(&fp); err != nil {
			return nil, err
		}
		m[fp] = true
	}
	return m, rows.Err()
}

func newCheckID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// recipients returns the channels a target alerts to.
func (s *Service) recipients(ctx context.Context, t Target) ([]notify.Channel, error) {
	all, err := s.Channels.Enabled(ctx)
	if err != nil {
		return nil, err
	}
	if t.AllChannels {
		return all, nil
	}
	want := map[int64]bool{}
	for _, id := range t.ChannelIDs {
		want[id] = true
	}
	var out []notify.Channel
	for _, c := range all {
		if want[c.ID] {
			out = append(out, c)
		}
	}
	return out, nil
}

// TargetLink is the UI URL of a target.
func (s *Service) TargetLink(st config.Settings, id int64) string {
	if st.General.BaseURL == "" {
		return ""
	}
	return fmt.Sprintf("%s/targets/%d", st.General.BaseURL, id)
}

// CheckSummary is what one Apply changed, for the check log: it answers
// "why did (or didn't) this alert".
type CheckSummary struct {
	CheckID   string
	Status    string
	Opened    []check.Kind
	Escalated []check.Kind
	Resolved  []check.Kind
	Events    []check.Kind
	Waiting   []check.Kind // failing, held back by the debounce
	Queued    int          // alerts queued
	// BelowFloor counts alerts not queued to a channel because the
	// finding's severity is under the channel's floor.
	BelowFloor int
	Channels   int // channels the target alerts to
}

// LogAttrs returns the summary as log attributes.
func (c CheckSummary) LogAttrs() []any {
	return []any{"check_id", c.CheckID, "status", c.Status, "opened", c.Opened, "escalated", c.Escalated, "resolved", c.Resolved,
		"events", c.Events, "waiting", c.Waiting, "alerts_queued", c.Queued, "below_floor", c.BelowFloor, "channels", c.Channels}
}

// Apply stores one probe result: certificates, observations, finding
// transitions with their alerts, and the target's new state.
func (s *Service) Apply(ctx context.Context, t Target, r probe.Result) (CheckSummary, error) {
	st := s.CurrentSettings(ctx)
	// Evaluate reads the open findings before the transaction. That is
	// safe: one target is checked at a time, and applyFindingsTx works from
	// the findings open inside the transaction, so a finding acknowledged
	// (resolved) meanwhile is not reopened by being kept.
	out, err := s.Evaluate(ctx, t, r, st)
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
	if err := storeObservationsTx(ctx, tx, t.ID, t.NodeID, sum.CheckID, r, out, checkedAt.Unix(), now.Unix()); err != nil {
		return sum, err
	}
	al := s.outcomeAlerter(tx, st, t, chans, out, now)
	if err := applyFindingsTx(ctx, tx, t.ID, out, al, &sum, now.Unix()); err != nil {
		return sum, err
	}
	sum.Queued, sum.BelowFloor = al.queued, al.belowFloor
	if err := updateTargetTx(ctx, tx, t, r, out, st, sum.CheckID, checkedAt.Unix(), now); err != nil {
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
	if out.Answered && out.LeafFP != t.CurrentFP {
		// A new certificate may be one a domain watch is waiting for.
		if err := s.MatchIssuances(ctx, out.LeafFP); err != nil && s.Log != nil {
			s.Log.Warn("ct match", "err", err)
		}
	}
	return sum, nil
}

// storeObservationsTx stores the certificates seen and one observation per
// address (and per skipped IPv6 address, or one for a DNS failure), with the
// node the probe ran on (0: this server).
func storeObservationsTx(ctx context.Context, tx *sql.Tx, targetID, nodeID int64, checkID string, r probe.Result, out check.Outcome, checkedAt, now int64) error {
	node := nullID(nodeID)
	for _, a := range r.Addresses {
		var chain []string
		leafFP := ""
		for i, c := range a.Chain {
			info := probe.Describe(c)
			if err := storeCert(ctx, tx, info, now); err != nil {
				return err
			}
			chain = append(chain, info.Fingerprint)
			if i == 0 {
				leafFP = info.Fingerprint
			}
		}
		// Store the root that completed verification too, so the chain view
		// can show it.
		if len(a.VerifiedChain) > len(a.Chain) {
			root := a.VerifiedChain[len(a.VerifiedChain)-1]
			info := probe.Describe(root)
			if err := storeCert(ctx, tx, info, now); err != nil {
				return err
			}
			chain = append(chain, "root:"+info.Fingerprint)
		}
		cj, _ := json.Marshal(chain)
		status := out.Addresses[a.IP].Status
		if status == "" {
			status = "error"
		}
		errText := a.Error
		if a.ErrorKind == probe.ErrRefused && errText == "" {
			errText = "address not allowed"
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO observations(target_id, check_id, address, checked_at, status, tls_version, cipher,
			leaf_fp, chain, verified, verify_error, error, duration_ms, node_id, ocsp, kex_group) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			targetID, checkID, a.IP, checkedAt, status, a.TLSVersion, a.Cipher, leafFP, string(cj), a.Verified, a.VerifyError,
			errText, a.Duration.Milliseconds(), node, probe.StapleOf(a).Status, a.Group); err != nil {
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

// applyFindingsTx moves the target's findings to the outcome: opens new
// ones, updates (and on a higher severity escalates) open ones, resolves
// the ones neither opened nor kept, and records events as resolved
// findings. Alerts go through al; sum records the transitions.
func applyFindingsTx(ctx context.Context, tx *sql.Tx, targetID int64, out check.Outcome, al *alerter, sum *CheckSummary, now int64) error {
	open, err := openFindingsTx(ctx, tx, targetID)
	if err != nil {
		return err
	}
	want := map[check.Kind]bool{}
	for _, k := range out.Keep {
		want[k] = true
	}
	expiredNow := false
	for _, f := range out.Open {
		want[f.Kind] = true
		expiredNow = expiredNow || f.Kind == check.Expired
	}
	// While renewal_overdue is open it speaks for a warning-level expiring:
	// one alert, not two. Escalation to critical still alerts.
	overdue := want[check.RenewalOverdue]
	for _, cf := range out.Open {
		if old, ok := open[cf.Kind]; ok {
			if _, err := tx.ExecContext(ctx, "UPDATE findings SET severity=?, details=?, fingerprint=?, days_left=? WHERE id=?",
				string(cf.Severity), cf.Details, cf.Fingerprint, nullInt(cf.DaysLeft), old.ID); err != nil {
				return err
			}
			if cf.Severity.Rank() > old.Severity.Rank() {
				old.Severity, old.Details, old.DaysLeft = cf.Severity, cf.Details, cf.DaysLeft
				if err := al.send(ctx, old, notify.EventEscalate); err != nil {
					return err
				}
				// An acknowledgement covers the severity it was given for.
				if _, err := tx.ExecContext(ctx, "UPDATE findings SET last_alert_at=?, ack_by='', ack_at=0, ack_until=0, ack_comment='' WHERE id=?", now, old.ID); err != nil {
					return err
				}
				sum.Escalated = append(sum.Escalated, cf.Kind)
			}
			continue
		}
		nf, err := insertFindingTx(ctx, tx, targetID, cf, now, 0)
		if err != nil {
			return err
		}
		sum.Opened = append(sum.Opened, cf.Kind)
		if overdue && cf.Kind == check.Expiring && cf.Severity == check.Warning || cf.Kind.Silent() {
			continue
		}
		if err := al.send(ctx, nf, notify.EventOpen); err != nil {
			return err
		}
	}
	for kind, f := range open {
		if want[kind] {
			continue
		}
		if _, err := tx.ExecContext(ctx, "UPDATE findings SET resolved_at=? WHERE id=?", now, f.ID); err != nil {
			return err
		}
		sum.Resolved = append(sum.Resolved, kind)
		// An expiring certificate that has now expired is not a recovery.
		if kind == check.Expiring && expiredNow {
			continue
		}
		if err := al.recover(ctx, f); err != nil {
			return err
		}
	}
	for _, ev := range out.Events {
		nf, err := insertFindingTx(ctx, tx, targetID, ev, now, now)
		if err != nil {
			return err
		}
		if err := al.send(ctx, nf, notify.EventOpen); err != nil {
			return err
		}
		sum.Events = append(sum.Events, ev.Kind)
	}
	return nil
}

// insertFindingTx stores a new finding; resolved is 0 for an open one.
func insertFindingTx(ctx context.Context, tx *sql.Tx, targetID int64, cf check.Finding, now, resolved int64) (Finding, error) {
	res, err := tx.ExecContext(ctx, `INSERT INTO findings(target_id, kind, severity, opened_at, resolved_at, details, fingerprint, days_left, last_alert_at)
		VALUES(?,?,?,?,?,?,?,?,?)`, targetID, string(cf.Kind), string(cf.Severity), now, resolved, cf.Details, cf.Fingerprint, nullInt(cf.DaysLeft), now)
	if err != nil {
		return Finding{}, err
	}
	f := Finding{TargetID: targetID, Kind: cf.Kind, Severity: cf.Severity, Details: cf.Details, Fingerprint: cf.Fingerprint,
		DaysLeft: cf.DaysLeft, OpenedAt: now, ResolvedAt: resolved}
	f.ID, err = res.LastInsertId()
	return f, err
}

// updateTargetTx stores the target's new state: streaks, next slot and,
// when an address answered, the current certificate.
func updateTargetTx(ctx context.Context, tx *sql.Tx, t Target, r probe.Result, out check.Outcome, st config.Settings, checkID string, checkedAt int64, now time.Time) error {
	eff := t.Effective(st.Defaults)
	next := NextCheck(t.ID, time.Duration(eff.IntervalS)*time.Second, now)
	set := []string{"last_check=?", "last_check_id=?", "fail_streak=?", "ok_streak=?", "dns_fail_streak=?", "dns_ok_streak=?", "next_check=?", "last_error=?", "address_count=?"}
	args := []any{checkedAt, checkID, out.FailStreak, out.OkStreak, out.DNSFail, out.DNSOk, next.Unix(), out.Error, len(r.Addresses)}
	if out.Answered {
		set = append(set, "current_fp=?", "not_after=?", "tls_version=?")
		args = append(args, out.LeafFP, out.NotAfter.Unix(), out.TLSVersion)
		if !t.RenewalSet {
			set = append(set, "renewal_managed=?")
			args = append(args, out.RenewalManaged)
		}
	}
	if out.LegacyChecked {
		set = append(set, "legacy_checked=?", "legacy_accepted=?")
		args = append(args, checkedAt, strings.Join(out.Legacy, ","))
	}
	if out.GradeChecked {
		ct, err := json.Marshal(out.AddressGrades)
		if err != nil {
			return err
		}
		set = append(set, "grade=?", "grade_reasons=?", "grade_rules=?", "config_test=?", "pq=?")
		args = append(args, out.Grade, strings.Join(out.GradeReasons, "\n"), out.GradeRules, string(ct), out.PQ)
	}
	if out.PinFP != "" {
		// Learned on the first check: by this server or by the node the
		// target is probed from, named, so the target page can say whose
		// view the baseline is.
		src, by := PinServer, ""
		if t.NodeID != 0 {
			src, by = PinNode, t.NodeName
		}
		set = append(set, "pinned_fp=?", "pin_source=?", "pin_by=?", "pinned_at=?")
		args = append(args, out.PinFP, src, by, checkedAt)
	}
	args = append(args, t.ID)
	// #nosec G202 -- set holds the "column=?" literals above; the values are in args
	_, err := tx.ExecContext(ctx, "UPDATE targets SET "+strings.Join(set, ", ")+" WHERE id=?", args...)
	return err
}

// unchangedTx returns ErrStale when the target was disabled or edited since
// t was read, so a probe that ran meanwhile cannot reopen the findings that
// disabling resolved, store the old endpoint's certificate as current, or
// plan the next check by an interval that no longer applies. The revision
// counter catches a change in the same second as the read, which updated_at
// cannot; the identity columns are compared as well, so a database from
// before the counter is safe on the first run. A target moved to another
// node is a new vantage point and stale too.
func unchangedTx(ctx context.Context, tx *sql.Tx, t Target) error {
	var enabled bool
	var host, protocol, sni, trust string
	var port int
	var bundle, node sql.NullInt64
	var revision int64
	err := tx.QueryRowContext(ctx, "SELECT enabled, host, port, protocol, servername, trust_mode, bundle_id, node_id, revision FROM targets WHERE id = ?", t.ID).
		Scan(&enabled, &host, &port, &protocol, &sni, &trust, &bundle, &node, &revision)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !enabled || revision != t.Revision || host != t.Host || port != t.Port || protocol != string(t.Protocol) ||
		sni != t.ServerName || trust != string(t.Trust) || bundle.Int64 != t.BundleID || node.Int64 != t.NodeID {
		return ErrStale
	}
	return nil
}

// nullID stores an optional reference: 0 is NULL.
func nullID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

// noIPv6Route is the note on an AAAA record skipped for want of a route.
func noIPv6Route(nodeID int64) string {
	if nodeID != 0 {
		return "no IPv6 route from the node"
	}
	return "no IPv6 route from this host"
}

func openFindingsTx(ctx context.Context, tx *sql.Tx, targetID int64) (map[check.Kind]Finding, error) {
	rows, err := tx.QueryContext(ctx, "SELECT "+findingCols+" FROM findings f WHERE f.target_id = ? AND f.resolved_at = 0", targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[check.Kind]Finding{}
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		m[f.Kind] = f
	}
	return m, rows.Err()
}

// refreshStatusTx recomputes and stores a target's status from its state
// and open findings.
func (s *Service) refreshStatusTx(ctx context.Context, tx *sql.Tx, id int64) (string, error) {
	var enabled bool
	var lastCheck int64
	var failStreak, dnsFail int
	var lastError string
	if err := tx.QueryRowContext(ctx, "SELECT enabled, last_check, fail_streak, dns_fail_streak, last_error FROM targets WHERE id = ?", id).Scan(&enabled, &lastCheck, &failStreak, &dnsFail, &lastError); err != nil {
		return "", err
	}
	var open []check.Finding
	var acked []bool
	if enabled && lastCheck > 0 {
		now := s.now().Unix()
		rows, err := tx.QueryContext(ctx, "SELECT kind, severity, ack_at, ack_until FROM findings WHERE target_id = ? AND resolved_at = 0", id)
		if err != nil {
			return "", err
		}
		for rows.Next() {
			var f check.Finding
			var ackAt, ackUntil int64
			if err := rows.Scan(&f.Kind, &f.Severity, &ackAt, &ackUntil); err != nil {
				_ = rows.Close()
				return "", err
			}
			open = append(open, f)
			acked = append(acked, ackAt > 0 && (ackUntil == 0 || ackUntil > now))
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil {
			return "", err
		}
	}
	failing := failStreak > 0 || dnsFail > 0
	status := StatusOf(enabled, lastCheck > 0, failing, !failing && lastError != "", open, acked)
	_, err := tx.ExecContext(ctx, "UPDATE targets SET status = ? WHERE id = ?", status, id)
	return status, err
}

// StatusOf derives a target's status. failing is whether the last check
// reached no address: the target shows unreachable right away, while the
// finding and its alert wait for the debounce. partial is whether some
// address failed while others answered: the target is at least a warning.
// Critical certificate findings outrank unreachable; a warning that is
// only a certificate or issuer change is "changed". acked, when given,
// says per open finding whether an acknowledgement is in force: a target
// whose warnings are all acknowledged is "acknowledged", between warning
// and healthy, so an accepted risk leaves the warning count without the
// finding or the grade going anywhere. A critical finding, a failing
// address and a change finding never become acknowledged: the first two
// have nothing acknowledged, the third resolves when acknowledged.
func StatusOf(enabled, checked, failing, partial bool, open []check.Finding, acked []bool) string {
	switch {
	case !enabled:
		return StatusDisabled
	case !checked:
		return StatusPending
	}
	worst, changeOnly, unreachable, allAcked := 0, true, failing, true
	for i, f := range open {
		if f.Kind.Network() {
			unreachable = true
			continue
		}
		r := f.Severity.Rank()
		if r >= check.Warning.Rank() {
			if f.Kind != check.CertificateChanged && f.Kind != check.IssuerChanged && f.Kind != check.HostKeyChanged {
				changeOnly = false
			}
			if i >= len(acked) || !acked[i] {
				allAcked = false
			}
		}
		worst = max(worst, r)
	}
	switch {
	case worst == check.Critical.Rank():
		return StatusCritical
	case unreachable:
		return StatusUnreachable
	case worst == check.Warning.Rank() && allAcked && !changeOnly && !partial:
		return StatusAcknowledged
	case worst == check.Warning.Rank() && changeOnly && !partial:
		return StatusChanged
	case worst == check.Warning.Rank() || partial:
		return StatusWarning
	}
	return StatusHealthy
}
