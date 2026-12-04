package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sjoerd305/tlswatch/internal/caa"
	"github.com/sjoerd305/tlswatch/internal/check"
	"github.com/sjoerd305/tlswatch/internal/config"
	"github.com/sjoerd305/tlswatch/internal/ct"
	"github.com/sjoerd305/tlswatch/internal/notify"
	"github.com/sjoerd305/tlswatch/internal/usererr"
)

// Certificate Transparency watching. A domain watch is a name whose public
// issuance is followed through a source (see internal/ct); each issuance
// is matched against the certificates the targets serve, and one that no
// target serves is a finding on the watch. See the specification,
// "Certificate Transparency watching".

// Domain is one watched domain.
type Domain struct {
	ID          int64
	Name        string
	Subdomains  bool
	Tags        []string
	Notes       string
	AllChannels bool
	ChannelIDs  []int64
	Enabled     bool
	Cursor      string
	PolledAt    int64 // the last poll, whatever its outcome
	PolledOK    int64 // the last poll that succeeded
	PollError   string
	FailSince   int64
	CreatedAt   int64
	CreatedBy   string
	UpdatedAt   int64
	// CAA is the relevant CAA record set as last looked up, CAACheckedAt
	// when (0: never), CAAError why the last lookup failed.
	CAA          caa.Set
	CAACheckedAt int64
	CAAError     string

	// Joined for the list.
	Recent       int // issuances first seen in the last 30 days
	OpenFindings int
	Unexpected   int // open unexpected_certificate findings
	CAAOpen      int // open caa_violation findings
}

// Status is the watch's state for the list: disabled, failing, pending
// (never polled), unexpected (an open finding), or healthy.
func (d Domain) Status() string {
	switch {
	case !d.Enabled:
		return StatusDisabled
	case d.FailSince > 0 && d.PolledOK == 0, d.OpenFindings > d.Unexpected+d.CAAOpen:
		return StatusUnreachable
	case d.Unexpected > 0, d.CAAOpen > 0:
		return StatusWarning
	case d.PolledOK == 0:
		return StatusPending
	}
	return StatusHealthy
}

// Issuance states.
const (
	IssuanceKnown        = "known"
	IssuanceUnexpected   = "unexpected"
	IssuancePending      = "pending"
	IssuanceAcknowledged = "acknowledged"
)

// IssuanceStates lists the states, for chips.
var IssuanceStates = []string{IssuanceUnexpected, IssuancePending, IssuanceKnown, IssuanceAcknowledged}

// Issuance is one certificate for a watched domain as the logs published it.
type Issuance struct {
	ID         int64
	DomainID   int64
	SourceID   string
	IssuerCN   string
	IssuerOrg  string
	Serial     string
	Names      []string
	NotBefore  int64
	NotAfter   int64
	LogURL     string
	FirstSeen  int64
	State      string
	MatchedFP  string
	AckBy      string
	AckAt      int64
	AckComment string
	// CAA is the verdict of the CAA check ("" when not judged) and
	// CAADetail why a violation is one.
	CAA       string
	CAADetail string

	// Joined for display: the target serving the matched certificate.
	TargetID   int64
	TargetName string
	DomainName string
}

// Issuer is the issuer as shown: the organisation, else the CN.
func (i Issuance) Issuer() string {
	if i.IssuerOrg != "" {
		return i.IssuerOrg
	}
	return i.IssuerCN
}

// StateClass is the status colour of an issuance state.
func (i Issuance) StateClass() string {
	switch i.State {
	case IssuanceUnexpected:
		return "warn"
	case IssuancePending:
		return "info"
	case IssuanceAcknowledged:
		return "off"
	}
	return "ok"
}

// Search is the text the domain page's row filter matches.
func (i Issuance) Search() string {
	return strings.ToLower(strings.Join(i.Names, " ") + " " + i.Issuer() + " " + i.State + " " + i.TargetName)
}

// PendingHold is how long an issuance whose names and issuer match a
// target waits to be served before it is unexpected: the time an ACME
// client needs at most to deploy what it just obtained.
const PendingHold = 48 * time.Hour

// Backlog is how far back a new watch's first poll looks; those issuances
// are recorded as known, without findings.
const Backlog = 90 * 24 * time.Hour

// sourceFailAfter is how long polls may fail before ct_source_failed opens.
const sourceFailAfter = 24 * time.Hour

// pollRetry is how soon a failed poll is tried again, whatever the
// interval, so a transient error on a daily interval does not cost a day;
// a source that asks for more (Retry-After) gets more. pollGap is the
// pause between two polls of one run, so a run over many watches does not
// land on a free, shared service as a burst.
const (
	pollRetry = 15 * time.Minute
	pollGap   = 2 * time.Second
)

// ErrDomainExists is returned when a watch with the name exists.
var ErrDomainExists = usererr.New("A watch for this domain already exists")

const domainCols = `d.id, d.name, d.subdomains, d.tags, d.notes, d.all_channels, d.enabled, d.cursor, d.polled_at, d.polled_ok, d.poll_error, d.fail_since,
	d.created_at, d.created_by, d.updated_at, d.caa, d.caa_checked_at, d.caa_error,
	(SELECT COUNT(*) FROM issuances i WHERE i.domain_id = d.id AND i.first_seen >= ?1),
	(SELECT COUNT(*) FROM findings f WHERE f.domain_id = d.id AND f.resolved_at = 0),
	(SELECT COUNT(*) FROM findings f WHERE f.domain_id = d.id AND f.resolved_at = 0 AND f.kind = 'unexpected_certificate'),
	(SELECT COUNT(*) FROM findings f WHERE f.domain_id = d.id AND f.resolved_at = 0 AND f.kind = 'caa_violation')`

func scanDomain(r interface{ Scan(...any) error }) (Domain, error) {
	var d Domain
	var tags, caaSet string
	err := r.Scan(&d.ID, &d.Name, &d.Subdomains, &tags, &d.Notes, &d.AllChannels, &d.Enabled, &d.Cursor, &d.PolledAt, &d.PolledOK, &d.PollError, &d.FailSince,
		&d.CreatedAt, &d.CreatedBy, &d.UpdatedAt, &caaSet, &d.CAACheckedAt, &d.CAAError, &d.Recent, &d.OpenFindings, &d.Unexpected, &d.CAAOpen)
	if err != nil {
		return d, err
	}
	if caaSet != "" {
		_ = json.Unmarshal([]byte(caaSet), &d.CAA)
	}
	if tags != "" {
		d.Tags = strings.Split(tags, ",")
	}
	return d, nil
}

// Domains lists every watch, by name.
func (s *Service) Domains(ctx context.Context) ([]Domain, error) {
	since := s.now().Add(-30 * 24 * time.Hour).Unix()
	rows, err := s.DB.R.QueryContext(ctx, "SELECT "+domainCols+" FROM domains d ORDER BY d.name", since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Domain returns one watch with its channels.
func (s *Service) Domain(ctx context.Context, id int64) (Domain, error) {
	since := s.now().Add(-30 * 24 * time.Hour).Unix()
	d, err := scanDomain(s.DB.R.QueryRowContext(ctx, "SELECT "+domainCols+" FROM domains d WHERE d.id = ?2", since, id))
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	if err != nil {
		return d, err
	}
	rows, err := s.DB.R.QueryContext(ctx, "SELECT channel_id FROM domain_channels WHERE domain_id = ?", id)
	if err != nil {
		return d, err
	}
	defer rows.Close()
	for rows.Next() {
		var c int64
		if err := rows.Scan(&c); err != nil {
			return d, err
		}
		d.ChannelIDs = append(d.ChannelIDs, c)
	}
	return d, rows.Err()
}

// SaveDomain creates or updates a watch and returns its id. A changed name
// starts the watch over: the cursor and the issuances go.
func (s *Service) SaveDomain(ctx context.Context, d Domain, user string) (int64, error) {
	tx, err := s.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	id, err := s.saveDomainTx(ctx, tx, d, user)
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

func uniqueDomain(err error) error {
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return ErrDomainExists
	}
	return err
}

// SetDomainEnabled enables or disables a watch. Disabling resolves its
// open findings without recovery notices and stops its polls; enabling
// opens those of its unexpected issuances again.
func (s *Service) SetDomainEnabled(ctx context.Context, id int64, enabled bool) error {
	tx, err := s.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := s.now().Unix()
	res, err := tx.ExecContext(ctx, "UPDATE domains SET enabled = ?, updated_at = ? WHERE id = ?", enabled, now, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if !enabled {
		if _, err := tx.ExecContext(ctx, "UPDATE findings SET resolved_at = ? WHERE domain_id = ? AND resolved_at = 0", now, id); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if enabled {
		return s.reopenUnexpected(ctx, id)
	}
	return nil
}

// reopenUnexpected opens the findings of a watch's unexpected issuances
// again, after disabling closed them: the issuances did not change.
// Expired ones stay closed, as the sweep would close them.
func (s *Service) reopenUnexpected(ctx context.Context, id int64) error {
	d, err := s.Domain(ctx, id)
	if err != nil {
		return err
	}
	list, err := s.Issuances(ctx, id, 0)
	if err != nil {
		return err
	}
	loc := s.CurrentSettings(ctx).Location()
	for _, i := range list {
		if i.State != IssuanceUnexpected || i.NotAfter > 0 && i.NotAfter < s.now().Unix() {
			continue
		}
		if err := s.openDomainFinding(ctx, d, unexpectedFinding(i, "still unexpected when the watch was enabled again", loc), strconv.FormatInt(i.ID, 10)); err != nil {
			return err
		}
	}
	return s.reopenCAA(ctx, d, list)
}

// DomainDeleteImpact returns what deleting a watch removes.
func (s *Service) DomainDeleteImpact(ctx context.Context, id int64) (DeleteImpact, error) {
	var d DeleteImpact
	err := s.DB.R.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM issuances WHERE domain_id = ?1),
		(SELECT COUNT(*) FROM findings WHERE domain_id = ?1),
		(SELECT COUNT(*) FROM findings WHERE domain_id = ?1 AND resolved_at = 0),
		(SELECT COUNT(*) FROM alerts a JOIN findings f ON f.id = a.finding_id WHERE f.domain_id = ?1)`, id).
		Scan(&d.Observations, &d.Findings, &d.OpenFindings, &d.Alerts)
	return d, err
}

// DeleteDomain removes a watch with its issuances and findings.
func (s *Service) DeleteDomain(ctx context.Context, id int64) error {
	res, err := s.DB.W.ExecContext(ctx, "DELETE FROM domains WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DomainLink is the UI URL of a watch.
func (s *Service) DomainLink(st config.Settings, id int64) string {
	if st.General.BaseURL == "" {
		return ""
	}
	return fmt.Sprintf("%s/domains/%d", st.General.BaseURL, id)
}

const issuanceCols = `i.id, i.domain_id, i.source_id, i.issuer_cn, i.issuer_org, i.serial, i.names, i.not_before, i.not_after, i.log_url, i.first_seen, i.state,
	i.matched_fp, i.ack_by, i.ack_at, i.ack_comment, i.caa, i.caa_detail, COALESCE(t.id, 0), COALESCE(t.name, ''), d.name`

// issuanceFrom joins the watch and the target serving the matched
// certificate (one of them, by id).
const issuanceFrom = ` FROM issuances i JOIN domains d ON d.id = i.domain_id
	LEFT JOIN targets t ON t.id = (SELECT MIN(id) FROM targets WHERE current_fp = i.matched_fp AND i.matched_fp != '') `

func scanIssuance(r interface{ Scan(...any) error }) (Issuance, error) {
	var i Issuance
	var names string
	err := r.Scan(&i.ID, &i.DomainID, &i.SourceID, &i.IssuerCN, &i.IssuerOrg, &i.Serial, &names, &i.NotBefore, &i.NotAfter, &i.LogURL, &i.FirstSeen, &i.State,
		&i.MatchedFP, &i.AckBy, &i.AckAt, &i.AckComment, &i.CAA, &i.CAADetail, &i.TargetID, &i.TargetName, &i.DomainName)
	if err != nil {
		return i, err
	}
	if names != "" {
		_ = json.Unmarshal([]byte(names), &i.Names)
	}
	return i, nil
}

// Issuances lists a watch's issuances, newest first; since limits them to
// those first seen at or after it (0: all).
func (s *Service) Issuances(ctx context.Context, domainID int64, since int64) ([]Issuance, error) {
	q := "SELECT " + issuanceCols + issuanceFrom + " WHERE 1=1"
	var args []any
	if domainID != 0 {
		q += " AND i.domain_id = ?"
		args = append(args, domainID)
	}
	if since > 0 {
		q += " AND i.first_seen >= ?"
		args = append(args, since)
	}
	rows, err := s.DB.R.QueryContext(ctx, q+" ORDER BY i.first_seen DESC, i.id DESC", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Issuance
	for rows.Next() {
		i, err := scanIssuance(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// Issuance returns one issuance.
func (s *Service) Issuance(ctx context.Context, id int64) (Issuance, error) {
	i, err := scanIssuance(s.DB.R.QueryRowContext(ctx, "SELECT "+issuanceCols+issuanceFrom+" WHERE i.id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return i, ErrNotFound
	}
	return i, err
}

// ctSource builds the configured source. Tests set CTClient and CTBase.
func (s *Service) ctSource(st config.Settings) (ct.Source, error) {
	src, err := ct.New(st.CT.Source, st.CT.APIKey, s.CTClient)
	if err != nil {
		return nil, err
	}
	if s.CTBase != "" {
		switch v := src.(type) {
		case *ct.CertSpotter:
			v.BaseURL = s.CTBase
		case *ct.CrtSh:
			v.BaseURL = s.CTBase
		}
	}
	return src, nil
}

// DomainDue reports whether a watch is due for a poll: never polled, or
// the interval has passed. A per-watch jitter of up to a quarter of the
// interval spreads the watches over it, so they do not all come due in
// the same minute; after a failure polled_at is set so that the retry
// comes sooner (see pollFailed).
func (s *Service) DomainDue(d Domain, st config.Settings, now time.Time) bool {
	if !d.Enabled {
		return false
	}
	if d.PolledAt == 0 {
		return true
	}
	every := time.Duration(st.CT.IntervalS) * time.Second
	h := fnv.New32a()
	_, _ = h.Write([]byte(d.Name))
	jitter := time.Duration(h.Sum32()%uint32(every/4/time.Second+1)) * time.Second // #nosec G115 -- at most a quarter of the interval
	if d.FailSince > 0 {
		jitter = 0
	}
	return now.Sub(time.Unix(d.PolledAt, 0)) >= every-time.Minute+jitter
}

// PollDomains polls every watch that is due and then sweeps the pending
// issuances. It is the hourly housekeeping of the watches; errors of one
// watch are logged and recorded on it, not returned.
func (s *Service) PollDomains(ctx context.Context) error {
	st := s.CurrentSettings(ctx)
	ds, err := s.Domains(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	polled := 0
	for _, d := range ds {
		if !s.DomainDue(d, st, now) {
			continue
		}
		if polled > 0 {
			// One poll at a time, a breath apart: the sources are free
			// services shared with everyone, and a burst is how one gets
			// a 429 or a 502.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(pollGap):
			}
		}
		polled++
		if err := s.PollDomain(ctx, d.ID); err != nil && s.Log != nil {
			s.Log.Warn("ct poll", "domain", d.Name, "err", err)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return s.SweepIssuances(ctx)
}

// PollDomain asks the source for the issuances of one watch since its
// cursor, records them, and keeps the watch's poll state. A failing source
// opens ct_source_failed after a day; a successful poll resolves it.
func (s *Service) PollDomain(ctx context.Context, id int64) error {
	d, err := s.Domain(ctx, id)
	if err != nil {
		return err
	}
	st := s.CurrentSettings(ctx)
	now := s.now()
	src, err := s.ctSource(st)
	if err != nil {
		return s.pollFailed(ctx, d, now, err)
	}
	found, cursor, err := src.Issuances(ctx, d.Name, d.Subdomains, d.Cursor)
	// The source can take a while; the watch may be gone meanwhile.
	if same, serr := s.stillWatched(ctx, d); serr != nil || !same {
		return serr
	}
	if err != nil {
		return s.pollFailed(ctx, d, now, err)
	}
	backlog := d.Cursor == "" && d.PolledOK == 0
	// The CAA records as they are now judge this poll's new issuances.
	set := s.refreshCAA(ctx, d)
	if err := s.recordIssuances(ctx, d, found, backlog, set, now); err != nil {
		return err
	}
	if _, err := s.DB.W.ExecContext(ctx, "UPDATE domains SET cursor = ?, polled_at = ?, polled_ok = ?, poll_error = '', fail_since = 0 WHERE id = ?",
		cursor, now.Unix(), now.Unix(), d.ID); err != nil {
		return err
	}
	return s.resolveDomainFinding(ctx, d, check.CTSourceFailed, true)
}

// stillWatched reports whether the watch d is still the one stored under
// its ID. A watch deleted while a poll ran gives its ID to the next one
// added (SQLite reuses the highest rowid), and that watch must not get the
// old one's issuances.
func (s *Service) stillWatched(ctx context.Context, d Domain) (bool, error) {
	cur, err := s.Domain(ctx, d.ID)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return cur.Name == d.Name && cur.CreatedAt == d.CreatedAt, nil
}

// pollFailed records a failed poll and, after a day of failures, opens
// ct_source_failed on the watch. The retry comes after pollRetry, or after
// what a rate-limiting source asked for, whichever is longer; polled_at is
// set back so that DomainDue sees it due then.
func (s *Service) pollFailed(ctx context.Context, d Domain, now time.Time, cause error) error {
	since := d.FailSince
	if since == 0 {
		since = now.Unix()
	}
	retry := pollRetry
	var ra *ct.RetryAfterError
	if errors.As(cause, &ra) && ra.After > retry {
		retry = ra.After
	}
	st := s.CurrentSettings(ctx)
	every := time.Duration(st.CT.IntervalS) * time.Second
	if retry > every {
		retry = every
	}
	polled := now.Add(retry + time.Minute - every).Unix()
	msg := cause.Error()
	if len(msg) > 300 {
		msg = msg[:300]
	}
	if _, err := s.DB.W.ExecContext(ctx, "UPDATE domains SET polled_at = ?, poll_error = ?, fail_since = ? WHERE id = ?", polled, msg, since, d.ID); err != nil {
		return err
	}
	if now.Unix()-since >= int64(sourceFailAfter/time.Second) {
		f := check.Finding{Kind: check.CTSourceFailed, Severity: check.Warning,
			Details: fmt.Sprintf("%s has answered no poll since %s: %s", ct.Label(s.CurrentSettings(ctx).CT.Source), time.Unix(since, 0).In(s.CurrentSettings(ctx).Location()).Format("2006-01-02 15:04"), msg)}
		if err := s.openDomainFinding(ctx, d, f, ""); err != nil {
			return err
		}
	}
	return cause
}

// recordIssuances stores issuances the source returned that are new to
// the watch, in the state the matching rules give them. A first poll's
// backlog is recorded as known, within the backlog window, and opens no
// finding. Each new issuance is judged against set, the watch's CAA
// records (nil: the lookup failed), and a violation opens caa_violation.
func (s *Service) recordIssuances(ctx context.Context, d Domain, found []ct.Issuance, backlog bool, set *caa.Set, now time.Time) error {
	if len(found) == 0 {
		return nil
	}
	caaCache := map[string]caa.Set{}
	ts, err := s.Targets(ctx)
	if err != nil {
		return err
	}
	for _, in := range found {
		if backlog && in.NotBefore.Before(now.Add(-Backlog)) {
			continue
		}
		if in.Serial == "" || in.IssuerCN == "" && in.IssuerOrg == "" {
			continue
		}
		var exists int
		if err := s.DB.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM issuances WHERE domain_id = ? AND issuer_cn = ? AND serial = ?", d.ID, in.IssuerCN, in.Serial).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			continue
		}
		fp, _ := s.servedCertificate(ctx, in.IssuerCN, in.Serial)
		state := IssuanceUnexpected
		switch {
		case fp != "":
			state = IssuanceKnown
		case backlog, !in.NotAfter.IsZero() && in.NotAfter.Before(now):
			state = IssuanceKnown
		case renewalExpected(d, in, ts):
			state = IssuancePending
		}
		names, _ := json.Marshal(in.Names)
		res, err := s.DB.W.ExecContext(ctx, `INSERT INTO issuances(domain_id, source_id, issuer_cn, issuer_org, serial, names, not_before, not_after, log_url, first_seen, state, matched_fp)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, d.ID, in.ID, in.IssuerCN, in.IssuerOrg, in.Serial, string(names), unixOrZero(in.NotBefore), unixOrZero(in.NotAfter), in.LogURL, now.Unix(), state, fp)
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		if !backlog && (in.NotAfter.IsZero() || in.NotAfter.After(now)) {
			verdict, why := CAALookupFailed, d.CAAError
			if set != nil {
				verdict, why = s.judgeCAA(ctx, d, *set, in, caaCache)
			}
			if err := s.recordCAA(ctx, d, id, verdict, why); err != nil {
				return err
			}
		}
		if state == IssuanceUnexpected {
			i := Issuance{ID: id, DomainID: d.ID, IssuerCN: in.IssuerCN, IssuerOrg: in.IssuerOrg, Names: in.Names, NotBefore: unixOrZero(in.NotBefore), LogURL: in.LogURL}
			if err := s.openDomainFinding(ctx, d, unexpectedFinding(i, "no target serves it", s.CurrentSettings(ctx).Location()), strconv.FormatInt(id, 10)); err != nil {
				return err
			}
		}
	}
	return nil
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// servedCertificate finds a certificate in the inventory by issuer CN and
// serial, the two fields a precertificate and its certificate share.
func (s *Service) servedCertificate(ctx context.Context, issuerCN, serial string) (string, error) {
	var fp string
	err := s.DB.R.QueryRowContext(ctx, "SELECT fingerprint FROM certificates WHERE serial = ? AND issuer_cn = ? COLLATE NOCASE LIMIT 1", ct.SerialHex(serial), issuerCN).Scan(&fp)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return fp, err
}

// renewalExpected reports whether an issuance looks like a renewal on its
// way to a target: every name under the watched domain is covered by an
// enabled target, and the issuer is the one that target serves today.
func renewalExpected(d Domain, in ct.Issuance, ts []Target) bool {
	judged := 0
	for _, name := range in.Names {
		if !ct.Under(name, d.Name, d.Subdomains) {
			continue
		}
		judged++
		covered := false
		for _, t := range ts {
			if !t.Enabled || t.Cert == nil {
				continue
			}
			host := t.ServerName
			if host == "" {
				host = t.Host
			}
			if !ct.Covers(name, host) && !ct.Covers(name, t.Host) {
				continue
			}
			if strings.EqualFold(t.Cert.IssuerCN, in.IssuerCN) || in.IssuerOrg != "" && strings.EqualFold(t.Cert.IssuerOrg, in.IssuerOrg) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return judged > 0
}

// unexpectedFinding is the finding text for an issuance.
func unexpectedFinding(i Issuance, why string, loc *time.Location) check.Finding {
	when := "recently"
	if i.NotBefore > 0 {
		when = "on " + time.Unix(i.NotBefore, 0).In(loc).Format("2 Jan")
	}
	return check.Finding{Kind: check.UnexpectedCertificate, Severity: check.Warning,
		Details: fmt.Sprintf("a certificate for %s was issued by %s %s and %s", someNames(i.Names), i.Issuer(), when, why)}
}

// someNames lists names for a finding: the first few, and how many more,
// so a certificate with hundreds of names does not make an alert of pages.
func someNames(names []string) string {
	const show, maxLen = 12, 600
	var b strings.Builder
	n := 0
	for ; n < len(names) && n < show && b.Len()+len(names[n]) < maxLen; n++ {
		if n > 0 {
			b.WriteString(", ")
		}
		b.WriteString(names[n])
	}
	if rest := len(names) - n; rest > 0 {
		fmt.Fprintf(&b, " and %d more", rest)
	}
	return b.String()
}

// SweepIssuances moves pending issuances past their hold to unexpected,
// closes the findings of expired ones silently, and matches what a check
// may have brought in meanwhile.
func (s *Service) SweepIssuances(ctx context.Context) error {
	now := s.now()
	rows, err := s.DB.R.QueryContext(ctx, "SELECT "+issuanceCols+issuanceFrom+" WHERE i.state IN ('pending', 'unexpected') AND NOT i.marked")
	if err != nil {
		return err
	}
	var list []Issuance
	for rows.Next() {
		i, err := scanIssuance(rows)
		if err != nil {
			_ = rows.Close()
			return err
		}
		list = append(list, i)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	st := s.CurrentSettings(ctx)
	for _, i := range list {
		if fp, _ := s.servedCertificate(ctx, i.IssuerCN, i.Serial); fp != "" {
			if err := s.issuanceServed(ctx, i, fp, st); err != nil {
				return err
			}
			continue
		}
		d, err := s.Domain(ctx, i.DomainID)
		if err != nil {
			return err
		}
		switch {
		case i.NotAfter > 0 && i.NotAfter < now.Unix():
			// Expired: whatever it was, it is over. A pending one never
			// becomes unexpected, an unexpected one's finding closes
			// without a notice; the issuance keeps its state as history.
			if err := s.resolveDomainFinding(ctx, d, check.UnexpectedCertificate, false, strconv.FormatInt(i.ID, 10)); err != nil {
				return err
			}
			if err := s.resolveDomainFinding(ctx, d, check.CAAViolation, false, strconv.FormatInt(i.ID, 10)); err != nil {
				return err
			}
		case i.State == IssuancePending && now.Sub(time.Unix(i.FirstSeen, 0)) >= PendingHold:
			if _, err := s.DB.W.ExecContext(ctx, "UPDATE issuances SET state = ? WHERE id = ?", IssuanceUnexpected, i.ID); err != nil {
				return err
			}
			if d.Enabled {
				if err := s.openDomainFinding(ctx, d, unexpectedFinding(i, "no target served it within two days", st.Location()), strconv.FormatInt(i.ID, 10)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// MatchIssuances is called when a check stores a certificate: an issuance
// waiting for it becomes known, and its finding, if any, resolves with a
// recovery notice.
func (s *Service) MatchIssuances(ctx context.Context, fp string) error {
	if fp == "" {
		return nil
	}
	c, err := s.Certificate(ctx, fp)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	rows, err := s.DB.R.QueryContext(ctx, "SELECT "+issuanceCols+issuanceFrom+" WHERE i.serial = ? AND i.issuer_cn = ? COLLATE NOCASE AND i.state IN ('pending', 'unexpected') AND NOT i.marked", c.Serial, c.IssuerCN)
	if err != nil {
		return err
	}
	var list []Issuance
	for rows.Next() {
		i, err := scanIssuance(rows)
		if err != nil {
			_ = rows.Close()
			return err
		}
		list = append(list, i)
	}
	_ = rows.Close()
	st := s.CurrentSettings(ctx)
	for _, i := range list {
		if err := s.issuanceServed(ctx, i, fp, st); err != nil {
			return err
		}
	}
	return nil
}

// issuanceServed marks an issuance known: a pending one is recorded as a
// quiet change, an unexpected one resolves its finding with a recovery
// notice, since the certificate turned out to be yours after all.
func (s *Service) issuanceServed(ctx context.Context, i Issuance, fp string, st config.Settings) error {
	if _, err := s.DB.W.ExecContext(ctx, "UPDATE issuances SET state = ?, matched_fp = ? WHERE id = ?", IssuanceKnown, fp, i.ID); err != nil {
		return err
	}
	d, err := s.Domain(ctx, i.DomainID)
	if err != nil {
		return err
	}
	now := s.now().Unix()
	if i.State == IssuancePending {
		_, err := s.DB.W.ExecContext(ctx, `INSERT INTO findings(domain_id, kind, severity, opened_at, resolved_at, details, fingerprint, last_alert_at) VALUES(?,?,?,?,?,?,?,?)`,
			d.ID, string(check.CertificateIssued), string(check.Info), now, now,
			fmt.Sprintf("%s issued by %s for %s, now served", i.Issuer(), i.Issuer(), strings.Join(i.Names, ", ")), strconv.FormatInt(i.ID, 10), now)
		return err
	}
	return s.resolveDomainFinding(ctx, d, check.UnexpectedCertificate, true, strconv.FormatInt(i.ID, 10))
}

// MarkUnexpected makes a known (or backlog) issuance unexpected by hand and
// opens its finding. The mark stands until it is acknowledged: a target
// serving the certificate does not undo it.
func (s *Service) MarkUnexpected(ctx context.Context, id int64) (Issuance, error) {
	i, err := s.Issuance(ctx, id)
	if err != nil {
		return i, err
	}
	if i.State == IssuanceUnexpected {
		return i, nil
	}
	d, err := s.Domain(ctx, i.DomainID)
	if err != nil {
		return i, err
	}
	if _, err := s.DB.W.ExecContext(ctx, "UPDATE issuances SET state = ?, marked = 1, matched_fp = '', ack_by = '', ack_at = 0, ack_comment = '' WHERE id = ?", IssuanceUnexpected, i.ID); err != nil {
		return i, err
	}
	if err := s.openDomainFinding(ctx, d, unexpectedFinding(i, "was marked unexpected", s.CurrentSettings(ctx).Location()), strconv.FormatInt(i.ID, 10)); err != nil {
		return i, err
	}
	return s.Issuance(ctx, id)
}

// AcknowledgeIssuance acknowledges an unexpected issuance: its finding is
// acknowledged (which resolves it) and the issuance keeps who and why.
func (s *Service) AcknowledgeIssuance(ctx context.Context, id int64, user, comment string) (Issuance, error) {
	i, err := s.Issuance(ctx, id)
	if err != nil {
		return i, err
	}
	var fid int64
	err = s.DB.R.QueryRowContext(ctx, "SELECT id FROM findings WHERE domain_id = ? AND kind = ? AND fingerprint = ? AND resolved_at = 0",
		i.DomainID, string(check.UnexpectedCertificate), strconv.FormatInt(i.ID, 10)).Scan(&fid)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if err := s.ackIssuanceRow(ctx, i.ID, user, comment); err != nil {
			return i, err
		}
	case err != nil:
		return i, err
	default:
		if _, err := s.Acknowledge(ctx, fid, user, time.Time{}, comment); err != nil {
			return i, err
		}
	}
	return s.Issuance(ctx, id)
}

// ackIssuanceRow records the acknowledgement on the issuance; Acknowledge
// calls it for a finding on a domain.
func (s *Service) ackIssuanceRow(ctx context.Context, id int64, user, comment string) error {
	_, err := s.DB.W.ExecContext(ctx, "UPDATE issuances SET state = ?, ack_by = ?, ack_at = ?, ack_comment = ? WHERE id = ?",
		IssuanceAcknowledged, user, s.now().Unix(), strings.TrimSpace(comment), id)
	return err
}

// domainRecipients returns the channels a watch alerts to.
func (s *Service) domainRecipients(ctx context.Context, d Domain) ([]notify.Channel, error) {
	all, err := s.Channels.Enabled(ctx)
	if err != nil {
		return nil, err
	}
	if d.AllChannels {
		return all, nil
	}
	want := map[int64]bool{}
	for _, id := range d.ChannelIDs {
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

func (s *Service) domainAlerter(tx *sql.Tx, st config.Settings, d Domain, chans []notify.Channel, now time.Time) *alerter {
	base := notify.AlertData{Domain: true, TargetName: d.Name, HostPort: "domain " + d.Name, Link: s.DomainLink(st, d.ID), Loc: st.Location()}
	return &alerter{tx: tx, chans: chans, now: now, base: base}
}

// openDomainFinding opens, or updates, a finding on a watch; ref is the
// issuance id for unexpected_certificate and "" for the one-per-kind
// findings. Opening alerts; an update of the text does not.
func (s *Service) openDomainFinding(ctx context.Context, d Domain, cf check.Finding, ref string) error {
	st := s.CurrentSettings(ctx)
	chans, err := s.domainRecipients(ctx, d)
	if err != nil {
		return err
	}
	now := s.now()
	tx, err := s.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	al := s.domainAlerter(tx, st, d, chans, now)
	old, err := scanFinding(tx.QueryRowContext(ctx, "SELECT "+findingCols+" FROM findings f WHERE f.domain_id = ? AND f.kind = ? AND f.fingerprint = ? AND f.resolved_at = 0", d.ID, string(cf.Kind), ref))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		res, err := tx.ExecContext(ctx, `INSERT INTO findings(domain_id, kind, severity, opened_at, details, fingerprint, last_alert_at) VALUES(?,?,?,?,?,?,?)`,
			d.ID, string(cf.Kind), string(cf.Severity), now.Unix(), cf.Details, ref, now.Unix())
		if err != nil {
			return err
		}
		f := Finding{DomainID: d.ID, Kind: cf.Kind, Severity: cf.Severity, Details: cf.Details, Fingerprint: ref, OpenedAt: now.Unix()}
		f.ID, _ = res.LastInsertId()
		if err := al.send(ctx, f, notify.EventOpen); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		if _, err := tx.ExecContext(ctx, "UPDATE findings SET details = ? WHERE id = ?", cf.Details, old.ID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if al.queued > 0 {
		s.wake()
	}
	return nil
}

// resolveDomainFinding resolves an open finding on a watch, with a
// recovery notice when notice is set; ref as for openDomainFinding.
func (s *Service) resolveDomainFinding(ctx context.Context, d Domain, kind check.Kind, notice bool, ref ...string) error {
	r := ""
	if len(ref) > 0 {
		r = ref[0]
	}
	f, err := scanFinding(s.DB.R.QueryRowContext(ctx, "SELECT "+findingCols+" FROM findings f WHERE f.domain_id = ? AND f.kind = ? AND f.fingerprint = ? AND f.resolved_at = 0", d.ID, string(kind), r))
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	now := s.now()
	tx, err := s.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE findings SET resolved_at = ? WHERE id = ? AND resolved_at = 0", now.Unix(), f.ID); err != nil {
		return err
	}
	al := s.domainAlerter(tx, s.CurrentSettings(ctx), d, nil, now)
	if notice {
		if err := al.recover(ctx, f); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if al.queued > 0 {
		s.wake()
	}
	return nil
}

// remindDomain queues a reminder for an open finding on a watch whose
// reminder interval (from Settings › Defaults) has passed.
func (s *Service) remindDomain(ctx context.Context, st config.Settings, f Finding, now time.Time) (int, error) {
	every := st.Defaults.RemindWarnS
	if f.Severity == check.Critical {
		every = st.Defaults.RemindCritS
	}
	if every <= 0 || f.LastAlertAt+int64(every) > now.Unix() {
		return 0, nil
	}
	d, err := s.Domain(ctx, f.DomainID)
	if err != nil || !d.Enabled {
		return 0, nil
	}
	chans, err := s.domainRecipients(ctx, d)
	if err != nil {
		return 0, err
	}
	tx, err := s.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	al := s.domainAlerter(tx, st, d, chans, now)
	if err := al.send(ctx, f, notify.EventRemind); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE findings SET last_alert_at = ? WHERE id = ?", now.Unix(), f.ID); err != nil {
		return 0, err
	}
	return al.queued, tx.Commit()
}

// TestCTSource polls one domain name through the configured source
// without storing anything, for the settings page's Test button.
func (s *Service) TestCTSource(ctx context.Context, st config.Settings, domain string) ([]ct.Issuance, error) {
	name, err := ct.ValidDomain(domain)
	if err != nil {
		return nil, usererr.Wrap(err)
	}
	src, err := s.ctSource(st)
	if err != nil {
		return nil, err
	}
	found, _, err := src.Issuances(ctx, name, true, "")
	if err != nil {
		return nil, err
	}
	sort.Slice(found, func(i, j int) bool { return found[i].NotBefore.After(found[j].NotBefore) })
	if len(found) > 10 {
		found = found[:10]
	}
	return found, nil
}

// IssuanceStats counts issuances by state and the last successful poll of
// each enabled watch, for /metrics.
func (s *Service) IssuanceStats(ctx context.Context) (map[string]int, []Domain, error) {
	by := map[string]int{}
	rows, err := s.DB.R.QueryContext(ctx, "SELECT state, COUNT(*) FROM issuances GROUP BY state")
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			_ = rows.Close()
			return nil, nil, err
		}
		by[k] = n
	}
	_ = rows.Close()
	ds, err := s.Domains(ctx)
	return by, ds, err
}

// ctClient is the HTTP client a source uses; nil means a default with a
// timeout. Tests point CTBase at a stub server.
var _ = http.DefaultClient

// UntargetedName is a name in an unexpired issuance that no enabled target
// covers, under the watch it was issued for.
type UntargetedName struct {
	Name     string
	Wildcard bool // listed, but not added as a target directly
	Issuer   string
	Issued   int64 // the latest issuance that names it
	DomainID int64
	Domain   string
	// Ignored names need no target, an operator decided; they are listed
	// apart and not counted.
	Ignored   bool
	IgnoredBy string
	IgnoredAt int64
}

// Untargeted lists, for each of the watches, every name under it in an
// unexpired issuance, whatever its state, that no enabled target covers by
// its host or server name, the ignored ones included and marked. A
// wildcard is covered by a target on a name it covers. The names are in
// the order of the watches and by name within one. The targets, the
// issuances and the ignored names are read once for all watches.
func (s *Service) Untargeted(ctx context.Context, ds ...Domain) ([]UntargetedName, error) {
	if len(ds) == 0 {
		return nil, nil
	}
	var only int64
	if len(ds) == 1 {
		only = ds[0].ID
	}
	is, err := s.Issuances(ctx, only, 0)
	if err != nil {
		return nil, err
	}
	ts, err := s.queryTargets(ctx, "t.enabled = 1", 0)
	if err != nil {
		return nil, err
	}
	ignored, err := s.ignoredNames(ctx)
	if err != nil {
		return nil, err
	}
	by := map[int64][]Issuance{}
	for _, i := range is {
		by[i.DomainID] = append(by[i.DomainID], i)
	}
	now := s.now().Unix()
	var out []UntargetedName
	for _, d := range ds {
		for _, u := range untargeted(d, by[d.ID], ts, now) {
			if ig, ok := ignored[u.Name]; ok {
				u.Ignored, u.IgnoredBy, u.IgnoredAt = true, ig.IgnoredBy, ig.IgnoredAt
			}
			out = append(out, u)
		}
	}
	return out, nil
}

// UntargetedNames are the names of one watch that still need a target:
// Untargeted without the ignored ones.
func (s *Service) UntargetedNames(ctx context.Context, d Domain) ([]UntargetedName, error) {
	all, err := s.Untargeted(ctx, d)
	if err != nil {
		return nil, err
	}
	out := all[:0]
	for _, u := range all {
		if !u.Ignored {
			out = append(out, u)
		}
	}
	return out, nil
}

// untargeted is the names of d's issuances that no target in ts covers.
func untargeted(d Domain, is []Issuance, ts []Target, now int64) []UntargetedName {
	covered := func(name string) bool {
		for _, t := range ts {
			if ct.Covers(name, t.Host) || t.ServerName != "" && ct.Covers(name, t.ServerName) {
				return true
			}
		}
		return false
	}
	found := map[string]UntargetedName{}
	for _, i := range is {
		issued := i.NotBefore
		if issued == 0 {
			issued = i.FirstSeen
		}
		if i.NotAfter > 0 && i.NotAfter < now {
			continue
		}
		for _, n := range i.Names {
			n = strings.ToLower(strings.TrimSuffix(n, "."))
			if !ct.Under(n, d.Name, d.Subdomains) || covered(n) {
				continue
			}
			if old, ok := found[n]; ok && old.Issued >= issued {
				continue
			}
			found[n] = UntargetedName{Name: n, Wildcard: strings.HasPrefix(n, "*."), Issuer: i.Issuer(), Issued: issued, DomainID: d.ID, Domain: d.Name}
		}
	}
	out := make([]UntargetedName, 0, len(found))
	for _, u := range found {
		out = append(out, u)
	}
	slices.SortFunc(out, func(a, b UntargetedName) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// ignoredNames reads the ignored names, by name.
func (s *Service) ignoredNames(ctx context.Context) (map[string]UntargetedName, error) {
	rows, err := s.DB.R.QueryContext(ctx, "SELECT name, ignored_by, ignored_at FROM ignored_names")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]UntargetedName{}
	for rows.Next() {
		var u UntargetedName
		if err := rows.Scan(&u.Name, &u.IgnoredBy, &u.IgnoredAt); err != nil {
			return nil, err
		}
		out[u.Name] = u
	}
	return out, rows.Err()
}

// IgnoreNames marks names as needing no target, so they leave the names
// without a target of every watch that covers them. Only a name that is
// listed there now is taken; the names newly ignored are returned.
func (s *Service) IgnoreNames(ctx context.Context, names []string, user string) ([]string, error) {
	ds, err := s.Domains(ctx)
	if err != nil {
		return nil, err
	}
	all, err := s.Untargeted(ctx, ds...)
	if err != nil {
		return nil, err
	}
	listed := map[string]bool{}
	for _, u := range all {
		if !u.Ignored {
			listed[u.Name] = true
		}
	}
	now := s.now().Unix()
	var done []string
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if !listed[n] {
			continue
		}
		listed[n] = false
		if _, err := s.DB.W.ExecContext(ctx, "INSERT OR IGNORE INTO ignored_names(name, ignored_by, ignored_at) VALUES(?,?,?)", n, user, now); err != nil {
			return done, err
		}
		done = append(done, n)
	}
	return done, nil
}

// RestoreNames makes ignored names count again; the names that were
// ignored are returned.
func (s *Service) RestoreNames(ctx context.Context, names []string) ([]string, error) {
	var done []string
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		res, err := s.DB.W.ExecContext(ctx, "DELETE FROM ignored_names WHERE name = ?", n)
		if err != nil {
			return done, err
		}
		if c, _ := res.RowsAffected(); c > 0 {
			done = append(done, n)
		}
	}
	return done, nil
}

// TargetNames are the names of an issuance that can become targets: those
// under the watched domain, without wildcards.
func (i Issuance) TargetNames(d Domain) []string {
	var out []string
	for _, n := range i.Names {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		if !strings.HasPrefix(n, "*.") && ct.Under(n, d.Name, d.Subdomains) && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}
