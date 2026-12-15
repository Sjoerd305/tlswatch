package notify

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/sjoerd305/tlswatch/internal/db"
)

// BatchDelay is how long a new alert waits so that alerts opened by the same
// run can be collapsed into one message per channel.
const BatchDelay = 15 * time.Second

// Enqueue adds an alert to the outbox within the caller's transaction.
func Enqueue(ctx context.Context, tx *sql.Tx, findingID, channelID int64, event string, m Message, now time.Time) error {
	var fid any
	if findingID != 0 {
		fid = findingID
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO alerts(finding_id, channel_id, event, created_at, next_attempt, subject, body, html)
		VALUES(?,?,?,?,?,?,?,?)`, fid, channelID, event, now.Unix(), now.Add(BatchDelay).Unix(), m.Subject, m.Body, m.HTML)
	return err
}

// backoff returns the delay before the next attempt after n failed attempts:
// 1 min, 5 min, 30 min, then hourly.
func backoff(n int) time.Duration {
	switch n {
	case 1:
		return time.Minute
	case 2:
		return 5 * time.Minute
	case 3:
		return 30 * time.Minute
	}
	return time.Hour
}

// GiveUpAfter is how long delivery is retried.
const GiveUpAfter = 24 * time.Hour

// Dispatcher delivers queued alerts.
type Dispatcher struct {
	DB       *db.DB
	Channels *Channels
	Now      func() time.Time
	Log      *slog.Logger
	// Link returns the URL of the findings page for collapsed messages.
	Link func(ctx context.Context) string
	// Finding describes a finding for the machine-readable part of a
	// single alert (the webhook payload); nil when it is gone.
	Finding func(ctx context.Context, id int64) *FindingRef
	// Senders overrides the transport per channel, for tests.
	Senders func(Channel) Sender

	wake  chan struct{}
	once  sync.Once
	mu    sync.Mutex              // guards busy, again and held, and is held while deliveries start
	busy  map[int64]chan struct{} // per channel being delivered to; closed when that ends
	held  bool                    // a restore runs: start no deliveries
	again map[int64]bool          // channels whose due alerts were left for later because they were busy
}

func (d *Dispatcher) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *Dispatcher) init() { d.once.Do(func() { d.wake = make(chan struct{}, 1) }) }

// Wake asks the dispatcher to look at the outbox soon.
func (d *Dispatcher) Wake() {
	d.init()
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// Run delivers alerts until ctx ends, then waits for the deliveries under
// way to record what they sent. It does not wait for them in between, so
// new alerts go out on the other channels while one hangs.
func (d *Dispatcher) Run(ctx context.Context) {
	d.init()
	var started sync.WaitGroup
	defer started.Wait()
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-d.wake:
		}
		// select picks at random when a wake and the end are both ready:
		// nothing new starts once ctx has ended.
		if ctx.Err() != nil {
			return
		}
		if err := d.start(ctx, &started); err != nil && ctx.Err() == nil {
			d.Log.Error("alert dispatch", "err", err)
		}
	}
}

type pending struct {
	id        int64
	createdAt int64
	attempts  int
	ref       string // references of the chats already reached
	msg       Message
}

// solo reports a channel kind that takes every alert on its own: one
// PagerDuty incident per finding is the point of it, and a webhook carries
// the alert's event and finding as fields a receiver can act on.
func solo(kind string) bool { return kind == KindPagerDuty || kind == KindWebhook }

// batchKey groups due alerts into one message: per channel, and per set of
// recipients already reached, so a retry skips exactly those. A digest is
// a message of its own (solo is its alert id), never a line in a batch,
// and so is every alert to a channel kind that is never batched.
type batchKey struct {
	channel   int64
	delivered string
	solo      int64
}

// Hold keeps deliveries from starting until release is called, while a
// restore replaces the database. It waits for the message each channel is
// sending, not for the rest of its queue, which stays in the outbox. When
// ctx ends first, nothing is held.
func (d *Dispatcher) Hold(ctx context.Context) (release func(), err error) {
	d.mu.Lock()
	d.held = true
	var under []chan struct{}
	for _, done := range d.busy {
		under = append(under, done)
	}
	d.mu.Unlock()
	release = func() {
		d.mu.Lock()
		d.held = false
		d.mu.Unlock()
		d.Wake()
	}
	for _, done := range under {
		select {
		case <-done:
		case <-ctx.Done():
			release()
			return nil, ctx.Err()
		}
	}
	return release, nil
}

func (d *Dispatcher) isHeld() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.held
}

// Flush sends every due alert and waits until that is done, except on the
// channels that are being delivered to already.
func (d *Dispatcher) Flush(ctx context.Context) error {
	var started sync.WaitGroup
	defer started.Wait()
	return d.start(ctx, &started)
}

// start begins sending every due alert, collapsed per channel, and adds
// the deliveries to started. Channels are served in parallel, and one still
// busy with an earlier delivery is left for a later start, so one that is
// down does not hold up another. The lock is held from reading the outbox
// until the channels are marked busy, so no alert is taken twice.
func (d *Dispatcher) start(ctx context.Context, started *sync.WaitGroup) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.held {
		return nil
	}
	now := d.now()
	kinds, err := d.channelKinds(ctx)
	if err != nil {
		return err
	}
	rows, err := d.DB.R.QueryContext(ctx, `SELECT id, channel_id, delivered, ref, created_at, attempts, subject, body, html, event, COALESCE(finding_id, 0) FROM alerts
		WHERE state = 'pending' AND next_attempt <= ? ORDER BY id`, now.Unix())
	if err != nil {
		return err
	}
	batches := map[batchKey][]pending{}
	var order []batchKey
	for rows.Next() {
		var p pending
		var k batchKey
		if err := rows.Scan(&p.id, &k.channel, &k.delivered, &p.ref, &p.createdAt, &p.attempts, &p.msg.Subject, &p.msg.Body, &p.msg.HTML,
			&p.msg.Event, &p.msg.FindingID); err != nil {
			_ = rows.Close()
			return err
		}
		if d.busy[k.channel] != nil {
			if d.again == nil {
				d.again = map[int64]bool{}
			}
			d.again[k.channel] = true
			continue
		}
		if p.msg.Event == EventDigest || solo(kinds[k.channel]) {
			k.solo = p.id
		}
		if _, ok := batches[k]; !ok {
			order = append(order, k)
		}
		batches[k] = append(batches[k], p)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	// Channels are served in parallel; the batches of one channel in turn.
	byChannel := map[int64][]batchKey{}
	for _, k := range order {
		byChannel[k.channel] = append(byChannel[k.channel], k)
	}
	if d.busy == nil {
		d.busy = map[int64]chan struct{}{}
	}
	for ch, keys := range byChannel {
		done := make(chan struct{})
		d.busy[ch] = done
		started.Add(1)
		go func() {
			defer started.Done()
			defer func() {
				d.mu.Lock()
				delete(d.busy, ch)
				again := d.again[ch]
				delete(d.again, ch)
				d.mu.Unlock()
				close(done)
				// Alerts that came due for this channel while it was busy
				// were left: look again now rather than at the next tick.
				if again {
					d.Wake()
				}
			}()
			for _, k := range keys {
				// What is left stays pending in the outbox.
				if ctx.Err() != nil || d.isHeld() {
					return
				}
				d.deliver(ctx, ch, k.delivered, batches[k])
			}
		}()
	}
	return nil
}

// channelKinds maps every channel to its kind.
func (d *Dispatcher) channelKinds(ctx context.Context) (map[int64]string, error) {
	rows, err := d.DB.R.QueryContext(ctx, "SELECT id, kind FROM channels")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[int64]string{}
	for rows.Next() {
		var id int64
		var k string
		if err := rows.Scan(&id, &k); err != nil {
			return nil, err
		}
		m[id] = k
	}
	return m, rows.Err()
}

// attempt is the outcome of sending one batch to one channel.
type attempt struct {
	err       error
	delivered string // recipients reached so far (multi-recipient channels)
	ref       string // the SMTP Message-ID, or "chat:message_id" per chat reached so far
	wait      time.Duration
	refused   string // recipients refused for good while others are retried
}

// deliver sends one batch to one channel and records the outcome on its
// alerts.
func (d *Dispatcher) deliver(ctx context.Context, chID int64, delivered string, ps []pending) {
	c, err := d.Channels.Get(ctx, chID)
	var a attempt
	switch {
	case err != nil:
		a = attempt{err: err, delivered: delivered, ref: ps[0].ref}
	case !c.Enabled:
		a = attempt{err: errDisabled, delivered: delivered, ref: ps[0].ref}
	default:
		a = d.send(ctx, c, delivered, ps)
	}
	// Record the outcome even when shutdown cancelled ctx meanwhile, so a
	// message that went out is not sent again.
	ids, gaveUp := d.record(context.WithoutCancel(ctx), a, ps)
	log := d.Log.With("channel_id", chID, "channel", c.Name, "alerts", ids, "ref", a.ref)
	switch {
	case a.err == nil:
		log.Info("alert delivered")
	case len(gaveUp) > 0:
		log.Error("alert delivery given up", "failed", gaveUp, "err", a.err)
	default:
		log.Warn("alert delivery failed, will retry", "attempt", ps[0].attempts+1, "err", a.err)
	}
}

// send combines the batch into one message and sends it, skipping the
// recipients already reached when the transport tracks them.
func (d *Dispatcher) send(ctx context.Context, c Channel, delivered string, ps []pending) attempt {
	msgs := make([]Message, len(ps))
	for i, p := range ps {
		msgs[i] = p.msg
	}
	link := ""
	if d.Link != nil && len(ps) > 1 {
		link = d.Link(ctx)
	}
	m := Combine(msgs, link)
	m.Ref = batchRef(ps)
	if len(ps) > 1 {
		// A batch is no single alert's event.
		m.Event, m.FindingID = "", 0
	} else if m.FindingID != 0 && d.Finding != nil {
		m.Finding = d.Finding(ctx, m.FindingID)
	}
	sctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	a := attempt{delivered: delivered}
	switch snd := d.sender(c).(type) {
	case PartialSender:
		var reached, refs []string
		reached, refs, a.err = snd.SendSkipping(sctx, m, splitList(delivered))
		a.delivered = joinList(append(splitList(delivered), reached...))
		a.ref = joinList(append(splitList(ps[0].ref), refs...))
	case RefSender:
		a.ref, a.err = snd.SendRef(sctx, m)
	default:
		if a.err = snd.Send(sctx, m); a.err == nil {
			a.ref = MessageID(m.Ref)
		}
	}
	if ra := (*RetryAfterError)(nil); errors.As(a.err, &ra) {
		a.wait = ra.After
	}
	if pr := (*PartialRefusal)(nil); errors.As(a.err, &pr) {
		a.refused = pr.Refused
	}
	return a
}

// batchRef is the delivery reference of a batch: the same on every
// attempt at the same alerts, so a receiver that got a message whose
// answer was lost (a timeout) can tell the retry is the same one. The
// creation time keeps it apart from alerts with the same IDs after a
// restore.
func batchRef(ps []pending) string {
	h := sha256.New()
	for _, p := range ps {
		fmt.Fprintf(h, "%d:%d,", p.id, p.createdAt)
	}
	return hex.EncodeToString(h.Sum(nil)[:12])
}

// record stores the attempt on every alert of the batch: sent, or pending
// with the next attempt after the backoff, or failed once retrying would
// pass GiveUpAfter or cannot help (a *PermanentError). It returns the alert IDs and those given up.
func (d *Dispatcher) record(ctx context.Context, a attempt, ps []pending) (ids, gaveUp []int64) {
	now := d.now()
	for _, p := range ps {
		ids = append(ids, p.id)
		var err error
		if a.err == nil {
			// Recipients refused for good on an earlier attempt stay
			// named on the alert, which went to the others.
			_, err = d.DB.W.ExecContext(ctx, `UPDATE alerts SET state='sent', sent_at=?, attempts=attempts+1, ref=?,
				error = CASE WHEN refused != '' THEN 'not delivered to ' || refused ELSE '' END WHERE id=?`, now.Unix(), a.ref, p.id)
		} else {
			n := p.attempts + 1
			next := now.Add(max(backoff(n), a.wait))
			state := "pending"
			var perm *PermanentError
			if a.err == errDisabled || errors.As(a.err, &perm) || next.After(time.Unix(p.createdAt, 0).Add(GiveUpAfter)) {
				state = "failed"
				gaveUp = append(gaveUp, p.id)
			}
			_, err = d.DB.W.ExecContext(ctx, `UPDATE alerts SET state=?, attempts=?, next_attempt=?, error=?, delivered=?, ref=?,
				refused = CASE WHEN ? = '' THEN refused WHEN refused = '' THEN ? ELSE refused || '; ' || ? END WHERE id=?`,
				state, n, next.Unix(), a.err.Error(), a.delivered, a.ref, a.refused, a.refused, a.refused, p.id)
		}
		if err != nil {
			d.Log.Error("update alert", "id", p.id, "err", err)
		}
	}
	return ids, gaveUp
}

// sendTimeout bounds one delivery attempt.
const sendTimeout = 60 * time.Second

// sender is the transport for c. Transports redact their own credentials
// from the errors they return.
func (d *Dispatcher) sender(c Channel) Sender {
	if d.Senders != nil {
		return d.Senders(c)
	}
	return c.Sender()
}

func splitList(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func joinList(l []string) string { return strings.Join(l, ",") }

type disabledError struct{}

func (disabledError) Error() string { return "channel disabled" }

var errDisabled error = disabledError{}

// SendTest sends a sample message right away and records it in the alert
// log.
func (d *Dispatcher) SendTest(ctx context.Context, chID int64, link string) error {
	c, err := d.Channels.Get(ctx, chID)
	if err != nil {
		return err
	}
	m := TestMessage(c.Name, link)
	m.Ref, m.Event = NewRef(), "test"
	sctx, cancel := context.WithTimeout(ctx, sendTimeout)
	var refs []string
	var sendErr error
	switch snd := d.sender(c).(type) {
	case PartialSender:
		_, refs, sendErr = snd.SendSkipping(sctx, m, nil)
	case RefSender:
		var ref string
		if ref, sendErr = snd.SendRef(sctx, m); sendErr == nil && ref != "" {
			refs = []string{ref}
		}
	default:
		if sendErr = snd.Send(sctx, m); sendErr == nil {
			refs = []string{MessageID(m.Ref)}
		}
	}
	cancel()
	now := d.now().Unix()
	state, msg := "sent", ""
	if sendErr != nil {
		state, msg = "failed", sendErr.Error()
	}
	sent := int64(0)
	if state == "sent" {
		sent = now
	}
	ref := joinList(refs)
	_, err = d.DB.W.ExecContext(ctx, `INSERT INTO alerts(channel_id, event, created_at, state, attempts, next_attempt, sent_at, error, subject, body, ref)
		VALUES(?, 'test', ?, ?, 1, ?, ?, ?, ?, ?, ?)`, chID, now, state, now, sent, msg, m.Subject, m.Body, ref)
	if sendErr != nil {
		return sendErr
	}
	return err
}

// SendNow queues a message for every given channel and wakes the
// dispatcher; used by the digest.
func (d *Dispatcher) SendNow(ctx context.Context, chIDs []int64, event string, m Message) error {
	tx, err := d.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	now := d.now()
	for _, id := range chIDs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO alerts(channel_id, event, created_at, next_attempt, subject, body, html) VALUES(?,?,?,?,?,?,?)`,
			id, event, now.Unix(), now.Unix(), m.Subject, m.Body, m.HTML); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	d.Wake()
	return nil
}
