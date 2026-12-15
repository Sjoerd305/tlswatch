package sched

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sjoerd305/tlswatch/internal/config"
	"github.com/sjoerd305/tlswatch/internal/core"
	"github.com/sjoerd305/tlswatch/internal/db"
	"github.com/sjoerd305/tlswatch/internal/notify"
	"github.com/sjoerd305/tlswatch/internal/probe"
	"github.com/sjoerd305/tlswatch/internal/secret"
)

func setup(t *testing.T, n int) (*Scheduler, *core.Service, *int64) {
	t.Helper()
	d, err := db.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	key, _ := secret.New(make([]byte, 32))
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	chans := &notify.Channels{DB: d, Key: key}
	c := &core.Service{DB: d, Settings: config.NewStore(d, key), Channels: chans, Dispatcher: &notify.Dispatcher{DB: d, Channels: chans, Log: log}, Log: log}
	var calls int64
	s := &Scheduler{Core: c, Log: log, Probe: func(_ context.Context, req probe.Request) probe.Result {
		atomic.AddInt64(&calls, 1)
		time.Sleep(5 * time.Millisecond)
		return probe.Result{Host: req.Host, Port: req.Port, StartedAt: time.Now(),
			Addresses: []probe.Address{{IP: "192.0.2.1", ErrorKind: probe.ErrConnect, Error: "refused"}}}
	}}
	for i := 0; i < n; i++ {
		if _, err := c.SaveTarget(context.Background(), core.Target{Name: "t", Host: "example.org", Port: 1000 + i, Protocol: probe.TLS,
			Trust: probe.TrustSystem, AllAddresses: true, AllChannels: true, Enabled: true}, "test"); err != nil {
			t.Fatal(err)
		}
	}
	return s, c, &calls
}

func TestRunChecksNewTargetsAndSchedulesNext(t *testing.T) {
	s, c, calls := setup(t, 20)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)
	deadline := time.Now().Add(10 * time.Second)
	for atomic.LoadInt64(calls) < 20 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := atomic.LoadInt64(calls); n != 20 {
		t.Fatalf("checked %d of 20 new targets", n)
	}
	// A probe counts when it starts; its result is stored after it.
	stored := func() (core.Target, bool) {
		ts, _ := c.Targets(context.Background())
		for _, tg := range ts {
			if tg.LastCheck == 0 || tg.NextCheck < time.Now().Add(11*time.Hour).Unix() {
				return tg, false
			}
		}
		return core.Target{}, true
	}
	for {
		tg, ok := stored()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("target %d: last %d next %d", tg.ID, tg.LastCheck, tg.NextCheck)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Nothing runs again before the next slot.
	time.Sleep(1200 * time.Millisecond)
	if n := atomic.LoadInt64(calls); n != 20 {
		t.Fatalf("re-checked early: %d", n)
	}
	if st := s.Status(); st.Checks != 20 || st.Backlog != 0 {
		t.Fatalf("status %+v", st)
	}
	// Check all queues every target again.
	if n, _ := s.CheckAll(ctx); n != 20 {
		t.Fatalf("check all queued %d", n)
	}
	deadline = time.Now().Add(10 * time.Second)
	for atomic.LoadInt64(calls) < 40 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := atomic.LoadInt64(calls); n != 40 {
		t.Fatalf("after check all: %d", n)
	}
}

func TestCheckNow(t *testing.T) {
	s, _, calls := setup(t, 1)
	tg, err := s.CheckNow(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt64(calls) != 1 || tg.LastCheck == 0 || tg.FailStreak != 1 {
		t.Fatalf("calls %d, target %+v", *calls, tg)
	}
	if _, err := s.CheckNow(context.Background(), 99); err == nil {
		t.Fatal("unknown target checked")
	}
}

func (s *Scheduler) nextOf(id int64) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if it, ok := s.byID[id]; ok {
		return it.next
	}
	return -1
}

// The periodic reload merges with the queue: Check all and the startup
// spread survive it, a changed target is picked up.
func TestReloadKeepsQueuedTimes(t *testing.T) {
	s, c, _ := setup(t, 3)
	ctx := context.Background()
	s.init()
	for id := int64(1); id <= 3; id++ {
		if _, err := s.CheckNow(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().Unix()
	if _, err := s.CheckAll(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.load(ctx, false); err != nil {
		t.Fatal(err)
	}
	for id := int64(1); id <= 3; id++ {
		if n := s.nextOf(id); n > now+1 {
			t.Fatalf("target %d moved back to %d after reload", id, n)
		}
	}

	// Startup spread: overdue targets are spread, and stay spread.
	if _, err := c.DB.W.Exec("UPDATE targets SET next_check = ?", now-3600); err != nil {
		t.Fatal(err)
	}
	if err := s.load(ctx, true); err != nil {
		t.Fatal(err)
	}
	spread := map[int64]int64{}
	for id := int64(1); id <= 3; id++ {
		spread[id] = s.nextOf(id)
		if spread[id] < now {
			t.Fatalf("target %d not spread: %d", id, spread[id])
		}
	}
	if err := s.load(ctx, false); err != nil {
		t.Fatal(err)
	}
	for id := int64(1); id <= 3; id++ {
		if s.nextOf(id) != spread[id] {
			t.Fatalf("target %d spread undone by reload", id)
		}
	}

	// An edited target (next_check reset) and a disabled one are picked up.
	if _, err := c.DB.W.Exec("UPDATE targets SET next_check = 0 WHERE id = 1"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DB.W.Exec("UPDATE targets SET enabled = 0 WHERE id = 2"); err != nil {
		t.Fatal(err)
	}
	if err := s.load(ctx, false); err != nil {
		t.Fatal(err)
	}
	if s.nextOf(1) != 0 || s.nextOf(2) != -1 {
		t.Fatalf("edited %d, disabled %d", s.nextOf(1), s.nextOf(2))
	}
}

// A check that could not be stored is retried after a growing delay, not
// straight away.
func TestFailedCheckBacksOff(t *testing.T) {
	s, c, _ := setup(t, 1)
	ctx := context.Background()
	s.init()
	fail := errors.New("disk full")
	for n, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute} {
		s.requeue(ctx, 1, core.Target{}, fail)
		if got := s.nextOf(1) - time.Now().Unix(); got < int64(want/time.Second)-1 || got > int64(want/time.Second) {
			t.Fatalf("failure %d: retry in %d s, want %v", n+1, got, want)
		}
	}
	if retryDelay(20) != maxRetryDelay {
		t.Fatal("retry delay not capped")
	}
	tg, _ := c.Target(ctx, 1)
	s.requeue(ctx, 1, tg, nil)
	if s.nextOf(1) != tg.NextCheck || s.fails[1] != 0 {
		t.Fatalf("success did not restore the slot: %d", s.nextOf(1))
	}
}

// Run returns only after the checks it started have finished, so the
// database is not closed under them.
func TestRunWaitsForChecksOnShutdown(t *testing.T) {
	s, _, _ := setup(t, 1)
	started, finished := make(chan struct{}), make(chan struct{})
	s.Probe = func(_ context.Context, req probe.Request) probe.Result {
		close(started)
		time.Sleep(200 * time.Millisecond)
		close(finished)
		return probe.Result{Host: req.Host, Port: req.Port, DNSError: "no such host"}
	}
	ctx, cancel := context.WithCancel(context.Background())
	returned := make(chan struct{})
	go func() { s.Run(ctx); close(returned) }()
	<-started
	cancel()
	<-returned
	select {
	case <-finished:
	default:
		t.Fatal("Run returned while a check was running")
	}
}

func TestCheckSoon(t *testing.T) {
	s, _, calls := setup(t, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := s.CheckNow(ctx, 1); err != nil {
		t.Fatal(err)
	}
	go s.Run(ctx)
	time.Sleep(100 * time.Millisecond)
	s.CheckSoon(1)
	deadline := time.Now().Add(5 * time.Second)
	for atomic.LoadInt64(calls) < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := atomic.LoadInt64(calls); n != 2 {
		t.Fatalf("CheckSoon did not run the target: %d checks", n)
	}
}

// A target disabled while it is probed is discarded and not queued again.
func TestDisabledDuringCheckIsNotRequeued(t *testing.T) {
	s, c, _ := setup(t, 1)
	ctx := context.Background()
	s.init()
	s.Probe = func(_ context.Context, req probe.Request) probe.Result {
		if err := c.SetEnabled(ctx, 1, false); err != nil {
			t.Error(err)
		}
		return probe.Result{Host: req.Host, Port: req.Port, DNSError: "no such host"}
	}
	s.mu.Lock()
	s.inflight[1] = make(chan struct{})
	s.running++
	done := s.inflight[1]
	s.mu.Unlock()
	s.run(ctx, 1, 0, done)
	if n := s.nextOf(1); n != -1 {
		t.Fatalf("disabled target queued at %d", n)
	}
	if tg, _ := c.Target(ctx, 1); tg.LastCheck != 0 {
		t.Fatal("check of a disabled target stored")
	}
}

func TestPauseWaitsAndStopsChecks(t *testing.T) {
	s, _, calls := setup(t, 5)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)
	// Pause as checks start: it returns once none run.
	for atomic.LoadInt64(calls) == 0 {
		time.Sleep(time.Millisecond)
	}
	if err := s.Pause(ctx); err != nil {
		t.Fatal(err)
	}
	if st := s.Status(); st.Running != 0 {
		t.Fatalf("%d checks still running while paused", st.Running)
	}
	before := atomic.LoadInt64(calls)
	if _, err := s.CheckNow(ctx, 1); !errors.Is(err, ErrPaused) {
		t.Fatalf("CheckNow while paused: %v", err)
	}
	s.CheckSoon(1)
	time.Sleep(1500 * time.Millisecond)
	if n := atomic.LoadInt64(calls); n != before {
		t.Fatalf("%d checks started while paused", n-before)
	}
	s.Resume(ctx, true)
	deadline := time.Now().Add(10 * time.Second)
	for atomic.LoadInt64(calls) < 5 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := atomic.LoadInt64(calls); n < 5 {
		t.Fatalf("checked %d of 5 targets after resume", n)
	}
}

// fakeNodes is a node dispatcher whose node 1 can be switched on and off.
type fakeNodes struct {
	online atomic.Bool
	calls  atomic.Int64
}

func (f *fakeNodes) Online(int64) bool { return f.online.Load() }

func (f *fakeNodes) Probe(_ context.Context, _ int64, req probe.Request) (probe.Result, error) {
	if !f.online.Load() {
		return probe.Result{}, core.ErrNodeOffline
	}
	f.calls.Add(1)
	return probe.Result{Host: req.Host, Port: req.Port, StartedAt: time.Now(),
		Addresses: []probe.Address{{IP: "10.0.0.1", ErrorKind: probe.ErrConnect, Error: "refused"}}}, nil
}

func (f *fakeNodes) ProbeSSH(_ context.Context, _ int64, req probe.Request) (probe.SSHResult, error) {
	if !f.online.Load() {
		return probe.SSHResult{}, core.ErrNodeOffline
	}
	f.calls.Add(1)
	return probe.SSHResult{Host: req.Host, Port: req.Port, StartedAt: time.Now(),
		Addresses: []probe.SSHAddress{{IP: "10.0.0.1", OK: true, KeysChecked: true,
			HostKeys: []probe.SSHHostKey{{Type: "ssh-ed25519", Fingerprint: "SHA256:node"}}}}}, nil
}

func (f *fakeNodes) FetchCRL(context.Context, int64, string) ([]byte, error) {
	return nil, errors.New("no CRL here")
}

func (f *fakeNodes) Scan(_ context.Context, _ int64, req probe.ScanRequest) (probe.ScanResult, error) {
	if !f.online.Load() {
		return probe.ScanResult{}, core.ErrNodeOffline
	}
	f.calls.Add(1)
	return probe.ScanResult{Probed: len(req.Addresses) * len(req.Ports)}, nil
}

func TestNodeTargetsHeldWhileOffline(t *testing.T) {
	s, c, local := setup(t, 1)
	ctx := context.Background()
	id, tok, err := c.CreateNode(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	n, _, err := c.EnrolNode(ctx, tok, core.Enrolment{Facts: core.NodeFacts{Hostname: "probe1"}})
	if err != nil || n.ID != id {
		t.Fatal(err)
	}
	if err := c.ConfirmNode(ctx, id, "dc1", "admin"); err != nil {
		t.Fatal(err)
	}
	tid, err := c.SaveTarget(ctx, core.Target{Name: "inside", Host: "intranet.example", Port: 443, Protocol: probe.TLS,
		Trust: probe.TrustSystem, AllAddresses: true, AllChannels: true, Enabled: true, NodeID: id}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	nodes := &fakeNodes{}
	s.Nodes = nodes
	s.init()
	if err := s.load(ctx, false); err != nil {
		t.Fatal(err)
	}
	// The local pool is full: the node target still runs, outside it.
	s.mu.Lock()
	s.running = 1000
	s.mu.Unlock()
	s.dispatch(ctx)
	s.wg.Wait()
	if n := s.nextOf(tid); n != held {
		t.Fatalf("node target not held while the node is offline: next %d", n)
	}
	if st := s.Status(); st.Held != 1 || st.Backlog != 1 {
		t.Fatalf("status: %+v", st)
	}
	nodes.online.Store(true)
	s.NodeOnline(id)
	if n := s.nextOf(tid); n == held || n > time.Now().Unix()+300 {
		t.Fatalf("held target not released: next %d", n)
	}
	s.runAt(tid, time.Now().Unix())
	s.dispatch(ctx)
	s.wg.Wait()
	if nodes.calls.Load() != 1 || *local != 0 {
		t.Fatalf("node probes %d, local probes %d", nodes.calls.Load(), *local)
	}
	tg, _ := c.Target(ctx, tid)
	if tg.LastCheck == 0 {
		t.Fatal("the node's result was not stored")
	}
	var nodeOf int64
	_ = c.DB.R.QueryRow("SELECT COALESCE(node_id, 0) FROM observations WHERE target_id = ?", tid).Scan(&nodeOf)
	if nodeOf != id {
		t.Fatalf("observation node %d, want %d", nodeOf, id)
	}
}

// An SSH target runs on the same schedule with the SSH probe, on this
// server or on its node, and never with the TLS probe.
func TestSSHTargetsUseTheSSHProbe(t *testing.T) {
	s, c, tlsCalls := setup(t, 0)
	ctx := context.Background()
	var sshCalls atomic.Int64
	s.ProbeSSH = func(_ context.Context, req probe.Request) probe.SSHResult {
		sshCalls.Add(1)
		if req.Protocol != probe.SSH || req.Legacy {
			t.Errorf("request %+v", req)
		}
		return probe.SSHResult{Host: req.Host, Port: req.Port, StartedAt: time.Now(),
			Addresses: []probe.SSHAddress{{IP: "192.0.2.7", OK: true, KeysChecked: true,
				Algorithms: probe.SSHAlgorithms{Ciphers: []string{"aes256-ctr"}},
				HostKeys:   []probe.SSHHostKey{{Type: "ssh-ed25519", Fingerprint: "SHA256:local"}}}}}
	}
	nodes := &fakeNodes{}
	nodes.online.Store(true)
	s.Nodes = nodes
	nid, _, err := c.CreateNode(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DB.W.Exec("UPDATE nodes SET state = 'confirmed', name = 'dc1', facts = '{\"kinds\":[\"ssh\"]}' WHERE id = ?", nid); err != nil {
		t.Fatal(err)
	}
	save := func(host string, node int64) int64 {
		id, err := c.SaveTarget(ctx, core.Target{Name: host, Host: host, Port: 22, Protocol: probe.SSH, Trust: probe.TrustSystem,
			AllAddresses: true, AllChannels: true, Enabled: true, NodeID: node}, "test")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	local, remote := save("bastion.example.org", 0), save("inside.example.org", nid)
	s.init()
	for id, want := range map[int64]string{local: "SHA256:local", remote: "SHA256:node"} {
		tg, err := s.CheckNow(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if tg.Status != core.StatusHealthy || len(tg.SSHPinned) != 1 || tg.SSHPinned[0].Fingerprint != want {
			t.Errorf("target %d: status %s, pin %+v, want %s", id, tg.Status, tg.SSHPinned, want)
		}
	}
	if sshCalls.Load() != 1 || nodes.calls.Load() != 1 || atomic.LoadInt64(tlsCalls) != 0 {
		t.Errorf("ssh probes %d, node probes %d, tls probes %d", sshCalls.Load(), nodes.calls.Load(), atomic.LoadInt64(tlsCalls))
	}
}
