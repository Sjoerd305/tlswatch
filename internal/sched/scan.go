package sched

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/sjoerd305/tlswatch/internal/core"
	"github.com/sjoerd305/tlswatch/internal/probe"
)

// scanChunk is how many addresses one part of a scan covers at most. A
// local scan reports its progress as it goes; a node reports a chunk when
// it is done, so its chunks are cut to about nodeChunkTime of connects at
// the scan's rate: the progress moves, and a node that drops out loses
// little.
const (
	scanChunk     = 256
	nodeChunkTime = 10 // seconds
)

// chunkSize is how many addresses go in one part of sc.
func chunkSize(sc core.Scan) int {
	if sc.NodeID == 0 {
		return scanChunk
	}
	return min(scanChunk, max(1, sc.Rate*nodeChunkTime/max(len(sc.Ports), 1)))
}

// runningScan is a scan StartScan runs: how to stop it, and when it ended.
type runningScan struct {
	cancel context.CancelCauseFunc
	done   chan struct{}
}

// scanStopped is the cause a scan's context ends with when a user stops it.
type scanStopped struct{ user string }

func (e scanStopped) Error() string { return "stopped by " + e.user }

// stopWait is how long StopScan waits for the scan to end: its open
// connects are cut off, so it is a moment.
const stopWait = 5 * time.Second

// StopScan stops a running scan for user and waits until it has ended;
// what it found stays. It reports false when the scan is not running.
func (s *Scheduler) StopScan(ctx context.Context, id int64, user string) bool {
	s.init()
	s.mu.Lock()
	run := s.scans[id]
	s.mu.Unlock()
	if run == nil {
		return false
	}
	run.cancel(scanStopped{user})
	s.Core.Audit(ctx, user, "scan.stop", fmt.Sprintf("scan %d", id), "")
	t := time.NewTimer(stopWait)
	defer t.Stop()
	select {
	case <-run.done:
	case <-ctx.Done():
	case <-t.C:
	}
	return true
}

// StartScan runs a scan that core.CreateScan recorded, in the background:
// chunk by chunk, from this server or from its node, each chunk's findings
// stored as it completes. It ends with the scheduler.
func (s *Scheduler) StartScan(sc core.Scan, addrs []netip.Addr) {
	s.init()
	s.mu.Lock()
	base := s.base
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithCancelCause(base)
	run := &runningScan{cancel: cancel, done: make(chan struct{})}
	s.scans[sc.ID] = run
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			s.mu.Lock()
			delete(s.scans, sc.ID)
			s.mu.Unlock()
			cancel(nil)
			close(run.done)
		}()
		failure := ""
		err := s.scan(ctx, sc, addrs)
		var stopped scanStopped
		byUser := errors.Is(err, context.Canceled) && errors.As(context.Cause(ctx), &stopped)
		switch {
		case byUser:
			s.Log.Info("scan stopped", "scan", sc.ID)
		case err != nil:
			failure = err.Error()
			switch {
			case errors.Is(err, context.Canceled):
				failure = "stopped by a restart of the server"
			case strings.Contains(err.Error(), "unsupported kind"):
				// A node whose facts predate its downgrade, or an old node.
				failure = "the node runs a version that cannot scan; update it under Settings › Nodes"
			}
			s.Log.Warn("scan failed", "scan", sc.ID, "err", err)
		}
		// The scan's own context may be gone; recording its end must not be.
		if byUser {
			err = s.Core.FinishStoppedScan(context.WithoutCancel(ctx), sc.ID, stopped.user)
		} else {
			err = s.Core.FinishScan(context.WithoutCancel(ctx), sc.ID, failure)
		}
		if err != nil {
			s.Log.Error("finish scan", "scan", sc.ID, "err", err)
			return
		}
		if sc.ScheduleID != 0 {
			if err := s.Core.ReconcileScan(context.WithoutCancel(ctx), sc.ID); err != nil {
				s.Log.Error("settle discovery findings", "scan", sc.ID, "schedule", sc.ScheduleID, "err", err)
			}
		}
	}()
}

// runDueScans starts a scan for every schedule whose slot has come. A
// schedule that cannot run now (a scan is already running from there) is
// noted and waits for its next slot.
func (s *Scheduler) runDueScans(ctx context.Context) {
	due, err := s.Core.DueScanSchedules(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.Log.Error("scheduled scans", "err", err)
		}
		return
	}
	for _, sch := range due {
		sc, addrs, err := s.Core.StartScheduledScan(ctx, sch, core.ScheduleRunner)
		if err != nil {
			if ctx.Err() == nil {
				s.Log.Warn("scheduled scan not started", "schedule", sch.ID, "err", err)
			}
			continue
		}
		s.Log.Info("scheduled scan started", "schedule", sch.ID, "scan", sc.ID, "addresses", len(addrs))
		s.StartScan(sc, addrs)
	}
}

func (s *Scheduler) scan(ctx context.Context, sc core.Scan, addrs []netip.Addr) error {
	allowLocal := s.Core.CurrentSettings(ctx).General.AllowLocal
	size := chunkSize(sc)
	// What was found before the scan is stopped is stored all the same.
	store := context.WithoutCancel(ctx)
	var recordErr error
	for start := 0; start < len(addrs); start += size {
		if err := ctx.Err(); err != nil {
			return err
		}
		req := probe.ScanRequest{Addresses: addrs[start:min(start+size, len(addrs))], Ports: sc.Ports, Rate: sc.Rate,
			Timeout: probe.ScanTimeout, AllowLocal: allowLocal}
		if sc.NodeID == 0 {
			// Stored as it comes, so the scan page shows the progress.
			req.Progress = func(part probe.ScanResult) {
				if err := s.Core.RecordScan(store, sc.ID, part); err != nil && recordErr == nil {
					recordErr = err
				}
			}
		}
		var res probe.ScanResult
		var err error
		switch {
		case sc.NodeID != 0 && s.Nodes != nil:
			res, err = s.Nodes.Scan(ctx, sc.NodeID, req)
		case sc.NodeID != 0:
			err = core.ErrNodeOffline
		case s.Scan != nil:
			res, err = s.Scan(ctx, req)
		default:
			res, err = probe.Scan(ctx, req)
		}
		if err != nil {
			return err
		}
		if recordErr != nil {
			return recordErr
		}
		if err := s.Core.RecordScan(store, sc.ID, res); err != nil {
			return err
		}
	}
	return nil
}
