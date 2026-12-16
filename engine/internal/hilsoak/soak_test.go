// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hilsoak

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/boardclient"
)

type fakeLeaser struct {
	mu          sync.Mutex
	taken       []string
	freed       []string
	heartbeats  int
	extends     int
	checkpoints int
	yieldOnCall map[string]int
}

func (f *fakeLeaser) Take(_ context.Context, boardID, _ string, _ time.Duration) (boardclient.LeaseToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.taken = append(f.taken, boardID)
	return boardclient.LeaseToken{BoardID: boardID, LeaseID: "lease-" + boardID, RequestID: "req-" + boardID, Generation: 1}, nil
}

func (f *fakeLeaser) Heartbeat(_ context.Context, token boardclient.LeaseToken) (board.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.heartbeats++
	if limit, ok := f.yieldOnCall[token.BoardID]; ok && f.heartbeats >= limit {
		return board.Snapshot{BoardID: token.BoardID, Phase: board.YieldRequested}, nil
	}
	return board.Snapshot{BoardID: token.BoardID, Phase: board.Active}, nil
}

func (f *fakeLeaser) Extend(_ context.Context, token boardclient.LeaseToken, _ time.Time, _ string) (board.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.extends++
	return board.Snapshot{BoardID: token.BoardID, Phase: board.Active}, nil
}

func (f *fakeLeaser) Checkpoint(_ context.Context, token boardclient.LeaseToken) (board.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checkpoints++
	return board.Snapshot{BoardID: token.BoardID, Phase: board.Active}, nil
}

func (f *fakeLeaser) Free(_ context.Context, token boardclient.LeaseToken) (board.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.freed = append(f.freed, token.BoardID)
	return board.Snapshot{BoardID: token.BoardID, Phase: board.Ready}, nil
}

type fakeIterRunner struct {
	advanceClock func(time.Duration)
	stepDur      time.Duration
	failBoard    string
	failIter     int
}

func (r *fakeIterRunner) RunIteration(_ context.Context, spec BoardSpec, iteration int) (IterationResult, error) {
	if r.advanceClock != nil {
		r.advanceClock(r.stepDur)
	}
	if spec.BoardID == r.failBoard && iteration == r.failIter {
		return IterationResult{
			Passed:    false,
			Duration:  r.stepDur,
			Log:       "HardFault during soak",
			TracePath: "/tmp/soak.ra8trace",
		}, nil
	}
	return IterationResult{Passed: true, Duration: r.stepDur}, nil
}

func TestOrchestratorSoaksAllThreeBoardsAndRenewsMultiHourLease(t *testing.T) {
	now := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	leaser := &fakeLeaser{}
	runner := &fakeIterRunner{advanceClock: advance, stepDur: 30 * time.Minute}
	orch := &Orchestrator{Leaser: leaser, Runner: runner}

	// 4h soak per board with 2h lease window -> forces at least 1 Extend per board.
	boards := DefaultNightlyBoards()
	for i := range boards {
		boards[i].SoakDuration = 4 * time.Hour
	}

	summary, err := orch.Run(context.Background(), Config{
		Boards:        boards,
		LeaseWindow:   2 * time.Hour,
		RenewLeadTime: 15 * time.Minute,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("Orchestrator.Run: %v", err)
	}
	if !summary.AllPassed || len(summary.Boards) != 3 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	for i, wantID := range []string{"ek-ra8d2", "fpb-ra8e1", "fpb-ra4t1"} {
		b := summary.Boards[i]
		if b.BoardID != wantID || b.Iterations != 8 || b.Passed != 8 || b.Renewals < 1 {
			t.Fatalf("board %d unexpected: %+v", i, b)
		}
	}
	if len(leaser.taken) != 3 || len(leaser.freed) != 3 {
		t.Fatalf("expected 3 takes and 3 frees, got taken=%v freed=%v", leaser.taken, leaser.freed)
	}
}

func TestOrchestratorYieldsCleanlyAndReportsFailures(t *testing.T) {
	now := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)
	advance := func(d time.Duration) { now = now.Add(d) }
	nowFn := func() time.Time { return now }

	leaser := &fakeLeaser{yieldOnCall: map[string]int{"fpb-ra8e1": 3}}
	runner := &fakeIterRunner{
		advanceClock: advance,
		stepDur:      20 * time.Minute,
		failBoard:    "ek-ra8d2",
		failIter:     2,
	}
	orch := &Orchestrator{Leaser: leaser, Runner: runner}

	summary, err := orch.Run(context.Background(), Config{
		Boards: []BoardSpec{
			{BoardID: "ek-ra8d2", BoardModel: "EK-RA8D2", TaskName: "hil-ek-ra8d2", SoakDuration: 1 * time.Hour},
			{BoardID: "fpb-ra8e1", BoardModel: "FPB-RA8E1", TaskName: "hil-fpb-ra8e1", SoakDuration: 2 * time.Hour},
		},
		LeaseWindow:   2 * time.Hour,
		StopOnFailure: true,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("Orchestrator.Run: %v", err)
	}
	if summary.AllPassed {
		t.Fatal("expected AllPassed=false after ek-ra8d2 failure")
	}
	if summary.Boards[0].Failed != 1 || summary.Boards[0].Iterations != 2 {
		t.Fatalf("expected stop after 2nd iteration failure on ek-ra8d2, got %+v", summary.Boards[0])
	}
	if !summary.Boards[1].YieldedEarly {
		t.Fatalf("expected fpb-ra8e1 to yield early on YieldRequested, got %+v", summary.Boards[1])
	}
	if len(leaser.freed) != 2 {
		t.Fatalf("expected both leases to be freed, got %v", leaser.freed)
	}
}
