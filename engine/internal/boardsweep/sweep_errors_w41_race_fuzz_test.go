// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardsweep

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type fakeBoardsW41 struct {
	mu          sync.Mutex
	expired     []store.ExpiredBoardLease
	expiredErr  error
	tickFn      func(ctx context.Context, boardID string, expectedVersion uint64, now time.Time) (board.Snapshot, []board.Event, error)
	tickCalls   int
	lastBatchSz int
}

func (f *fakeBoardsW41) ExpiredBoardLeases(_ context.Context, _ time.Time, limit int) ([]store.ExpiredBoardLease, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastBatchSz = limit
	if f.expiredErr != nil {
		return nil, f.expiredErr
	}
	out := make([]store.ExpiredBoardLease, len(f.expired))
	copy(out, f.expired)
	return out, nil
}

func (f *fakeBoardsW41) TickBoard(ctx context.Context, boardID string, expectedVersion uint64, now time.Time) (board.Snapshot, []board.Event, error) {
	f.mu.Lock()
	f.tickCalls++
	fn := f.tickFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, boardID, expectedVersion, now)
	}
	return board.Snapshot{BoardID: boardID}, []board.Event{{Kind: board.LeaseExpired}}, nil
}

func TestBoardsweepNewPassReportAndErrorsW41(t *testing.T) {
	// Report.Notable and Report.String coverage.
	empty := Report{}
	if empty.Notable() {
		t.Fatal("empty Report.Notable() = true, want false")
	}
	if s := empty.String(); !strings.Contains(s, "found 0 expired lease(s)") {
		t.Fatalf("empty Report.String() = %q", s)
	}
	for _, r := range []Report{
		{Found: 1}, {Reclaimed: 1}, {Overtaken: 1}, {Failed: 1}, {Duplicated: 1},
	} {
		if !r.Notable() {
			t.Fatalf("Report %+v Notable() = false, want true", r)
		}
		if s := r.String(); !strings.Contains(s, "board sweep:") {
			t.Fatalf("Report.String() = %q", s)
		}
	}

	// New validation doors.
	if _, err := New(nil, 10); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("New(nil) err = %v, want ErrInvalid", err)
	}
	if _, err := New(&fakeBoardsW41{}, -1); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("New(batch=-1) err = %v, want ErrInvalid", err)
	}
	fb := &fakeBoardsW41{}
	sw, err := New(fb, 0)
	if err != nil || sw.batch != defaultBatch {
		t.Fatalf("New(batch=0) = %+v, %v", sw, err)
	}

	// Pass argument guardrails.
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	var nilSweeper *Sweeper
	if _, err := nilSweeper.Pass(context.Background(), now); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("nilSweeper.Pass err = %v, want ErrInvalid", err)
	}
	if _, err := (&Sweeper{}).Pass(context.Background(), now); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("unwired Sweeper.Pass err = %v, want ErrInvalid", err)
	}
	if _, err := sw.Pass(nil, now); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("Pass(nil ctx) err = %v, want ErrInvalid", err)
	}
	if _, err := sw.Pass(context.Background(), time.Time{}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("Pass(zero now) err = %v, want ErrInvalid", err)
	}

	// ExpiredBoardLeases error.
	fb.expiredErr = store.ErrUnavailable
	if _, err := sw.Pass(context.Background(), now); !errors.Is(err, store.ErrUnavailable) {
		t.Fatalf("Pass(expiredErr) = %v, want ErrUnavailable", err)
	}
	fb.expiredErr = nil

	// Mixed outcomes in one pass: reclaimed, overtaken (no event), overtaken (ErrConflict), failed, duplicated.
	fb.expired = []store.ExpiredBoardLease{
		{BoardID: "ek-ra8d2", Version: 1},
		{BoardID: "ek-ra8d2", Version: 1}, // duplicate row
		{BoardID: "fpb-ra8e1", Version: 2},
		{BoardID: "fpb-ra4t1", Version: 3},
		{BoardID: "ek-ra8m1", Version: 4},
	}
	fb.tickFn = func(_ context.Context, boardID string, _ uint64, _ time.Time) (board.Snapshot, []board.Event, error) {
		switch boardID {
		case "ek-ra8d2":
			return board.Snapshot{BoardID: boardID}, []board.Event{{Kind: board.LeaseExpired}}, nil
		case "fpb-ra8e1":
			return board.Snapshot{BoardID: boardID}, nil, nil
		case "fpb-ra4t1":
			return board.Snapshot{}, nil, store.ErrConflict
		default:
			return board.Snapshot{}, nil, store.ErrUnavailable
		}
	}
	rep, err := sw.Pass(context.Background(), now)
	if !errors.Is(err, store.ErrUnavailable) {
		t.Fatalf("Pass mixed err = %v, want ErrUnavailable", err)
	}
	if rep.Found != 4 || rep.Reclaimed != 1 || rep.Overtaken != 2 || rep.Failed != 1 || rep.Duplicated != 1 {
		t.Fatalf("unexpected mixed report: %+v (%s)", rep, rep.String())
	}

	// Mid-pass context cancellation joins partial failure with ctx.Err().
	ctx, cancel := context.WithCancel(context.Background())
	fb.tickFn = func(_ context.Context, boardID string, _ uint64, _ time.Time) (board.Snapshot, []board.Event, error) {
		cancel()
		return board.Snapshot{}, nil, store.ErrUnavailable
	}
	rep2, err2 := sw.Pass(ctx, now)
	if !errors.Is(err2, context.Canceled) || !errors.Is(err2, store.ErrUnavailable) {
		t.Fatalf("mid-pass cancel err = %v, want Canceled+ErrUnavailable", err2)
	}
	if rep2.Failed != 1 || rep2.Found != 4 {
		t.Fatalf("mid-pass cancel report = %+v", rep2)
	}
}

func TestBoardsweepConcurrentRaceW41(t *testing.T) {
	fb := &fakeBoardsW41{
		expired: []store.ExpiredBoardLease{
			{BoardID: "ek-ra8d2", Version: 1},
			{BoardID: "ek-ra8d2", Version: 2},
			{BoardID: "fpb-ra8e1", Version: 3},
		},
	}
	sw, err := New(fb, 16)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 16; i++ {
				rep, err := sw.Pass(context.Background(), now)
				if err != nil {
					t.Errorf("worker %d iter %d Pass: %v", worker, i, err)
					return
				}
				if rep.Found != 2 || rep.Reclaimed != 2 || rep.Duplicated != 1 || !rep.Notable() || rep.String() == "" {
					t.Errorf("worker %d iter %d unexpected report: %+v", worker, i, rep)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func FuzzBoardsweepPassAndReportW41(f *testing.F) {
	f.Add("ek-ra8d2", "fpb-ra8e1", uint8(0), uint8(1), 4)
	f.Add("ek-ra8d2", "ek-ra8d2", uint8(2), uint8(3), 0)
	f.Add("", "b2", uint8(1), uint8(2), -5)

	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, b1, b2 string, m1, m2 uint8, batch int) {
		fb := &fakeBoardsW41{
			expired: []store.ExpiredBoardLease{
				{BoardID: b1, Version: 1},
				{BoardID: b2, Version: 2},
			},
			tickFn: func(_ context.Context, boardID string, _ uint64, _ time.Time) (board.Snapshot, []board.Event, error) {
				mode := m1
				if boardID == b2 {
					mode = m2
				}
				switch mode % 4 {
				case 0:
					return board.Snapshot{BoardID: boardID}, []board.Event{{Kind: board.LeaseExpired}}, nil
				case 1:
					return board.Snapshot{BoardID: boardID}, nil, nil
				case 2:
					return board.Snapshot{}, nil, store.ErrConflict
				default:
					return board.Snapshot{}, nil, store.ErrUnavailable
				}
			},
		}
		sw, err := New(fb, batch)
		if batch < 0 {
			if err == nil {
				t.Fatalf("New(%d) expected error", batch)
			}
			return
		}
		if err != nil {
			t.Fatalf("New(%d) unexpected err: %v", batch, err)
		}
		rep, _ := sw.Pass(context.Background(), now)
		if rep.Reclaimed+rep.Overtaken+rep.Failed != rep.Found {
			t.Fatalf("accounting mismatch: %+v", rep)
		}
		_ = rep.Notable()
		_ = rep.String()
	})
}
