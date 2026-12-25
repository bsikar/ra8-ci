// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardsweep

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type w37SweepBoards struct {
	mu          sync.Mutex
	expired     []store.ExpiredBoardLease
	readErr     error
	tickErr     map[string]error
	tickEvents  map[string][]board.Event
	lastLimit   int
	ticked      []string
	onTick      func(boardID string)
	callCounter int
}

func (s *w37SweepBoards) ExpiredBoardLeases(_ context.Context, _ time.Time, limit int) ([]store.ExpiredBoardLease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastLimit = limit
	if s.readErr != nil {
		return nil, s.readErr
	}
	out := make([]store.ExpiredBoardLease, len(s.expired))
	copy(out, s.expired)
	return out, nil
}

func (s *w37SweepBoards) TickBoard(_ context.Context, boardID string, _ uint64, _ time.Time) (board.Snapshot, []board.Event, error) {
	s.mu.Lock()
	s.ticked = append(s.ticked, boardID)
	s.callCounter++
	err := s.tickErr[boardID]
	events, hasCustomEvents := s.tickEvents[boardID]
	cb := s.onTick
	s.mu.Unlock()

	if cb != nil {
		cb(boardID)
	}
	if err != nil {
		return board.Snapshot{}, nil, err
	}
	if hasCustomEvents {
		return board.Snapshot{BoardID: boardID}, events, nil
	}
	return board.Snapshot{BoardID: boardID, Phase: board.RecoveryRequired}, []board.Event{{Kind: board.LeaseExpired}}, nil
}

func TestW37BoardsweepNewValidationAndDefaultBatch(t *testing.T) {
	if _, err := New(nil, 10); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("New(nil, 10) err = %v, want ErrInvalid", err)
	}
	boards := &w37SweepBoards{}
	if _, err := New(boards, -1); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("New(boards, -1) err = %v, want ErrInvalid", err)
	}
	sweeper, err := New(boards, 0)
	if err != nil {
		t.Fatalf("New(boards, 0) unexpected error: %v", err)
	}
	now := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	rep, err := sweeper.Pass(context.Background(), now)
	if err != nil {
		t.Fatalf("Pass() unexpected error: %v", err)
	}
	if rep.Notable() {
		t.Fatalf("empty Pass() report should not be notable: %+v", rep)
	}
	if boards.lastLimit != defaultBatch {
		t.Fatalf("default batch limit = %d, want %d", boards.lastLimit, defaultBatch)
	}
}

func TestW37BoardsweepReportStringAndNotable(t *testing.T) {
	zero := Report{}
	if zero.Notable() {
		t.Fatal("zero report must not be notable")
	}
	wantZero := "board sweep: found 0 expired lease(s), reclaimed 0, already reclaimed 0, failed 0, duplicate row(s) 0"
	if got := zero.String(); got != wantZero {
		t.Fatalf("zero.String() = %q, want %q", got, wantZero)
	}

	cases := []struct {
		name string
		rep  Report
		want string
	}{
		{
			name: "found",
			rep:  Report{Found: 1},
			want: "found 1 expired lease(s), reclaimed 0, already reclaimed 0, failed 0, duplicate row(s) 0",
		},
		{
			name: "reclaimed",
			rep:  Report{Reclaimed: 2},
			want: "found 0 expired lease(s), reclaimed 2, already reclaimed 0, failed 0, duplicate row(s) 0",
		},
		{
			name: "overtaken",
			rep:  Report{Overtaken: 3},
			want: "found 0 expired lease(s), reclaimed 0, already reclaimed 3, failed 0, duplicate row(s) 0",
		},
		{
			name: "failed",
			rep:  Report{Failed: 4},
			want: "found 0 expired lease(s), reclaimed 0, already reclaimed 0, failed 4, duplicate row(s) 0",
		},
		{
			name: "duplicated",
			rep:  Report{Duplicated: 5},
			want: "found 0 expired lease(s), reclaimed 0, already reclaimed 0, failed 0, duplicate row(s) 5",
		},
	}
	for _, tc := range cases {
		if !tc.rep.Notable() {
			t.Errorf("%s: expected Notable() == true for %+v", tc.name, tc.rep)
		}
		if got := tc.rep.String(); !strings.Contains(got, tc.want) {
			t.Errorf("%s: String() = %q, want substring %q", tc.name, got, tc.want)
		}
	}
}

func TestW37BoardsweepPassErrorPathsAndContextCancel(t *testing.T) {
	now := time.Date(2026, 12, 25, 11, 5, 0, 0, time.UTC)

	var nilSweeper *Sweeper
	if _, err := nilSweeper.Pass(context.Background(), now); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("nil sweeper Pass() err = %v, want ErrInvalid", err)
	}
	unwired := &Sweeper{}
	if _, err := unwired.Pass(context.Background(), now); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("unwired sweeper Pass() err = %v, want ErrInvalid", err)
	}

	boards := &w37SweepBoards{}
	sweeper, err := New(boards, 10)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	var nilCtx context.Context
	if _, err := sweeper.Pass(nilCtx, now); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("nil ctx Pass() err = %v, want ErrInvalid", err)
	}
	if _, err := sweeper.Pass(context.Background(), time.Time{}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("zero time Pass() err = %v, want ErrInvalid", err)
	}

	readSentinel := errors.New("ledger read down")
	boards.readErr = readSentinel
	if _, err := sweeper.Pass(context.Background(), now); !errors.Is(err, readSentinel) {
		t.Fatalf("read error Pass() err = %v, want %v", err, readSentinel)
	}
	boards.readErr = nil

	// Exercise reclaimed, non-LeaseExpired event (overtaken), ErrConflict (overtaken), and continued failures.
	failA := errors.New("db write timeout")
	failB := errors.New("deadlock")
	boards.expired = []store.ExpiredBoardLease{
		{BoardID: "b-ok", Version: 1},
		{BoardID: "b-no-event", Version: 2},
		{BoardID: "b-conflict", Version: 3},
		{BoardID: "b-fail-1", Version: 4},
		{BoardID: "b-fail-2", Version: 5},
		{BoardID: "b-ok", Version: 1},
	}
	boards.tickEvents = map[string][]board.Event{
		"b-no-event": {{Kind: board.EventKind("other_event")}},
	}
	boards.tickErr = map[string]error{
		"b-conflict": fmt.Errorf("%w: version moved", store.ErrConflict),
		"b-fail-1":   failA,
		"b-fail-2":   failB,
	}
	rep, err := sweeper.Pass(context.Background(), now)
	if !errors.Is(err, failA) || !errors.Is(err, failB) {
		t.Fatalf("expected joined failA+failB, got %v", err)
	}
	if rep.Found != 5 || rep.Duplicated != 1 || rep.Reclaimed != 1 || rep.Overtaken != 2 || rep.Failed != 2 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// Cancel context mid-pass after a failure to verify both prior error and context.Canceled are returned.
	ctx, cancel := context.WithCancel(context.Background())
	boards.ticked = nil
	boards.expired = []store.ExpiredBoardLease{
		{BoardID: "b-fail-1", Version: 1},
		{BoardID: "b-skipped", Version: 2},
	}
	boards.onTick = func(boardID string) {
		if boardID == "b-fail-1" {
			cancel()
		}
	}
	repCancel, errCancel := sweeper.Pass(ctx, now)
	if !errors.Is(errCancel, failA) || !errors.Is(errCancel, context.Canceled) {
		t.Fatalf("expected joined failA + context.Canceled, got %v", errCancel)
	}
	if repCancel.Found != 2 || repCancel.Failed != 1 || repCancel.Reclaimed != 0 {
		t.Fatalf("unexpected cancel report: %+v", repCancel)
	}
	if len(boards.ticked) != 1 || boards.ticked[0] != "b-fail-1" {
		t.Fatalf("expected second board skipped on cancel, ticked=%v", boards.ticked)
	}

	// Single-row page exercises oneRowPerBoard len < 2 fast path.
	boards.onTick = nil
	boards.tickErr = nil
	boards.tickEvents = nil
	boards.expired = []store.ExpiredBoardLease{{BoardID: "b-single", Version: 9}}
	repSingle, errSingle := sweeper.Pass(context.Background(), now)
	if errSingle != nil || repSingle.Found != 1 || repSingle.Reclaimed != 1 || repSingle.Duplicated != 0 {
		t.Fatalf("single-row pass got rep=%+v err=%v", repSingle, errSingle)
	}
}

func TestW37BoardsweepConcurrentPassRace(t *testing.T) {
	now := time.Date(2026, 12, 25, 11, 10, 0, 0, time.UTC)
	boards := &w37SweepBoards{
		expired: []store.ExpiredBoardLease{
			{BoardID: "ek-ra8d2", Version: 1},
			{BoardID: "ek-ra8d2", Version: 1},
			{BoardID: "fpb-ra8e1", Version: 2},
			{BoardID: "fpb-ra4t1", Version: 3},
		},
		tickErr: map[string]error{
			"fpb-ra8e1": store.ErrConflict,
		},
		tickEvents: map[string][]board.Event{
			"fpb-ra4t1": {},
		},
	}
	sweeper, err := New(boards, 25)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				rep, passErr := sweeper.Pass(context.Background(), now.Add(time.Duration(idx+j)*time.Second))
				if passErr != nil {
					errCh <- passErr
					return
				}
				if rep.Found != 3 || rep.Duplicated != 1 || rep.Reclaimed != 1 || rep.Overtaken != 2 {
					errCh <- fmt.Errorf("unexpected report: %+v", rep)
					return
				}
				_ = rep.String()
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent pass error: %v", err)
	}
}

func FuzzBoardsweepDedupeAndPassW37(f *testing.F) {
	f.Add("ek-ra8d2,ek-ra8d2,fpb-ra8e1", uint8(0), uint8(1))
	f.Add("", uint8(0), uint8(0))
	f.Add("a,b,c,a,b,c,d", uint8(0x05), uint8(0x0a))
	f.Fuzz(func(t *testing.T, csv string, conflictMask, failMask uint8) {
		parts := strings.Split(csv, ",")
		page := make([]store.ExpiredBoardLease, 0, len(parts))
		for i, raw := range parts {
			id := strings.TrimSpace(raw)
			if id == "" {
				continue
			}
			page = append(page, store.ExpiredBoardLease{
				BoardID: id,
				Version: uint64(i + 1),
			})
		}
		kept, dups := oneRowPerBoard(page)
		if len(kept)+dups != len(page) {
			t.Fatalf("kept(%d) + dups(%d) != len(page)(%d)", len(kept), dups, len(page))
		}
		boards := &w37SweepBoards{
			expired:    page,
			tickErr:    make(map[string]error),
			tickEvents: make(map[string][]board.Event),
		}
		for i, row := range kept {
			bit := uint8(1 << (uint(i) % 8))
			if failMask&bit != 0 {
				boards.tickErr[row.BoardID] = errors.New("boom")
			} else if conflictMask&bit != 0 {
				boards.tickErr[row.BoardID] = store.ErrConflict
			} else if i%3 == 2 {
				boards.tickEvents[row.BoardID] = nil
			}
		}
		sweeper, err := New(boards, 0)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		rep, passErr := sweeper.Pass(context.Background(), time.Date(2026, 12, 25, 11, 15, 0, 0, time.UTC))
		if rep.Found != len(kept) || rep.Duplicated != dups {
			t.Fatalf("Found/Duplicated mismatch: rep=%+v kept=%d dups=%d", rep, len(kept), dups)
		}
		if rep.Reclaimed+rep.Overtaken+rep.Failed != rep.Found {
			t.Fatalf("outcome accounting mismatch: %+v", rep)
		}
		if (rep.Failed > 0) != (passErr != nil) {
			t.Fatalf("Failed=%d vs err=%v mismatch", rep.Failed, passErr)
		}
		if len(page) > 0 && !rep.Notable() {
			t.Fatalf("non-empty page should be Notable(): %+v", rep)
		}
		if !strings.HasPrefix(rep.String(), "board sweep: found ") {
			t.Fatalf("unexpected String(): %q", rep.String())
		}
	})
}
