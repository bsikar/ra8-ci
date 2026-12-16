// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardsweep

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type stubSweepBoards struct {
	expired []store.ExpiredBoardLease
	readErr error
	tickErr map[string]error
	ticked  []string
}

func (s *stubSweepBoards) ExpiredBoardLeases(_ context.Context, _ time.Time, _ int) ([]store.ExpiredBoardLease, error) {
	return s.expired, s.readErr
}

func (s *stubSweepBoards) TickBoard(_ context.Context, boardID string, _ uint64, _ time.Time) (board.Snapshot, []board.Event, error) {
	s.ticked = append(s.ticked, boardID)
	if err, ok := s.tickErr[boardID]; ok {
		return board.Snapshot{}, nil, err
	}
	return board.Snapshot{BoardID: boardID, Phase: board.RecoveryRequired}, []board.Event{{Kind: board.LeaseExpired}}, nil
}

func TestSweeperDeduplicatesPendingAndActiveRowsAndTracksOvertaken(t *testing.T) {
	now := time.Date(2026, 12, 16, 5, 30, 0, 0, time.UTC)
	boards := &stubSweepBoards{
		expired: []store.ExpiredBoardLease{
			{BoardID: "ek-ra8d2", LeaseID: "l-active", Holder: "star-hil", ExpiresAt: now.Add(-2 * time.Minute), Version: 4},
			{BoardID: "ek-ra8d2", LeaseID: "l-pending", Holder: "star-hil-2", ExpiresAt: now.Add(-1 * time.Minute), Version: 4},
			{BoardID: "fpb-ra8e1", LeaseID: "l-other", Holder: "star-hil", ExpiresAt: now.Add(-30 * time.Second), Version: 2},
		},
		tickErr: map[string]error{
			"fpb-ra8e1": fmt.Errorf("%w: concurrent tick", store.ErrConflict),
		},
	}
	sweeper, err := New(boards, 100)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	rep, err := sweeper.Pass(context.Background(), now)
	if err != nil {
		t.Fatalf("Pass() error = %v", err)
	}
	if rep.Found != 2 || rep.Duplicated != 1 || rep.Reclaimed != 1 || rep.Overtaken != 1 || rep.Failed != 0 {
		t.Fatalf("unexpected sweep report: %+v", rep)
	}
	if !rep.Notable() {
		t.Fatal("expected report with Reclaimed=1 and Overtaken=1 to be Notable()")
	}
	if len(boards.ticked) != 2 || boards.ticked[0] != "ek-ra8d2" || boards.ticked[1] != "fpb-ra8e1" {
		t.Fatalf("ticked = %v, want [ek-ra8d2 fpb-ra8e1]", boards.ticked)
	}

	// Non-conflict error stops/fails loudly and reports exact failure count.
	boards.tickErr["ek-ra8d2"] = errors.New("postgres timeout")
	repErr, err := sweeper.Pass(context.Background(), now)
	if err == nil || repErr.Failed != 1 {
		t.Fatalf("expected sweep failure with Failed=1, got rep=%+v err=%v", repErr, err)
	}
}
