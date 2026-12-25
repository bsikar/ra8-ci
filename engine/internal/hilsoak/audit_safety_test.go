// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hilsoak

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/boardclient"
)

type failingFreeLeaser struct {
	freeErr error
}

func (f *failingFreeLeaser) Take(_ context.Context, boardID, _ string, _ time.Duration) (boardclient.LeaseToken, error) {
	return boardclient.LeaseToken{BoardID: boardID, LeaseID: "lease-1"}, nil
}

func (f *failingFreeLeaser) Heartbeat(_ context.Context, _ boardclient.LeaseToken) (board.Snapshot, error) {
	return board.Snapshot{Phase: board.Active}, nil
}

func (f *failingFreeLeaser) Extend(_ context.Context, _ boardclient.LeaseToken, _ time.Time, _ string) (board.Snapshot, error) {
	return board.Snapshot{Phase: board.Active}, nil
}

func (f *failingFreeLeaser) Checkpoint(_ context.Context, _ boardclient.LeaseToken) (board.Snapshot, error) {
	return board.Snapshot{Phase: board.Active}, nil
}

func (f *failingFreeLeaser) Free(_ context.Context, _ boardclient.LeaseToken) (board.Snapshot, error) {
	return board.Snapshot{}, f.freeErr
}

type noopRunner struct {
	step func()
}

func (r noopRunner) RunIteration(_ context.Context, _ BoardSpec, iter int) (IterationResult, error) {
	if r.step != nil {
		r.step()
	}
	return IterationResult{Iteration: iter, Passed: true}, nil
}

func TestSoakBoardPropagatesLeaseReleaseError(t *testing.T) {
	cur := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	orch := &Orchestrator{
		Leaser: &failingFreeLeaser{freeErr: errors.New("bench locked")},
		Runner: noopRunner{step: func() { cur = cur.Add(2 * time.Minute) }},
	}
	summary, err := orch.Run(context.Background(), Config{
		Boards: []BoardSpec{{
			BoardID:      "ek-ra8d2",
			BoardModel:   "EK-RA8D2",
			TaskName:     "hil-ek-ra8d2",
			SoakDuration: time.Minute,
		}},
		LeaseWindow: 10 * time.Minute,
		Now:         func() time.Time { return cur },
	})
	if err == nil || !strings.Contains(err.Error(), "free lease for ek-ra8d2") {
		t.Fatalf("expected propagated free lease error, got %v", err)
	}
	if summary.AllPassed {
		t.Fatal("expected AllPassed=false when lease release fails")
	}
}

func TestClientBoardLeaserNilGuards(t *testing.T) {
	var nilLeaser *ClientBoardLeaser
	emptyLeaser := &ClientBoardLeaser{}
	tok := boardclient.LeaseToken{BoardID: "ek-ra8d2", LeaseID: "l1"}

	for _, leaser := range []*ClientBoardLeaser{nilLeaser, emptyLeaser} {
		if _, err := leaser.Take(nil, "ek-ra8d2", "test", time.Minute); err == nil {
			t.Fatal("expected Take nil guard error")
		}
		if _, err := leaser.Heartbeat(nil, tok); err == nil {
			t.Fatal("expected Heartbeat nil guard error")
		}
		if _, err := leaser.Extend(nil, tok, time.Now().Add(time.Minute), "ext"); err == nil {
			t.Fatal("expected Extend nil guard error")
		}
		if _, err := leaser.Checkpoint(nil, tok); err == nil {
			t.Fatal("expected Checkpoint nil guard error")
		}
		if _, err := leaser.Free(nil, tok); err == nil {
			t.Fatal("expected Free nil guard error")
		}
	}
}
