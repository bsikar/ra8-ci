// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type stubBoardLeaseLookup struct {
	mu     sync.RWMutex
	byHold map[string][]store.LiveBoardLease
	err    error
}

func (s *stubBoardLeaseLookup) ListLiveBoardLeasesByHolder(ctx context.Context, holder string) ([]store.LiveBoardLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.err != nil {
		return nil, s.err
	}
	return append([]store.LiveBoardLease(nil), s.byHold[holder]...), nil
}

func TestScalerUnclaimedLeaseGuardAndInvariantsConcurrency(t *testing.T) {
	if _, err := NewUnclaimedLeaseGuard(nil); err == nil {
		t.Fatal("NewUnclaimedLeaseGuard(nil) must fail")
	}

	lookup := &stubBoardLeaseLookup{
		byHold: map[string][]store.LiveBoardLease{
			"runner-busy": {{
				ID:       "lease-1",
				BoardID:  "ek-ra8d2-01",
				HolderID: "runner-busy",
				State:    "active",
				Priority: "ci",
			}},
			"runner-mismatch": {{
				ID:       "lease-2",
				BoardID:  "ek-ra8d2-01",
				HolderID: "different-holder",
				State:    "active",
				Priority: "ci",
			}},
			"runner-empty-id": {{
				ID:       "",
				BoardID:  "",
				HolderID: "runner-empty-id",
				State:    "active",
			}},
		},
	}
	guard, err := NewUnclaimedLeaseGuard(lookup)
	if err != nil {
		t.Fatalf("NewUnclaimedLeaseGuard: %v", err)
	}

	var nilGuard *UnclaimedLeaseGuard
	if err := nilGuard.ReleaseReservationLease(context.Background(), store.RunnerVM{}); err == nil {
		t.Fatal("nilGuard.ReleaseReservationLease must fail")
	}
	if err := guard.ReleaseReservationLease(nil, store.RunnerVM{ExternalRunnerName: "runner-free"}); err == nil {
		t.Fatal("ReleaseReservationLease(nil ctx) must fail")
	}
	if err := guard.ReleaseReservationLease(context.Background(), store.RunnerVM{}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("empty identity err = %v, want ErrInvalid", err)
	}

	// Concurrent checks under -race across free, held, mismatched-holder, and cancelled cases.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := guard.ReleaseReservationLease(context.Background(), store.RunnerVM{ID: "r-free", ExternalRunnerName: "runner-free"}); err != nil {
				t.Errorf("free runner err: %v", err)
			}
			if err := guard.ReleaseReservationLease(context.Background(), store.RunnerVM{ID: "r-busy", ExternalRunnerName: "runner-busy"}); !errors.Is(err, errUnclaimedLeaseHeld) {
				t.Errorf("busy runner err = %v, want errUnclaimedLeaseHeld", err)
			}
			if err := guard.ReleaseReservationLease(context.Background(), store.RunnerVM{ID: "r-mis", ExternalRunnerName: "runner-mismatch"}); !errors.Is(err, store.ErrConflict) {
				t.Errorf("mismatched holder err = %v, want ErrConflict", err)
			}
			if err := guard.ReleaseReservationLease(context.Background(), store.RunnerVM{ID: "r-emp", ExternalRunnerName: "runner-empty-id"}); !errors.Is(err, store.ErrConflict) {
				t.Errorf("empty lease/board ID err = %v, want ErrConflict", err)
			}
		}()
	}
	wg.Wait()

	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := guard.ReleaseReservationLease(cancelCtx, store.RunnerVM{ID: "r-free", ExternalRunnerName: "runner-free"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ReleaseReservationLease err = %v, want context.Canceled", err)
	}

	// Invariant checks: checkPreparationHappenedInThisCall & checkReservationScaleSet.
	t0 := time.Now().UTC()
	if err := checkPreparationHappenedInThisCall("res-1", t0, t0.Add(time.Second), t0.Add(500*time.Millisecond)); err != nil {
		t.Fatalf("valid preparation window: %v", err)
	}
	if err := checkPreparationHappenedInThisCall("res-1", t0, t0.Add(time.Second), t0.Add(-10*time.Minute)); err == nil {
		t.Fatal("preparedAt before startedAt must fail")
	}
	if err := checkReservationScaleSet(42, "test", store.RunnerVM{ID: "r1", ScaleSetID: 42}); err != nil {
		t.Fatalf("matching scaleSetID: %v", err)
	}
	if err := checkReservationScaleSet(42, "test", store.RunnerVM{ID: "r1", ScaleSetID: 99}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("mismatched scaleSetID err = %v, want ErrConflict", err)
	}
}

func FuzzScalerHeldLeaseAndInvariants(f *testing.F) {
	f.Add("runner-1", "runner-1", "lease-1", "ek-ra8d2", int64(42), int64(42), int64(500))
	f.Add("", "runner-1", "", "", int64(1), int64(2), int64(-100))
	f.Add("runner-a", "runner-b", "lease-2", "ek-ra8d2", int64(0), int64(0), int64(5000))

	t0 := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, asked, holder, leaseID, boardID string, askedSS, gotSS, prepOffsetMS int64) {
		_, _ = heldLease(asked, []store.LiveBoardLease{{ID: leaseID, BoardID: boardID, HolderID: holder}})
		_ = checkReservationScaleSet(askedSS, "fuzz", store.RunnerVM{ID: "r1", ScaleSetID: gotSS})
		_ = checkPreparationHappenedInThisCall("r1", t0, t0.Add(2*time.Second), t0.Add(time.Duration(prepOffsetMS)*time.Millisecond))
	})
}
