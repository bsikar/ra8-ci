// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type providerScopedExpiredQueue struct {
	rows              []store.RunnerVM
	providerListCalls int
	lastProvider      string
	lastRepository    string
}

func (q *providerScopedExpiredQueue) ListExpiredUnclaimedRunnerVMs(_ context.Context, _ int64, _ time.Time, limit int) ([]store.RunnerVM, error) {
	if len(q.rows) > limit {
		return append([]store.RunnerVM(nil), q.rows[:limit]...), nil
	}
	return append([]store.RunnerVM(nil), q.rows...), nil
}

func (q *providerScopedExpiredQueue) ListExpiredUnclaimedRunnerVMsForProvider(_ context.Context, repo, provider string, _ int64, _ time.Time, limit int) ([]store.RunnerVM, error) {
	q.providerListCalls++
	q.lastRepository = repo
	q.lastProvider = provider
	var out []store.RunnerVM
	for _, r := range q.rows {
		if repo != "" && r.Repository != repo {
			continue
		}
		if provider != "" && r.Provider != provider {
			continue
		}
		if r.UnknownOutcome {
			continue
		}
		out = append(out, r)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (q *providerScopedExpiredQueue) GetRunnerVM(_ context.Context, id string) (store.RunnerVM, error) {
	for _, r := range q.rows {
		if r.ID == id {
			return r, nil
		}
	}
	return store.RunnerVM{}, store.ErrNotFound
}

type noopRevoker struct {
	reaped []string
}

func (r *noopRevoker) RevokeRegistration(context.Context, store.RunnerVM) error { return nil }
func (r *noopRevoker) DestroyGuest(context.Context, store.RunnerVM) error       { return nil }
func (r *noopRevoker) ReleaseLease(context.Context, store.RunnerVM) error       { return nil }
func (r *noopRevoker) AbandonAttempt(_ context.Context, vm store.RunnerVM) error {
	r.reaped = append(r.reaped, vm.ID)
	return nil
}

func TestUnclaimedReaperSkipsUnknownOutcomePoisonPillAndPushesProviderFilter(t *testing.T) {
	now := time.Now().UTC()
	expired := now.Add(-10 * time.Minute)
	var rows []store.RunnerVM
	// 12 quarantined head-of-line rows (> maxUnclaimedFailures=8) on azure.
	for i := range 12 {
		rows = append(rows, store.RunnerVM{
			ID:                fmt.Sprintf("0195a3f1-7b4d-7000-8000-%012d", i+1),
			State:             "cloning",
			UnknownOutcome:    true,
			UnclaimedDeadline: expired,
			RunnerVMInput: store.RunnerVMInput{
				Repository: "bsikar/ra8-firmware",
				ScaleSetID: 7,
				Provider:   "azure",
			},
		})
	}
	// 2 healthy expired rows on azure after the 12 poison pills.
	for i := range 2 {
		rows = append(rows, store.RunnerVM{
			ID:                fmt.Sprintf("0195a3f1-7b4d-7000-8000-%012d", 100+i),
			State:             "registered",
			UnknownOutcome:    false,
			UnclaimedDeadline: expired,
			RunnerVMInput: store.RunnerVMInput{
				Repository: "bsikar/ra8-firmware",
				ScaleSetID: 7,
				Provider:   "azure",
			},
		})
	}
	// 1 healthy expired row on gcp behind 60 stuck azure rows.
	rows = append(rows, store.RunnerVM{
		ID:                "0195a3f1-7b4d-7000-8000-000000000999",
		State:             "registered",
		UnknownOutcome:    false,
		UnclaimedDeadline: expired,
		RunnerVMInput: store.RunnerVMInput{
			Repository: "bsikar/ra8-firmware",
			ScaleSetID: 7,
			Provider:   "gcp",
		},
	})

	// Test 1: Fallback queue (no providerScoped interface) with 12 UnknownOutcome rows in front
	// must skip them without hitting maxUnclaimedFailures and reap the 2 healthy rows behind them.
	fallbackQueue := &plainExpiredQueue{
		expired: rows[:14],
		byID:    map[string]store.RunnerVM{},
	}
	for _, r := range rows[:14] {
		fallbackQueue.byID[r.ID] = r
	}
	rev1 := &noopRevoker{}
	reaper1, err := NewUnclaimedReaper(UnclaimedReaperConfig{
		Repository: "bsikar/ra8-firmware",
		Provider:   "azure",
		ScaleSetID: 7,
		BatchSize:  50,
		Now:        func() time.Time { return now },
	}, fallbackQueue, rev1)
	if err != nil {
		t.Fatalf("NewUnclaimedReaper: %v", err)
	}
	rep1, err := reaper1.Reap(context.Background())
	if err != nil {
		t.Fatalf("Reap with head-of-line unknown_outcome rows error = %v, want nil", err)
	}
	if rep1.Reaped != 2 || rep1.Partial != 0 || len(rev1.reaped) != 2 {
		t.Fatalf("rep1 = %+v reaped=%v, want 2 reaped and 0 partial", rep1, rev1.reaped)
	}

	// Test 2: Provider-scoped SQL pushdown prevents azure backlog from starving gcp reaper.
	q2 := &providerScopedExpiredQueue{rows: rows}
	rev2 := &noopRevoker{}
	reaper2, err := NewUnclaimedReaper(UnclaimedReaperConfig{
		Repository: "bsikar/ra8-firmware",
		Provider:   "gcp",
		ScaleSetID: 7,
		BatchSize:  5,
		Now:        func() time.Time { return now },
	}, q2, rev2)
	if err != nil {
		t.Fatalf("NewUnclaimedReaper(gcp): %v", err)
	}
	rep2, err := reaper2.Reap(context.Background())
	if err != nil {
		t.Fatalf("Reap(gcp) error = %v", err)
	}
	if q2.providerListCalls != 1 || q2.lastProvider != "gcp" || q2.lastRepository != "bsikar/ra8-firmware" {
		t.Fatalf("provider pushdown calls=%d prov=%q repo=%q", q2.providerListCalls, q2.lastProvider, q2.lastRepository)
	}
	if rep2.Reaped != 1 || len(rev2.reaped) != 1 || rev2.reaped[0] != "0195a3f1-7b4d-7000-8000-000000000999" {
		t.Fatalf("gcp reaper rep=%+v reaped=%v, want 1 gcp row reaped", rep2, rev2.reaped)
	}
}

type plainExpiredQueue struct {
	expired []store.RunnerVM
	byID    map[string]store.RunnerVM
}

func (q *plainExpiredQueue) ListExpiredUnclaimedRunnerVMs(_ context.Context, _ int64, _ time.Time, _ int) ([]store.RunnerVM, error) {
	return append([]store.RunnerVM(nil), q.expired...), nil
}

func (q *plainExpiredQueue) GetRunnerVM(_ context.Context, id string) (store.RunnerVM, error) {
	if vm, ok := q.byID[id]; ok {
		return vm, nil
	}
	return store.RunnerVM{}, store.ErrNotFound
}
