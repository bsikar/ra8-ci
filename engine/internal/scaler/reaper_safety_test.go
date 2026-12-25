// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type safetyExpiredQueue struct {
	listed []store.RunnerVM
	byID   map[string]store.RunnerVM
}

func (q *safetyExpiredQueue) ListExpiredUnclaimedRunnerVMs(_ context.Context, _ int64, _ time.Time, _ int) ([]store.RunnerVM, error) {
	return q.listed, nil
}

func (q *safetyExpiredQueue) GetRunnerVM(_ context.Context, id string) (store.RunnerVM, error) {
	vm, ok := q.byID[id]
	if !ok {
		return store.RunnerVM{}, store.ErrNotFound
	}
	return vm, nil
}

type safetyRevoker struct {
	revokeErr error
	revoked   []string
	destroyed []string
	leases    []string
	abandoned []string
}

func (r *safetyRevoker) RevokeRegistration(_ context.Context, vm store.RunnerVM) error {
	if r.revokeErr != nil {
		return r.revokeErr
	}
	r.revoked = append(r.revoked, vm.ID)
	return nil
}

func (r *safetyRevoker) DestroyGuest(_ context.Context, vm store.RunnerVM) error {
	r.destroyed = append(r.destroyed, vm.ID)
	return nil
}

func (r *safetyRevoker) ReleaseLease(_ context.Context, vm store.RunnerVM) error {
	r.leases = append(r.leases, vm.ID)
	return nil
}

func (r *safetyRevoker) AbandonAttempt(_ context.Context, vm store.RunnerVM) error {
	r.abandoned = append(r.abandoned, vm.ID)
	return nil
}

func TestUnclaimedReaperNeverKillsNewlyClaimedActiveCIOrHILRun(t *testing.T) {
	now := time.Date(2026, 12, 25, 4, 50, 0, 0, time.UTC)
	claimedAt := now.Add(-2 * time.Second)
	staleCandidate := store.RunnerVM{
		ID:                "vm-hil-active-1",
		Repository:        "bsikar/ra8-firmware",
		Provider:          "azure",
		ScaleSetID:        42,
		State:             "registered",
		UnclaimedDeadline: now.Add(-1 * time.Minute),
	}
	liveAfterClaim := staleCandidate
	liveAfterClaim.ClaimedAt = &claimedAt
	liveAfterClaim.State = "running"

	otherProvider := store.RunnerVM{
		ID:                "vm-proxmox-lane-2",
		Repository:        "bsikar/ra8-firmware",
		Provider:          "proxmox",
		ScaleSetID:        42,
		State:             "registered",
		UnclaimedDeadline: now.Add(-5 * time.Minute),
	}

	q := &safetyExpiredQueue{
		listed: []store.RunnerVM{staleCandidate, otherProvider},
		byID: map[string]store.RunnerVM{
			staleCandidate.ID: liveAfterClaim,
			otherProvider.ID:  otherProvider,
		},
	}
	rev := &safetyRevoker{}
	reaper, err := NewUnclaimedReaper(UnclaimedReaperConfig{
		Repository: "bsikar/ra8-firmware",
		Provider:   "azure",
		ScaleSetID: 42,
		Now:        func() time.Time { return now },
	}, q, rev)
	if err != nil {
		t.Fatalf("NewUnclaimedReaper: %v", err)
	}

	rep, err := reaper.Reap(context.Background())
	if err != nil {
		t.Fatalf("Pass returned unexpected error: %v", err)
	}
	if rep.Claimed != 1 || rep.Reaped != 0 {
		t.Fatalf("expected 1 claimed skipped and 0 reaped, got %+v", rep)
	}
	if len(rev.revoked) != 0 || len(rev.destroyed) != 0 || len(rev.leases) != 0 || len(rev.abandoned) != 0 {
		t.Fatalf("reaper mutated active/other-provider VMs: revoked=%v destroyed=%v leases=%v abandoned=%v",
			rev.revoked, rev.destroyed, rev.leases, rev.abandoned)
	}
}

func TestUnclaimedReaperFailClosedWhenRevocationFails(t *testing.T) {
	now := time.Date(2026, 12, 25, 4, 52, 0, 0, time.UTC)
	expired := store.RunnerVM{
		ID:                "vm-unclaimed-3",
		Repository:        "bsikar/ra8-firmware",
		Provider:          "azure",
		ScaleSetID:        42,
		State:             "registered",
		UnclaimedDeadline: now.Add(-2 * time.Minute),
	}
	q := &safetyExpiredQueue{
		listed: []store.RunnerVM{expired},
		byID:   map[string]store.RunnerVM{expired.ID: expired},
	}
	rev := &safetyRevoker{revokeErr: errors.New("github API transient 502")}
	reaper, err := NewUnclaimedReaper(UnclaimedReaperConfig{
		Repository: "bsikar/ra8-firmware",
		Provider:   "azure",
		ScaleSetID: 42,
		Now:        func() time.Time { return now },
	}, q, rev)
	if err != nil {
		t.Fatalf("NewUnclaimedReaper: %v", err)
	}

	rep, err := reaper.Reap(context.Background())
	if !errors.Is(err, ErrUnclaimedIncomplete) {
		t.Fatalf("expected ErrUnclaimedIncomplete when revoke fails, got err=%v rep=%+v", err, rep)
	}
	// Safety invariant: NEVER destroy guest or release HIL lease if runner revocation failed!
	if len(rev.destroyed) != 0 || len(rev.leases) != 0 || len(rev.abandoned) != 0 {
		t.Fatalf("reaper destroyed guest or released lease after failed revoke: destroyed=%v leases=%v abandoned=%v",
			rev.destroyed, rev.leases, rev.abandoned)
	}
}
