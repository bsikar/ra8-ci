// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
)

func TestStoreExpiredLeaseYieldBudgetAndUnclaimedReleaseRaceW26(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	lID, _ := NewID()

	// expiredLeaseFrom valid & refusals
	goodRow := expiredLeaseRow{
		BoardID:   "ek-ra8d2",
		LeaseID:   lID,
		Holder:    "h1",
		ExpiresAt: now.Add(-time.Minute),
		Version:   3,
	}
	if got, err := expiredLeaseFrom(goodRow, now); err != nil || got.Version != 3 || got.BoardID != "ek-ra8d2" {
		t.Fatalf("expiredLeaseFrom valid = (%+v, %v)", got, err)
	}
	for i, bad := range []expiredLeaseRow{
		{BoardID: "", LeaseID: lID, Holder: "h1", ExpiresAt: now.Add(-time.Minute), Version: 1},
		{BoardID: "ek-ra8d2", LeaseID: lID, Holder: "h1", ExpiresAt: now.Add(time.Minute), Version: 1},
		{BoardID: "ek-ra8d2", LeaseID: lID, Holder: "h1", ExpiresAt: now.Add(-time.Minute), Version: 0},
	} {
		if _, err := expiredLeaseFrom(bad, now); !errors.Is(err, ErrConflict) {
			t.Errorf("expiredLeaseFrom bad[%d] = %v, want ErrConflict", i, err)
		}
	}

	// yieldWorkBudget valid & refusals
	sha64 := strings.Repeat("a", 64)
	hilMeta := catalog.HILTask{
		BoardID:                    "ek-ra8d2",
		BoardModel:                 "ek-ra8d2",
		ManifestPath:               "examples/blinky/hil.conf",
		ProgramFamily:              "blinky",
		Mode:                       "alive",
		ObservationStep:            "observe",
		FlashRestoreSeconds:        15,
		TimeoutDeclared:            true,
		TimeoutSeconds:             60,
		HandoffSafeStepSeconds:     10,
		HandoffRestoreProbeSeconds: 5,
		Artifact:                   catalog.HILArtifact{FromTask: "build", Path: "build/fw.elf"},
	}
	rawHIL, _ := json.Marshal(map[string]any{"hil": hilMeta})
	goodWork := heldYieldWork{
		ApprovedRevision: "rev-1",
		SessionRevision:  "rev-1",
		TaskName:         "hil-smoke",
		CatalogDigest:    sha64,
		ImageSHA256:      sha64,
		HIL:              rawHIL,
	}
	if cohort, bounds, err := yieldWorkBudget("ek-ra8d2", goodWork); err != nil || cohort.BoardID != "ek-ra8d2" || bounds.SafeStepBound != 10*time.Second {
		t.Fatalf("yieldWorkBudget valid = (%+v, %+v, %v)", cohort, bounds, err)
	}
	mismatchRev := goodWork
	mismatchRev.SessionRevision = "rev-2"
	if _, _, err := yieldWorkBudget("ek-ra8d2", mismatchRev); !errors.Is(err, ErrDenied) {
		t.Fatalf("yieldWorkBudget revision mismatch = %v", err)
	}
	badJSON := goodWork
	badJSON.HIL = json.RawMessage(`{}`)
	if _, _, err := yieldWorkBudget("ek-ra8d2", badJSON); !errors.Is(err, ErrConflict) {
		t.Fatalf("yieldWorkBudget missing HIL = %v", err)
	}
	if _, _, err := yieldWorkBudget("other-board", goodWork); !errors.Is(err, ErrConflict) {
		t.Fatalf("yieldWorkBudget wrong board = %v", err)
	}

	// unclaimedRelease matrix
	claimed := now
	if done, err := unclaimedRelease(RunnerVM{State: "released"}); err != nil || !done {
		t.Fatalf("unclaimedRelease released = (%v, %v)", done, err)
	}
	if done, err := unclaimedRelease(RunnerVM{State: "reserved"}); err != nil || done {
		t.Fatalf("unclaimedRelease ready = (%v, %v)", done, err)
	}
	if _, err := unclaimedRelease(RunnerVM{State: "registered", ClaimedAt: &claimed}); !errors.Is(err, ErrConflict) {
		t.Fatalf("unclaimedRelease claimed = %v", err)
	}
	if _, err := unclaimedRelease(RunnerVM{State: "cloning", UnknownOutcome: true}); !errors.Is(err, ErrConflict) {
		t.Fatalf("unclaimedRelease unknown outcome = %v", err)
	}

	// Nil-pool early-return doors on *Store
	var nilStore *Store
	emptyStore := &Store{}
	ctx := context.Background()
	for _, err := range []error{
		nilStore.Health(ctx),
		emptyStore.Health(ctx),
		func() error { _, e := emptyStore.GetRun(ctx, lID); return e }(),
		func() error {
			_, e := emptyStore.LookupLocalRunReceipt(ctx, "p", strings.Repeat("0", 32), sha64)
			return e
		}(),
		func() error { _, e := emptyStore.IngestLocalRun(ctx, LocalRunInput{}); return e }(),
		func() error { _, e := emptyStore.ExpiredBoardLeases(ctx, now, 10); return e }(),
		func() error { _, _, e := emptyStore.ReadRunnerVMTerraformState(ctx, lID); return e }(),
		func() error { _, e := emptyStore.RunnerVMTerraformStateLocked(ctx, lID); return e }(),
		func() error { _, _, e := emptyStore.LockRunnerVMTerraformState(ctx, "a", lID, []byte(`{}`)); return e }(),
		func() error { _, e := emptyStore.ReleaseUnclaimedRunnerVM(ctx, "a", lID); return e }(),
		func() error { _, e := emptyStore.ReleaseOrphanedRegisteredRunnerVM(ctx, "a", lID, 1); return e }(),
		func() error { _, e := emptyStore.CountActiveCloudRunnerVMs(ctx); return e }(),
		emptyStore.FinishAttempt(ctx, FinishAttemptInput{}),
		emptyStore.RecordHILObservation(ctx, HILObservationInput{}),
		func() error {
			_, e := emptyStore.BeginBoardSegment(ctx, BoardActor{}, 0, board.Token{}, lID, "k", time.Second, 0)
			return e
		}(),
		emptyStore.SaveGitHubMessage(ctx, "5", "s", "m", json.RawMessage(`{}`)),
		func() error { _, _, e := emptyStore.HeldYieldWork(ctx, board.Snapshot{BoardID: "ek-ra8d2"}); return e }(),
	} {
		if err == nil {
			t.Fatal("expected error from nil/empty store method")
		}
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = expiredLeaseFrom(goodRow, now)
			_, _, _ = yieldWorkBudget("ek-ra8d2", goodWork)
			_, _ = unclaimedRelease(RunnerVM{State: "reserved"})
		}()
	}
	wg.Wait()
}

func FuzzStoreExpiredLeaseAndVMInputW26(f *testing.F) {
	f.Add("ek-ra8d2", "0195b6a0-0000-7000-8000-000000000001", "h1", int64(3), int64(-60))
	f.Add("", "", "", int64(0), int64(60))

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, boardID, leaseID, holder string, version, deltaSec int64) {
		if deltaSec < -86400*365 {
			deltaSec = -86400 * 365
		}
		if deltaSec > 86400*365 {
			deltaSec = 86400 * 365
		}
		_, _ = expiredLeaseFrom(expiredLeaseRow{
			BoardID:   boardID,
			LeaseID:   leaseID,
			Holder:    holder,
			ExpiresAt: now.Add(time.Duration(deltaSec) * time.Second),
			Version:   version,
		}, now)
		_, _ = unclaimedRelease(RunnerVM{State: boardID, UnknownOutcome: version%2 == 0})
	})
}
