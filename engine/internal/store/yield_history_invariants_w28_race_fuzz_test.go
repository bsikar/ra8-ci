// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
)

func TestStoreYieldSampleFromPinArtifactAndHandoffInvariantsRaceW28(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	sha64 := strings.Repeat("a", 64)
	lID, _ := NewID()
	cohort := board.YieldCohort{
		BoardID: "ek-ra8d2", BoardModel: "ek-ra8d2", FixtureRevision: "rev-1",
		TaskName: "hil-smoke", CatalogDigest: sha64, ImageSHA256: sha64,
	}

	// yieldSampleFrom valid measured & valid censored
	measuredRow := yieldSampleRow{
		Cohort:      cohort,
		LeaseID:     lID,
		RequestedAt: now.Add(-10 * time.Second),
		NeutralAt:   now.Add(-2 * time.Second),
	}
	if s, err := yieldSampleFrom(measuredRow, cohort); err != nil || s.LeaseID != lID {
		t.Fatalf("yieldSampleFrom measured = (%+v, %v)", s, err)
	}
	censoredRow := yieldSampleRow{
		Cohort:          cohort,
		LeaseID:         lID,
		RequestedAt:     now.Add(-10 * time.Second),
		ExclusionReason: "expired",
	}
	if s, err := yieldSampleFrom(censoredRow, cohort); err != nil || s.ExclusionReason != "expired" {
		t.Fatalf("yieldSampleFrom censored = (%+v, %v)", s, err)
	}
	for i, bad := range []yieldSampleRow{
		{Cohort: board.YieldCohort{BoardID: "other"}, LeaseID: lID, RequestedAt: now, NeutralAt: now},
		{Cohort: cohort, LeaseID: "", RequestedAt: now, NeutralAt: now},
		{Cohort: cohort, LeaseID: lID, RequestedAt: now},
		{Cohort: cohort, LeaseID: lID, RequestedAt: now, NeutralAt: now, ExclusionReason: "both"},
		{Cohort: cohort, LeaseID: lID, RequestedAt: now, ExclusionReason: "censored", SafetyOverrun: true},
		{Cohort: cohort, LeaseID: lID, RequestedAt: now, NeutralAt: now.Add(-time.Second)},
	} {
		if _, err := yieldSampleFrom(bad, cohort); !errors.Is(err, ErrConflict) {
			t.Errorf("yieldSampleFrom bad[%d] = %v, want ErrConflict", i, err)
		}
	}

	// pinArtifactResolution
	art := catalog.HILArtifact{FromTask: "build", Path: "build/fw.elf"}
	if got, err := pinArtifactResolution([]pinnedArtifactRow{{Path: "build/fw.elf", SHA256: sha64}}, art); err != nil || got.SHA256 != sha64 {
		t.Fatalf("pinArtifactResolution valid = (%+v, %v)", got, err)
	}
	if _, err := pinArtifactResolution(nil, art); !errors.Is(err, ErrConflict) {
		t.Fatalf("pinArtifactResolution 0 rows = %v", err)
	}
	if _, err := pinArtifactResolution([]pinnedArtifactRow{{Path: "build/fw.elf"}, {Path: "build/fw.elf"}}, art); !errors.Is(err, ErrConflict) {
		t.Fatalf("pinArtifactResolution 2 rows = %v", err)
	}

	// vmOperationSuccessState
	for kind, want := range map[string]string{
		"clone":   "stopped",
		"stop":    "stopped",
		"start":   "running",
		"destroy": "released",
		"bogus":   "",
	} {
		if got := vmOperationSuccessState(kind); got != want {
			t.Errorf("vmOperationSuccessState(%q) = %q, want %q", kind, got, want)
		}
	}

	// Capture stamp & microsecond resolution
	attempt := agentAttempt{IssuedAt: now, DeadlineAt: now.Add(5 * time.Minute)}
	if err := checkCaptureStampSitsInTheAttempt(protocol.ArtifactManifest{CapturedAt: now.Add(time.Minute)}, attempt); err != nil {
		t.Fatalf("valid capture stamp = %v", err)
	}
	if err := checkCaptureStampSitsInTheAttempt(protocol.ArtifactManifest{CapturedAt: now.Add(-time.Hour)}, attempt); !errors.Is(err, ErrConflict) {
		t.Fatalf("too-early capture stamp = %v", err)
	}
	if err := checkCaptureStampSitsInTheAttempt(protocol.ArtifactManifest{CapturedAt: now.Add(time.Hour)}, attempt); !errors.Is(err, ErrConflict) {
		t.Fatalf("too-late capture stamp = %v", err)
	}
	if !sameCaptureStamp(protocol.ArtifactManifest{CapturedAt: now.Add(200 * time.Nanosecond)}, now) {
		t.Fatal("sameCaptureStamp should round to microsecond")
	}

	// endOfHandoff & yieldRequestStampFitsTheTransition
	evs := []board.Event{{LeaseID: lID, Kind: board.LeaseReleased, At: now}}
	if ended, ok := endOfHandoff(lID, evs); !ok || !ended.Equal(now) {
		t.Fatalf("endOfHandoff = (%v, %v)", ended, ok)
	}
	if _, ok := endOfHandoff("other", evs); ok {
		t.Fatal("endOfHandoff wrong lease should be false")
	}
	if err := yieldRequestStampFitsTheTransition(yieldSampleRow{LeaseID: lID, RequestedAt: now.Add(-time.Second)}, evs); err != nil {
		t.Fatalf("valid yieldRequestStampFitsTheTransition = %v", err)
	}
	if err := yieldRequestStampFitsTheTransition(yieldSampleRow{LeaseID: lID, RequestedAt: now}, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("missing transition = %v", err)
	}
	if err := yieldRequestStampFitsTheTransition(yieldSampleRow{LeaseID: lID, RequestedAt: now}, []board.Event{{LeaseID: lID, Kind: board.LeaseReleased}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("unstamped event = %v", err)
	}
	if err := yieldRequestStampFitsTheTransition(yieldSampleRow{LeaseID: lID, RequestedAt: now.Add(board.MaxClockOffset + time.Minute)}, evs); !errors.Is(err, ErrConflict) {
		t.Fatalf("future request vs transition = %v", err)
	}

	// ReservationRunID determinism
	if a, b := ReservationRunID(lID), ReservationRunID(lID); a == "" || a != b {
		t.Fatalf("ReservationRunID non-deterministic: %q vs %q", a, b)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = yieldSampleFrom(measuredRow, cohort)
			_ = yieldRequestStampFitsTheTransition(yieldSampleRow{LeaseID: lID, RequestedAt: now.Add(-time.Second)}, evs)
			_ = ReservationRunID(lID)
		}()
	}
	wg.Wait()
}

func FuzzStoreYieldSampleAndHandoffW28(f *testing.F) {
	f.Add("ek-ra8d2", "expired", int64(-10), int64(-2), false)
	f.Add("ek-ra8d2", "", int64(-5), int64(0), true)
	f.Add("", "", int64(0), int64(0), false)

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	sha64 := strings.Repeat("a", 64)
	f.Fuzz(func(t *testing.T, boardID, reason string, reqSec, neuSec int64, overrun bool) {
		if reqSec < -86400 {
			reqSec = -86400
		}
		if reqSec > 86400 {
			reqSec = 86400
		}
		if neuSec < -86400 {
			neuSec = -86400
		}
		if neuSec > 86400 {
			neuSec = 86400
		}
		cohort := board.YieldCohort{BoardID: boardID, BoardModel: boardID, FixtureRevision: "r", TaskName: "t", CatalogDigest: sha64, ImageSHA256: sha64}
		var neu time.Time
		if neuSec != 0 {
			neu = now.Add(time.Duration(neuSec) * time.Second)
		}
		_, _ = yieldSampleFrom(yieldSampleRow{
			Cohort:          cohort,
			LeaseID:         boardID,
			RequestedAt:     now.Add(time.Duration(reqSec) * time.Second),
			NeutralAt:       neu,
			ExclusionReason: reason,
			SafetyOverrun:   overrun,
		}, cohort)
		_ = vmOperationSuccessState(reason)
	})
}
