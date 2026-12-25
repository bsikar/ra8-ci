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
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
)

func TestStoreIDsAndConcurrency(t *testing.T) {
	const workers = 12
	const perWorker = 25
	ch := make(chan string, workers*perWorker)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perWorker; j++ {
				id, err := NewID()
				if err != nil {
					t.Errorf("NewID: %v", err)
					return
				}
				if !ValidID(id) {
					t.Errorf("NewID returned invalid UUIDv7 %q", id)
				}
				ch <- id
			}
		}()
	}
	wg.Wait()
	close(ch)

	seen := make(map[string]bool, workers*perWorker)
	for id := range ch {
		if seen[id] {
			t.Fatalf("duplicate UUIDv7 %q", id)
		}
		seen[id] = true
	}

	for _, bad := range []string{
		"",
		"not-a-uuid",
		"0195b3c4-d5e6-4000-8000-000000000001", // v4 not v7
		"0195b3c4-d5e6-7000-c000-000000000001", // bad variant
		"0195B3C4-D5E6-7000-8000-000000000001", // uppercase
	} {
		if ValidID(bad) {
			t.Errorf("ValidID(%q) = true, want false", bad)
		}
	}
}

func TestStoreStateMachinesAndAttemptHelpers(t *testing.T) {
	if !KnownRunState("queued") || !KnownRunState("running") || !KnownRunState("terminal") || KnownRunState("bogus") {
		t.Fatalf("KnownRunState mismatch")
	}
	if !TerminalRunState("terminal") || TerminalRunState("running") || !runStartable("queued") || runStartable("terminal") {
		t.Fatalf("runMachine helpers mismatch")
	}
	if err := checkRunTransition("queued", "running"); err != nil {
		t.Fatalf("queued->running: %v", err)
	}
	if err := checkRunTransition("terminal", "running"); !errors.Is(err, ErrConflict) {
		t.Fatalf("terminal->running expected ErrConflict, got %v", err)
	}
	if err := checkRunTransition("unknown", "running"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown->running expected ErrConflict, got %v", err)
	}

	if !terminalTaskState("succeeded") || terminalTaskState("running") {
		t.Fatalf("terminalTaskState mismatch")
	}
	if err := checkTaskTransition("running", "scheduled"); err != nil {
		t.Fatalf("running->scheduled requeue must be allowed: %v", err)
	}
	if err := checkTaskTransition("succeeded", "running"); !errors.Is(err, ErrConflict) {
		t.Fatalf("succeeded->running expected ErrConflict, got %v", err)
	}

	if !attemptReapable("issued") || !attemptReapable("acknowledged") || !attemptReapable("running") || attemptReapable("succeeded") {
		t.Fatalf("attemptReapable mismatch")
	}
	if err := checkAttemptTransition("issued", "running"); err != nil {
		t.Fatalf("issued->running: %v", err)
	}
	if err := checkAttemptTransition("failed", "running"); !errors.Is(err, ErrConflict) {
		t.Fatalf("failed->running expected ErrConflict, got %v", err)
	}

	for _, st := range []string{"succeeded", "failed", "timed_out", "cancelled", "skipped"} {
		if !validStepState(st) {
			t.Errorf("validStepState(%q) = false", st)
		}
	}
	if validStepState("running") {
		t.Fatalf("running is not a valid terminal step state")
	}

	id, _ := NewID()
	exit0 := 0
	exit1 := 1
	if !validAttemptResult(FinishAttemptInput{AttemptID: id, ActorID: "agent", Result: "succeeded", ChildExitCode: &exit0, EvidenceComplete: true}) {
		t.Fatalf("valid succeeded attempt rejected")
	}
	if validAttemptResult(FinishAttemptInput{AttemptID: id, ActorID: "agent", Result: "succeeded", ChildExitCode: &exit1, EvidenceComplete: true}) {
		t.Fatalf("nonzero exit on succeeded must fail")
	}
	if !validAttemptResult(FinishAttemptInput{AttemptID: id, ActorID: "agent", Result: "timed_out", HitDeadline: true}) {
		t.Fatalf("valid timed_out attempt rejected")
	}
	if validAttemptResult(FinishAttemptInput{AttemptID: id, ActorID: "agent", Result: "failed", HitDeadline: true}) {
		t.Fatalf("failed with HitDeadline must fail")
	}
	if validAttemptResult(FinishAttemptInput{AttemptID: id, ActorID: "agent", Result: "unknown"}) {
		t.Fatalf("unknown result must fail")
	}

	if taskResultFor("succeeded", false) != "failed" || taskResultFor("succeeded", true) != "succeeded" || taskResultFor("cancelled", false) != "cancelled" {
		t.Fatalf("taskResultFor mismatch")
	}
}

func TestStoreInvariantsDurationsYieldAndHolders(t *testing.T) {
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	attempt := agentAttempt{IssuedAt: now, DeadlineAt: now.Add(10 * time.Minute)}
	manifest := protocol.ArtifactManifest{
		CapturedAt:    now.Add(2 * time.Minute),
		SHA256:        strings.Repeat("a", 64),
		TotalBytes:    128,
		FinalSequence: 2,
	}
	if err := checkCaptureStampSitsInTheAttempt(manifest, attempt); err != nil {
		t.Fatalf("valid capture stamp failed: %v", err)
	}
	early := manifest
	early.CapturedAt = now.Add(-agentEvidenceGrace - time.Second)
	if err := checkCaptureStampSitsInTheAttempt(early, attempt); !errors.Is(err, ErrConflict) {
		t.Fatalf("early capture stamp expected ErrConflict, got %v", err)
	}
	late := manifest
	late.CapturedAt = attempt.DeadlineAt.Add(agentEvidenceGrace + time.Second)
	if err := checkCaptureStampSitsInTheAttempt(late, attempt); !errors.Is(err, ErrConflict) {
		t.Fatalf("late capture stamp expected ErrConflict, got %v", err)
	}

	held := heldArtifact{
		SHA256:     manifest.SHA256,
		TotalBytes: manifest.TotalBytes,
		Chunks:     manifest.FinalSequence,
		CapturedAt: manifest.CapturedAt.Add(500 * time.Nanosecond),
	}
	if err := checkReplayRepeatsTheCaptureStamp(manifest, held); err != nil {
		t.Fatalf("sub-microsecond replay stamp must match: %v", err)
	}
	heldDiffStamp := held
	heldDiffStamp.CapturedAt = manifest.CapturedAt.Add(time.Second)
	if err := checkReplayRepeatsTheCaptureStamp(manifest, heldDiffStamp); !errors.Is(err, ErrConflict) {
		t.Fatalf("different replay stamp expected ErrConflict, got %v", err)
	}
	if err := closedArtifactMatchesTheManifest(manifest, held); err != nil {
		t.Fatalf("matching closed artifact failed: %v", err)
	}
	heldDiffChunks := held
	heldDiffChunks.Chunks = 3
	if err := closedArtifactMatchesTheManifest(manifest, heldDiffChunks); !errors.Is(err, ErrConflict) {
		t.Fatalf("mismatched chunk count expected ErrConflict, got %v", err)
	}

	if !principalNamesOneReadableActor("agent-01") || principalNamesOneReadableActor("bad\nactor") || principalNamesOneReadableActor(string([]byte{0xff})) {
		t.Fatalf("principalNamesOneReadableActor mismatch")
	}
	if !executorErrorATextColumnCanHold("line1\nline2") || executorErrorATextColumnCanHold("has\x00nul") || executorErrorATextColumnCanHold(string([]byte{0xff})) {
		t.Fatalf("executorErrorATextColumnCanHold mismatch")
	}
	if !argumentsAJSONBColumnCanHold([]string{"--flag", "val"}) || argumentsAJSONBColumnCanHold([]string{"bad\x00arg"}) {
		t.Fatalf("argumentsAJSONBColumnCanHold mismatch")
	}
	if !exitCodesNameAChildThatRan(LocalRunInput{ChildExitCode: 0, Steps: []LocalStepInput{{ExitCode: -1}}}) {
		t.Fatalf("valid exit codes rejected")
	}
	if exitCodesNameAChildThatRan(LocalRunInput{ChildExitCode: -2}) {
		t.Fatalf("negative exit code -2 must be rejected")
	}

	// Local & step duration checks.
	if err := checkRecordedStepDuration(StepInput{Key: "build", StartedAt: now, EndedAt: now.Add(2 * time.Second), DurationNS: int64(2 * time.Second)}); err != nil {
		t.Fatalf("valid step duration failed: %v", err)
	}
	if err := checkRecordedStepDuration(StepInput{Key: "build", StartedAt: now, EndedAt: now.Add(time.Second), DurationNS: int64(2 * time.Minute)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized step duration expected ErrInvalid, got %v", err)
	}
	if err := checkLocalRunDurations(LocalRunInput{
		StartedAt:  now,
		FinishedAt: now.Add(10 * time.Second),
		DurationNS: int64(9 * time.Second),
		Steps:      []LocalStepInput{{StartedAt: now, EndedAt: now.Add(5 * time.Second), DurationNS: int64(5 * time.Second)}},
	}); err != nil {
		t.Fatalf("valid local run durations failed: %v", err)
	}

	// Yield sample invariants.
	row := yieldSampleRow{LeaseID: "lease-1", RequestedAt: now, NeutralAt: now.Add(time.Second)}
	ev := []board.Event{{LeaseID: "lease-1", Kind: board.LeaseReleased, At: now.Add(2 * time.Second)}}
	if err := yieldRequestStampFitsTheTransition(row, ev); err != nil {
		t.Fatalf("valid yield transition failed: %v", err)
	}
	if err := yieldRequestStampFitsTheTransition(row, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("missing yield transition expected ErrConflict, got %v", err)
	}
	if err := yieldSampleFitsTheClock(row, now.Add(3*time.Second)); err != nil {
		t.Fatalf("valid yield clock failed: %v", err)
	}
	if err := yieldSampleFitsTheClock(row, time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("zero clock expected ErrInvalid, got %v", err)
	}
	futureRow := yieldSampleRow{LeaseID: "lease-1", RequestedAt: now.Add(board.MaxClockOffset + time.Minute)}
	if err := yieldSampleFitsTheClock(futureRow, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("future yield request expected ErrConflict, got %v", err)
	}

	// UnclaimedLeaseHolders deduplicates and drops empty strings.
	h1 := UnclaimedLeaseHolders(RunnerVM{ID: "res-1", ExternalRunnerName: "runner-1"})
	h2 := UnclaimedLeaseHolders(RunnerVM{ID: "same", ExternalRunnerName: "same"})
	h3 := UnclaimedLeaseHolders(RunnerVM{})
	if len(h1) != 2 || len(h2) != 1 || len(h3) != 0 {
		t.Fatalf("UnclaimedLeaseHolders mismatch: %v %v %v", h1, h2, h3)
	}
}

func FuzzStoreValidIDAndTextInvariants(f *testing.F) {
	f.Add("0195b3c4-d5e6-7000-8000-000000000001")
	f.Add("agent-01")
	f.Add("bad\x00nul")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		if ValidID(s) && len(s) != 36 {
			t.Fatalf("ValidID accepted len %d", len(s))
		}
		_ = namesATextColumnCanHold(s)
		_ = executorErrorATextColumnCanHold(s)
		_ = argumentsAJSONBColumnCanHold([]string{s})
	})
}

func FuzzStoreStateTransitions(f *testing.F) {
	f.Add("queued", "running")
	f.Add("terminal", "queued")
	f.Add("issued", "lost")
	f.Fuzz(func(_ *testing.T, from, to string) {
		_ = checkRunTransition(from, to)
		_ = checkTaskTransition(from, to)
		_ = checkAttemptTransition(from, to)
	})
}
